<#
.SYNOPSIS
    Read-Only EUC Pilot Asset Inventory Exporter for pci-nessus-translator (v0.2).
.DESCRIPTION
    Strictly READ-ONLY collector that queries Active Directory (Get-ADComputer) and/or
    Microsoft Graph (DeviceManagementManagedDevices.Read.All / Directory.Read.All) to generate
    a ready-to-review pilot_inventory.csv without manual spreadsheet assembly.

    Zero mutations: never modifies AD, Entra ID, Intune, or local system state.

    Output CSV Schema (v0.2):
      Hostname,IPAddress,AssetClass,ScopeTier,SegmentationEvidenceRef,HostPool,ImageName

    Classification Defaults:
      - Standard AD/Intune workstations -> AssetClass=Workstation, ScopeTier=OutOfScope
        (SegmentationEvidenceRef left blank; emits warning to populate Req 11.4.5 proof).
      - Designated jump/admin hosts (-JumpHostList or -AdminOu) -> ScopeTier=Connected.
      - Windows 365 Cloud PCs -> AssetClass=Windows365, ScopeTier=Connected (until reviewed).
      - AVD / Citrix VDI session hosts -> AssetClass=VDI, ScopeTier=Connected (until reviewed),
        populating HostPool and ImageName where available.

    Compatible with Windows PowerShell 5.1 and PowerShell 7+.
    Internal engineering utility only — NOT a QSA attestation.
.PARAMETER OutPath
    Destination path for the exported CSV file (e.g., .\scans\pilot_inventory.csv).
.PARAMETER Source
    Data source to query: Auto (uses available AD and/or Graph sessions), AD, Graph, or Both.
.PARAMETER SearchBase
    Optional AD Distinguished Name(s) to scope Get-ADComputer queries.
.PARAMETER AdminOu
    One or more AD OU Distinguished Names whose computers should be flagged ScopeTier=Connected.
.PARAMETER JumpHostList
    Hostnames (array) or path to a newline-delimited text file of admin/jump hosts to flag ScopeTier=Connected.
.PARAMETER VdiNamePattern
    Regex pattern to identify AVD/Citrix VDI session hosts by hostname/description/OU.
.PARAMETER Windows365NamePattern
    Regex pattern to identify Windows 365 Cloud PCs by hostname/model.
.PARAMETER ResolveDns
    If set, attempts read-only DNS resolution ([System.Net.Dns]::GetHostAddresses) for hosts missing IPAddress.
.PARAMETER InputJsonPath
    Optional local JSON fixture path for offline dry-run testing without live AD/Graph queries.
.EXAMPLE
    .\collectors\Export-EucPilotInventory.ps1 -OutPath .\scans\pilot_inventory.csv -AdminOu "OU=JumpBoxes,DC=corp,DC=local" -JumpHostList "ADMIN-JUMP-01","ADMIN-JUMP-02"
.EXAMPLE
    .\collectors\Export-EucPilotInventory.ps1 -OutPath .\scans\pilot_inventory.csv -Source Graph
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$OutPath,

    [Parameter(Mandatory = $false)]
    [ValidateSet('Auto', 'AD', 'Graph', 'Both')]
    [string]$Source = 'Auto',

    [Parameter(Mandatory = $false)]
    [string[]]$SearchBase = @(),

    [Parameter(Mandatory = $false)]
    [string[]]$AdminOu = @(),

    [Parameter(Mandatory = $false)]
    [string[]]$JumpHostList = @(),

    [Parameter(Mandatory = $false)]
    [string]$VdiNamePattern = '(?i)(^|[-_])(avd|vdi|ctx|citrix|rds|sh|pool)([-_\d]|$)',

    [Parameter(Mandatory = $false)]
    [string]$Windows365NamePattern = '(?i)(^CPC-|Cloud\s*PC|Windows\s*365)',

    [Parameter(Mandatory = $false)]
    [switch]$ResolveDns,

    [Parameter(Mandatory = $false)]
    [string]$InputJsonPath = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# ------------------------------------------------------------------------------
# Helper Functions (Strictly Read-Only, PS 5.1 & 7+ Compatible)
# ------------------------------------------------------------------------------

function Get-ShortName {
    param([AllowNull()][string]$Name)
    if ([string]::IsNullOrWhiteSpace($Name)) { return '' }
    $n = $Name.Trim().ToLowerInvariant()
    $dot = $n.IndexOf('.')
    if ($dot -gt 0) { return $n.Substring(0, $dot) }
    return $n
}

function Resolve-JumpHostSet {
    param([string[]]$Items)
    $set = New-Object 'System.Collections.Generic.HashSet[string]'
    foreach ($item in $Items) {
        if ([string]::IsNullOrWhiteSpace($item)) { continue }
        if (Test-Path -LiteralPath $item -PathType Leaf) {
            foreach ($line in (Get-Content -LiteralPath $item -Encoding UTF8)) {
                $clean = $line.Trim()
                if (-not [string]::IsNullOrWhiteSpace($clean) -and -not $clean.StartsWith('#')) {
                    [void]$set.Add($clean.ToLowerInvariant())
                    [void]$set.Add((Get-ShortName $clean))
                }
            }
        } else {
            $clean = $item.Trim()
            [void]$set.Add($clean.ToLowerInvariant())
            [void]$set.Add((Get-ShortName $clean))
        }
    }
    return $set
}

function Test-InAdminOu {
    param(
        [AllowNull()][string]$DistinguishedName,
        [string[]]$AdminOus
    )
    if ([string]::IsNullOrWhiteSpace($DistinguishedName) -or $AdminOus.Count -eq 0) { return $false }
    $dnLower = $DistinguishedName.ToLowerInvariant()
    foreach ($ou in $AdminOus) {
        if (-not [string]::IsNullOrWhiteSpace($ou) -and $dnLower.Contains($ou.Trim().ToLowerInvariant())) {
            return $true
        }
    }
    return $false
}

function Resolve-HostIpv4 {
    param([string]$Hostname)
    if ([string]::IsNullOrWhiteSpace($Hostname)) { return '' }
    try {
        $addrs = [System.Net.Dns]::GetHostAddresses($Hostname)
        foreach ($a in $addrs) {
            if ($a.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork) {
                return $a.IPAddressToString
            }
        }
    } catch { }
    return ''
}

function Get-VdiMetadata {
    param(
        [AllowNull()][string]$Hostname,
        [AllowNull()][string]$DistinguishedName,
        [AllowNull()][string]$Description,
        [AllowNull()][string]$ExplicitHostPool,
        [AllowNull()][string]$ExplicitImageName
    )
    $pool  = if (-not [string]::IsNullOrWhiteSpace($ExplicitHostPool))  { $ExplicitHostPool.Trim() } else { '' }
    $image = if (-not [string]::IsNullOrWhiteSpace($ExplicitImageName)) { $ExplicitImageName.Trim() } else { '' }

    # Parse structured tags from AD Description if present (e.g., "HostPool=AVD-Pool-01; ImageName=Win11-v4")
    if (-not [string]::IsNullOrWhiteSpace($Description)) {
        if ([string]::IsNullOrWhiteSpace($pool) -and $Description -match '(?i)HostPool\s*[:=]\s*([^;,\r\n]+)') {
            $pool = $Matches[1].Trim()
        }
        if ([string]::IsNullOrWhiteSpace($image) -and $Description -match '(?i)(?:ImageName|Image)\s*[:=]\s*([^;,\r\n]+)') {
            $image = $Matches[1].Trim()
        }
    }

    # Infer HostPool from immediate AD OU name if still blank
    if ([string]::IsNullOrWhiteSpace($pool) -and -not [string]::IsNullOrWhiteSpace($DistinguishedName)) {
        if ($DistinguishedName -match '(?i),OU=([^,]+)') {
            $ouName = $Matches[1].Trim()
            if ($ouName -match '(?i)(avd|vdi|pool|citrix|ctx|rds)') {
                $pool = $ouName
            }
        }
    }

    # Infer HostPool prefix from session host naming convention (e.g., AVD-CDE-01 -> AVD-CDE)
    if ([string]::IsNullOrWhiteSpace($pool) -and -not [string]::IsNullOrWhiteSpace($Hostname)) {
        $short = (Get-ShortName $Hostname).ToUpperInvariant()
        if ($short -match '^([A-Z0-9_-]+?)-\d+$') {
            $pool = $Matches[1]
        }
    }

    return @{ HostPool = $pool; ImageName = $image }
}

# ------------------------------------------------------------------------------
# 1. Collect Raw Device Records (Strictly Read-Only)
# ------------------------------------------------------------------------------

$jumpSet     = Resolve-JumpHostSet -Items $JumpHostList
$mergedByKey = @{}

function Merge-DeviceRecord {
    param([hashtable]$Rec)
    $hn = if ($Rec.ContainsKey('Hostname')) { [string]$Rec.Hostname } else { '' }
    if ([string]::IsNullOrWhiteSpace($hn)) { return }
    $key = Get-ShortName $hn
    if (-not $mergedByKey.ContainsKey($key)) {
        $mergedByKey[$key] = @{
            Hostname          = $hn.Trim()
            IPAddress         = ''
            OS                = ''
            Model             = ''
            DistinguishedName = ''
            Description       = ''
            HostPool          = ''
            ImageName         = ''
            IsMultiSession    = $false
            IsCloudPc         = $false
        }
    }
    $cur = $mergedByKey[$key]
    # Prefer FQDN over short name
    if ($hn.Contains('.') -and -not $cur.Hostname.Contains('.')) { $cur.Hostname = $hn.Trim() }
    foreach ($field in @('IPAddress','OS','Model','DistinguishedName','Description','HostPool','ImageName')) {
        if ($Rec.ContainsKey($field) -and -not [string]::IsNullOrWhiteSpace([string]$Rec[$field]) -and [string]::IsNullOrWhiteSpace($cur[$field])) {
            $cur[$field] = ([string]$Rec[$field]).Trim()
        }
    }
    if ($Rec.ContainsKey('IsMultiSession') -and [bool]$Rec.IsMultiSession) { $cur.IsMultiSession = $true }
    if ($Rec.ContainsKey('IsCloudPc')      -and [bool]$Rec.IsCloudPc)      { $cur.IsCloudPc = $true }
}

if (-not [string]::IsNullOrWhiteSpace($InputJsonPath)) {
    if (-not (Test-Path -LiteralPath $InputJsonPath -PathType Leaf)) {
        throw "InputJsonPath not found: $InputJsonPath"
    }
    $rawJson = Get-Content -LiteralPath $InputJsonPath -Raw -Encoding UTF8 | ConvertFrom-Json
    $mockDevices = @($rawJson | ForEach-Object { $_ })
    foreach ($d in $mockDevices) {
        $ht = @{}
        foreach ($p in $d.PSObject.Properties) { $ht[$p.Name] = $p.Value }
        Merge-DeviceRecord -Rec $ht
    }
}
else {
    $hasAdCmd    = ($null -ne (Get-Command 'Get-ADComputer' -ErrorAction SilentlyContinue))
    $hasGraphCmd = ($null -ne (Get-Command 'Invoke-MgGraphRequest' -ErrorAction SilentlyContinue)) -or ($null -ne (Get-Command 'Get-MgDeviceManagementManagedDevice' -ErrorAction SilentlyContinue))

    $runAd    = ($Source -eq 'AD') -or ($Source -eq 'Both') -or ($Source -eq 'Auto' -and $hasAdCmd)
    $runGraph = ($Source -eq 'Graph') -or ($Source -eq 'Both') -or ($Source -eq 'Auto' -and $hasGraphCmd)

    if (-not $runAd -and -not $runGraph) {
        throw "No read-only directory source available. Install/import ActiveDirectory (Get-ADComputer) or Microsoft.Graph (Connect-MgGraph -Scopes 'DeviceManagementManagedDevices.Read.All','Directory.Read.All'), or pass -InputJsonPath for offline testing."
    }

    if ($runAd) {
        if (-not $hasAdCmd) {
            throw "ActiveDirectory module (Get-ADComputer) is not available in this session."
        }
        Write-Host "Querying Active Directory (read-only Get-ADComputer)..." -ForegroundColor Cyan
        $adBases = if ($SearchBase.Count -gt 0) { $SearchBase } else { @('') }
        foreach ($sb in $adBases) {
            $adParams = @{
                Filter     = "Enabled -eq 'True'"
                Properties = @('DNSHostName', 'IPv4Address', 'OperatingSystem', 'Description', 'DistinguishedName')
            }
            if (-not [string]::IsNullOrWhiteSpace($sb)) { $adParams['SearchBase'] = $sb }
            $computers = @(Get-ADComputer @adParams)
            foreach ($c in $computers) {
                $osStr = [string]$c.OperatingSystem
                # Skip Windows Server OS unless explicitly matched as VDI/RDS/AdminOU
                if ($osStr -match 'Windows Server' -and -not (Test-InAdminOu $c.DistinguishedName $AdminOu) -and ($c.Name -notmatch $VdiNamePattern)) {
                    continue
                }
                $hn = if (-not [string]::IsNullOrWhiteSpace($c.DNSHostName)) { $c.DNSHostName } else { $c.Name }
                Merge-DeviceRecord -Rec @{
                    Hostname          = $hn
                    IPAddress         = [string]$c.IPv4Address
                    OS                = $osStr
                    DistinguishedName = [string]$c.DistinguishedName
                    Description       = [string]$c.Description
                    IsMultiSession    = ($osStr -match '(?i)multi-session|virtual desktop')
                }
            }
        }
    }

    if ($runGraph) {
        if (-not $hasGraphCmd) {
            throw "Microsoft.Graph module is not available. Connect read-only with: Connect-MgGraph -Scopes 'DeviceManagementManagedDevices.Read.All','Directory.Read.All'"
        }
        Write-Host "Querying Microsoft Graph Intune Managed Devices (read-only)..." -ForegroundColor Cyan
        $mgDevices = @()
        if ($null -ne (Get-Command 'Invoke-MgGraphRequest' -ErrorAction SilentlyContinue)) {
            $uri = 'https://graph.microsoft.com/v1.0/deviceManagement/managedDevices?$select=deviceName,operatingSystem,osVersion,model,manufacturer,skuFamily,notes'
            while (-not [string]::IsNullOrWhiteSpace($uri)) {
                $resp = Invoke-MgGraphRequest -Method GET -Uri $uri -ErrorAction Stop
                if ($resp.ContainsKey('value') -and $null -ne $resp['value']) {
                    $mgDevices += @($resp['value'])
                }
                $uri = if ($resp.ContainsKey('@odata.nextLink')) { [string]$resp['@odata.nextLink'] } else { '' }
            }
        } else {
            $mgDevices = @(Get-MgDeviceManagementManagedDevice -All -ErrorAction Stop)
        }

        foreach ($md in $mgDevices) {
            $osName = if ($md -is [hashtable]) { [string]$md['operatingSystem'] } else { [string]$md.OperatingSystem }
            if ($osName -and $osName -notmatch '(?i)Windows') { continue }
            $dName  = if ($md -is [hashtable]) { [string]$md['deviceName'] } else { [string]$md.DeviceName }
            $model  = if ($md -is [hashtable]) { [string]$md['model'] } else { [string]$md.Model }
            $notes  = if ($md -is [hashtable]) { [string]$md['notes'] } else { [string]$md.Notes }
            $sku    = if ($md -is [hashtable] -and $md.ContainsKey('skuFamily')) { [string]$md['skuFamily'] } elseif ($md.PSObject.Properties['SkuFamily']) { [string]$md.SkuFamily } else { '' }

            Merge-DeviceRecord -Rec @{
                Hostname       = $dName
                OS             = "$osName $sku".Trim()
                Model          = $model
                Description    = $notes
                IsCloudPc      = ($model -match '(?i)Cloud\s*PC') -or ($dName -match $Windows365NamePattern)
                IsMultiSession = ($sku -match '(?i)multi-session|virtual desktop') -or ($model -match '(?i)Virtual Machine' -and $dName -match $VdiNamePattern)
            }
        }
    }
}

# ------------------------------------------------------------------------------
# 2. Classify EUC Assets & Build Exact v0.2 CSV Schema
# ------------------------------------------------------------------------------

$outputRows      = New-Object 'System.Collections.Generic.List[object]'
$outOfScopeCount = 0
$counts          = @{ Workstation = 0; Windows365 = 0; VDI = 0; Connected = 0; OutOfScope = 0 }

foreach ($key in ($mergedByKey.Keys | Sort-Object)) {
    $dev = $mergedByKey[$key]
    $hn  = $dev.Hostname
    $ip  = $dev.IPAddress
    if ([string]::IsNullOrWhiteSpace($ip) -and $ResolveDns) {
        $ip = Resolve-HostIpv4 -Hostname $hn
    }

    $isJumpOrAdmin = $jumpSet.Contains($hn.ToLowerInvariant()) -or $jumpSet.Contains($key) -or (Test-InAdminOu $dev.DistinguishedName $AdminOu)

    # Determine AssetClass & Safe Default ScopeTier
    $assetClass = 'Workstation'
    $scopeTier  = 'OutOfScope'
    $hostPool   = ''
    $imageName  = ''

    if ($dev.IsCloudPc -or ($hn -match $Windows365NamePattern) -or ($dev.Model -match $Windows365NamePattern)) {
        $assetClass = 'Windows365'
        $scopeTier  = 'Connected'
    }
    elseif ($dev.IsMultiSession -or ($hn -match $VdiNamePattern) -or ($dev.DistinguishedName -match $VdiNamePattern) -or (-not [string]::IsNullOrWhiteSpace($dev.HostPool))) {
        $assetClass = 'VDI'
        $scopeTier  = 'Connected'
        $vdiMeta    = Get-VdiMetadata -Hostname $hn -DistinguishedName $dev.DistinguishedName -Description $dev.Description -ExplicitHostPool $dev.HostPool -ExplicitImageName $dev.ImageName
        $hostPool   = $vdiMeta.HostPool
        $imageName  = $vdiMeta.ImageName
    }
    else {
        $assetClass = 'Workstation'
        $scopeTier  = if ($isJumpOrAdmin) { 'Connected' } else { 'OutOfScope' }
    }

    $counts[$assetClass]++
    $counts[$scopeTier]++
    if ($scopeTier -eq 'OutOfScope') { $outOfScopeCount++ }

    $outputRows.Add([PSCustomObject][ordered]@{
        Hostname                = $hn
        IPAddress               = $ip
        AssetClass              = $assetClass
        ScopeTier               = $scopeTier
        SegmentationEvidenceRef = ''
        HostPool                = $hostPool
        ImageName               = $imageName
    })
}

# ------------------------------------------------------------------------------
# 3. Export CSV (Exact v0.2 Column Order, UTF-8 without BOM)
# ------------------------------------------------------------------------------

$parentDir = Split-Path -Parent $OutPath
if (-not [string]::IsNullOrWhiteSpace($parentDir) -and -not (Test-Path -LiteralPath $parentDir)) {
    New-Item -Path $parentDir -ItemType Directory -Force | Out-Null
}

if ($outputRows.Count -eq 0) {
    $headerLine = 'Hostname,IPAddress,AssetClass,ScopeTier,SegmentationEvidenceRef,HostPool,ImageName'
    [System.IO.File]::WriteAllText($OutPath, $headerLine + [Environment]::NewLine, (New-Object System.Text.UTF8Encoding($false)))
} else {
    $csvLines = $outputRows | ConvertTo-Csv -NoTypeInformation
    [System.IO.File]::WriteAllText($OutPath, (($csvLines -join [Environment]::NewLine) + [Environment]::NewLine), (New-Object System.Text.UTF8Encoding($false)))
}

Write-Host "=== Export-EucPilotInventory Complete (READ-ONLY) ===" -ForegroundColor Cyan
Write-Host "Exported $($outputRows.Count) EUC assets to: $OutPath" -ForegroundColor Green
Write-Host "  Workstation: $($counts.Workstation) | Windows365: $($counts.Windows365) | VDI: $($counts.VDI)"
Write-Host "  Connected: $($counts.Connected) | OutOfScope: $($counts.OutOfScope)"

if ($outOfScopeCount -gt 0) {
    Write-Warning "$outOfScopeCount workstation(s) defaulted to ScopeTier=OutOfScope with blank SegmentationEvidenceRef. Populate your PCI DSS v4.0.1 Req 11.4.5 segmentation proof reference in SegmentationEvidenceRef before running against QSA/audit evidence."
}
