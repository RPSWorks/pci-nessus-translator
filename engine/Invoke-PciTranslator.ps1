<#
.SYNOPSIS
    Local-First PCI DSS v4.0.1 Nessus Remediation & Evidence Translator.
.DESCRIPTION
    Streams a Nessus XML v2 (.nessus) file using System.Xml.XmlReader (low memory footprint),
    classifies hosts via CSV inventory (with Plugin 11936 OS fallback), evaluates numeric
    cvss3_base_score / cvss_base_score (>= 4.0) plus PCI auto-fail rules, verifies Req 11.3.1.2
    credentialed scan coverage via Plugin 19506, and generates:
      - PCI_Remediation_ActionPlan.md
      - PCI_Remediation_ActionPlan.html (self-contained, offline)
      - verification_manifest.json

    Zero external dependencies. Compatible with Windows PowerShell 5.1 and PowerShell 7+.
    Internal engineering triage utility only — NOT a QSA attestation or formal ROC sign-off.
.PARAMETER NessusPath
    Path to the input .nessus (NessusClientData_v2 XML) file.
.PARAMETER InventoryPath
    Optional path to CSV asset inventory (Hostname,IP,AssetClass,ScopeTier,Owner,Notes).
.PARAMETER OutDir
    Output directory for Markdown, HTML, and JSON deliverables.
.PARAMETER RulesDir
    Optional override for the rules directory containing asset_scoping.json and plugin_map.json.
.PARAMETER ScopeFocus
    Controls which asset classes enter full Bucket 1/2/3 triage:
      - 'EUC' (default): Full analysis on Workstation, Windows365, and VDI (grouping pooled VDI
        by HostPool/ImageName when present in CSV); routes WinServer, LinuxServer, AzurePaaS,
        and network appliances into a "Deferred Non-EUC Assets (Phase 2)" summary table.
      - 'All': Full-fleet Bucket 1/2/3 analysis across all asset classes.
.EXAMPLE
    .\engine\Invoke-PciTranslator.ps1 -NessusPath .\samples\sample_scan.nessus -InventoryPath .\samples\sample_inventory.csv -OutDir .\evidence_out
.EXAMPLE
    .\engine\Invoke-PciTranslator.ps1 -NessusPath .\samples\sample_scan.nessus -InventoryPath .\samples\sample_inventory.csv -OutDir .\evidence_out -ScopeFocus All
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateScript({ Test-Path -LiteralPath $_ -PathType Leaf })]
    [string]$NessusPath,

    [Parameter(Mandatory = $false)]
    [string]$InventoryPath = "",

    [Parameter(Mandatory = $true)]
    [string]$OutDir,

    [Parameter(Mandatory = $false)]
    [string]$RulesDir = "",

    [Parameter(Mandatory = $false)]
    [ValidateSet('EUC', 'All')]
    [string]$ScopeFocus = 'EUC'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# ------------------------------------------------------------------------------
# Helper Functions (PS 5.1 & 7+ Compatible)
# ------------------------------------------------------------------------------

function ConvertTo-SafeHtml {
    param([AllowNull()][string]$Text)
    if ([string]::IsNullOrEmpty($Text)) { return '' }
    return [System.Net.WebUtility]::HtmlEncode($Text)
}

function ConvertTo-SafeMd {
    param([AllowNull()][string]$Text)
    if ([string]::IsNullOrEmpty($Text)) { return '' }
    $s = $Text -replace "`r`n|`r|`n", ' '
    $s = $s.Replace('|', '\|').Replace('`', '\`').Replace('<', '&lt;').Replace('>', '&gt;')
    return $s
}

function ConvertTo-InvariantDouble {
    param([AllowNull()][string]$Value)
    if ([string]::IsNullOrWhiteSpace($Value)) { return $null }
    $out = 0.0
    if ([double]::TryParse($Value.Trim(), [System.Globalization.NumberStyles]::Float, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$out)) {
        return $out
    }
    return $null
}

function Get-ShortHostname {
    param([AllowNull()][string]$Name)
    if ([string]::IsNullOrWhiteSpace($Name)) { return '' }
    $n = $Name.Trim().ToLowerInvariant()
    if ($n -match '^\d{1,3}(\.\d{1,3}){3}$') { return $n }
    $dot = $n.IndexOf('.')
    if ($dot -gt 0) { return $n.Substring(0, $dot) }
    return $n
}

function Resolve-FallbackAssetClass {
    param(
        [AllowNull()][string]$OsText,
        [array]$FallbackRules
    )
    if ([string]::IsNullOrWhiteSpace($OsText)) { return 'Unknown' }
    foreach ($rule in $FallbackRules) {
        if ($OsText -match $rule.pattern) {
            return [string]$rule.asset_class
        }
    }
    return 'Unknown'
}

function Expand-PushbackTemplate {
    param(
        [string]$Template,
        [hashtable]$HostInfo
    )
    if ([string]::IsNullOrWhiteSpace($Template)) {
        return "Suppressed per PCI DSS v4.0.1 scoping policy."
    }
    $result = $Template.Replace('{Hostname}', $HostInfo.DisplayName).Replace('{IP}', $HostInfo.IP)
    if (-not [string]::IsNullOrWhiteSpace($HostInfo.Notes)) {
        $result += " Inventory Note: $($HostInfo.Notes)"
    }
    return $result
}

# ------------------------------------------------------------------------------
# 1. Load Rulesets
# ------------------------------------------------------------------------------

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$repoRoot  = Split-Path -Parent $scriptDir
if ([string]::IsNullOrWhiteSpace($RulesDir)) {
    $RulesDir = Join-Path $repoRoot 'rules'
}

$scopingPath   = Join-Path $RulesDir 'asset_scoping.json'
$pluginMapPath = Join-Path $RulesDir 'plugin_map.json'

if (-not (Test-Path -LiteralPath $scopingPath))   { throw "Missing rules file: $scopingPath" }
if (-not (Test-Path -LiteralPath $pluginMapPath)) { throw "Missing rules file: $pluginMapPath" }

$scopingRules = Get-Content -LiteralPath $scopingPath -Raw -Encoding UTF8 | ConvertFrom-Json
$pluginMapObj = Get-Content -LiteralPath $pluginMapPath -Raw -Encoding UTF8 | ConvertFrom-Json

$cvssThreshold = [double]$scopingRules.cvss_fail_threshold
$defaultUninvScope = [string]$scopingRules.uninventoried_host_default_scope

# Index plugin_map into a fast hashtable keyed by string PluginID
$pluginMap = @{}
foreach ($prop in $pluginMapObj.plugins.PSObject.Properties) {
    $pluginMap[[string]$prop.Name] = $prop.Value
}

# ------------------------------------------------------------------------------
# 2. Load Asset Inventory CSV (Optional but Strongly Recommended)
# ------------------------------------------------------------------------------

$invByHost  = @{}
$invByShort = @{}
$invByIp    = @{}
$invalidInventoryRows = New-Object 'System.Collections.Generic.List[hashtable]'

$validScopeTiers = @($scopingRules.scope_tiers.PSObject.Properties | ForEach-Object { $_.Name })
$validAssetClasses = @{}
foreach ($p in $scopingRules.asset_classes.PSObject.Properties) {
    $validAssetClasses[$p.Name] = @($p.Value.allowed_tiers)
}

if (-not [string]::IsNullOrWhiteSpace($InventoryPath)) {
    if (-not (Test-Path -LiteralPath $InventoryPath -PathType Leaf)) {
        throw "Inventory CSV not found: $InventoryPath"
    }
    $rows = Import-Csv -LiteralPath $InventoryPath
    $rowNum = 1
    foreach ($row in $rows) {
        $rowNum++
        $hn = if ($row.PSObject.Properties['Hostname']) { ([string]$row.Hostname).Trim() } else { '' }
        $ip = if ($row.PSObject.Properties['IP']) { ([string]$row.IP).Trim() } else { '' }
        $ac = if ($row.PSObject.Properties['AssetClass']) { ([string]$row.AssetClass).Trim() } else { '' }
        $st = if ($row.PSObject.Properties['ScopeTier']) { ([string]$row.ScopeTier).Trim() } else { '' }
        $ow = if ($row.PSObject.Properties['Owner']) { ([string]$row.Owner).Trim() } else { 'Unassigned' }
        $nt = if ($row.PSObject.Properties['Notes']) { ([string]$row.Notes).Trim() } else { '' }
        $hp = if ($row.PSObject.Properties['HostPool']) { ([string]$row.HostPool).Trim() } else { '' }
        $im = if ($row.PSObject.Properties['ImageName']) { ([string]$row.ImageName).Trim() } else { '' }

        $errors = New-Object 'System.Collections.Generic.List[string]'
        if (-not $validAssetClasses.ContainsKey($ac)) {
            $errors.Add("Unknown AssetClass '$ac'")
        }
        if ($validScopeTiers -notcontains $st) {
            $errors.Add("Unknown ScopeTier '$st'")
        }
        if ($validAssetClasses.ContainsKey($ac) -and ($validScopeTiers -contains $st)) {
            if ($validAssetClasses[$ac] -notcontains $st) {
                $errors.Add("Disallowed combination '$ac' + '$st' (allowed: $($validAssetClasses[$ac] -join ', '))")
            }
        }

        if ($errors.Count -gt 0) {
            $reason = $errors -join '; '
            Write-Warning "Inventory CSV row $rowNum ($hn / $ip) invalid: $reason. Treating host as uninventoried ($defaultUninvScope)."
            $invalidInventoryRows.Add(@{
                Row        = $rowNum
                Hostname   = $hn
                IP         = $ip
                AssetClass = $ac
                ScopeTier  = $st
                Reason     = $reason
            })
            continue
        }

        $entry = @{
            Hostname   = $hn
            IP         = $ip
            AssetClass = $ac
            ScopeTier  = $st
            Owner      = if ([string]::IsNullOrWhiteSpace($ow)) { 'Unassigned' } else { $ow }
            Notes      = $nt
            HostPool   = $hp
            ImageName  = $im
        }

        if (-not [string]::IsNullOrWhiteSpace($entry.Hostname)) {
            $invByHost[$entry.Hostname.ToLowerInvariant()] = $entry
            $short = Get-ShortHostname $entry.Hostname
            if (-not [string]::IsNullOrWhiteSpace($short) -and -not $invByShort.ContainsKey($short)) {
                $invByShort[$short] = $entry
            }
        }
        if (-not [string]::IsNullOrWhiteSpace($entry.IP)) {
            $invByIp[$entry.IP.ToLowerInvariant()] = $entry
        }
    }
}

# ------------------------------------------------------------------------------
# 3. Stream-Parse .nessus XML v2 Using System.Xml.XmlReader
# ------------------------------------------------------------------------------

$resolvedNessusPath = (Resolve-Path -LiteralPath $NessusPath).Path
$xmlSettings = New-Object System.Xml.XmlReaderSettings
$xmlSettings.DtdProcessing    = [System.Xml.DtdProcessing]::Prohibit
$xmlSettings.XmlResolver      = $null
$xmlSettings.IgnoreWhitespace = $true
$xmlSettings.IgnoreComments   = $true

# Aggregated structures
$eucClasses           = @('Workstation', 'Windows365', 'VDI')
$scannedHosts         = New-Object 'System.Collections.Generic.List[hashtable]'
$deferredNonEucHosts  = New-Object 'System.Collections.Generic.List[hashtable]'

# Bucket 1: Keyed by PluginID
$bucket1 = @{}
# Bucket 2: Keyed by "$PluginID|$ExclusionReason"
$bucket2 = @{}
# Bucket 3: Keyed by PluginID
$bucket3 = @{}

$stats = @{
    TotalReportItems          = 0
    LowCvssIgnoredCount       = 0
    InScopeHostCount          = 0
    OutOfScopeHostCount       = 0
    UninventoriedHostCount    = 0
    DeferredNonEucHostCount   = 0
    DeferredNonEucFindingCount= 0
    CredentialedSuccessCount  = 0
    CredentialedFailedCount   = 0
    CredentialedUnknownCount  = 0
    ScanPolicyName            = 'Unknown'
}

$reader = [System.Xml.XmlReader]::Create($resolvedNessusPath, $xmlSettings)
try {
    $hasNode = $reader.Read()
    while ($hasNode) {
        if ($reader.NodeType -eq [System.Xml.XmlNodeType]::Element) {
            if ($reader.Name -eq 'policyName') {
                $stats.ScanPolicyName = $reader.ReadElementContentAsString()
                $hasNode = -not $reader.EOF
                continue
            }
            elseif ($reader.Name -eq 'ReportHost') {
                # Stream one <ReportHost> at a time to keep memory O(single host) on 1,000+ host enterprise scans.
                # Note: ReadOuterXml() advances the reader directly to the next node after </ReportHost>.
                $hostOuterXml = $reader.ReadOuterXml()
                $hasNode = -not $reader.EOF

                $hostDoc = New-Object System.Xml.XmlDocument
                $hostDoc.XmlResolver = $null
                $hostDoc.LoadXml($hostOuterXml)
                $hostElem = $hostDoc.DocumentElement

                $hostReportName = $hostElem.GetAttribute('name')
                if ([string]::IsNullOrWhiteSpace($hostReportName)) { $hostReportName = 'unknown-host' }

                $hostProps = @{}
                $propNodes = $hostElem.SelectNodes('HostProperties/tag')
                if ($null -ne $propNodes) {
                    foreach ($tagNode in $propNodes) {
                        $tagName = $tagNode.GetAttribute('name')
                        if (-not [string]::IsNullOrWhiteSpace($tagName)) {
                            $hostProps[$tagName] = $tagNode.InnerText
                        }
                    }
                }

                $hostItems = New-Object 'System.Collections.Generic.List[hashtable]'
                $itemNodes = $hostElem.SelectNodes('ReportItem')
                if ($null -ne $itemNodes) {
                    foreach ($ri in $itemNodes) {
                        $stats.TotalReportItems++
                        $cvss3Node   = $ri.SelectSingleNode('cvss3_base_score')
                        $cvss2Node   = $ri.SelectSingleNode('cvss_base_score')
                        $outNode     = $ri.SelectSingleNode('plugin_output')
                        $synNode     = $ri.SelectSingleNode('synopsis')
                        $solNode     = $ri.SelectSingleNode('solution')
                        $cveList     = New-Object 'System.Collections.Generic.List[string]'
                        $cveNodes    = $ri.SelectNodes('cve')
                        if ($null -ne $cveNodes) {
                            foreach ($cn in $cveNodes) {
                                if (-not [string]::IsNullOrWhiteSpace($cn.InnerText)) {
                                    $cveList.Add($cn.InnerText.Trim())
                                }
                            }
                        }

                        $item = @{
                            PluginID        = [string]$ri.GetAttribute('pluginID')
                            PluginName      = [string]$ri.GetAttribute('pluginName')
                            Port            = [string]$ri.GetAttribute('port')
                            Protocol        = [string]$ri.GetAttribute('protocol')
                            SvcName         = [string]$ri.GetAttribute('svc_name')
                            NessusSeverity  = [string]$ri.GetAttribute('severity') # Display bucket ONLY — never used as CVSS
                            Cvss3Base       = if ($null -ne $cvss3Node) { ConvertTo-InvariantDouble $cvss3Node.InnerText } else { $null }
                            Cvss2Base       = if ($null -ne $cvss2Node) { ConvertTo-InvariantDouble $cvss2Node.InnerText } else { $null }
                            PluginOutput    = if ($null -ne $outNode)   { [string]$outNode.InnerText } else { '' }
                            Synopsis        = if ($null -ne $synNode)   { [string]$synNode.InnerText } else { '' }
                            Solution        = if ($null -ne $solNode)   { [string]$solNode.InnerText } else { '' }
                            Cves            = $cveList
                        }
                        $hostItems.Add($item)
                    }
                }

                # --------------------------------------------------------------
                # Classify this host (Inventory lookup -> Plugin 11936 fallback)
                # --------------------------------------------------------------
                $hostIp   = if ($hostProps.ContainsKey('host-ip')) { $hostProps['host-ip'] } elseif ($hostReportName -match '^\d{1,3}(\.\d{1,3}){3}$') { $hostReportName } else { 'N/A' }
                $hostFqdn = if ($hostProps.ContainsKey('host-fqdn')) { $hostProps['host-fqdn'] } else { '' }
                $netbios  = if ($hostProps.ContainsKey('netbios-name')) { $hostProps['netbios-name'] } else { '' }

                $invMatch = $null
                $candidates = @($hostReportName, $hostFqdn, $netbios) | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }
                foreach ($cand in $candidates) {
                    $lc = $cand.Trim().ToLowerInvariant()
                    if ($invByHost.ContainsKey($lc)) { $invMatch = $invByHost[$lc]; break }
                    $sc = Get-ShortHostname $cand
                    if ($invByShort.ContainsKey($sc)) { $invMatch = $invByShort[$sc]; break }
                }
                if ($null -eq $invMatch -and -not [string]::IsNullOrWhiteSpace($hostIp) -and $invByIp.ContainsKey($hostIp.ToLowerInvariant())) {
                    $invMatch = $invByIp[$hostIp.ToLowerInvariant()]
                }

                # Extract Plugin 11936 (OS ID) & Plugin 19506 (Credentialed Scan)
                $osFingerprint = if ($hostProps.ContainsKey('operating-system')) { $hostProps['operating-system'] } else { '' }
                $credStatus    = 'Unknown'
                $credDetail    = 'Plugin 19506 not present'

                foreach ($it in $hostItems) {
                    if ($it.PluginID -eq '11936' -and -not [string]::IsNullOrWhiteSpace($it.PluginOutput)) {
                        if ($it.PluginOutput -match 'Remote operating system\s*:\s*([^\r\n]+)') {
                            $osFingerprint = $Matches[1].Trim()
                        } elseif ([string]::IsNullOrWhiteSpace($osFingerprint)) {
                            $osFingerprint = ($it.PluginOutput.Trim() -split "`r?`n")[0]
                        }
                    }
                    elseif ($it.PluginID -eq '19506') {
                        if ($it.PluginOutput -match 'Credentialed checks\s*:\s*(yes|no)') {
                            if ($Matches[1].ToLowerInvariant() -eq 'yes') {
                                $credStatus = 'Yes'
                                $credDetail = 'Authenticated scan succeeded (Plugin 19506)'
                            } else {
                                $credStatus = 'No'
                                $credDetail = 'Credentialed checks : no (Plugin 19506)'
                            }
                        }
                    }
                }

                # Fallback to HostProperties Credentialed_Scan tag if 19506 didn't specify
                if ($credStatus -eq 'Unknown' -and $hostProps.ContainsKey('Credentialed_Scan')) {
                    if ($hostProps['Credentialed_Scan'].ToLowerInvariant() -eq 'true') {
                        $credStatus = 'Yes'
                        $credDetail = 'Credentialed_Scan=true (HostProperties)'
                    } elseif ($hostProps['Credentialed_Scan'].ToLowerInvariant() -eq 'false') {
                        $credStatus = 'No'
                        $credDetail = 'Credentialed_Scan=false (HostProperties)'
                    }
                }

                $isInventoried = ($null -ne $invMatch)
                if ($isInventoried) {
                    $displayName = if (-not [string]::IsNullOrWhiteSpace($invMatch.Hostname)) { $invMatch.Hostname } else { $hostReportName }
                    $assetClass  = $invMatch.AssetClass
                    $scopeTier   = $invMatch.ScopeTier
                    $owner       = $invMatch.Owner
                    $notes       = $invMatch.Notes
                    $hostPool    = $invMatch.HostPool
                    $imageName   = $invMatch.ImageName
                    if ($hostIp -eq 'N/A' -and -not [string]::IsNullOrWhiteSpace($invMatch.IP)) { $hostIp = $invMatch.IP }
                } else {
                    $stats.UninventoriedHostCount++
                    $displayName = if (-not [string]::IsNullOrWhiteSpace($hostFqdn)) { $hostFqdn } elseif (-not [string]::IsNullOrWhiteSpace($netbios)) { $netbios } else { $hostReportName }
                    $assetClass  = Resolve-FallbackAssetClass -OsText $osFingerprint -FallbackRules $scopingRules.os_fingerprint_fallback_rules
                    $scopeTier   = $defaultUninvScope
                    $owner       = 'Unassigned (Not in CSV)'
                    $notes       = "Auto-classified via Plugin 11936 fallback ('$osFingerprint'); defaulted to $defaultUninvScope scope."
                    $hostPool    = ''
                    $imageName   = ''
                }

                $isDeferredNonEuc = ($ScopeFocus -eq 'EUC') -and ($eucClasses -notcontains $assetClass)

                $hostInfo = @{
                    DisplayName     = $displayName
                    ReportName      = $hostReportName
                    IP              = $hostIp
                    AssetClass      = $assetClass
                    ScopeTier       = $scopeTier
                    Owner           = $owner
                    Notes           = $notes
                    HostPool        = $hostPool
                    ImageName       = $imageName
                    InInventory     = $isInventoried
                    OsFingerprint   = $osFingerprint
                    Credentialed    = $credStatus
                    CredentialDetail= $credDetail
                    DeferredNonEuc  = $isDeferredNonEuc
                }
                $scannedHosts.Add($hostInfo)

                if ($isDeferredNonEuc) {
                    $stats.DeferredNonEucHostCount++
                    $deferredFindingCount = 0
                    foreach ($it in $hostItems) {
                        $pidStr = $it.PluginID
                        if ([string]::IsNullOrWhiteSpace($pidStr)) { continue }
                        $mapped = if ($pluginMap.ContainsKey($pidStr)) { $pluginMap[$pidStr] } else { $null }
                        if ($null -ne $mapped -and $mapped.PSObject.Properties['is_scan_metadata'] -and [bool]$mapped.is_scan_metadata) { continue }
                        $eff = if ($null -ne $it.Cvss3Base) { [double]$it.Cvss3Base } elseif ($null -ne $it.Cvss2Base) { [double]$it.Cvss2Base } else { $null }
                        $af = $false
                        if ($null -ne $mapped) {
                            if ([bool]$mapped.pci_auto_fail) { $af = $true }
                            elseif ($mapped.PSObject.Properties['autofail_output_regex'] -and -not [string]::IsNullOrWhiteSpace([string]$mapped.autofail_output_regex)) {
                                if (-not [string]::IsNullOrWhiteSpace($it.PluginOutput) -and ($it.PluginOutput -match [string]$mapped.autofail_output_regex)) { $af = $true }
                            }
                        }
                        if ($af -or ($null -ne $eff -and $eff -ge $cvssThreshold)) {
                            $deferredFindingCount++
                        }
                    }
                    $stats.DeferredNonEucFindingCount += $deferredFindingCount
                    $deferredNonEucHosts.Add(@{
                        DisplayName        = $displayName
                        IP                 = $hostIp
                        AssetClass         = $assetClass
                        ScopeTier          = $scopeTier
                        Credentialed       = $credStatus
                        QualifyingFindings = $deferredFindingCount
                        Owner              = $owner
                        InInventory        = $isInventoried
                    })
                    continue
                }

                $tierCfg = $scopingRules.scope_tiers.PSObject.Properties[$scopeTier]
                $isEnforcedScope = if ($null -ne $tierCfg) { [bool]$tierCfg.Value.enforce_pci_findings } else { $true }
                $reqCredScan     = if ($null -ne $tierCfg) { [bool]$tierCfg.Value.require_credentialed_scan } else { $true }

                if ($isEnforcedScope) {
                    $stats.InScopeHostCount++
                    if ($reqCredScan -and $assetClass -ne 'AzurePaaS') {
                        if ($credStatus -eq 'Yes')     { $stats.CredentialedSuccessCount++ }
                        elseif ($credStatus -eq 'No')  { $stats.CredentialedFailedCount++ }
                        else                           { $stats.CredentialedUnknownCount++ }
                    }
                } else {
                    $stats.OutOfScopeHostCount++
                }

                # Look up AssetClass tier policy
                $classObj    = $scopingRules.asset_classes.PSObject.Properties[$assetClass]
                $tierPolicy  = $null
                if ($null -ne $classObj -and $null -ne $classObj.Value.tier_policies.PSObject.Properties[$scopeTier]) {
                    $tierPolicy = $classObj.Value.tier_policies.PSObject.Properties[$scopeTier].Value
                }

                # --------------------------------------------------------------
                # Evaluate Each ReportItem for This Host
                # --------------------------------------------------------------
                foreach ($it in $hostItems) {
                    $pidStr = $it.PluginID
                    if ([string]::IsNullOrWhiteSpace($pidStr)) { continue }

                    $mapped = if ($pluginMap.ContainsKey($pidStr)) { $pluginMap[$pidStr] } else { $null }

                    # Skip scan metadata plugins (19506, 11936) from vulnerability buckets
                    if ($null -ne $mapped -and $mapped.PSObject.Properties['is_scan_metadata'] -and [bool]$mapped.is_scan_metadata) {
                        continue
                    }

                    # CRITICAL PARSER RULE: Evaluate numeric cvss3_base_score -> cvss_base_score, NEVER severity attribute
                    $effectiveCvss = $null
                    $cvssSource    = 'None'
                    if ($null -ne $it.Cvss3Base) {
                        $effectiveCvss = [double]$it.Cvss3Base
                        $cvssSource    = 'CVSSv3'
                    } elseif ($null -ne $it.Cvss2Base) {
                        $effectiveCvss = [double]$it.Cvss2Base
                        $cvssSource    = 'CVSSv2'
                    }

                    $isAutoFail = $false
                    if ($null -ne $mapped) {
                        if ([bool]$mapped.pci_auto_fail) {
                            $isAutoFail = $true
                        } elseif ($mapped.PSObject.Properties['autofail_output_regex'] -and -not [string]::IsNullOrWhiteSpace([string]$mapped.autofail_output_regex)) {
                            if (-not [string]::IsNullOrWhiteSpace($it.PluginOutput) -and ($it.PluginOutput -match [string]$mapped.autofail_output_regex)) {
                                $isAutoFail = $true
                            }
                        }
                    }
                    $meetsCvss  = ($null -ne $effectiveCvss -and $effectiveCvss -ge $cvssThreshold)

                    if (-not $isAutoFail -and -not $meetsCvss) {
                        $stats.LowCvssIgnoredCount++
                        continue
                    }

                    $portLabel = if ($it.Port -and $it.Port -ne '0') { "$($it.Port)/$($it.Protocol)" } else { 'local/host' }
                    $hostKey   = "$($hostInfo.DisplayName) ($($hostInfo.IP))"

                    # Check Scope Exclusion (OutOfScope)
                    $suppressOutOfScope = (-not $isEnforcedScope) -or ($null -ne $tierPolicy -and [bool]$tierPolicy.suppress_all)
                    if ($suppressOutOfScope) {
                        $reasonKey = "OutOfScope|$($hostInfo.AssetClass)"
                        $b2Key     = "$pidStr|$reasonKey"
                        if (-not $bucket2.ContainsKey($b2Key)) {
                            $tpl = if ($null -ne $tierPolicy -and $tierPolicy.PSObject.Properties['pushback_template']) {
                                [string]$tierPolicy.pushback_template
                            } else {
                                "Asset '{Hostname}' ({IP}) is classified as OutOfScope and segmented from the CDE per PCI DSS v4.0.1 Req 11.4.5."
                            }
                            $bucket2[$b2Key] = @{
                                PluginID      = $pidStr
                                Title         = if ($null -ne $mapped) { [string]$mapped.title } else { $it.PluginName }
                                Reason        = "OutOfScope Asset ($($hostInfo.AssetClass))"
                                MaxCvss       = if ($null -ne $effectiveCvss) { $effectiveCvss } else { 0.0 }
                                AutoFail      = $isAutoFail
                                Hosts         = @{}
                                RationaleList = New-Object 'System.Collections.Generic.List[string]'
                                RationaleSeen = @{}
                                Template      = $tpl
                            }
                        }
                        if ($null -ne $effectiveCvss -and $effectiveCvss -gt $bucket2[$b2Key].MaxCvss) {
                            $bucket2[$b2Key].MaxCvss = $effectiveCvss
                        }
                        if (-not $bucket2[$b2Key].Hosts.ContainsKey($hostKey)) {
                            $bucket2[$b2Key].Hosts[$hostKey] = New-Object 'System.Collections.Generic.HashSet[string]'
                        }
                        [void]$bucket2[$b2Key].Hosts[$hostKey].Add($portLabel)
                        if (-not $bucket2[$b2Key].RationaleSeen.ContainsKey($hostKey)) {
                            $bucket2[$b2Key].RationaleSeen[$hostKey] = $true
                            $bucket2[$b2Key].RationaleList.Add((Expand-PushbackTemplate -Template $bucket2[$b2Key].Template -HostInfo $hostInfo))
                        }
                        continue
                    }

                    # Check Mapped vs Unmapped
                    if ($null -ne $mapped) {
                        $applicableClasses = @($mapped.applicable_classes)
                        $isClassApplicable = ($assetClass -eq 'Unknown') -or ($applicableClasses -contains $assetClass)

                        if (-not $isClassApplicable) {
                            $reasonKey = "NonApplicableClass|$assetClass"
                            $b2Key     = "$pidStr|$reasonKey"
                            if (-not $bucket2.ContainsKey($b2Key)) {
                                $tpl = if ($null -ne $tierPolicy -and $tierPolicy.PSObject.Properties['non_applicable_pushback']) {
                                    [string]$tierPolicy.non_applicable_pushback
                                } else {
                                    "Plugin $pidStr does not apply to AssetClass '$assetClass' on '{Hostname}' ({IP})."
                                }
                                $bucket2[$b2Key] = @{
                                    PluginID      = $pidStr
                                    Title         = [string]$mapped.title
                                    Reason        = "Non-Applicable AssetClass ($assetClass)"
                                    MaxCvss       = if ($null -ne $effectiveCvss) { $effectiveCvss } else { 0.0 }
                                    AutoFail      = $isAutoFail
                                    Hosts         = @{}
                                    RationaleList = New-Object 'System.Collections.Generic.List[string]'
                                    RationaleSeen = @{}
                                    Template      = $tpl
                                }
                            }
                            if (-not $bucket2[$b2Key].Hosts.ContainsKey($hostKey)) {
                                $bucket2[$b2Key].Hosts[$hostKey] = New-Object 'System.Collections.Generic.HashSet[string]'
                            }
                            [void]$bucket2[$b2Key].Hosts[$hostKey].Add($portLabel)
                            if (-not $bucket2[$b2Key].RationaleSeen.ContainsKey($hostKey)) {
                                $bucket2[$b2Key].RationaleSeen[$hostKey] = $true
                                $bucket2[$b2Key].RationaleList.Add((Expand-PushbackTemplate -Template $bucket2[$b2Key].Template -HostInfo $hostInfo))
                            }
                            continue
                        }

                        # BUCKET 1: True PCI Failure (Mapped, In-Scope, Applicable)
                        if (-not $bucket1.ContainsKey($pidStr)) {
                            $bucket1[$pidStr] = @{
                                PluginID      = $pidStr
                                Mapping       = $mapped
                                MaxCvss       = $effectiveCvss
                                CvssSource    = $cvssSource
                                AutoFail      = $isAutoFail
                                Hosts         = @{}
                                HostMeta      = @{}
                                InstanceCount = 0
                            }
                        }
                        $b1 = $bucket1[$pidStr]
                        $b1.InstanceCount++
                        if ($null -ne $effectiveCvss -and ($null -eq $b1.MaxCvss -or $effectiveCvss -gt $b1.MaxCvss)) {
                            $b1.MaxCvss    = $effectiveCvss
                            $b1.CvssSource = $cvssSource
                        }
                        if (-not $b1.Hosts.ContainsKey($hostKey)) {
                            $b1.Hosts[$hostKey] = New-Object 'System.Collections.Generic.HashSet[string]'
                            $b1.HostMeta[$hostKey] = @{
                                Hostname   = $hostInfo.DisplayName
                                IP         = $hostInfo.IP
                                AssetClass = $hostInfo.AssetClass
                                ScopeTier  = $hostInfo.ScopeTier
                                Owner      = $hostInfo.Owner
                                HostPool   = $hostInfo.HostPool
                                ImageName  = $hostInfo.ImageName
                            }
                        }
                        [void]$b1.Hosts[$hostKey].Add($portLabel)
                    }
                    else {
                        # BUCKET 3: Unmapped High-CVSS Finding (>= 4.0) on In-Scope Asset
                        if (-not $bucket3.ContainsKey($pidStr)) {
                            $bucket3[$pidStr] = @{
                                PluginID      = $pidStr
                                PluginName    = $it.PluginName
                                MaxCvss       = $effectiveCvss
                                CvssSource    = $cvssSource
                                Synopsis      = $it.Synopsis
                                Solution      = $it.Solution
                                Cves          = New-Object 'System.Collections.Generic.HashSet[string]'
                                Hosts         = @{}
                                InstanceCount = 0
                            }
                        }
                        $b3 = $bucket3[$pidStr]
                        $b3.InstanceCount++
                        if ($null -ne $effectiveCvss -and ($null -eq $b3.MaxCvss -or $effectiveCvss -gt $b3.MaxCvss)) {
                            $b3.MaxCvss    = $effectiveCvss
                            $b3.CvssSource = $cvssSource
                        }
                        foreach ($c in $it.Cves) { [void]$b3.Cves.Add($c) }
                        if (-not $b3.Hosts.ContainsKey($hostKey)) {
                            $b3.Hosts[$hostKey] = New-Object 'System.Collections.Generic.HashSet[string]'
                        }
                        [void]$b3.Hosts[$hostKey].Add($portLabel)
                    }
                }
                continue
            }
        }
        $hasNode = $reader.Read()
    }
}
finally {
    $reader.Close()
}

# ------------------------------------------------------------------------------
# 4. Prepare Output Directory & Metrics
# ------------------------------------------------------------------------------

if (-not (Test-Path -LiteralPath $OutDir)) {
    New-Item -Path $OutDir -ItemType Directory -Force | Out-Null
}
$resolvedOutDir = (Resolve-Path -LiteralPath $OutDir).Path
$timestampUtc   = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')

$credEligibleTotal = $stats.CredentialedSuccessCount + $stats.CredentialedFailedCount + $stats.CredentialedUnknownCount
$credRateValue = if ($credEligibleTotal -gt 0) {
    [math]::Round(($stats.CredentialedSuccessCount / $credEligibleTotal) * 100.0, 1)
} else {
    $null
}
$credRateDisplay = if ($null -ne $credRateValue) { "$credRateValue%" } else { 'N/A' }

$failedCredHosts = @($scannedHosts | Where-Object {
    (-not $_.DeferredNonEuc) -and ($_.ScopeTier -eq 'CDE' -or $_.ScopeTier -eq 'Connected') -and $_.AssetClass -ne 'AzurePaaS' -and $_.Credentialed -ne 'Yes'
})

$sortedBucket1 = @($bucket1.Values | Sort-Object -Property @{Expression = { $_.AutoFail }; Descending = $true}, @{Expression = { if ($null -ne $_.MaxCvss) { $_.MaxCvss } else { -1 } }; Descending = $true}, @{Expression = { $_.PluginID }; Ascending = $true})
$sortedBucket2 = @($bucket2.Values | Sort-Object -Property @{Expression = { $_.Reason }; Ascending = $true}, @{Expression = { $_.PluginID }; Ascending = $true})
$sortedBucket3 = @($bucket3.Values | Sort-Object -Property @{Expression = { if ($null -ne $_.MaxCvss) { $_.MaxCvss } else { 0 } }; Descending = $true}, @{Expression = { $_.PluginID }; Ascending = $true})

$b1RawInstances = 0
foreach ($x in $sortedBucket1) { $b1RawInstances += $x.InstanceCount }
$b3RawInstances = 0
foreach ($x in $sortedBucket3) { $b3RawInstances += $x.InstanceCount }

# ------------------------------------------------------------------------------
# 5. Build Markdown Action Plan (PCI_Remediation_ActionPlan.md)
# ------------------------------------------------------------------------------

$md = New-Object System.Text.StringBuilder

[void]$md.AppendLine("# PCI DSS v4.0.1 Remediation Action Plan")
[void]$md.AppendLine("")
[void]$md.AppendLine("> **Disclaimer:** Generated locally by ``pci-nessus-translator``. This report is an internal engineering triage and evidence-formatting aid — **not** a QSA attestation or formal ROC sign-off.")
[void]$md.AppendLine("")
$scopeFocusLabel = if ($ScopeFocus -eq 'EUC') { 'EUC (Workstation, Windows365, VDI; Non-EUC deferred to Phase 2)' } else { 'All (Full Fleet)' }
[void]$md.AppendLine("- **Generated (UTC):** $timestampUtc")
[void]$md.AppendLine("- **Scope Focus:** ``$scopeFocusLabel``")
[void]$md.AppendLine("- **Source Scan:** ``$(ConvertTo-SafeMd (Split-Path -Leaf $resolvedNessusPath))`` (Policy: ``$(ConvertTo-SafeMd $stats.ScanPolicyName)``)")
[void]$md.AppendLine("- **Inventory File:** ``$(if ($InventoryPath) { ConvertTo-SafeMd (Split-Path -Leaf $InventoryPath) } else { 'None (Plugin 11936 fallback)' })``")
[void]$md.AppendLine("- **CVSS Threshold:** >= $cvssThreshold (conservative default / ASV-aligned; configurable in ``rules/asset_scoping.json`` for Req 11.3.1 / 6.3.1 internal risk rankings; numeric ``cvss3_base_score`` -> ``cvss_base_score`` fallback) + PCI Auto-Fail rules")
[void]$md.AppendLine("")

[void]$md.AppendLine("## Executive Summary")
[void]$md.AppendLine("")
[void]$md.AppendLine("| Metric | Value |")
[void]$md.AppendLine("| --- | --- |")
[void]$md.AppendLine("| Total Hosts Scanned | $($scannedHosts.Count) ($($stats.InScopeHostCount) Active In-Scope, $($stats.OutOfScopeHostCount) Out-of-Scope, $($stats.DeferredNonEucHostCount) Deferred Non-EUC, $($stats.UninventoriedHostCount) Uninventoried) |")
[void]$md.AppendLine("| Credentialed Scan Rate (Req 11.3.1.2) | **$credRateDisplay** ($($stats.CredentialedSuccessCount) / $credEligibleTotal active in-scope OS hosts authenticated) |")
[void]$md.AppendLine("| **Bucket 1 — True PCI Failures (Actionable Tasks)** | **$($sortedBucket1.Count)** deduplicated tasks (collapsed from $b1RawInstances raw instances) |")
[void]$md.AppendLine("| **Bucket 2 — Scope-Excluded / Suppressed Groups** | **$($sortedBucket2.Count)** suppressed plugin groups (QSA Pushback Appendix) |")
[void]$md.AppendLine("| **Bucket 3 — Unmapped High-CVSS Findings (>= $cvssThreshold)** | **$($sortedBucket3.Count)** unmapped plugins ($b3RawInstances raw instances) |")
if ($ScopeFocus -eq 'EUC') {
    [void]$md.AppendLine("| **Deferred Non-EUC Assets (Phase 2)** | **$($stats.DeferredNonEucHostCount)** hosts ($($stats.DeferredNonEucFindingCount) qualifying findings deferred) |")
}
[void]$md.AppendLine("| Invalid Inventory CSV Rows Flagged | $($invalidInventoryRows.Count) |")
[void]$md.AppendLine("| Low-CVSS / Non-AutoFail Items Filtered Out | $($stats.LowCvssIgnoredCount) |")
[void]$md.AppendLine("")

if ($invalidInventoryRows.Count -gt 0) {
    [void]$md.AppendLine("### [WARNING] Invalid Inventory CSV Rows (Treated as Uninventoried / $defaultUninvScope)")
    [void]$md.AppendLine("")
    [void]$md.AppendLine("| CSV Row | Hostname | IP | AssetClass | ScopeTier | Validation Error |")
    [void]$md.AppendLine("| --- | --- | --- | --- | --- | --- |")
    foreach ($ir in $invalidInventoryRows) {
        [void]$md.AppendLine("| $($ir.Row) | $(ConvertTo-SafeMd $ir.Hostname) | $(ConvertTo-SafeMd $ir.IP) | $(ConvertTo-SafeMd $ir.AssetClass) | $(ConvertTo-SafeMd $ir.ScopeTier) | $(ConvertTo-SafeMd $ir.Reason) |")
    }
    [void]$md.AppendLine("")
}

if ($failedCredHosts.Count -gt 0) {
    [void]$md.AppendLine("### [ACTION REQUIRED] PCI DSS v4.0.1 Req 11.3.1.2 — Unauthenticated In-Scope Scans")
    [void]$md.AppendLine("")
    [void]$md.AppendLine("The following in-scope hosts did **not** complete an authenticated (credentialed) scan per Plugin ``19506``. Internal vulnerability scans under Req 11.3.1.2 must be credentialed to be valid for assessment:")
    [void]$md.AppendLine("")
    [void]$md.AppendLine("| Hostname | IP | AssetClass | ScopeTier | Credentialed Status | Detail |")
    [void]$md.AppendLine("| --- | --- | --- | --- | --- | --- |")
    foreach ($fh in $failedCredHosts) {
        [void]$md.AppendLine("| $(ConvertTo-SafeMd $fh.DisplayName) | $(ConvertTo-SafeMd $fh.IP) | $(ConvertTo-SafeMd $fh.AssetClass) | $(ConvertTo-SafeMd $fh.ScopeTier) | $(ConvertTo-SafeMd $fh.Credentialed) | $(ConvertTo-SafeMd $fh.CredentialDetail) |")
    }
    [void]$md.AppendLine("")
}

[void]$md.AppendLine("### Scanned Host Classification Roster")
[void]$md.AppendLine("")
[void]$md.AppendLine("| Hostname | IP | AssetClass | ScopeTier | In CSV? | Credentialed (19506) | Owner |")
[void]$md.AppendLine("| --- | --- | --- | --- | --- | --- | --- |")
foreach ($h in $scannedHosts) {
    $inCsv = if ($h.InInventory) { 'Yes' } else { 'No (Fallback)' }
    [void]$md.AppendLine("| $(ConvertTo-SafeMd $h.DisplayName) | $(ConvertTo-SafeMd $h.IP) | $(ConvertTo-SafeMd $h.AssetClass) | $(ConvertTo-SafeMd $h.ScopeTier) | $inCsv | $(ConvertTo-SafeMd $h.Credentialed) | $(ConvertTo-SafeMd $h.Owner) |")
}
[void]$md.AppendLine("")

# --- BUCKET 1 ---
[void]$md.AppendLine("---")
[void]$md.AppendLine("## Bucket 1 — True PCI Failures (Grouped by Fix)")
[void]$md.AppendLine("")
if ($sortedBucket1.Count -eq 0) {
    [void]$md.AppendLine("_No mapped PCI DSS failures detected on in-scope hosts._")
    [void]$md.AppendLine("")
} else {
    $taskIdx = 0
    foreach ($b1 in $sortedBucket1) {
        $taskIdx++
        $m = $b1.Mapping
        $cvssLabel = if ($null -ne $b1.MaxCvss) { "$($b1.MaxCvss.ToString('0.0', [System.Globalization.CultureInfo]::InvariantCulture)) ($($b1.CvssSource))" } else { 'N/A (Auto-Fail)' }
        $failTag   = if ($b1.AutoFail) { 'PCI AUTO-FAIL' } else { "CVSS >= $cvssThreshold" }

        [void]$md.AppendLine("### Task $taskIdx`: [$($b1.PluginID)] $($m.title)")
        [void]$md.AppendLine("")
        [void]$md.AppendLine("- **Category:** $($m.category) | **PCI DSS v4.0.1 Req:** ``$($m.pci_req)`` | **Trigger:** ``$failTag`` | **Max Score:** ``$cvssLabel``")
        [void]$md.AppendLine("- **Plain-English Impact:** $($m.plain_english)")
        [void]$md.AppendLine("- **Affected Hosts ($($b1.Hosts.Count)):**")
        $vdiPools = @{}
        foreach ($hk in ($b1.Hosts.Keys | Sort-Object)) {
            $ports = ($b1.Hosts[$hk] | Sort-Object) -join ', '
            $meta  = $b1.HostMeta[$hk]
            if ($meta.AssetClass -eq 'VDI' -and (-not [string]::IsNullOrWhiteSpace($meta.HostPool) -or -not [string]::IsNullOrWhiteSpace($meta.ImageName))) {
                $poolKey = "$($meta.HostPool)|$($meta.ImageName)"
                if (-not $vdiPools.ContainsKey($poolKey)) {
                    $vdiPools[$poolKey] = @{
                        HostPool  = if ([string]::IsNullOrWhiteSpace($meta.HostPool)) { 'Unspecified Pool' } else { $meta.HostPool }
                        ImageName = if ([string]::IsNullOrWhiteSpace($meta.ImageName)) { 'Unspecified Image' } else { $meta.ImageName }
                        ScopeTier = $meta.ScopeTier
                        Owner     = $meta.Owner
                        Members   = New-Object 'System.Collections.Generic.List[string]'
                        Ports     = New-Object 'System.Collections.Generic.HashSet[string]'
                    }
                }
                $vdiPools[$poolKey].Members.Add($meta.Hostname)
                foreach ($pt in $b1.Hosts[$hk]) { [void]$vdiPools[$poolKey].Ports.Add($pt) }
            } else {
                [void]$md.AppendLine("  - ``$(ConvertTo-SafeMd $hk)`` — **$(ConvertTo-SafeMd $meta.AssetClass) / $(ConvertTo-SafeMd $meta.ScopeTier)** — Ports: ``$(ConvertTo-SafeMd $ports)`` (Owner: $(ConvertTo-SafeMd $meta.Owner))")
            }
        }
        foreach ($pk in ($vdiPools.Keys | Sort-Object)) {
            $vp = $vdiPools[$pk]
            $vpPorts   = ($vp.Ports | Sort-Object) -join ', '
            $vpMembers = ($vp.Members | Sort-Object) -join ', '
            [void]$md.AppendLine("  - **Pooled VDI Group:** ``$(ConvertTo-SafeMd $vp.HostPool)`` (Golden Image: ``$(ConvertTo-SafeMd $vp.ImageName)``) — **VDI / $(ConvertTo-SafeMd $vp.ScopeTier)** — **$($vp.Members.Count) session host(s):** ``$(ConvertTo-SafeMd $vpMembers)`` — Ports: ``$(ConvertTo-SafeMd $vpPorts)`` (Owner: $(ConvertTo-SafeMd $vp.Owner))")
        }
        [void]$md.AppendLine("")
        [void]$md.AppendLine("**Remediation Paths:**")
        [void]$md.AppendLine("- **GPO Path:** $($m.remediation.gpo_path)")
        [void]$md.AppendLine("- **Intune Settings Catalog:** $($m.remediation.intune_path)")
        if (-not [string]::IsNullOrWhiteSpace($m.remediation.powershell_fix) -and $m.remediation.powershell_fix -ne 'N/A') {
            [void]$md.AppendLine("- **PowerShell Fix:**")
            [void]$md.AppendLine('```powershell')
            [void]$md.AppendLine($m.remediation.powershell_fix)
            [void]$md.AppendLine('```')
        }
        if (-not [string]::IsNullOrWhiteSpace($m.remediation.bash_fix) -and $m.remediation.bash_fix -ne 'N/A') {
            [void]$md.AppendLine("- **Linux / Bash Fix:**")
            [void]$md.AppendLine('```bash')
            [void]$md.AppendLine($m.remediation.bash_fix)
            [void]$md.AppendLine('```')
        }
        if (-not [string]::IsNullOrWhiteSpace($m.remediation.azure_check) -and $m.remediation.azure_check -ne 'N/A') {
            [void]$md.AppendLine("- **Azure PaaS / Control Plane:** $($m.remediation.azure_check)")
        }
        [void]$md.AppendLine("- **Read-Only Verification Command:** ``$($m.verify_cmd)``")
        [void]$md.AppendLine("")
    }
}

# --- BUCKET 2 ---
[void]$md.AppendLine("---")
[void]$md.AppendLine("## Bucket 2 — Scope-Excluded Findings (QSA Pushback Appendix)")
[void]$md.AppendLine("")
if ($sortedBucket2.Count -eq 0) {
    [void]$md.AppendLine("_No findings were suppressed by scope or asset-class rules._")
    [void]$md.AppendLine("")
} else {
    [void]$md.AppendLine("The findings below were identified in the Nessus export but suppressed from the PCI remediation backlog because they affect segmented ``OutOfScope`` systems or non-applicable asset classes:")
    [void]$md.AppendLine("")
    foreach ($b2 in $sortedBucket2) {
        $hostSummary = (@($b2.Hosts.Keys | Sort-Object) | ForEach-Object {
            $p = ($b2.Hosts[$_] | Sort-Object) -join ', '
            "$_ [$p]"
        }) -join '; '
        [void]$md.AppendLine("### [$(ConvertTo-SafeMd $b2.PluginID)] $(ConvertTo-SafeMd $b2.Title)")
        [void]$md.AppendLine("- **Exclusion Basis:** $(ConvertTo-SafeMd $b2.Reason)")
        [void]$md.AppendLine("- **Affected Excluded Hosts:** $(ConvertTo-SafeMd $hostSummary)")
        [void]$md.AppendLine("- **Auditor-Ready PCI DSS v4.0.1 Rationale:**")
        foreach ($rat in $b2.RationaleList) {
            [void]$md.AppendLine("  > $(ConvertTo-SafeMd $rat)")
        }
        [void]$md.AppendLine("")
    }
}

# --- BUCKET 3 ---
[void]$md.AppendLine("---")
[void]$md.AppendLine("## Bucket 3 — Unmapped High-CVSS Findings (>= $cvssThreshold)")
[void]$md.AppendLine("")
if ($sortedBucket3.Count -eq 0) {
    [void]$md.AppendLine("_All in-scope findings with CVSS >= $cvssThreshold are mapped in ``rules/plugin_map.json``._")
    [void]$md.AppendLine("")
} else {
    [void]$md.AppendLine("Add these Plugin IDs to ``rules/plugin_map.json`` to provide standardized remediation and verification commands on future runs:")
    [void]$md.AppendLine("")
    [void]$md.AppendLine("| Plugin ID | Plugin Name | Max CVSS | Source | CVEs | Affected Hosts & Ports |")
    [void]$md.AppendLine("| --- | --- | --- | --- | --- | --- |")
    foreach ($b3 in $sortedBucket3) {
        $cveStr = if ($b3.Cves.Count -gt 0) { ConvertTo-SafeMd ((@($b3.Cves | Sort-Object)) -join ', ') } else { 'None' }
        $hStr   = (@($b3.Hosts.Keys | Sort-Object) | ForEach-Object { ConvertTo-SafeMd ("$_ [$((@($b3.Hosts[$_] | Sort-Object)) -join ', ')]") }) -join '<br>'
        $score  = $b3.MaxCvss.ToString('0.0', [System.Globalization.CultureInfo]::InvariantCulture)
        [void]$md.AppendLine("| $(ConvertTo-SafeMd $b3.PluginID) | $(ConvertTo-SafeMd $b3.PluginName) | $score | $(ConvertTo-SafeMd $b3.CvssSource) | $cveStr | $hStr |")
    }
    [void]$md.AppendLine("")
}

if ($deferredNonEucHosts.Count -gt 0) {
    [void]$md.AppendLine("---")
    [void]$md.AppendLine("## Deferred Non-EUC Assets (Phase 2)")
    [void]$md.AppendLine("")
    [void]$md.AppendLine("``-ScopeFocus EUC`` is active. The following non-EUC infrastructure assets (servers, appliances, PaaS) were excluded from Bucket 1/2/3 endpoint triage and deferred to Phase 2. Re-run with ``-ScopeFocus All`` for full-fleet remediation:")
    [void]$md.AppendLine("")
    [void]$md.AppendLine("| Hostname | IP | AssetClass | ScopeTier | Credentialed (19506) | Qualifying Findings Deferred | Owner |")
    [void]$md.AppendLine("| --- | --- | --- | --- | --- | --- | --- |")
    foreach ($dh in ($deferredNonEucHosts | Sort-Object -Property @{Expression = { $_.AssetClass }}, @{Expression = { $_.DisplayName }})) {
        [void]$md.AppendLine("| $(ConvertTo-SafeMd $dh.DisplayName) | $(ConvertTo-SafeMd $dh.IP) | $(ConvertTo-SafeMd $dh.AssetClass) | $(ConvertTo-SafeMd $dh.ScopeTier) | $(ConvertTo-SafeMd $dh.Credentialed) | $($dh.QualifyingFindings) | $(ConvertTo-SafeMd $dh.Owner) |")
    }
    [void]$md.AppendLine("")
}

$mdPath = Join-Path $resolvedOutDir 'PCI_Remediation_ActionPlan.md'
[System.IO.File]::WriteAllText($mdPath, $md.ToString(), (New-Object System.Text.UTF8Encoding($false)))

# ------------------------------------------------------------------------------
# 6. Build Self-Contained HTML Report (PCI_Remediation_ActionPlan.html)
# ------------------------------------------------------------------------------

$html = New-Object System.Text.StringBuilder
[void]$html.AppendLine('<!DOCTYPE html>')
[void]$html.AppendLine('<html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1.0">')
[void]$html.AppendLine('<title>PCI DSS v4.0.1 Remediation Action Plan</title>')
[void]$html.AppendLine('<style>')
[void]$html.AppendLine('body{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;line-height:1.55;color:#1e293b;background:#f8fafc;margin:0;padding:24px;}')
[void]$html.AppendLine('.container{max-width:1180px;margin:0 auto;background:#fff;padding:32px;border-radius:10px;box-shadow:0 1px 4px rgba(0,0,0,.08);}')
[void]$html.AppendLine('h1{margin-top:0;color:#0f172a;border-bottom:2px solid #e2e8f0;padding-bottom:10px;}')
[void]$html.AppendLine('h2{color:#0f172a;margin-top:32px;border-bottom:1px solid #e2e8f0;padding-bottom:6px;}')
[void]$html.AppendLine('h3{color:#1e293b;margin-top:20px;}')
[void]$html.AppendLine('.banner{background:#fffbeb;border-left:4px solid #f59e0b;padding:12px 16px;border-radius:4px;margin-bottom:20px;font-size:0.92rem;}')
[void]$html.AppendLine('.alert-danger{background:#fef2f2;border-left:4px solid #dc2626;padding:12px 16px;border-radius:4px;margin:16px 0;}')
[void]$html.AppendLine('.kpi-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:14px;margin:18px 0;}')
[void]$html.AppendLine('.kpi{background:#f1f5f9;border-radius:8px;padding:14px 16px;border:1px solid #e2e8f0;}')
[void]$html.AppendLine('.kpi .label{font-size:0.8rem;text-transform:uppercase;letter-spacing:.04em;color:#475569;}')
[void]$html.AppendLine('.kpi .val{font-size:1.6rem;font-weight:700;color:#0f172a;margin-top:4px;}')
[void]$html.AppendLine('.kpi.fail .val{color:#b91c1c;} .kpi.ok .val{color:#15803d;}')
[void]$html.AppendLine('table{width:100%;border-collapse:collapse;margin:12px 0;font-size:0.9rem;}')
[void]$html.AppendLine('th,td{border:1px solid #cbd5e1;padding:8px 10px;text-align:left;vertical-align:top;}')
[void]$html.AppendLine('th{background:#f1f5f9;font-weight:600;}')
[void]$html.AppendLine('.card{border:1px solid #cbd5e1;border-radius:8px;padding:16px 20px;margin:16px 0;background:#fff;}')
[void]$html.AppendLine('.badge{display:inline-block;padding:2px 8px;border-radius:999px;font-size:0.76rem;font-weight:600;margin-right:6px;}')
[void]$html.AppendLine('.badge-red{background:#fee2e2;color:#991b1b;} .badge-amber{background:#fef3c7;color:#92400e;} .badge-blue{background:#dbeafe;color:#1e40af;} .badge-gray{background:#e2e8f0;color:#334155;}')
[void]$html.AppendLine('pre{background:#0f172a;color:#e2e8f0;padding:12px 14px;border-radius:6px;overflow-x:auto;font-size:0.84rem;}')
[void]$html.AppendLine('code{background:#f1f5f9;padding:2px 5px;border-radius:4px;font-size:0.88em;}')
[void]$html.AppendLine('pre code{background:transparent;padding:0;color:inherit;}')
[void]$html.AppendLine('blockquote{margin:8px 0;padding:10px 14px;background:#f8fafc;border-left:3px solid #64748b;color:#334155;font-size:0.92rem;}')
[void]$html.AppendLine('</style></head><body><div class="container">')

[void]$html.AppendLine('<h1>PCI DSS v4.0.1 Remediation Action Plan</h1>')
[void]$html.AppendLine('<div class="banner"><strong>Liability Boundary:</strong> Generated 100% locally by <code>pci-nessus-translator</code>. Internal engineering triage and evidence-formatting utility only &mdash; <strong>not</strong> a QSA attestation or formal ROC sign-off.</div>')
[void]$html.AppendLine("<p><strong>Generated (UTC):</strong> $(ConvertTo-SafeHtml $timestampUtc) &nbsp;|&nbsp; <strong>Scope Focus:</strong> <code>$(ConvertTo-SafeHtml $ScopeFocus)</code> &nbsp;|&nbsp; <strong>Scan:</strong> <code>$(ConvertTo-SafeHtml (Split-Path -Leaf $resolvedNessusPath))</code> &nbsp;|&nbsp; <strong>Policy:</strong> <code>$(ConvertTo-SafeHtml $stats.ScanPolicyName)</code> &nbsp;|&nbsp; <strong>CVSS Threshold:</strong> &ge; $cvssThreshold (conservative default / ASV-aligned; configurable for Req 11.3.1 / 6.3.1)</p>")

[void]$html.AppendLine('<div class="kpi-grid">')
[void]$html.AppendLine("<div class='kpi'><div class='label'>Hosts Scanned</div><div class='val'>$($scannedHosts.Count)</div><div>$($stats.InScopeHostCount) Active In-Scope / $($stats.OutOfScopeHostCount) Out-of-Scope / $($stats.DeferredNonEucHostCount) Deferred</div></div>")
$credClass = if ($null -eq $credRateValue) { '' } elseif ($credRateValue -lt 100) { 'fail' } else { 'ok' }
[void]$html.AppendLine("<div class='kpi $credClass'><div class='label'>Req 11.3.1.2 Cred Scan</div><div class='val'>$credRateDisplay</div><div>$($stats.CredentialedSuccessCount) / $credEligibleTotal OS hosts</div></div>")
[void]$html.AppendLine("<div class='kpi fail'><div class='label'>Bucket 1: PCI Tasks</div><div class='val'>$($sortedBucket1.Count)</div><div>From $b1RawInstances raw findings</div></div>")
[void]$html.AppendLine("<div class='kpi'><div class='label'>Bucket 2: Suppressed</div><div class='val'>$($sortedBucket2.Count)</div><div>QSA Pushback Groups</div></div>")
[void]$html.AppendLine("<div class='kpi'><div class='label'>Bucket 3: Unmapped &ge; $cvssThreshold</div><div class='val'>$($sortedBucket3.Count)</div><div>$b3RawInstances raw findings</div></div>")
[void]$html.AppendLine('</div>')

if ($invalidInventoryRows.Count -gt 0) {
    [void]$html.AppendLine("<div class='banner'><strong>Inventory Validation Warnings ($($invalidInventoryRows.Count)):</strong> Invalid CSV rows were treated as uninventoried (<code>$(ConvertTo-SafeHtml $defaultUninvScope)</code>).</div>")
    [void]$html.AppendLine('<table><thead><tr><th>CSV Row</th><th>Hostname</th><th>IP</th><th>AssetClass</th><th>ScopeTier</th><th>Validation Error</th></tr></thead><tbody>')
    foreach ($ir in $invalidInventoryRows) {
        [void]$html.AppendLine("<tr><td>$($ir.Row)</td><td>$(ConvertTo-SafeHtml $ir.Hostname)</td><td>$(ConvertTo-SafeHtml $ir.IP)</td><td>$(ConvertTo-SafeHtml $ir.AssetClass)</td><td>$(ConvertTo-SafeHtml $ir.ScopeTier)</td><td>$(ConvertTo-SafeHtml $ir.Reason)</td></tr>")
    }
    [void]$html.AppendLine('</tbody></table>')
}

if ($failedCredHosts.Count -gt 0) {
    [void]$html.AppendLine('<div class="alert-danger"><strong>Req 11.3.1.2 Alert:</strong> One or more in-scope hosts failed authenticated (credentialed) scanning per Plugin <code>19506</code>. Remediate scanner credentials/firewall rules and re-scan.</div>')
    [void]$html.AppendLine('<table><thead><tr><th>Hostname</th><th>IP</th><th>AssetClass</th><th>ScopeTier</th><th>Credentialed</th><th>Detail</th></tr></thead><tbody>')
    foreach ($fh in $failedCredHosts) {
        [void]$html.AppendLine("<tr><td>$(ConvertTo-SafeHtml $fh.DisplayName)</td><td>$(ConvertTo-SafeHtml $fh.IP)</td><td>$(ConvertTo-SafeHtml $fh.AssetClass)</td><td>$(ConvertTo-SafeHtml $fh.ScopeTier)</td><td>$(ConvertTo-SafeHtml $fh.Credentialed)</td><td>$(ConvertTo-SafeHtml $fh.CredentialDetail)</td></tr>")
    }
    [void]$html.AppendLine('</tbody></table>')
}

[void]$html.AppendLine('<h2>Bucket 1 &mdash; True PCI Failures (Grouped by Fix)</h2>')
if ($sortedBucket1.Count -eq 0) {
    [void]$html.AppendLine('<p><em>No mapped PCI DSS failures detected on in-scope hosts.</em></p>')
} else {
    $idx = 0
    foreach ($b1 in $sortedBucket1) {
        $idx++
        $m = $b1.Mapping
        $cvssLabel = if ($null -ne $b1.MaxCvss) { "$($b1.MaxCvss.ToString('0.0', [System.Globalization.CultureInfo]::InvariantCulture)) ($($b1.CvssSource))" } else { 'N/A (Auto-Fail)' }
        $badgeHtml = if ($b1.AutoFail) { '<span class="badge badge-red">PCI AUTO-FAIL</span>' } else { "<span class='badge badge-amber'>CVSS &ge; $cvssThreshold</span>" }
        [void]$html.AppendLine('<div class="card">')
        [void]$html.AppendLine("<h3>Task $idx`: [$(ConvertTo-SafeHtml $b1.PluginID)] $(ConvertTo-SafeHtml $m.title)</h3>")
        [void]$html.AppendLine("<div>$badgeHtml<span class='badge badge-blue'>Req $(ConvertTo-SafeHtml $m.pci_req)</span><span class='badge badge-gray'>$(ConvertTo-SafeHtml $m.category)</span><span class='badge badge-gray'>Max Score: $(ConvertTo-SafeHtml $cvssLabel)</span></div>")
        [void]$html.AppendLine("<p>$(ConvertTo-SafeHtml $m.plain_english)</p>")
        [void]$html.AppendLine("<p><strong>Affected Hosts ($($b1.Hosts.Count)):</strong></p><ul>")
        $htmlVdiPools = @{}
        foreach ($hk in ($b1.Hosts.Keys | Sort-Object)) {
            $ports = ($b1.Hosts[$hk] | Sort-Object) -join ', '
            $meta  = $b1.HostMeta[$hk]
            if ($meta.AssetClass -eq 'VDI' -and (-not [string]::IsNullOrWhiteSpace($meta.HostPool) -or -not [string]::IsNullOrWhiteSpace($meta.ImageName))) {
                $poolKey = "$($meta.HostPool)|$($meta.ImageName)"
                if (-not $htmlVdiPools.ContainsKey($poolKey)) {
                    $htmlVdiPools[$poolKey] = @{
                        HostPool  = if ([string]::IsNullOrWhiteSpace($meta.HostPool)) { 'Unspecified Pool' } else { $meta.HostPool }
                        ImageName = if ([string]::IsNullOrWhiteSpace($meta.ImageName)) { 'Unspecified Image' } else { $meta.ImageName }
                        ScopeTier = $meta.ScopeTier
                        Owner     = $meta.Owner
                        Members   = New-Object 'System.Collections.Generic.List[string]'
                        Ports     = New-Object 'System.Collections.Generic.HashSet[string]'
                    }
                }
                $htmlVdiPools[$poolKey].Members.Add($meta.Hostname)
                foreach ($pt in $b1.Hosts[$hk]) { [void]$htmlVdiPools[$poolKey].Ports.Add($pt) }
            } else {
                [void]$html.AppendLine("<li><code>$(ConvertTo-SafeHtml $hk)</code> &mdash; <strong>$(ConvertTo-SafeHtml $meta.AssetClass) / $(ConvertTo-SafeHtml $meta.ScopeTier)</strong> &mdash; Ports: <code>$(ConvertTo-SafeHtml $ports)</code> (Owner: $(ConvertTo-SafeHtml $meta.Owner))</li>")
            }
        }
        foreach ($pk in ($htmlVdiPools.Keys | Sort-Object)) {
            $vp = $htmlVdiPools[$pk]
            $vpPorts   = ($vp.Ports | Sort-Object) -join ', '
            $vpMembers = ($vp.Members | Sort-Object) -join ', '
            [void]$html.AppendLine("<li><strong>Pooled VDI Group:</strong> <code>$(ConvertTo-SafeHtml $vp.HostPool)</code> (Golden Image: <code>$(ConvertTo-SafeHtml $vp.ImageName)</code>) &mdash; <strong>VDI / $(ConvertTo-SafeHtml $vp.ScopeTier)</strong> &mdash; <strong>$($vp.Members.Count) session host(s):</strong> <code>$(ConvertTo-SafeHtml $vpMembers)</code> &mdash; Ports: <code>$(ConvertTo-SafeHtml $vpPorts)</code> (Owner: $(ConvertTo-SafeHtml $vp.Owner))</li>")
        }
        [void]$html.AppendLine('</ul>')
        [void]$html.AppendLine("<p><strong>GPO Path:</strong> $(ConvertTo-SafeHtml $m.remediation.gpo_path)<br><strong>Intune Settings Catalog:</strong> $(ConvertTo-SafeHtml $m.remediation.intune_path)</p>")
        if (-not [string]::IsNullOrWhiteSpace($m.remediation.powershell_fix) -and $m.remediation.powershell_fix -ne 'N/A') {
            [void]$html.AppendLine("<p><strong>PowerShell Remediation:</strong></p><pre><code>$(ConvertTo-SafeHtml $m.remediation.powershell_fix)</code></pre>")
        }
        if (-not [string]::IsNullOrWhiteSpace($m.remediation.bash_fix) -and $m.remediation.bash_fix -ne 'N/A') {
            [void]$html.AppendLine("<p><strong>Linux / Bash Remediation:</strong></p><pre><code>$(ConvertTo-SafeHtml $m.remediation.bash_fix)</code></pre>")
        }
        if (-not [string]::IsNullOrWhiteSpace($m.remediation.azure_check) -and $m.remediation.azure_check -ne 'N/A') {
            [void]$html.AppendLine("<p><strong>Azure Control Plane:</strong> $(ConvertTo-SafeHtml $m.remediation.azure_check)</p>")
        }
        [void]$html.AppendLine("<p><strong>Read-Only Verify Command:</strong> <code>$(ConvertTo-SafeHtml $m.verify_cmd)</code></p>")
        [void]$html.AppendLine('</div>')
    }
}

[void]$html.AppendLine('<h2>Bucket 2 &mdash; Scope-Excluded Findings (QSA Pushback Appendix)</h2>')
if ($sortedBucket2.Count -eq 0) {
    [void]$html.AppendLine('<p><em>No findings were suppressed by scope or asset-class rules.</em></p>')
} else {
    foreach ($b2 in $sortedBucket2) {
        $hostSummary = (@($b2.Hosts.Keys | Sort-Object) | ForEach-Object { "$_ [$((@($b2.Hosts[$_] | Sort-Object)) -join ', ')]" }) -join '; '
        [void]$html.AppendLine('<div class="card">')
        [void]$html.AppendLine("<h3>[$(ConvertTo-SafeHtml $b2.PluginID)] $(ConvertTo-SafeHtml $b2.Title)</h3>")
        [void]$html.AppendLine("<p><strong>Exclusion Basis:</strong> $(ConvertTo-SafeHtml $b2.Reason)<br><strong>Hosts:</strong> $(ConvertTo-SafeHtml $hostSummary)</p>")
        foreach ($rat in $b2.RationaleList) {
            [void]$html.AppendLine("<blockquote>$(ConvertTo-SafeHtml $rat)</blockquote>")
        }
        [void]$html.AppendLine('</div>')
    }
}

[void]$html.AppendLine("<h2>Bucket 3 &mdash; Unmapped High-CVSS Findings (&ge; $cvssThreshold)</h2>")
if ($sortedBucket3.Count -eq 0) {
    [void]$html.AppendLine('<p><em>All in-scope high-CVSS findings are mapped.</em></p>')
} else {
    [void]$html.AppendLine('<table><thead><tr><th>Plugin ID</th><th>Plugin Name</th><th>Max CVSS</th><th>Source</th><th>CVEs</th><th>Affected Hosts &amp; Ports</th></tr></thead><tbody>')
    foreach ($b3 in $sortedBucket3) {
        $cveStr = if ($b3.Cves.Count -gt 0) { (@($b3.Cves | Sort-Object) -join ', ') } else { 'None' }
        $hStr   = (@($b3.Hosts.Keys | Sort-Object) | ForEach-Object { ConvertTo-SafeHtml ("$_ [$((@($b3.Hosts[$_] | Sort-Object)) -join ', ')]") }) -join '<br>'
        $score  = $b3.MaxCvss.ToString('0.0', [System.Globalization.CultureInfo]::InvariantCulture)
        [void]$html.AppendLine("<tr><td>$(ConvertTo-SafeHtml $b3.PluginID)</td><td>$(ConvertTo-SafeHtml $b3.PluginName)</td><td>$score</td><td>$(ConvertTo-SafeHtml $b3.CvssSource)</td><td>$(ConvertTo-SafeHtml $cveStr)</td><td>$hStr</td></tr>")
    }
    [void]$html.AppendLine('</tbody></table>')
}

if ($deferredNonEucHosts.Count -gt 0) {
    [void]$html.AppendLine('<h2>Deferred Non-EUC Assets (Phase 2)</h2>')
    [void]$html.AppendLine('<p><code>-ScopeFocus EUC</code> is active. Non-EUC infrastructure assets are summarized below and deferred to Phase 2. Re-run with <code>-ScopeFocus All</code> for full-fleet triage.</p>')
    [void]$html.AppendLine('<table><thead><tr><th>Hostname</th><th>IP</th><th>AssetClass</th><th>ScopeTier</th><th>Credentialed (19506)</th><th>Qualifying Findings Deferred</th><th>Owner</th></tr></thead><tbody>')
    foreach ($dh in ($deferredNonEucHosts | Sort-Object -Property @{Expression = { $_.AssetClass }}, @{Expression = { $_.DisplayName }})) {
        [void]$html.AppendLine("<tr><td>$(ConvertTo-SafeHtml $dh.DisplayName)</td><td>$(ConvertTo-SafeHtml $dh.IP)</td><td>$(ConvertTo-SafeHtml $dh.AssetClass)</td><td>$(ConvertTo-SafeHtml $dh.ScopeTier)</td><td>$(ConvertTo-SafeHtml $dh.Credentialed)</td><td>$($dh.QualifyingFindings)</td><td>$(ConvertTo-SafeHtml $dh.Owner)</td></tr>")
    }
    [void]$html.AppendLine('</tbody></table>')
}

[void]$html.AppendLine('</div></body></html>')
$htmlPath = Join-Path $resolvedOutDir 'PCI_Remediation_ActionPlan.html'
[System.IO.File]::WriteAllText($htmlPath, $html.ToString(), (New-Object System.Text.UTF8Encoding($false)))

# ------------------------------------------------------------------------------
# 7. Build Verification Manifest (verification_manifest.json)
# ------------------------------------------------------------------------------

$checksList = New-Object 'System.Collections.Generic.List[object]'
foreach ($b1 in $sortedBucket1) {
    $affectedList = New-Object 'System.Collections.Generic.List[object]'
    $jsonVdiPools = @{}
    foreach ($hk in ($b1.Hosts.Keys | Sort-Object)) {
        $meta = $b1.HostMeta[$hk]
        $hostEntry = [ordered]@{
            hostname    = $meta.Hostname
            ip          = $meta.IP
            asset_class = $meta.AssetClass
            scope_tier  = $meta.ScopeTier
            owner       = $meta.Owner
            ports       = @($b1.Hosts[$hk] | Sort-Object)
        }
        if (-not [string]::IsNullOrWhiteSpace($meta.HostPool))  { $hostEntry['host_pool']  = $meta.HostPool }
        if (-not [string]::IsNullOrWhiteSpace($meta.ImageName)) { $hostEntry['image_name'] = $meta.ImageName }
        $affectedList.Add($hostEntry)

        if ($meta.AssetClass -eq 'VDI' -and (-not [string]::IsNullOrWhiteSpace($meta.HostPool) -or -not [string]::IsNullOrWhiteSpace($meta.ImageName))) {
            $pk = "$($meta.HostPool)|$($meta.ImageName)"
            if (-not $jsonVdiPools.ContainsKey($pk)) {
                $jsonVdiPools[$pk] = [ordered]@{
                    host_pool   = $meta.HostPool
                    image_name  = $meta.ImageName
                    scope_tier  = $meta.ScopeTier
                    owner       = $meta.Owner
                    host_count  = 0
                    hosts       = New-Object 'System.Collections.Generic.List[string]'
                }
            }
            $jsonVdiPools[$pk].host_count++
            $jsonVdiPools[$pk].hosts.Add($meta.Hostname)
        }
    }
    $checkObj = [ordered]@{
        plugin_id      = $b1.PluginID
        title          = [string]$b1.Mapping.title
        pci_req        = [string]$b1.Mapping.pci_req
        pci_auto_fail  = [bool]$b1.AutoFail
        max_cvss       = $b1.MaxCvss
        cvss_source    = $b1.CvssSource
        verify_cmd     = [string]$b1.Mapping.verify_cmd
        affected_hosts = $affectedList
    }
    if ($jsonVdiPools.Count -gt 0) {
        $checkObj['vdi_pool_groups'] = @($jsonVdiPools.Values)
    }
    $checksList.Add($checkObj)
}

$manifest = [ordered]@{
    schema_version          = '1.2.0'
    generated_utc           = $timestampUtc
    disclaimer              = 'Internal engineering triage and verification manifest only — not a QSA attestation or formal ROC sign-off.'
    source_scan             = (Split-Path -Leaf $resolvedNessusPath)
    pci_dss_version         = '4.0.1'
    scope_focus             = $ScopeFocus
    cvss_threshold          = $cvssThreshold
    cvss_threshold_note     = 'Conservative default / ASV-aligned (>= 4.0); configurable in rules/asset_scoping.json for Req 11.3.1 / 6.3.1 internal risk rankings.'
    summary                 = [ordered]@{
        total_hosts_scanned       = $scannedHosts.Count
        in_scope_hosts            = $stats.InScopeHostCount
        out_of_scope_hosts        = $stats.OutOfScopeHostCount
        uninventoried_hosts       = $stats.UninventoriedHostCount
        deferred_non_euc_hosts    = $stats.DeferredNonEucHostCount
        deferred_non_euc_findings = $stats.DeferredNonEucFindingCount
        invalid_inventory_rows    = $invalidInventoryRows.Count
        credentialed_scan_pct     = $credRateValue
        bucket1_actionable_tasks  = $sortedBucket1.Count
        bucket2_suppressed_groups = $sortedBucket2.Count
        bucket3_unmapped_high     = $sortedBucket3.Count
    }
    deferred_non_euc_assets = @($deferredNonEucHosts | Sort-Object -Property @{Expression = { $_.AssetClass }}, @{Expression = { $_.DisplayName }} | ForEach-Object {
        [ordered]@{
            hostname            = $_.DisplayName
            ip                  = $_.IP
            asset_class         = $_.AssetClass
            scope_tier          = $_.ScopeTier
            credentialed        = $_.Credentialed
            qualifying_findings = $_.QualifyingFindings
            owner               = $_.Owner
        }
    })
    inventory_validation_warnings = @($invalidInventoryRows | ForEach-Object {
        [ordered]@{
            row         = $_.Row
            hostname    = $_.Hostname
            ip          = $_.IP
            asset_class = $_.AssetClass
            scope_tier  = $_.ScopeTier
            reason      = $_.Reason
        }
    })
    req_11_3_1_2_unauthenticated_hosts = @($failedCredHosts | ForEach-Object {
        [ordered]@{
            hostname    = $_.DisplayName
            ip          = $_.IP
            asset_class = $_.AssetClass
            scope_tier  = $_.ScopeTier
            status      = $_.Credentialed
            detail      = $_.CredentialDetail
        }
    })
    verification_checks = $checksList
}

$manifestPath = Join-Path $resolvedOutDir 'verification_manifest.json'
$manifestJson = $manifest | ConvertTo-Json -Depth 10
[System.IO.File]::WriteAllText($manifestPath, $manifestJson, (New-Object System.Text.UTF8Encoding($false)))

Write-Host "=== pci-nessus-translator Complete (ScopeFocus: $ScopeFocus) ===" -ForegroundColor Cyan
Write-Host "Hosts Scanned: $($scannedHosts.Count) | Active In-Scope: $($stats.InScopeHostCount) | Out-of-Scope: $($stats.OutOfScopeHostCount) | Deferred Non-EUC: $($stats.DeferredNonEucHostCount)"
Write-Host "Req 11.3.1.2 Credentialed Rate: $credRateDisplay ($($stats.CredentialedSuccessCount)/$credEligibleTotal)"
Write-Host "Bucket 1 (True PCI Tasks): $($sortedBucket1.Count) | Bucket 2 (Suppressed): $($sortedBucket2.Count) | Bucket 3 (Unmapped >= $cvssThreshold): $($sortedBucket3.Count)"
if ($invalidInventoryRows.Count -gt 0) {
    Write-Warning "Invalid inventory rows flagged: $($invalidInventoryRows.Count) (see report for details)"
}
Write-Host "Outputs written to: $resolvedOutDir" -ForegroundColor Green
Write-Host "  - $mdPath"
Write-Host "  - $htmlPath"
Write-Host "  - $manifestPath"
