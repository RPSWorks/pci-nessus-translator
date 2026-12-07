<#
.SYNOPSIS
    Read-Only PCI DSS v4.0.1 Azure PaaS Control-Plane Evidence Collector.
.DESCRIPTION
    Executes read-only Azure Resource Graph (ARG) KQL queries to surface PCI DSS v4.0.1
    control-plane misconfigurations where IP-based Nessus scanners are blind:
      1. Storage Accounts allowing TLS < 1.2, HTTP traffic, or public blob access (Req 4.2.1 / 7.2)
      2. Network Security Groups (NSGs) with inbound Allow rules from Internet / * / 0.0.0.0/0 (Req 1.2 / 1.3)
      3. Key Vaults missing Purge Protection or Soft Delete (Req 3.5 / 3.6)

    Uses existing authenticated Azure CLI (`az graph query`) or Azure PowerShell (`Search-AzGraph`).
    Strictly READ-ONLY. Outputs timestamped Markdown + JSON evidence bundle.
    Internal engineering triage utility only — NOT a QSA attestation.
.PARAMETER OutDir
    Output directory for timestamped Markdown and JSON evidence files.
.PARAMETER SubscriptionId
    Optional list of Azure Subscription IDs to scope the Resource Graph queries.
.EXAMPLE
    .\collectors\Get-AzurePciState.ps1 -OutDir .\evidence_out
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$OutDir,

    [Parameter(Mandatory = $false)]
    [string[]]$SubscriptionId = @()
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Invoke-ArgQuery {
    param([string]$KqlQuery)

    $azCmd = Get-Command 'az' -ErrorAction SilentlyContinue
    if ($null -ne $azCmd) {
        $argsList = @('graph', 'query', '-q', $KqlQuery, '--first', '1000', '-o', 'json')
        if ($SubscriptionId.Count -gt 0) {
            $argsList += '--subscriptions'
            $argsList += $SubscriptionId
        }
        $raw = & az @argsList 2>&1
        if ($LASTEXITCODE -ne 0) {
            throw "az graph query failed: $($raw -join ' ')"
        }
        $parsed = ($raw | Out-String) | ConvertFrom-Json
        if ($null -ne $parsed.PSObject.Properties['data']) {
            return @($parsed.data)
        }
        return @($parsed)
    }

    $azGraphCmd = Get-Command 'Search-AzGraph' -ErrorAction SilentlyContinue
    if ($null -ne $azGraphCmd) {
        $params = @{ Query = $KqlQuery; First = 1000 }
        if ($SubscriptionId.Count -gt 0) { $params['Subscription'] = $SubscriptionId }
        return @(Search-AzGraph @params)
    }

    throw "Neither Azure CLI ('az' with resource-graph extension) nor Az.ResourceGraph ('Search-AzGraph') was found. Authenticate first with 'az login' or 'Connect-AzAccount'."
}

# Read-only KQL Queries
$kqlStorage = @"
Resources
| where type =~ 'microsoft.storage/storageaccounts'
| extend minTls = tostring(properties.minimumTlsVersion),
         httpsOnly = tobool(properties.supportsHttpsTrafficOnly),
         publicBlob = tobool(properties.allowBlobPublicAccess)
| where minTls != 'TLS1_2' or httpsOnly != true or publicBlob == true
| project name, resourceGroup, subscriptionId, location, minTls, httpsOnly, publicBlob
"@

$kqlNsg = @"
Resources
| where type =~ 'microsoft.network/networksecuritygroups'
| mv-expand rule = properties.securityRules
| where tostring(rule.properties.direction) =~ 'Inbound'
    and tostring(rule.properties.access) =~ 'Allow'
| extend src = tostring(rule.properties.sourceAddressPrefix),
         dstPort = tostring(rule.properties.destinationPortRange),
         ruleName = tostring(rule.name)
| where src in ('*', '0.0.0.0/0', 'Internet', 'Any')
| project nsgName=name, resourceGroup, subscriptionId, ruleName, src, dstPort, protocol=tostring(rule.properties.protocol)
"@

$kqlKeyVault = @"
Resources
| where type =~ 'microsoft.keyvault/vaults'
| extend purgeProtection = tobool(properties.enablePurgeProtection),
         softDelete = tobool(properties.enableSoftDelete)
| where purgeProtection != true or softDelete != true
| project name, resourceGroup, subscriptionId, location, purgeProtection, softDelete
"@

if (-not (Test-Path -LiteralPath $OutDir)) {
    New-Item -Path $OutDir -ItemType Directory -Force | Out-Null
}
$resolvedOutDir = (Resolve-Path -LiteralPath $OutDir).Path
$stamp          = (Get-Date).ToUniversalTime().ToString('yyyyMMdd_HHmmssZ')
$isoUtc         = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')

Write-Host "Running read-only Azure Resource Graph PCI DSS v4.0.1 queries..." -ForegroundColor Cyan
$storageFindings  = Invoke-ArgQuery -KqlQuery $kqlStorage
$nsgFindings      = Invoke-ArgQuery -KqlQuery $kqlNsg
$keyVaultFindings = Invoke-ArgQuery -KqlQuery $kqlKeyVault

$bundle = [ordered]@{
    collector       = 'Get-AzurePciState.ps1'
    mode            = 'READ-ONLY'
    pci_dss_version = '4.0.1'
    generated_utc   = $isoUtc
    disclaimer      = 'Internal engineering control-plane evidence snapshot only — not a QSA attestation.'
    summary         = [ordered]@{
        noncompliant_storage_accounts = $storageFindings.Count
        permissive_inbound_nsg_rules  = $nsgFindings.Count
        noncompliant_key_vaults       = $keyVaultFindings.Count
    }
    findings        = [ordered]@{
        storage_accounts = $storageFindings
        nsg_inbound_any  = $nsgFindings
        key_vaults       = $keyVaultFindings
    }
}

$jsonPath = Join-Path $resolvedOutDir "azure_pci_evidence_$stamp.json"
$mdPath   = Join-Path $resolvedOutDir "azure_pci_evidence_$stamp.md"

[System.IO.File]::WriteAllText($jsonPath, ($bundle | ConvertTo-Json -Depth 10), (New-Object System.Text.UTF8Encoding($false)))

$md = New-Object System.Text.StringBuilder
[void]$md.AppendLine("# Azure PaaS PCI DSS v4.0.1 Read-Only Control-Plane Evidence")
[void]$md.AppendLine("")
[void]$md.AppendLine("- **Generated (UTC):** $isoUtc")
[void]$md.AppendLine("- **Mode:** READ-ONLY (Azure Resource Graph)")
[void]$md.AppendLine("- **Disclaimer:** Internal engineering verification artifact only — not a QSA attestation.")
[void]$md.AppendLine("")
[void]$md.AppendLine("## Summary")
[void]$md.AppendLine("| Check | PCI Req | Non-Compliant Count |")
[void]$md.AppendLine("| --- | --- | --- |")
[void]$md.AppendLine("| Storage Accounts (TLS < 1.2 / HTTP / Public Blob) | 4.2.1 / 7.2 | $($storageFindings.Count) |")
[void]$md.AppendLine("| NSGs with Inbound Allow from Internet / 0.0.0.0/0 / * | 1.2 / 1.3 | $($nsgFindings.Count) |")
[void]$md.AppendLine("| Key Vaults Missing Purge Protection or Soft Delete | 3.5 / 3.6 | $($keyVaultFindings.Count) |")
[void]$md.AppendLine("")

[void]$md.AppendLine("## 1. Storage Accounts Requiring Hardening")
if ($storageFindings.Count -eq 0) {
    [void]$md.AppendLine("_All queried Storage Accounts enforce TLS 1.2, HTTPS-only, and disallow public blob access._")
} else {
    [void]$md.AppendLine("| Name | Resource Group | Min TLS | HTTPS Only | Public Blob |")
    [void]$md.AppendLine("| --- | --- | --- | --- | --- |")
    foreach ($s in $storageFindings) {
        [void]$md.AppendLine("| $($s.name) | $($s.resourceGroup) | $($s.minTls) | $($s.httpsOnly) | $($s.publicBlob) |")
    }
}
[void]$md.AppendLine("")

[void]$md.AppendLine("## 2. Permissive Inbound NSG Rules")
if ($nsgFindings.Count -eq 0) {
    [void]$md.AppendLine("_No inbound Allow rules from Internet / 0.0.0.0/0 / * detected._")
} else {
    [void]$md.AppendLine("| NSG | Resource Group | Rule Name | Source | Dest Port | Protocol |")
    [void]$md.AppendLine("| --- | --- | --- | --- | --- | --- |")
    foreach ($n in $nsgFindings) {
        [void]$md.AppendLine("| $($n.nsgName) | $($n.resourceGroup) | $($n.ruleName) | $($n.src) | $($n.dstPort) | $($n.protocol) |")
    }
}
[void]$md.AppendLine("")

[void]$md.AppendLine("## 3. Key Vaults Missing Purge Protection / Soft Delete")
if ($keyVaultFindings.Count -eq 0) {
    [void]$md.AppendLine("_All queried Key Vaults have Purge Protection and Soft Delete enabled._")
} else {
    [void]$md.AppendLine("| Key Vault | Resource Group | Purge Protection | Soft Delete |")
    [void]$md.AppendLine("| --- | --- | --- | --- |")
    foreach ($kv in $keyVaultFindings) {
        [void]$md.AppendLine("| $($kv.name) | $($kv.resourceGroup) | $($kv.purgeProtection) | $($kv.softDelete) |")
    }
}

[System.IO.File]::WriteAllText($mdPath, $md.ToString(), (New-Object System.Text.UTF8Encoding($false)))

Write-Host "Azure read-only evidence written to:" -ForegroundColor Green
Write-Host "  - $mdPath"
Write-Host "  - $jsonPath"
