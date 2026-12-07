<#
.SYNOPSIS
    Automated smoke test suite for pci-nessus-translator (PowerShell 5.1 & 7+).
.DESCRIPTION
    Verifies:
      0. Plugin map gate: all 29 plugins (including 166555) have plugin_verified = false.
      1A. Baseline sample_scan.nessus + sample_inventory.csv with -ScopeFocus All (full fleet).
      1B. Baseline sample_scan.nessus + sample_inventory.csv with default -ScopeFocus EUC (deferred Phase 2 servers).
      1C. Pooled VDI grouping by HostPool & ImageName in Markdown and verification_manifest.json.
      2. R1: autofail_output_regex on 10881 (SSHv2 ignored vs SSHv1 auto-fail) and 10092 (FTPS ignored vs cleartext FTP auto-fail).
      3. E1 (0 eligible hosts -> null/N/A), R7 (invalid CSV row), E2 (Markdown escaping).
#>
[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$testsDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$repoRoot = Split-Path -Parent $testsDir
$engine   = Join-Path $repoRoot 'engine\Invoke-PciTranslator.ps1'
$tmpRoot  = Join-Path ([System.IO.Path]::GetTempPath()) ("pci_nessus_test_" + [guid]::NewGuid().ToString('N').Substring(0, 8))
New-Item -Path $tmpRoot -ItemType Directory -Force | Out-Null

$failures = New-Object 'System.Collections.Generic.List[string]'

function Assert-Equal {
    param($Actual, $Expected, [string]$Label)
    if ($Actual -ne $Expected) {
        $failures.Add("FAIL [$Label]: Expected '$Expected', got '$Actual'")
    } else {
        Write-Host "  PASS: $Label ($Actual)" -ForegroundColor Green
    }
}

try {
    Write-Host "=== Running pci-nessus-translator Smoke Tests ($($PSVersionTable.PSVersion)) ===" -ForegroundColor Cyan

    # ------------------------------------------------------------------
    # Test 0: All 29 plugins in plugin_map.json have plugin_verified = false
    # ------------------------------------------------------------------
    Write-Host "`n[Test 0] plugin_map.json verification gate" -ForegroundColor Yellow
    $pm = Get-Content (Join-Path $repoRoot 'rules\plugin_map.json') -Raw -Encoding UTF8 | ConvertFrom-Json
    $allPlugins = @($pm.plugins.PSObject.Properties)
    $verifiedCount = @($allPlugins | Where-Object { [bool]$_.Value.plugin_verified }).Count
    Assert-Equal $allPlugins.Count 29 'Total mapped plugins in rules/plugin_map.json'
    Assert-Equal $verifiedCount    0  'All 29 plugins (including 166555) have plugin_verified=false'

    # ------------------------------------------------------------------
    # Test 1A: Baseline Sample Fixture (-ScopeFocus All)
    # ------------------------------------------------------------------
    Write-Host "`n[Test 1A] Baseline samples/sample_scan.nessus (-ScopeFocus All)" -ForegroundColor Yellow
    $out1a = Join-Path $tmpRoot 'out1a'
    & $engine -NessusPath (Join-Path $repoRoot 'samples\sample_scan.nessus') `
              -InventoryPath (Join-Path $repoRoot 'samples\sample_inventory.csv') `
              -OutDir $out1a `
              -ScopeFocus All | Out-Null

    $m1a = Get-Content (Join-Path $out1a 'verification_manifest.json') -Raw -Encoding UTF8 | ConvertFrom-Json
    Assert-Equal $m1a.scope_focus                       'All' 'ScopeFocus All recorded'
    Assert-Equal $m1a.summary.total_hosts_scanned       7     'All: Total hosts scanned'
    Assert-Equal $m1a.summary.in_scope_hosts            6     'All: In-scope hosts'
    Assert-Equal $m1a.summary.out_of_scope_hosts        1     'All: Out-of-scope hosts'
    Assert-Equal $m1a.summary.uninventoried_hosts       1     'All: Uninventoried hosts (Plugin 11936 fallback)'
    Assert-Equal $m1a.summary.deferred_non_euc_hosts    0     'All: Deferred non-EUC hosts'
    Assert-Equal $m1a.summary.invalid_inventory_rows    0     'All: Invalid inventory rows'
    Assert-Equal $m1a.summary.credentialed_scan_pct     83.3  'All: Credentialed scan rate %'
    Assert-Equal $m1a.summary.bucket1_actionable_tasks  9     'All: Bucket 1 actionable tasks'
    Assert-Equal $m1a.summary.bucket2_suppressed_groups 3     'All: Bucket 2 suppressed groups'
    Assert-Equal $m1a.summary.bucket3_unmapped_high     1     'All: Bucket 3 unmapped high-CVSS'
    Assert-Equal @($m1a.req_11_3_1_2_unauthenticated_hosts).Count 1 'All: Req 11.3.1.2 unauthenticated hosts'

    # ------------------------------------------------------------------
    # Test 1B: Baseline Sample Fixture (Default -ScopeFocus EUC)
    # ------------------------------------------------------------------
    Write-Host "`n[Test 1B] Baseline samples/sample_scan.nessus (Default -ScopeFocus EUC)" -ForegroundColor Yellow
    $out1b = Join-Path $tmpRoot 'out1b'
    & $engine -NessusPath (Join-Path $repoRoot 'samples\sample_scan.nessus') `
              -InventoryPath (Join-Path $repoRoot 'samples\sample_inventory.csv') `
              -OutDir $out1b | Out-Null

    $m1b  = Get-Content (Join-Path $out1b 'verification_manifest.json') -Raw -Encoding UTF8 | ConvertFrom-Json
    $md1b = Get-Content (Join-Path $out1b 'PCI_Remediation_ActionPlan.md') -Raw -Encoding UTF8
    $ht1b = Get-Content (Join-Path $out1b 'PCI_Remediation_ActionPlan.html') -Raw -Encoding UTF8

    Assert-Equal $m1b.scope_focus                       'EUC' 'Default ScopeFocus is EUC'
    Assert-Equal $m1b.summary.total_hosts_scanned       7     'EUC: Total hosts scanned'
    Assert-Equal $m1b.summary.in_scope_hosts            3     'EUC: Active in-scope EUC hosts'
    Assert-Equal $m1b.summary.out_of_scope_hosts        1     'EUC: Out-of-scope EUC hosts'
    Assert-Equal $m1b.summary.deferred_non_euc_hosts    3     'EUC: Deferred non-EUC hosts (Phase 2)'
    Assert-Equal @($m1b.deferred_non_euc_assets).Count  3     'EUC: Deferred non-EUC asset records'
    Assert-Equal $m1b.summary.credentialed_scan_pct     66.7  'EUC: Credentialed scan rate % (2/3 EUC hosts)'
    Assert-Equal $m1b.summary.bucket1_actionable_tasks  4     'EUC: Bucket 1 EUC tasks (57608, 58453, 63155, 18405)'
    Assert-Equal $m1b.summary.bucket2_suppressed_groups 2     'EUC: Bucket 2 suppressed EUC groups'
    Assert-Equal $m1b.summary.bucket3_unmapped_high     0     'EUC: Bucket 3 unmapped EUC high-CVSS'
    Assert-Equal ($md1b -match 'Deferred Non-EUC Assets \(Phase 2\)') $true 'EUC: Markdown contains Deferred Non-EUC table'
    Assert-Equal ($ht1b -match 'Deferred Non-EUC Assets \(Phase 2\)') $true 'EUC: HTML contains Deferred Non-EUC table'

    # ------------------------------------------------------------------
    # Test 1C: Pooled VDI Grouping by HostPool & ImageName
    # ------------------------------------------------------------------
    Write-Host "`n[Test 1C] Pooled VDI grouping by HostPool / ImageName" -ForegroundColor Yellow
    $vdiScan = Join-Path $tmpRoot 'vdi.nessus'
    $vdiInv  = Join-Path $tmpRoot 'vdi.csv'
    $out1c   = Join-Path $tmpRoot 'out1c'

    @'
Hostname,IP,AssetClass,ScopeTier,Owner,Notes,HostPool,ImageName
AVD-CDE-01.example.internal,192.0.2.61,VDI,CDE,VDI-Team,Pooled session host 1,AVD-CDE-Pool-01,Win11-24H2-CDE-v4
AVD-CDE-02.example.internal,192.0.2.62,VDI,CDE,VDI-Team,Pooled session host 2,AVD-CDE-Pool-01,Win11-24H2-CDE-v4
'@ | Set-Content -LiteralPath $vdiInv -Encoding UTF8

    @'
<?xml version="1.0" ?>
<NessusClientData_v2>
  <Policy><policyName>VDI-Pool-Test</policyName></Policy>
  <Report name="VDI">
    <ReportHost name="192.0.2.61">
      <HostProperties><tag name="host-ip">192.0.2.61</tag><tag name="host-fqdn">AVD-CDE-01.example.internal</tag></HostProperties>
      <ReportItem port="0" svc_name="general" protocol="tcp" severity="0" pluginID="19506" pluginName="Nessus Scan Information"><plugin_output>Credentialed checks : yes</plugin_output></ReportItem>
      <ReportItem port="3389" svc_name="msrdp" protocol="tcp" severity="2" pluginID="18405" pluginName="RDP MitM"><cvss3_base_score>5.9</cvss3_base_score></ReportItem>
    </ReportHost>
    <ReportHost name="192.0.2.62">
      <HostProperties><tag name="host-ip">192.0.2.62</tag><tag name="host-fqdn">AVD-CDE-02.example.internal</tag></HostProperties>
      <ReportItem port="0" svc_name="general" protocol="tcp" severity="0" pluginID="19506" pluginName="Nessus Scan Information"><plugin_output>Credentialed checks : yes</plugin_output></ReportItem>
      <ReportItem port="3389" svc_name="msrdp" protocol="tcp" severity="2" pluginID="18405" pluginName="RDP MitM"><cvss3_base_score>5.9</cvss3_base_score></ReportItem>
    </ReportHost>
  </Report>
</NessusClientData_v2>
'@ | Set-Content -LiteralPath $vdiScan -Encoding UTF8

    & $engine -NessusPath $vdiScan -InventoryPath $vdiInv -OutDir $out1c -ScopeFocus EUC | Out-Null
    $m1c  = Get-Content (Join-Path $out1c 'verification_manifest.json') -Raw -Encoding UTF8 | ConvertFrom-Json
    $md1c = Get-Content (Join-Path $out1c 'PCI_Remediation_ActionPlan.md') -Raw -Encoding UTF8
    Assert-Equal $m1c.summary.bucket1_actionable_tasks 1 'VDI Pool: 2 session hosts collapse into 1 task'
    Assert-Equal @($m1c.verification_checks[0].vdi_pool_groups).Count 1 'VDI Pool: 1 vdi_pool_groups entry in manifest'
    Assert-Equal $m1c.verification_checks[0].vdi_pool_groups[0].host_count 2 'VDI Pool: grouped host_count = 2'
    Assert-Equal ($md1c -match 'Pooled VDI Group:.*AVD-CDE-Pool-01.*Win11-24H2-CDE-v4') $true 'VDI Pool: Markdown shows Pooled VDI Group with HostPool and ImageName'

    # ------------------------------------------------------------------
    # Test 2: R1 autofail_output_regex (10881 SSHv2 vs SSHv1, 10092 FTPS vs cleartext FTP)
    # ------------------------------------------------------------------
    Write-Host "`n[Test 2] R1 autofail_output_regex (10881 & 10092, -ScopeFocus All)" -ForegroundColor Yellow
    $r1Scan = Join-Path $tmpRoot 'r1.nessus'
    $r1Inv  = Join-Path $tmpRoot 'r1.csv'
    $out2   = Join-Path $tmpRoot 'out2'

    @'
Hostname,IP,AssetClass,ScopeTier,Owner,Notes
LNX-SAFE.example.internal,192.0.2.51,LinuxServer,CDE,Ops,SSHv2 and FTPS only
LNX-BAD.example.internal,192.0.2.52,LinuxServer,CDE,Ops,SSHv1 and cleartext FTP
'@ | Set-Content -LiteralPath $r1Inv -Encoding UTF8

    @'
<?xml version="1.0" ?>
<NessusClientData_v2>
  <Policy><policyName>R1-Regex-Test</policyName></Policy>
  <Report name="R1">
    <ReportHost name="192.0.2.51">
      <HostProperties><tag name="host-ip">192.0.2.51</tag><tag name="host-fqdn">LNX-SAFE.example.internal</tag></HostProperties>
      <ReportItem port="0" svc_name="general" protocol="tcp" severity="0" pluginID="19506" pluginName="Nessus Scan Information"><plugin_output>Credentialed checks : yes</plugin_output></ReportItem>
      <ReportItem port="22" svc_name="ssh" protocol="tcp" severity="0" pluginID="10881" pluginName="SSH Protocol Versions Supported"><plugin_output>The remote SSH daemon supports the following versions of the SSH protocol :
  - 2.0</plugin_output></ReportItem>
      <ReportItem port="21" svc_name="ftp" protocol="tcp" severity="0" pluginID="10092" pluginName="FTP Server Detection"><plugin_output>An FTPS server enforcing AUTH TLS is listening on this port.</plugin_output></ReportItem>
    </ReportHost>
    <ReportHost name="192.0.2.52">
      <HostProperties><tag name="host-ip">192.0.2.52</tag><tag name="host-fqdn">LNX-BAD.example.internal</tag></HostProperties>
      <ReportItem port="0" svc_name="general" protocol="tcp" severity="0" pluginID="19506" pluginName="Nessus Scan Information"><plugin_output>Credentialed checks : yes</plugin_output></ReportItem>
      <ReportItem port="22" svc_name="ssh" protocol="tcp" severity="0" pluginID="10881" pluginName="SSH Protocol Versions Supported"><plugin_output>The remote SSH daemon supports the following versions of the SSH protocol :
  - 1.5
  - 2.0</plugin_output></ReportItem>
      <ReportItem port="21" svc_name="ftp" protocol="tcp" severity="0" pluginID="10092" pluginName="FTP Server Detection"><plugin_output>220 vsFTPd 3.0.5 FTP server ready.</plugin_output></ReportItem>
    </ReportHost>
  </Report>
</NessusClientData_v2>
'@ | Set-Content -LiteralPath $r1Scan -Encoding UTF8

    & $engine -NessusPath $r1Scan -InventoryPath $r1Inv -OutDir $out2 -ScopeFocus All | Out-Null
    $m2 = Get-Content (Join-Path $out2 'verification_manifest.json') -Raw -Encoding UTF8 | ConvertFrom-Json
    Assert-Equal $m2.summary.bucket1_actionable_tasks 2 'R1 triggers Bucket 1 only for SSHv1 + cleartext FTP'
    foreach ($chk in $m2.verification_checks) {
        Assert-Equal @($chk.affected_hosts).Count 1 "Plugin $($chk.plugin_id) hits only LNX-BAD (not LNX-SAFE)"
        Assert-Equal $chk.affected_hosts[0].hostname 'LNX-BAD.example.internal' "Plugin $($chk.plugin_id) affected host"
    }

    # ------------------------------------------------------------------
    # Test 3: E1 (0 eligible hosts -> null/N/A), R7 (invalid CSV row), E2 (MD escaping)
    # ------------------------------------------------------------------
    Write-Host "`n[Test 3] E1 (N/A cred rate), R7 (CSV validation), E2 (Markdown escaping)" -ForegroundColor Yellow
    $eScan = Join-Path $tmpRoot 'edge.nessus'
    $eInv  = Join-Path $tmpRoot 'edge.csv'
    $out3  = Join-Path $tmpRoot 'out3'

    @'
Hostname,IP,AssetClass,ScopeTier,Owner,Notes
OOS-01.example.internal,198.51.100.77,Workstation,OutOfScope,"Team|Ops` <script>","Note with | pipe"
BAD-ROW.example.internal,198.51.100.88,Workstation,CDE,Ops,Invalid Workstation+CDE combo
'@ | Set-Content -LiteralPath $eInv -Encoding UTF8

    @'
<?xml version="1.0" ?>
<NessusClientData_v2>
  <Policy><policyName>Edge|Policy` &lt;b&gt;Test&lt;/b&gt;</policyName></Policy>
  <Report name="Edge">
    <ReportHost name="198.51.100.77">
      <HostProperties><tag name="host-ip">198.51.100.77</tag><tag name="host-fqdn">OOS-01.example.internal</tag></HostProperties>
      <ReportItem port="445" svc_name="cifs" protocol="tcp" severity="2" pluginID="57608" pluginName="SMB Signing not required"><cvss_base_score>5.3</cvss_base_score></ReportItem>
    </ReportHost>
  </Report>
</NessusClientData_v2>
'@ | Set-Content -LiteralPath $eScan -Encoding UTF8

    & $engine -NessusPath $eScan -InventoryPath $eInv -OutDir $out3 -WarningAction SilentlyContinue | Out-Null
    $m3  = Get-Content (Join-Path $out3 'verification_manifest.json') -Raw -Encoding UTF8 | ConvertFrom-Json
    $md3 = Get-Content (Join-Path $out3 'PCI_Remediation_ActionPlan.md') -Raw -Encoding UTF8

    Assert-Equal ($null -eq $m3.summary.credentialed_scan_pct) $true 'E1 JSON credentialed_scan_pct is null when 0 eligible hosts'
    Assert-Equal ($md3 -match '\*\*N/A\*\*')                   $true 'E1 Markdown shows **N/A** when 0 eligible hosts'
    Assert-Equal $m3.summary.invalid_inventory_rows            1     'R7 flags invalid Workstation+CDE CSV row'
    Assert-Equal ($md3 -match 'Team\\\|Ops\\` &lt;script&gt;') $true 'E2 escapes pipe, backtick, and <script> in Markdown'

    # ------------------------------------------------------------------
    # Test 4: Export-EucPilotInventory.ps1 Syntax, Read-Only, & Exact v0.2 CSV Schema
    # ------------------------------------------------------------------
    Write-Host "`n[Test 4] Export-EucPilotInventory.ps1 syntax, schema & classification" -ForegroundColor Yellow
    $exporterPath = Join-Path $repoRoot 'collectors\Export-EucPilotInventory.ps1'
    $parseErrs = $null
    [void][System.Management.Automation.Language.Parser]::ParseFile($exporterPath, [ref]$null, [ref]$parseErrs)
    Assert-Equal @($parseErrs).Count 0 'Export-EucPilotInventory.ps1 has zero PowerShell syntax errors'

    $exporterRaw = Get-Content -LiteralPath $exporterPath -Raw -Encoding UTF8
    $hasMutation = ($exporterRaw -match '\b(Set-AD|New-AD|Remove-AD|Update-Mg|New-Mg|Remove-Mg)\w*') -or ($exporterRaw -match '-Method\s+(POST|PATCH|PUT|DELETE)')
    Assert-Equal $hasMutation $false 'Export-EucPilotInventory.ps1 contains zero AD/Graph mutation calls'

    $mockJson = Join-Path $tmpRoot 'mock_euc.json'
    $outCsv   = Join-Path $tmpRoot 'pilot_inventory.csv'
    @'
[
  { "Hostname": "CORP-LT-01.example.internal", "IPAddress": "198.51.100.10", "OS": "Windows 11 Enterprise", "DistinguishedName": "CN=CORP-LT-01,OU=Workstations,DC=example,DC=internal" },
  { "Hostname": "JUMP-01.example.internal",    "IPAddress": "192.0.2.11",    "OS": "Windows 11 Enterprise", "DistinguishedName": "CN=JUMP-01,OU=Workstations,DC=example,DC=internal" },
  { "Hostname": "ADM-WS-01.example.internal",  "IPAddress": "192.0.2.12",    "OS": "Windows 11 Enterprise", "DistinguishedName": "CN=ADM-WS-01,OU=PrivilegedWorkstations,DC=example,DC=internal" },
  { "Hostname": "CPC-FIN-01.example.internal", "IPAddress": "192.0.2.21",    "OS": "Windows 11 Enterprise", "Model": "Cloud PC Enterprise 4vCPU/16GB" },
  { "Hostname": "AVD-CDE-01.example.internal", "IPAddress": "192.0.2.41",    "OS": "Windows 11 Enterprise multi-session", "Description": "HostPool=AVD-CDE-Pool-01; ImageName=Win11-24H2-v4" }
]
'@ | Set-Content -LiteralPath $mockJson -Encoding UTF8

    & $exporterPath -OutPath $outCsv `
                    -InputJsonPath $mockJson `
                    -JumpHostList @('JUMP-01') `
                    -AdminOu @('OU=PrivilegedWorkstations,DC=example,DC=internal') `
                    -WarningAction SilentlyContinue | Out-Null

    $csvLines = @(Get-Content -LiteralPath $outCsv -Encoding UTF8)
    $headerClean = $csvLines[0].Replace('"', '')
    Assert-Equal $headerClean 'Hostname,IPAddress,AssetClass,ScopeTier,SegmentationEvidenceRef,HostPool,ImageName' 'Exporter CSV header matches exact v0.2 schema'

    $exportedRows = @(Import-Csv -LiteralPath $outCsv)
    Assert-Equal $exportedRows.Count 5 'Exporter emitted all 5 mock EUC hosts'

    $byName = @{}
    foreach ($r in $exportedRows) { $byName[$r.Hostname] = $r }
    Assert-Equal $byName['CORP-LT-01.example.internal'].AssetClass 'Workstation' 'Standard laptop AssetClass=Workstation'
    Assert-Equal $byName['CORP-LT-01.example.internal'].ScopeTier  'OutOfScope'  'Standard laptop ScopeTier=OutOfScope'
    Assert-Equal $byName['CORP-LT-01.example.internal'].SegmentationEvidenceRef '' 'Standard laptop SegmentationEvidenceRef left blank'
    Assert-Equal $byName['JUMP-01.example.internal'].ScopeTier     'Connected'   'JumpHostList flags JUMP-01 as Connected'
    Assert-Equal $byName['ADM-WS-01.example.internal'].ScopeTier   'Connected'   'AdminOu flags ADM-WS-01 as Connected'
    Assert-Equal $byName['CPC-FIN-01.example.internal'].AssetClass 'Windows365'  'Cloud PC AssetClass=Windows365'
    Assert-Equal $byName['CPC-FIN-01.example.internal'].ScopeTier  'Connected'   'Cloud PC ScopeTier=Connected'
    Assert-Equal $byName['AVD-CDE-01.example.internal'].AssetClass 'VDI'         'AVD session host AssetClass=VDI'
    Assert-Equal $byName['AVD-CDE-01.example.internal'].HostPool   'AVD-CDE-Pool-01' 'AVD HostPool populated'
    Assert-Equal $byName['AVD-CDE-01.example.internal'].ImageName  'Win11-24H2-v4'   'AVD ImageName populated'

    if ($failures.Count -gt 0) {
        Write-Host "`n=== SMOKE TESTS FAILED ($($failures.Count)) ===" -ForegroundColor Red
        foreach ($f in $failures) { Write-Host "  $f" -ForegroundColor Red }
        exit 1
    } else {
        Write-Host "`n=== ALL SMOKE TESTS PASSED ===" -ForegroundColor Green
        exit 0
    }
}
finally {
    if (Test-Path -LiteralPath $tmpRoot) {
        Remove-Item -LiteralPath $tmpRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}
