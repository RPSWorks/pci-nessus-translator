<#
.SYNOPSIS
    Read-Only PCI DSS v4.0.1 Windows / Windows 365 / VDI Endpoint Evidence Collector.
.DESCRIPTION
    Executes strictly read-only posture checks locally or remotely via WinRM and exports a
    timestamped Markdown + JSON evidence bundle. Every check runs inside its own try/catch
    with registry fallbacks when CIM/WMI is unavailable so partial evidence is always captured
    and elevation requirements are clearly flagged.

    Checks:
      - OS build & lifecycle info (Req 6.3.3) — CIM with Registry fallback
      - Schannel SSL 2.0/3.0 & TLS 1.0/1.1/1.2/1.3 registry state (Req 4.2.1 / 2.2.7)
      - Weak ciphers: 3DES / RC4 (Req 4.2.1)
      - SMBv1 & SMB signing enforcement (Req 2.2.5 / 2.2.7) — Cmdlet with Registry fallback
      - RDP SecurityLayer, NLA, & MinEncryptionLevel (Req 2.2.7 / 8.3.1)
      - LSA Anonymous / Null Session & Guest account hygiene (Req 2.2.2 / 7.2.1)
      - WinVerifyTrust EnableCertPaddingCheck mitigation (Plugin 166555 / CVE-2013-3900)
      - Speculative Execution registry mitigations (Req 6.3.3)
      - Unquoted service paths (Req 2.2.4) — CIM with Registry fallback (no Windows-dir exclusion)
      - Windows Defender / AV real-time protection & signature age (Req 5.2 / 5.3)
      - Security Event Log retention sizing (Req 10.2 / 10.5)
      - Entra ID / Hybrid Join & Intune MDM enrollment status via dsregcmd (Req 8.4.2)
      - Local Administrators group membership (Req 7.2 / 8.2)
      - Expired LocalMachine certificates (Req 4.2.1.1)

    Zero external modules required. Compatible with PowerShell 5.1 and 7+.
    Internal engineering evidence utility only — NOT a QSA attestation.
.PARAMETER ComputerName
    Target hostname(s). Defaults to local machine.
.PARAMETER OutDir
    Directory where timestamped Markdown and JSON evidence files will be written.
.EXAMPLE
    .\collectors\Get-EndpointEvidence.ps1 -OutDir .\evidence_out
.EXAMPLE
    .\collectors\Get-EndpointEvidence.ps1 -ComputerName WIN-CDE-01,WIN-JUMP-01 -OutDir .\evidence_out
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string[]]$ComputerName = @($env:COMPUTERNAME),

    [Parameter(Mandatory = $true)]
    [string]$OutDir
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$collectScriptBlock = {
    $ErrorActionPreference = 'Stop'

    function Get-RegVal {
        param([string]$Path, [string]$Name)
        try {
            if (-not (Test-Path -LiteralPath $Path)) { return $null }
            $item = Get-ItemProperty -LiteralPath $Path -Name $Name -ErrorAction SilentlyContinue
            if ($null -eq $item) { return $null }
            return $item.$Name
        } catch {
            return $null
        }
    }

    $checkErrors = [ordered]@{}
    $isElevated = $false
    try {
        $id = [Security.Principal.WindowsIdentity]::GetCurrent()
        $pr = New-Object Security.Principal.WindowsPrincipal($id)
        $isElevated = $pr.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch { }

    # 1. OS Info (CIM with Registry fallback)
    $hostname    = $env:COMPUTERNAME
    $osCaption   = 'Unknown'
    $osVersion   = [Environment]::OSVersion.Version.ToString()
    $osBuild     = 'Unknown'
    $lastBootUtc = $null
    $domainJoined = $null

    try {
        $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
        $hostname  = $os.CSName
        $osCaption = $os.Caption
        $osVersion = $os.Version
        $osBuild   = $os.BuildNumber
        if ($os.LastBootUpTime) { $lastBootUtc = $os.LastBootUpTime.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') }
    } catch {
        $checkErrors['os_cim'] = "CIM unavailable ($($_.Exception.Message)); fell back to registry."
        $cvPath = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
        $pn = Get-RegVal $cvPath 'ProductName'
        $dv = Get-RegVal $cvPath 'DisplayVersion'
        $cb = Get-RegVal $cvPath 'CurrentBuildNumber'
        if ($pn) { $osCaption = if ($dv) { "$pn ($dv)" } else { [string]$pn } }
        if ($cb) { $osBuild   = [string]$cb }
    }

    try {
        $cs = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop
        $domainJoined = [bool]$cs.PartOfDomain
    } catch {
        $dom = Get-RegVal 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters' 'Domain'
        $domainJoined = (-not [string]::IsNullOrWhiteSpace([string]$dom))
    }

    # 2. Schannel Protocols (Registry — works without elevation)
    $protocols = [ordered]@{}
    try {
        $schannelBase = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols'
        foreach ($p in @('SSL 2.0','SSL 3.0','TLS 1.0','TLS 1.1','TLS 1.2','TLS 1.3')) {
            $srvPath = Join-Path $schannelBase "$p\Server"
            $cliPath = Join-Path $schannelBase "$p\Client"
            $protocols[$p] = [ordered]@{
                server_enabled             = Get-RegVal $srvPath 'Enabled'
                server_disabled_by_default = Get-RegVal $srvPath 'DisabledByDefault'
                client_enabled             = Get-RegVal $cliPath 'Enabled'
                client_disabled_by_default = Get-RegVal $cliPath 'DisabledByDefault'
            }
        }
    } catch {
        $checkErrors['schannel'] = $_.Exception.Message
    }

    # 3. Weak Ciphers (3DES / RC4)
    $weakCiphers = [ordered]@{}
    try {
        $cipherBase = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Ciphers'
        $weakCiphers = [ordered]@{
            triple_des_168_enabled = Get-RegVal (Join-Path $cipherBase 'Triple DES 168') 'Enabled'
            rc4_128_enabled        = Get-RegVal (Join-Path $cipherBase 'RC4 128/128') 'Enabled'
            rc4_56_enabled         = Get-RegVal (Join-Path $cipherBase 'RC4 56/128') 'Enabled'
            rc4_40_enabled         = Get-RegVal (Join-Path $cipherBase 'RC4 40/128') 'Enabled'
        }
    } catch {
        $checkErrors['weak_ciphers'] = $_.Exception.Message
    }

    # 4. SMB Configuration (Cmdlet with Registry fallback)
    $smbState = [ordered]@{
        server_require_signing = $null
        server_enable_signing  = $null
        client_require_signing = $null
        smbv1_enabled          = $null
        source                 = 'cmdlet'
    }
    try {
        $smbSrv = Get-SmbServerConfiguration -ErrorAction Stop
        $smbCli = Get-SmbClientConfiguration -ErrorAction Stop
        $smbState.server_require_signing = [bool]$smbSrv.RequireSecuritySignature
        $smbState.server_enable_signing  = [bool]$smbSrv.EnableSecuritySignature
        $smbState.client_require_signing = [bool]$smbCli.RequireSecuritySignature
        $smbState.smbv1_enabled          = [bool]$smbSrv.EnableSMB1Protocol
    } catch {
        $smbState.source = 'registry_fallback'
        $checkErrors['smb'] = "SMB CIM cmdlets unavailable ($($_.Exception.Message)); fell back to registry."
        $srvReg = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'
        $cliReg = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters'
        $reqSrv = Get-RegVal $srvReg 'RequireSecuritySignature'
        $enSrv  = Get-RegVal $srvReg 'EnableSecuritySignature'
        $reqCli = Get-RegVal $cliReg 'RequireSecuritySignature'
        $smb1   = Get-RegVal $srvReg 'SMB1'
        $smbState.server_require_signing = if ($null -ne $reqSrv) { [bool]$reqSrv } else { $false }
        $smbState.server_enable_signing  = if ($null -ne $enSrv)  { [bool]$enSrv }  else { $false }
        $smbState.client_require_signing = if ($null -ne $reqCli) { [bool]$reqCli } else { $false }
        $smbState.smbv1_enabled          = if ($null -ne $smb1)   { [bool]$smb1 }   else { $null }
    }

    # 5. RDP Configuration (Registry)
    $rdpState = [ordered]@{}
    try {
        $rdpPath = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp'
        $rdpState = [ordered]@{
            fDenyTSConnections = Get-RegVal 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' 'fDenyTSConnections'
            security_layer     = Get-RegVal $rdpPath 'SecurityLayer'
            nla_required       = Get-RegVal $rdpPath 'UserAuthentication'
            min_encryption     = Get-RegVal $rdpPath 'MinEncryptionLevel'
        }
    } catch {
        $checkErrors['rdp'] = $_.Exception.Message
    }

    # 6. LSA Anonymous / Guest Hygiene
    $lsaState = [ordered]@{
        restrict_anonymous          = $null
        restrict_anonymous_sam      = $null
        everyone_includes_anonymous = $null
        guest_account_enabled       = $null
    }
    try {
        $lsaPath = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
        $lsaState.restrict_anonymous          = Get-RegVal $lsaPath 'RestrictAnonymous'
        $lsaState.restrict_anonymous_sam      = Get-RegVal $lsaPath 'RestrictAnonymousSAM'
        $lsaState.everyone_includes_anonymous = Get-RegVal $lsaPath 'EveryoneIncludesAnonymous'
    } catch {
        $checkErrors['lsa_registry'] = $_.Exception.Message
    }
    try {
        $guest = Get-LocalUser -Name 'Guest' -ErrorAction Stop
        $lsaState.guest_account_enabled = [bool]$guest.Enabled
    } catch {
        $checkErrors['guest_account'] = $_.Exception.Message
    }

    # 7. WinVerifyTrust EnableCertPaddingCheck (Plugin 166555 / CVE-2013-3900)
    $wintrustState = [ordered]@{
        enable_cert_padding_check_native = Get-RegVal 'HKLM:\SOFTWARE\Microsoft\Cryptography\Wintrust\Config' 'EnableCertPaddingCheck'
        enable_cert_padding_check_wow64  = Get-RegVal 'HKLM:\SOFTWARE\Wow6432Node\Microsoft\Cryptography\Wintrust\Config' 'EnableCertPaddingCheck'
    }

    # 8. Speculative Execution Registry Mitigations
    $mmPath = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management'
    $cpuMitigations = [ordered]@{
        feature_settings_override      = Get-RegVal $mmPath 'FeatureSettingsOverride'
        feature_settings_override_mask = Get-RegVal $mmPath 'FeatureSettingsOverrideMask'
    }

    # 9. Unquoted Service Paths (NO Windows-dir exclusion — CIM with Registry fallback)
    $unquoted = @()
    try {
        $unquoted = @(Get-CimInstance Win32_Service -ErrorAction Stop | Where-Object {
            $_.PathName -and $_.PathName -notmatch '^"' -and $_.PathName -match ' '
        } | ForEach-Object {
            [ordered]@{ name = $_.Name; path = $_.PathName; start_mode = $_.StartMode }
        })
    } catch {
        $checkErrors['unquoted_services_cim'] = "Win32_Service CIM unavailable ($($_.Exception.Message)); fell back to Services registry."
        try {
            $svcList = New-Object 'System.Collections.Generic.List[object]'
            foreach ($k in (Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services' -ErrorAction SilentlyContinue)) {
                $imgRaw = Get-RegVal $k.PSPath 'ImagePath'
                $typRaw = Get-RegVal $k.PSPath 'Type'
                $imgStr = if ($null -ne $imgRaw) { ([string]$imgRaw).Trim() } else { '' }
                $typInt = 0
                if ($null -ne $typRaw) { [void][int]::TryParse([string]$typRaw, [ref]$typInt) }
                # Type 16/32 = Win32 services (skip kernel drivers)
                if (-not [string]::IsNullOrWhiteSpace($imgStr) -and ($typInt -eq 16 -or $typInt -eq 32) -and $imgStr -notmatch '^"' -and $imgStr -match ' ' -and $imgStr -notmatch '^\\') {
                    $svcList.Add([ordered]@{ name = $k.PSChildName; path = $imgStr; start_mode = (Get-RegVal $k.PSPath 'Start') })
                }
            }
            $unquoted = @($svcList)
        } catch {
            $checkErrors['unquoted_services_reg'] = $_.Exception.Message
        }
    }

    # 10. Defender / Anti-Malware Status (Req 5.2 / 5.3)
    $avState = [ordered]@{
        defender_available          = $false
        realtime_protection_enabled = $null
        antivirus_enabled           = $null
        signature_age_days          = $null
        signature_last_updated      = $null
    }
    try {
        $mp = Get-MpComputerStatus -ErrorAction Stop
        $avState.defender_available          = $true
        $avState.realtime_protection_enabled = [bool]$mp.RealTimeProtectionEnabled
        $avState.antivirus_enabled           = [bool]$mp.AntivirusEnabled
        $avState.signature_age_days          = [int]$mp.AntivirusSignatureAge
        $avState.signature_last_updated      = if ($mp.AntivirusSignatureLastUpdated) { $mp.AntivirusSignatureLastUpdated.ToString('o') } else { $null }
    } catch {
        $checkErrors['antimalware'] = $_.Exception.Message
    }

    # 11. Security Event Log Config (Req 10.2 / 10.5 — often requires elevation)
    $logState = [ordered]@{
        is_enabled  = $null
        max_size_mb = $null
        log_mode    = $null
    }
    try {
        $secLog = Get-WinEvent -ListLog 'Security' -ErrorAction Stop
        $logState.is_enabled  = [bool]$secLog.IsEnabled
        $logState.max_size_mb = [math]::Round($secLog.MaximumSizeInBytes / 1MB, 1)
        $logState.log_mode    = [string]$secLog.LogMode
    } catch {
        $checkErrors['security_log'] = "Unable to read Security event log ($($_.Exception.Message)). Re-run elevated as Administrator for full Req 10 evidence."
    }

    # 12. Entra ID / Hybrid Join & Intune MDM State (dsregcmd /status)
    $entraState = [ordered]@{
        azure_ad_joined = $null
        domain_joined   = $domainJoined
        mdm_url_present = $false
    }
    try {
        $dsreg = & dsregcmd.exe /status 2>$null
        if ($dsreg) {
            foreach ($line in $dsreg) {
                if ($line -match '^\s*AzureAdJoined\s*:\s*(\S+)') { $entraState.azure_ad_joined = ($Matches[1] -eq 'YES') }
                if ($line -match '^\s*MdmUrl\s*:\s*(https?://\S+)') { $entraState.mdm_url_present = $true }
            }
        }
    } catch {
        $checkErrors['entra_intune'] = $_.Exception.Message
    }

    # 13. Local Administrators Group Membership (Req 7.2 / 8.2)
    $localAdmins = @()
    try {
        $adminMembers = Get-LocalGroupMember -Group 'Administrators' -ErrorAction Stop
        if ($adminMembers) {
            $localAdmins = @($adminMembers | ForEach-Object { "$($_.Name) ($($_.PrincipalSource))" })
        }
    } catch {
        $checkErrors['local_admins'] = $_.Exception.Message
    }

    # 14. Expired LocalMachine Certificates (Req 4.2.1.1)
    $expiredCerts = @()
    try {
        $now = Get-Date
        $expiredCerts = @(Get-ChildItem Cert:\LocalMachine\My -ErrorAction Stop | Where-Object { $_.NotAfter -lt $now } | ForEach-Object {
            [ordered]@{ subject = $_.Subject; not_after = $_.NotAfter.ToString('o'); thumbprint = $_.Thumbprint }
        })
    } catch {
        $checkErrors['expired_certs'] = $_.Exception.Message
    }

    $status = if ($checkErrors.Count -gt 0) { 'partial' } else { 'complete' }

    [ordered]@{
        collected_utc     = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
        hostname          = $hostname
        collection_status = $status
        is_elevated       = $isElevated
        check_errors      = $checkErrors
        os_caption        = $osCaption
        os_version        = $osVersion
        os_build          = $osBuild
        last_boot_utc     = $lastBootUtc
        schannel          = $protocols
        weak_ciphers      = $weakCiphers
        smb               = $smbState
        rdp               = $rdpState
        lsa_anonymous     = $lsaState
        wintrust          = $wintrustState
        cpu_mitigations   = $cpuMitigations
        unquoted_services = $unquoted
        antimalware       = $avState
        security_log      = $logState
        entra_intune      = $entraState
        local_admins      = $localAdmins
        expired_certs     = $expiredCerts
    }
}

if (-not (Test-Path -LiteralPath $OutDir)) {
    New-Item -Path $OutDir -ItemType Directory -Force | Out-Null
}
$resolvedOutDir = (Resolve-Path -LiteralPath $OutDir).Path
$stamp          = (Get-Date).ToUniversalTime().ToString('yyyyMMdd_HHmmssZ')
$results        = New-Object 'System.Collections.Generic.List[object]'

foreach ($target in $ComputerName) {
    $isLocal = ($target -eq $env:COMPUTERNAME -or $target -eq 'localhost' -or $target -eq '127.0.0.1' -or $target -eq '.')
    try {
        if ($isLocal) {
            $data = & $collectScriptBlock
        } else {
            $data = Invoke-Command -ComputerName $target -ScriptBlock $collectScriptBlock -ErrorAction Stop
        }
        $results.Add($data)
    } catch {
        $results.Add([ordered]@{
            collected_utc     = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
            hostname          = $target
            collection_status = 'failed'
            error             = $_.Exception.Message
        })
    }
}

$bundleStatus = if (@($results | Where-Object { $_.collection_status -ne 'complete' }).Count -gt 0) { 'partial' } else { 'complete' }

$bundle = [ordered]@{
    collector         = 'Get-EndpointEvidence.ps1'
    schema_version    = '1.1.0'
    mode              = 'READ-ONLY'
    bundle_status     = $bundleStatus
    pci_dss_version   = '4.0.1'
    generated_utc     = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    disclaimer        = 'Internal engineering evidence snapshot only — not a QSA attestation.'
    hosts             = $results
}

$jsonPath = Join-Path $resolvedOutDir "windows_evidence_$stamp.json"
$mdPath   = Join-Path $resolvedOutDir "windows_evidence_$stamp.md"

[System.IO.File]::WriteAllText($jsonPath, ($bundle | ConvertTo-Json -Depth 10), (New-Object System.Text.UTF8Encoding($false)))

$md = New-Object System.Text.StringBuilder
[void]$md.AppendLine("# Windows / Endpoint PCI DSS v4.0.1 Read-Only Evidence Bundle")
[void]$md.AppendLine("")
[void]$md.AppendLine("- **Generated (UTC):** $($bundle.generated_utc)")
[void]$md.AppendLine("- **Mode:** READ-ONLY (zero system modifications)")
[void]$md.AppendLine("- **Bundle Status:** ``$bundleStatus``")
[void]$md.AppendLine("- **Disclaimer:** Internal engineering verification artifact only — not a QSA attestation.")
[void]$md.AppendLine("")

foreach ($h in $results) {
    [void]$md.AppendLine("## Host: ``$($h.hostname)`` (Status: ``$($h.collection_status)``)")
    if ($h.Contains('error')) {
        [void]$md.AppendLine("- **Collection Error:** ``$($h.error)``")
        [void]$md.AppendLine("")
        continue
    }
    if (-not $h.is_elevated) {
        [void]$md.AppendLine("> **Elevation Notice:** Collected in a non-elevated session. Re-run as Administrator to ensure full CIM/WMI, Defender, and Security Event Log (Req 10) visibility.")
    }
    [void]$md.AppendLine("- **OS:** $($h.os_caption) (Version $($h.os_version), Build $($h.os_build))")
    [void]$md.AppendLine("- **Identity / MDM:** DomainJoined=$($h.entra_intune.domain_joined) | EntraJoined=$($h.entra_intune.azure_ad_joined) | IntuneMDM=$($h.entra_intune.mdm_url_present)")
    [void]$md.AppendLine("- **SMB ($($h.smb.source)):** ServerRequireSigning=$($h.smb.server_require_signing) | ClientRequireSigning=$($h.smb.client_require_signing) | SMBv1Enabled=$($h.smb.smbv1_enabled)")
    [void]$md.AppendLine("- **RDP:** SecurityLayer=$($h.rdp.security_layer) (2=SSL) | NLA=$($h.rdp.nla_required) (1=Required) | MinEncryption=$($h.rdp.min_encryption) (3=High)")
    [void]$md.AppendLine("- **TLS 1.0 Server:** Enabled=$($h.schannel.'TLS 1.0'.server_enabled), DisabledByDefault=$($h.schannel.'TLS 1.0'.server_disabled_by_default) | **TLS 1.1 Server:** Enabled=$($h.schannel.'TLS 1.1'.server_enabled), DisabledByDefault=$($h.schannel.'TLS 1.1'.server_disabled_by_default)")
    [void]$md.AppendLine("- **WinVerifyTrust (166555):** EnableCertPaddingCheck Native=$($h.wintrust.enable_cert_padding_check_native) | Wow6432Node=$($h.wintrust.enable_cert_padding_check_wow64)")
    [void]$md.AppendLine("- **Anti-Malware (Req 5.2):** Available=$($h.antimalware.defender_available) | RealTime=$($h.antimalware.realtime_protection_enabled) | SigAgeDays=$($h.antimalware.signature_age_days)")
    [void]$md.AppendLine("- **Security Log (Req 10):** Enabled=$($h.security_log.is_enabled) | MaxSizeMB=$($h.security_log.max_size_mb) | Mode=$($h.security_log.log_mode)")
    [void]$md.AppendLine("- **Unquoted Service Paths Found:** $($h.unquoted_services.Count) | **Expired Machine Certs:** $($h.expired_certs.Count)")
    [void]$md.AppendLine("- **Local Administrators ($($h.local_admins.Count)):** $($h.local_admins -join ', ')")
    if ($h.check_errors.Count -gt 0) {
        [void]$md.AppendLine("- **Per-Check Warnings / Fallbacks ($($h.check_errors.Count)):**")
        foreach ($ek in $h.check_errors.Keys) {
            [void]$md.AppendLine("  - ``$ek``: $($h.check_errors[$ek])")
        }
    }
    [void]$md.AppendLine("")
}

[System.IO.File]::WriteAllText($mdPath, $md.ToString(), (New-Object System.Text.UTF8Encoding($false)))

Write-Host "Windows read-only evidence written ($bundleStatus) to:" -ForegroundColor Green
Write-Host "  - $mdPath"
Write-Host "  - $jsonPath"
