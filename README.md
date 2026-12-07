# `pci-nessus-translator`

**Local-First PCI DSS v4.0.1 Remediation & Evidence Engine**

`pci-nessus-translator` is a 100% local, zero-dependency CLI toolkit (PowerShell 5.1 / PowerShell 7+ primary) that converts raw Nessus `.nessus` XML v2 vulnerability exports into prioritized, asset-aware PCI DSS v4.0.1 engineering action plans, QSA scope-exclusion rationales, and read-only post-remediation evidence bundles.

> **Liability & Compliance Boundary:** This tool is an internal engineering triage and evidence-formatting utility. It is **not** a Qualified Security Assessor (QSA) attestation, Approved Scanning Vendor (ASV) validation, or formal Report on Compliance (ROC) / Self-Assessment Questionnaire (SAQ) sign-off. All scoping exclusions, compensating controls, and remediation evidence must be reviewed and validated with your QSA or internal compliance lead.

---

## Why This Exists

During PCI DSS v4.0.1 assessments, IT and security engineering teams frequently receive raw `.nessus` exports containing thousands of noisy plugin instances across mixed fleets. Standard triage wastes hours treating out-of-scope corporate laptops, persistent Cloud PCs, pooled VDI hosts, and CDE servers identically.

`pci-nessus-translator` solves this locally with:

1. **Asset-Class & Scope Routing:** Classifies each scanned host using your CSV inventory (`Workstation`, `Windows365`, `VDI`, `WinServer`, `LinuxServer`, `AzurePaaS`) and `ScopeTier` (`CDE`, `Connected`, `OutOfScope`), with automatic fallback OS fingerprinting via Nessus Plugin `11936`.
2. **Strict PCI DSS v4.0.1 Signal Filtering:**
   - Uses streaming `System.Xml.XmlReader` to parse large enterprise `.nessus` XML v2 files without exhausting memory.
   - **Never** treats `<ReportItem severity="0..4">` as a CVSS score. Evaluates numeric `cvss3_base_score` (falling back to `cvss_base_score`) against `cvss_fail_threshold` (default `>= 4.0`, a **conservative default / ASV-aligned** threshold — see *Configuring the CVSS Threshold* below), **plus** flags automatic-fail conditions regardless of CVSS score (TLS 1.0/1.1, SSLv2/v3, unsupported OS, default credentials, unencrypted cleartext protocols via `pci_auto_fail` or output regex `autofail_output_regex`).
   - Evaluates Plugin `19506` (Nessus Scan Information) to track credentialed internal scan compliance (**PCI DSS v4.0.1 Req 11.3.1.2**).
   - Deduplicates repeated plugins across hosts so hundreds of findings collapse into one engineering task with an affected host/port manifest.
3. **Plain-English Sysadmin Remediation:** Maps 25+ recurring Windows, Linux, TLS/SSL, SMB, RDP, SSH, and OS lifecycle plugins to plain-English impact summaries, PCI DSS v4.0.1 requirement IDs, copy-pasteable GPO paths, Intune Settings Catalog paths, PowerShell/Bash remediation commands, and read-only verification commands.
4. **Scope-Exclusion Pushback Generator:** Routes `OutOfScope` assets and non-applicable asset-class findings into a dedicated QSA Pushback Appendix with pre-written PCI DSS v4.0.1 segmentation/scoping rationale.
5. **Read-Only Evidence Collectors:** Includes zero-mutation verification scripts for Windows/Intune/Entra, Linux (`sshd_config`, `auditd`, `sudoers`, `crypto-policies`), and Azure PaaS (Azure Resource Graph queries for NSGs, Storage TLS/public access, and Key Vault purge protection).

---

## Repository Structure

```text
pci-nessus-translator/
├── .gitignore
├── README.md
├── rules/
│   ├── asset_scoping.json       # AssetClass & ScopeTier enforcement matrix + QSA pushback templates
│   └── plugin_map.json          # 25+ recurring Nessus plugins -> PCI reqs, fixes & verify commands
├── collectors/
│   ├── Export-EucPilotInventory.ps1 # Read-only AD/Intune EUC pilot inventory CSV exporter
│   ├── Get-EndpointEvidence.ps1 # Read-only local/remote Windows & Entra/Intune baseline verifier
│   ├── get_linux_evidence.sh    # Read-only sshd_config, auditd, sudoers, & crypto-policy verifier
│   └── Get-AzurePciState.ps1    # Read-only Azure Resource Graph query (NSGs, TLS, Storage, Key Vault)
├── engine/
│   └── Invoke-PciTranslator.ps1 # Streaming XML parser, scope router, deduplicator, MD/HTML/JSON builder
├── tests/
│   └── Test-PciTranslator.ps1   # Smoke test suite (PS 5.1 & 7+) asserting counts & v0.2 edge cases
└── samples/
    ├── sample_inventory.csv     # Anonymized 6-host mixed-fleet inventory
    └── sample_scan.nessus       # Anonymized Nessus XML v2 fixture exercising all buckets
```

---

## Quick Start

### 1. Run Against the Included Anonymized Sample Fixture

No installation, admin rights, or internet access required. Works on stock **Windows PowerShell 5.1** and **PowerShell 7+**.

```powershell
# Default: EUC focus (Workstation, Windows365, VDI; servers deferred to Phase 2 table)
.\engine\Invoke-PciTranslator.ps1 `
    -NessusPath .\samples\sample_scan.nessus `
    -InventoryPath .\samples\sample_inventory.csv `
    -OutDir .\evidence_out

# Full-fleet triage (includes WinServer, LinuxServer, AzurePaaS in Bucket 1/2/3)
.\engine\Invoke-PciTranslator.ps1 `
    -NessusPath .\samples\sample_scan.nessus `
    -InventoryPath .\samples\sample_inventory.csv `
    -OutDir .\evidence_out `
    -ScopeFocus All
```

This generates three files in `.\evidence_out`:
- `PCI_Remediation_ActionPlan.md` — Structured Markdown report (Executive Summary, Bucket 1 True PCI Failures, Bucket 2 Scope-Excluded Findings, Bucket 3 Unmapped High-CVSS Findings).
- `PCI_Remediation_ActionPlan.html` — Self-contained, offline-viewable HTML report with zero external CDN dependencies.
- `verification_manifest.json` — Machine-readable manifest mapping each affected host/port to its read-only `verify_cmd` for post-fix validation.

### 2. Run Against Real Scans (Local Only)

Place real `.nessus` exports and inventory CSVs in `.\scans\` (blocked by `.gitignore`):

```powershell
.\engine\Invoke-PciTranslator.ps1 `
    -NessusPath .\scans\q3_internal_scan.nessus `
    -InventoryPath .\scans\asset_inventory.csv `
    -OutDir .\evidence_out\q3_run
```

#### Inventory CSV Schema

| Column | Required | Allowed Values / Notes |
| --- | --- | --- |
| `Hostname` | Yes | Short name or FQDN (matched case-insensitively against `<ReportHost name>`, `host-fqdn`, and `netbios-name`) |
| `IP` | Yes | IPv4/IPv6 address (matched against `host-ip` and `<ReportHost name>`) |
| `AssetClass` | Yes | `Workstation`, `Windows365`, `VDI`, `WinServer`, `LinuxServer`, `AzurePaaS` |
| `ScopeTier` | Yes | `CDE`, `Connected`, `OutOfScope` |
| `Owner` | Optional | Team or owner name for remediation routing |
| `Notes` | Optional | Segmentation/VLAN or business justification context included in QSA pushback |
| `HostPool` | Optional | VDI host pool name; groups pooled `VDI` session hosts together in Bucket 1 |
| `ImageName` | Optional | Golden image name; paired with `HostPool` for pooled `VDI` remediation grouping |

Hosts present in the `.nessus` file but missing from the CSV inventory (or rows with invalid `AssetClass`/`ScopeTier` values or disallowed combinations such as `Workstation` + `CDE`) default to `ScopeTier = Connected` (fail-safe: never silently exclude unknown/misconfigured hosts), are flagged in the report, and use Nessus Plugin `11936` OS fingerprinting to infer `AssetClass`.

### 3. Configuring the CVSS Threshold (Req 11.3.1 vs. ASV)

The default `cvss_fail_threshold` in `rules/asset_scoping.json` is **`4.0`**, which is a **conservative default aligned with ASV external scan criteria**. Under PCI DSS v4.0.1 **Req 11.3.1**, *internal* vulnerability scans require addressing high-risk/critical vulnerabilities as defined by your entity's documented vulnerability risk ranking (**Req 6.3.1**). To adjust the threshold (for example, to `7.0` for internal High/Critical triage), edit `"cvss_fail_threshold"` in `rules/asset_scoping.json`.

### 4. Running the Smoke Tests (PowerShell 5.1 & 7+)

```powershell
# PowerShell 7+
pwsh -NoProfile -File .\tests\Test-PciTranslator.ps1

# Windows PowerShell 5.1
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tests\Test-PciTranslator.ps1
```

---

## Read-Only Evidence & Inventory Collectors

All collector scripts are strictly **read-only**.

### EUC Pilot Inventory Exporter (`collectors/Export-EucPilotInventory.ps1`)

Generates `pilot_inventory.csv` (`Hostname,IPAddress,AssetClass,ScopeTier,SegmentationEvidenceRef,HostPool,ImageName`) from Active Directory (`Get-ADComputer`) and/or Microsoft Graph (`DeviceManagementManagedDevices.Read.All` / `Directory.Read.All`) with zero mutations:

```powershell
.\collectors\Export-EucPilotInventory.ps1 `
    -OutPath .\scans\pilot_inventory.csv `
    -AdminOu "OU=PrivilegedWorkstations,DC=corp,DC=local" `
    -JumpHostList "ADMIN-JUMP-01","ADMIN-JUMP-02"
```

Standard workstations default to `Workstation` / `OutOfScope` with blank `SegmentationEvidenceRef` (and a warning to populate Req 11.4.5 segmentation proof); Windows 365 Cloud PCs (`Windows365`) and AVD/Citrix session hosts (`VDI` with `HostPool`/`ImageName`) default to `Connected`.

### Windows / Windows 365 / VDI (`collectors/Get-EndpointEvidence.ps1`)

```powershell
# Run locally
.\collectors\Get-EndpointEvidence.ps1 -OutDir .\evidence_out

# Run remotely via WinRM against specific hosts
.\collectors\Get-EndpointEvidence.ps1 -ComputerName WIN-CDE-01,WIN-JUMP-01 -OutDir .\evidence_out
```

Checks Schannel TLS 1.0/1.1/1.2/1.3 registry state, SMBv1 & SMB signing, RDP NLA & encryption level, Windows Defender / AV status, Security Event Log sizing, Entra/Hybrid join state (`dsregcmd /status`), local Administrators group membership, and unquoted service paths.

### Linux Servers (`collectors/get_linux_evidence.sh`)

```bash
chmod +x ./collectors/get_linux_evidence.sh
sudo ./collectors/get_linux_evidence.sh ./evidence_out
```

Collects OS/kernel lifecycle info, `sshd -T` effective ciphers/MACs/Kex/protocol settings, system `crypto-policies`, `auditd` service & rules status, `sudoers` NOPASSWD/logging audit, listening cleartext ports (Telnet/FTP), and pending security updates.

### Azure PaaS (`collectors/Get-AzurePciState.ps1`)

Requires an authenticated Azure CLI (`az login`) or Azure PowerShell (`Connect-AzAccount`) session with Reader permissions.

```powershell
.\collectors\Get-AzurePciState.ps1 -OutDir .\evidence_out
# Or restrict to specific subscriptions:
.\collectors\Get-AzurePciState.ps1 -SubscriptionId "00000000-0000-0000-0000-000000000000" -OutDir .\evidence_out
```

Queries Azure Resource Graph (read-only) for Storage Accounts (`minimumTlsVersion`, `allowBlobPublicAccess`, `supportsHttpsTrafficOnly`), NSGs with inbound `0.0.0.0/0` / `Internet` / `*` rules on sensitive ports, and Key Vaults missing purge protection or soft delete.

---

## Guardrails & Security Posture

- **Zero Telemetry / Zero External Calls:** The translator engine performs strictly local file I/O. The only script that touches a network is `Get-AzurePciState.ps1` (to your own Azure tenant via your existing `az` or `Az` CLI session) or `Get-EndpointEvidence.ps1` when explicitly given `-ComputerName` for WinRM.
- **Git Sanitization:** `.gitignore` blocks `*.nessus`, `*.csv`, `*.local.json`, `*.xml`, `*.pdf`, `*.html`, `/scans/`, and `/evidence_out/` by default, with explicit exceptions only for `samples/sample_inventory.csv` and `samples/sample_scan.nessus`.
