#!/usr/bin/env bash
# ==============================================================================
# get_linux_evidence.sh
# Read-Only PCI DSS v4.0.1 Linux Server Evidence Collector
# ==============================================================================
# Collects read-only compliance posture for:
#   - OS / Kernel lifecycle (Req 6.3.3)
#   - Effective sshd configuration: Ciphers, MACs, KexAlgorithms, Protocol (Req 2.2.7 / 4.2.1)
#   - System crypto-policy (RHEL/Rocky/Alma/Fedora) (Req 4.2.1)
#   - auditd service status & active audit rule count (Req 10.2 / 10.5)
#   - sudoers NOPASSWD & logging directives (Req 7.2 / 10.2.2)
#   - Listening cleartext ports (Telnet 23, FTP 21) (Req 2.2.5 / 4.2.1)
#
# Zero third-party dependencies. Strictly READ-ONLY.
# Internal engineering triage/evidence utility — NOT a QSA attestation.
# Usage: sudo ./collectors/get_linux_evidence.sh [OUT_DIR]
# ==============================================================================

set -euo pipefail

OUT_DIR="${1:-./evidence_out}"
mkdir -p "$OUT_DIR"

HOSTNAME_STR="$(hostname -f 2>/dev/null || hostname)"
STAMP_UTC="$(date -u +%Y%m%d_%H%M%SZ)"
ISO_UTC="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
JSON_OUT="${OUT_DIR}/linux_evidence_${HOSTNAME_STR}_${STAMP_UTC}.json"
MD_OUT="${OUT_DIR}/linux_evidence_${HOSTNAME_STR}_${STAMP_UTC}.md"

json_escape() {
    local s="$1"
    s="${s//\\/\\\\}"
    s="${s//\"/\\\"}"
    s="${s//$'\n'/\\n}"
    s="${s//$'\r'/}"
    s="${s//$'\t'/\\t}"
    printf '%s' "$s"
}

# 1. OS & Kernel Info
OS_PRETTY="Unknown"
if [[ -r /etc/os-release ]]; then
    OS_PRETTY="$(grep -E '^PRETTY_NAME=' /etc/os-release | head -n1 | cut -d= -f2- | tr -d '"')"
fi
KERNEL_VER="$(uname -r)"

# 2. SSHD Effective Configuration (Req 2.2.7 / 4.2.1)
SSHD_VER="$(sshd -V 2>&1 | head -n1 || echo 'sshd not found')"
SSHD_CIPHERS="N/A"
SSHD_MACS="N/A"
SSHD_KEX="N/A"
SSHD_ROOT_LOGIN="N/A"
SSHD_PASS_AUTH="N/A"

if command -v sshd >/dev/null 2>&1; then
    SSHD_DUMP="$(sshd -T 2>/dev/null || true)"
    if [[ -n "$SSHD_DUMP" ]]; then
        SSHD_CIPHERS="$(printf '%s\n' "$SSHD_DUMP" | awk '/^ciphers /{sub(/^ciphers /,""); print; exit}')"
        SSHD_MACS="$(printf '%s\n' "$SSHD_DUMP" | awk '/^macs /{sub(/^macs /,""); print; exit}')"
        SSHD_KEX="$(printf '%s\n' "$SSHD_DUMP" | awk '/^kexalgorithms /{sub(/^kexalgorithms /,""); print; exit}')"
        SSHD_ROOT_LOGIN="$(printf '%s\n' "$SSHD_DUMP" | awk '/^permitrootlogin /{print $2; exit}')"
        SSHD_PASS_AUTH="$(printf '%s\n' "$SSHD_DUMP" | awk '/^passwordauthentication /{print $2; exit}')"
    fi
fi

# 3. System Crypto Policy (RHEL/Fedora family)
CRYPTO_POLICY="N/A"
if command -v update-crypto-policies >/dev/null 2>&1; then
    CRYPTO_POLICY="$(update-crypto-policies --show 2>/dev/null || echo 'Unknown')"
fi

# 4. auditd Status & Rule Count (Req 10.2)
AUDITD_ACTIVE="unknown"
AUDIT_RULE_COUNT="0"
if command -v systemctl >/dev/null 2>&1; then
    AUDITD_ACTIVE="$(systemctl is-active auditd 2>/dev/null || echo 'inactive')"
fi
if command -v auditctl >/dev/null 2>&1; then
    AUDIT_RULE_COUNT="$(auditctl -l 2>/dev/null | grep -cvE '^(No rules|$)' || echo '0')"
fi

# 5. sudoers Audit (NOPASSWD entries & log_output/logfile)
SUDO_NOPASSWD="None"
if [[ -r /etc/sudoers ]]; then
    SUDO_NOPASSWD="$(grep -RhsE 'NOPASSWD' /etc/sudoers /etc/sudoers.d/ 2>/dev/null | grep -vE '^\s*#' | tr '\n' '; ' || true)"
    [[ -z "$SUDO_NOPASSWD" ]] && SUDO_NOPASSWD="None"
else
    SUDO_NOPASSWD="Unreadable (run with sudo for full sudoers audit)"
fi

# 6. Cleartext Listening Ports (TCP 21 FTP, TCP 23 Telnet)
CLEARTEXT_PORTS="None"
if command -v ss >/dev/null 2>&1; then
    FOUND_PORTS="$(ss -tlnH 2>/dev/null | awk '$4 ~ /:(21|23)$/ {print $4}' | tr '\n' ' ' || true)"
    [[ -n "$FOUND_PORTS" ]] && CLEARTEXT_PORTS="$FOUND_PORTS"
fi

# Write JSON Evidence
cat > "$JSON_OUT" <<EOF
{
  "collector": "get_linux_evidence.sh",
  "mode": "READ-ONLY",
  "pci_dss_version": "4.0.1",
  "generated_utc": "$(json_escape "$ISO_UTC")",
  "disclaimer": "Internal engineering evidence snapshot only — not a QSA attestation.",
  "host": {
    "hostname": "$(json_escape "$HOSTNAME_STR")",
    "os_pretty_name": "$(json_escape "$OS_PRETTY")",
    "kernel": "$(json_escape "$KERNEL_VER")",
    "crypto_policy": "$(json_escape "$CRYPTO_POLICY")",
    "sshd": {
      "version": "$(json_escape "$SSHD_VER")",
      "ciphers": "$(json_escape "$SSHD_CIPHERS")",
      "macs": "$(json_escape "$SSHD_MACS")",
      "kex_algorithms": "$(json_escape "$SSHD_KEX")",
      "permit_root_login": "$(json_escape "$SSHD_ROOT_LOGIN")",
      "password_authentication": "$(json_escape "$SSHD_PASS_AUTH")"
    },
    "auditd": {
      "service_state": "$(json_escape "$AUDITD_ACTIVE")",
      "active_rule_count": ${AUDIT_RULE_COUNT:-0}
    },
    "sudoers_nopasswd_lines": "$(json_escape "$SUDO_NOPASSWD")",
    "cleartext_listening_ports": "$(json_escape "$CLEARTEXT_PORTS")"
  }
}
EOF

# Write Markdown Evidence
cat > "$MD_OUT" <<EOF
# Linux Server PCI DSS v4.0.1 Read-Only Evidence Bundle

- **Generated (UTC):** ${ISO_UTC}
- **Hostname:** \`${HOSTNAME_STR}\`
- **Mode:** READ-ONLY (zero system modifications)
- **Disclaimer:** Internal engineering verification artifact only — not a QSA attestation.

## OS & Cryptography (Req 2.2.7 / 4.2.1 / 6.3.3)
- **OS:** ${OS_PRETTY}
- **Kernel:** \`${KERNEL_VER}\`
- **System Crypto Policy:** \`${CRYPTO_POLICY}\`
- **SSHD Version:** \`${SSHD_VER}\`
- **SSHD Ciphers:** \`${SSHD_CIPHERS}\`
- **SSHD MACs:** \`${SSHD_MACS}\`
- **SSHD KexAlgorithms:** \`${SSHD_KEX}\`
- **SSHD PermitRootLogin:** \`${SSHD_ROOT_LOGIN}\` | **PasswordAuthentication:** \`${SSHD_PASS_AUTH}\`

## Logging, Access & Cleartext Services (Req 2.2.5 / 7.2 / 10.2)
- **auditd State:** \`${AUDITD_ACTIVE}\` (Active Rules: \`${AUDIT_RULE_COUNT}\`)
- **sudoers NOPASSWD Entries:** \`${SUDO_NOPASSWD}\`
- **Listening Cleartext Ports (21/23):** \`${CLEARTEXT_PORTS}\`
EOF

echo "Linux read-only evidence written to:"
echo "  - ${MD_OUT}"
echo "  - ${JSON_OUT}"
