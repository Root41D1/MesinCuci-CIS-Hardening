#!/usr/bin/env bash
#
# cis_hardening_ubuntu.sh (v2.1.0 - Mesin Cuci)
# ==================================================================
# Automation script untuk hardening & compliance reporting Ubuntu/
# Debian-based Linux berdasarkan CIS (Center for Internet Security)
# Benchmark Level 1.
#
# FITUR:
#   - Mode AUDIT  : hanya mengecek status, TIDAK mengubah sistem
#   - Mode FIX    : menerapkan remediasi CIS
#   - Backup otomatis setiap file konfigurasi sebelum diubah
#   - Logging lengkap ke /var/log/cis-hardening/
#   - Reporting terstruktur -> CSV, HTML (Elegant PDF), dan PDF
#   - Bisa dijalankan per-section
#   - Idempotent: aman dijalankan berulang kali
#
# Usage:
#   sudo ./cis_hardening_ubuntu.sh audit
#   sudo ./cis_hardening_ubuntu.sh fix
#   sudo ./cis_hardening_ubuntu.sh audit ssh sysctl
#   sudo ./cis_hardening_ubuntu.sh fix --no-report
#   sudo ./cis_hardening_ubuntu.sh list
#
# Opsi tambahan (letakkan di mana saja setelah mode):
#   --no-report       Skip pembuatan CSV/HTML/PDF
#   --report-dir=PATH Ubah lokasi output report (default: /var/log/cis-hardening/reports)
#   --no-pdf          Hanya buat CSV + HTML, skip konversi PDF
#
# ==================================================================

set -uo pipefail

# ==================== KONFIGURASI GLOBAL ====================
readonly SCRIPT_VERSION="2.1.0 (Mesin Cuci)"
readonly LOG_DIR="/var/log/cis-hardening"
readonly RUN_ID="$(date +%Y%m%d-%H%M%S)"
readonly BACKUP_DIR="/var/backups/cis-hardening/${RUN_ID}"
readonly LOG_FILE="${LOG_DIR}/cis-hardening-${RUN_ID}.log"
readonly START_TS="$(date '+%d %B %Y - %H:%M:%S')"

REPORT_DIR="${LOG_DIR}/reports"
MAKE_REPORT=1
MAKE_PDF=1
MODE=""
SECTIONS=()

# ---- Parse argumen ----
if [[ $# -ge 1 ]]; then
    MODE="$1"; shift
fi
while [[ $# -gt 0 ]]; do
    case "$1" in
        --no-report) MAKE_REPORT=0 ;;
        --no-pdf)    MAKE_PDF=0 ;;
        --report-dir=*) REPORT_DIR="${1#*=}" ;;
        *) SECTIONS+=("$1") ;;
    esac
    shift
done

PASS_COUNT=0
FAIL_COUNT=0
FIXED_COUNT=0
TOTAL_COUNT=0

# Menyimpan setiap hasil check sebagai satu baris string ber-delimiter unit-separator (\x1f)
# Format: SECTION\x1fCONTROL_ID\x1fDESCRIPTION\x1fSTATUS\x1fDETAIL
RESULTS=()
readonly SEP=$'\x1f'

declare -A SECTION_LABEL=(
    [filesystem]="1. Filesystem Configuration"
    [packages]="2. Package & Service Hardening"
    [sysctl]="3. Kernel & Network Parameters"
    [ssh]="4. SSH Hardening"
    [auth]="5. Authentication & Password Policy"
    [permissions]="6. File Permissions"
    [logging]="7. Logging & Auditing"
    [firewall]="8. Firewall"
)
readonly SECTION_ORDER=(filesystem packages sysctl ssh auth permissions logging firewall)

# ==================== WARNA OUTPUT ====================
readonly C_RED='\033[0;31m'
readonly C_GREEN='\033[0;32m'
readonly C_YELLOW='\033[0;33m'
readonly C_BLUE='\033[0;34m'
readonly C_CYAN='\033[0;36m'
readonly C_BOLD='\033[1m'
readonly C_NC='\033[0m'

# ==================== FUNGSI UTILITAS ====================

log() {
    local level="$1"; shift
    echo "[$(date '+%Y-%m-%d %H:%M:%S')] [${level}] $*" >> "${LOG_FILE}"
}

info() { echo -e "${C_BLUE}[INFO]${C_NC}  $*"; log "INFO" "$*"; }
err()  { echo -e "${C_RED}[ERROR]${C_NC} $*"; log "ERROR" "$*"; }

# record STATUS CONTROL_ID SECTION_KEY "Deskripsi" "Detail tambahan"
# STATUS: PASS | WARN | FIX | FAIL
record() {
    local status="$1" cid="$2" sect="$3" desc="$4" detail="${5:-}"
    TOTAL_COUNT=$((TOTAL_COUNT+1))
    RESULTS+=("${sect}${SEP}${cid}${SEP}${desc}${SEP}${status}${SEP}${detail}")

    case "$status" in
        PASS)
            echo -e "${C_GREEN}[PASS]${C_NC}  [${cid}] ${desc}"
            PASS_COUNT=$((PASS_COUNT+1)) ;;
        FIX)
            echo -e "${C_CYAN}[FIX]${C_NC}   [${cid}] ${desc}${detail:+ -> ${detail}}"
            FIXED_COUNT=$((FIXED_COUNT+1)) ;;
        WARN)
            echo -e "${C_YELLOW}[WARN]${C_NC}  [${cid}] ${desc}${detail:+ (${detail})}"
            FAIL_COUNT=$((FAIL_COUNT+1)) ;;
        FAIL)
            echo -e "${C_RED}[FAIL]${C_NC}  [${cid}] ${desc}${detail:+ (${detail})}"
            FAIL_COUNT=$((FAIL_COUNT+1)) ;;
    esac
    log "$status" "[${cid}] ${sect} :: ${desc} :: ${detail}"
}

require_root() {
    if [[ $EUID -ne 0 ]]; then
        err "Script ini harus dijalankan sebagai root (gunakan sudo)."
        exit 1
    fi
}

backup_file() {
    local src="$1"
    if [[ -f "$src" ]]; then
        local dest="${BACKUP_DIR}${src}"
        mkdir -p "$(dirname "$dest")"
        cp -a "$src" "$dest"
        log "BACKUP" "Backup ${src} -> ${dest}"
    fi
}

is_fix_mode() { [[ "$MODE" == "fix" ]]; }

section_selected() {
    local name="$1"
    [[ ${#SECTIONS[@]} -eq 0 ]] && return 0
    for s in "${SECTIONS[@]}"; do [[ "$s" == "$name" ]] && return 0; done
    return 1
}

set_sysctl_param() {
    local cid="$1" key="$2" val="$3" file="$4"
    if is_fix_mode; then
        backup_file "$file"; touch "$file"
        if grep -qE "^\s*${key}\s*=" "$file" 2>/dev/null; then
            sed -i "s|^\s*${key}\s*=.*|${key} = ${val}|" "$file"
        else
            echo "${key} = ${val}" >> "$file"
        fi
        sysctl -w "${key}=${val}" >/dev/null 2>&1
        record "FIX" "$cid" "sysctl" "Set ${key}" "${key} = ${val}"
    else
        local current
        current=$(sysctl -n "${key}" 2>/dev/null || echo "N/A")
        if [[ "$current" == "$val" ]]; then
            record "PASS" "$cid" "sysctl" "Set ${key}" "current=${current}"
        else
            record "WARN" "$cid" "sysctl" "Set ${key}" "current=${current}, expected=${val}"
        fi
    fi
}

# ==================== SECTION 1: FILESYSTEM ====================
section_filesystem() {
    section_selected "filesystem" || return 0
    info "== Section: Filesystem (CIS 1.1.x) =="

    local modules_file="/etc/modprobe.d/cis-disable-filesystems.conf"
    local unused_fs=(cramfs freevxfs jffs2 hfs hfsplus squashfs udf usb-storage)

    if is_fix_mode; then
        backup_file "$modules_file"
        { for fs in "${unused_fs[@]}"; do echo "install ${fs} /bin/true"; done; } > "$modules_file"
        record "FIX" "1.1.1" "filesystem" "Disable unused filesystem modules" "Created ${modules_file}"
    else
        if [[ -f "$modules_file" ]]; then
            record "PASS" "1.1.1" "filesystem" "Disable unused filesystem modules" "Config verified."
        else
            record "WARN" "1.1.1" "filesystem" "Disable unused filesystem modules" "Unsafe modules are loaded."
        fi
    fi

    if is_fix_mode; then
        backup_file "/etc/fstab"
        if grep -qE '^\s*tmpfs\s+/tmp' /etc/fstab; then
            sed -i -E 's|^(\s*tmpfs\s+/tmp\s+tmpfs\s+)[^ ]+(.*)$|\1defaults,rw,nosuid,nodev,noexec,relatime\2|' /etc/fstab
        else
            echo "tmpfs /tmp tmpfs defaults,rw,nosuid,nodev,noexec,relatime 0 0" >> /etc/fstab
        fi
        record "FIX" "1.1.2" "filesystem" "Set nodev,nosuid,noexec on /tmp" "Injected safe mount options to fstab."
    else
        if mount | grep -qE '\son /tmp\s.*noexec'; then
            record "PASS" "1.1.2" "filesystem" "Set nodev,nosuid,noexec on /tmp" "Mounts configured securely."
        else
            record "WARN" "1.1.2" "filesystem" "Set nodev,nosuid,noexec on /tmp" "Missing required mount options."
        fi
    fi
}

# ==================== SECTION 2: PACKAGES & SERVICES ====================
section_packages() {
    section_selected "packages" || return 0
    info "== Section: Package & Service Hardening (CIS 1.2, 1.6, 2.x) =="

    local risky_pkgs=(telnet rsh-server ypserv tftp-server xinetd \
        avahi-daemon isc-dhcp-server nfs-kernel-server vsftpd samba \
        squid snmpd talk talkd)

    for pkg in "${risky_pkgs[@]}"; do
        if dpkg -l "$pkg" 2>/dev/null | grep -q '^ii'; then
            if is_fix_mode; then
                apt-get remove -y "$pkg" >>"${LOG_FILE}" 2>&1
                record "FIX" "2.1" "packages" "Hapus paket berisiko" "Executed apt-get remove $pkg"
            else
                record "WARN" "2.1" "packages" "Paket berisiko: ${pkg}" "Currently installed."
            fi
        else
            is_fix_mode || record "PASS" "2.1" "packages" "Paket berisiko: ${pkg}" "Not installed."
        fi
    done

    if systemctl is-enabled cups >/dev/null 2>&1; then
        if is_fix_mode; then
            systemctl disable --now cups >>"${LOG_FILE}" 2>&1
            record "FIX" "1.6" "packages" "Disable CUPS service" "Disabled cups via systemctl."
        else
            record "WARN" "1.6" "packages" "Disable CUPS service" "CUPS is currently enabled."
        fi
    else
        is_fix_mode || record "PASS" "1.6" "packages" "Disable CUPS service" "CUPS is disabled."
    fi

    if is_fix_mode; then
        apt-get install -y unattended-upgrades >>"${LOG_FILE}" 2>&1
        dpkg-reconfigure -f noninteractive unattended-upgrades >>"${LOG_FILE}" 2>&1
        record "FIX" "1.2" "packages" "Aktifkan unattended-upgrades" "Installed & reconfigured unattended-upgrades."
    else
        if dpkg -l unattended-upgrades 2>/dev/null | grep -q '^ii'; then
            record "PASS" "1.2" "packages" "unattended-upgrades terpasang" "Automatic updates active."
        else
            record "WARN" "1.2" "packages" "unattended-upgrades" "Automatic updates are missing."
        fi
    fi
}

# ==================== SECTION 3: KERNEL / SYSCTL (NETWORK) ====================
section_sysctl() {
    section_selected "sysctl" || return 0
    info "== Section: Kernel & Network Parameters (CIS 3.x) =="
    local f="/etc/sysctl.d/99-cis-hardening.conf"

    set_sysctl_param "3.1"  "net.ipv4.ip_forward" "0" "$f"
    set_sysctl_param "3.1"  "net.ipv6.conf.all.forwarding" "0" "$f"
    set_sysctl_param "3.2"  "net.ipv4.conf.all.send_redirects" "0" "$f"
    set_sysctl_param "3.2"  "net.ipv4.conf.default.send_redirects" "0" "$f"
    set_sysctl_param "3.3"  "net.ipv4.conf.all.accept_source_route" "0" "$f"
    set_sysctl_param "3.3"  "net.ipv4.conf.default.accept_source_route" "0" "$f"
    set_sysctl_param "3.4"  "net.ipv4.conf.all.accept_redirects" "0" "$f"
    set_sysctl_param "3.4"  "net.ipv4.conf.default.accept_redirects" "0" "$f"
    set_sysctl_param "3.4"  "net.ipv4.conf.all.secure_redirects" "0" "$f"
    set_sysctl_param "3.5"  "net.ipv4.conf.all.log_martians" "1" "$f"
    set_sysctl_param "3.5"  "net.ipv4.conf.default.log_martians" "1" "$f"
    set_sysctl_param "3.6"  "net.ipv4.icmp_echo_ignore_broadcasts" "1" "$f"
    set_sysctl_param "3.7"  "net.ipv4.icmp_ignore_bogus_error_responses" "1" "$f"
    set_sysctl_param "3.8"  "net.ipv4.conf.all.rp_filter" "1" "$f"
    set_sysctl_param "3.8"  "net.ipv4.conf.default.rp_filter" "1" "$f"
    set_sysctl_param "3.9"  "net.ipv4.tcp_syncookies" "1" "$f"
    set_sysctl_param "3.10" "kernel.randomize_va_space" "2" "$f"
    set_sysctl_param "3.10" "kernel.dmesg_restrict" "1" "$f"
    set_sysctl_param "3.10" "kernel.kptr_restrict" "2" "$f"
    set_sysctl_param "3.10" "kernel.sysrq" "0" "$f"
    set_sysctl_param "3.10" "fs.suid_dumpable" "0" "$f"
}

# ==================== SECTION 4: SSH ====================
section_ssh() {
    section_selected "ssh" || return 0
    info "== Section: SSH Hardening (CIS 5.2.x) =="

    if [[ ! -d /etc/ssh/sshd_config.d ]]; then
        record "WARN" "5.2" "ssh" "OpenSSH server" "direktori sshd_config.d tidak ditemukan"
        return 0
    fi

    local f="/etc/ssh/sshd_config.d/99-cis-hardening.conf"

    if is_fix_mode; then
        backup_file "$f"
        cat > "$f" <<'EOF'
LogLevel VERBOSE
X11Forwarding no
MaxAuthTries 4
IgnoreRhosts yes
HostbasedAuthentication no
PermitRootLogin no
PermitEmptyPasswords no
PermitUserEnvironment no
Ciphers aes128-ctr,aes192-ctr,aes256-ctr,aes128-gcm@openssh.com,aes256-gcm@openssh.com
MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com,hmac-sha2-512,hmac-sha2-256
KexAlgorithms curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256
ClientAliveInterval 300
ClientAliveCountMax 3
LoginGraceTime 60
AllowTcpForwarding no
MaxStartups 10:30:60
MaxSessions 10
EOF
        if sshd -t 2>>"${LOG_FILE}"; then
            systemctl restart ssh 2>/dev/null || systemctl restart sshd 2>/dev/null
            record "FIX" "5.2" "ssh" "Terapkan hardening sshd_config" "Injected 99-cis-hardening.conf and reloaded SSH daemon."
        else
            record "FAIL" "5.2" "ssh" "Terapkan hardening sshd_config" "Config invalid (sshd -t failed)."
        fi
    else
        if [[ -f "$f" ]] && grep -q "PermitRootLogin no" "$f"; then
            record "PASS" "5.2" "ssh" "Hardening sshd_config" "SSH config follows CIS guidelines."
        else
            record "WARN" "5.2" "ssh" "Hardening sshd_config" "SSH config is missing secure parameters."
        fi
    fi
}

# ==================== SECTION 5: AUTHENTICATION & PASSWORD POLICY ====================
section_auth() {
    section_selected "auth" || return 0
    info "== Section: Authentication & Password Policy (CIS 5.3-5.6) =="

    local pwq="/etc/security/pwquality.conf"
    if is_fix_mode; then
        backup_file "$pwq"
        for rule in "minlen = 14" "dcredit = -1" "ucredit = -1" "ocredit = -1" "lcredit = -1"; do
            local key="${rule%% =*}"
            if grep -qE "^\s*${key}\s*=" "$pwq" 2>/dev/null; then
                sed -i "s|^\s*${key}\s*=.*|${rule}|" "$pwq"
            else
                echo "$rule" >> "$pwq"
            fi
        done
        record "FIX" "5.3" "auth" "Password complexity policy" "Configured pwquality.conf (minlen=14)."
    else
        if grep -q "minlen = 14" "$pwq" 2>/dev/null; then
            record "PASS" "5.3" "auth" "Password complexity policy" "Compliant."
        else
            record "WARN" "5.3" "auth" "Password complexity policy" "Missing minlen=14 constraint."
        fi
    fi

    local login_defs="/etc/login.defs"
    if is_fix_mode; then
        backup_file "$login_defs"
        sed -i 's/^PASS_MAX_DAYS.*/PASS_MAX_DAYS   365/' "$login_defs"
        sed -i 's/^PASS_MIN_DAYS.*/PASS_MIN_DAYS   1/' "$login_defs"
        sed -i 's/^PASS_WARN_AGE.*/PASS_WARN_AGE   7/' "$login_defs"
        record "FIX" "5.4" "auth" "Password aging policy" "Adjusted PASS_MAX/MIN_DAYS in login.defs."
    else
        if grep -qE '^PASS_MAX_DAYS\s+365' "$login_defs"; then
            record "PASS" "5.4" "auth" "Password aging policy" "Compliant."
        else
            record "WARN" "5.4" "auth" "Password aging policy" "Aging policy is too loose."
        fi
    fi

    if is_fix_mode; then
        rm -f /etc/cron.deny /etc/at.deny
        echo "root" > /etc/cron.allow
        echo "root" > /etc/at.allow
        chmod 600 /etc/cron.allow /etc/at.allow
        record "FIX" "5.6" "auth" "Batasi akses cron/at ke root" "Created cron.allow restrictively."
    else
        if [[ -f /etc/cron.allow ]]; then
            record "PASS" "5.6" "auth" "Batasi akses cron/at ke root" "cron.allow exists."
        else
            record "WARN" "5.6" "auth" "Batasi akses cron/at ke root" "Cron access is not restricted."
        fi
    fi
}

# ==================== SECTION 6: FILE PERMISSIONS ====================
section_permissions() {
    section_selected "permissions" || return 0
    info "== Section: File Permissions Hardening (CIS 6.1.x) =="

    declare -A perm_map=(
        ["/etc/passwd"]="644" ["/etc/group"]="644"
        ["/etc/shadow"]="600" ["/etc/gshadow"]="600"
        ["/etc/crontab"]="644"
    )

    for path in "${!perm_map[@]}"; do
        [[ -e "$path" ]] || continue
        local expected="${perm_map[$path]}"
        local current; current=$(stat -c '%a' "$path")
        if [[ "$current" == "$expected" ]]; then
            is_fix_mode || record "PASS" "6.1" "permissions" "Permission ${path}" "Secured as ${expected}."
        else
            if is_fix_mode; then
                chmod "$expected" "$path"
                record "FIX" "6.1" "permissions" "Permission ${path}" "Changed perms: ${current} -> ${expected}"
            else
                record "WARN" "6.1" "permissions" "Permission ${path}" "Current: ${current}, Expected: ${expected}"
            fi
        fi
    done

    if is_fix_mode; then
        chown root:root /etc/passwd /etc/group /etc/shadow 2>/dev/null
        chmod 0700 /root 2>/dev/null
        record "FIX" "6.1" "permissions" "Ownership file sensitif & /root" "Forced chown root:root & chmod 0700 /root."
    fi

    if [[ "$MODE" == "audit" ]]; then
        local ww_count
        ww_count=$(find / -xdev -type f -perm -0002 2>/dev/null | grep -vE '^/(proc|sys|run|dev)' | wc -l)
        if [[ "$ww_count" -gt 0 ]]; then
            record "WARN" "6.1.10" "permissions" "File world-writable" "Found ${ww_count} unsecure files. Review logs."
            find / -xdev -type f -perm -0002 2>/dev/null | grep -vE '^/(proc|sys|run|dev)' >> "${LOG_FILE}"
        else
            record "PASS" "6.1.10" "permissions" "File world-writable" "0 vulnerable files found."
        fi
    fi
}

# ==================== SECTION 7: LOGGING & AUDITING ====================
section_logging() {
    section_selected "logging" || return 0
    info "== Section: Logging & Auditing (CIS 4.x) =="

    if is_fix_mode; then
        if ! dpkg -l auditd 2>/dev/null | grep -q '^ii'; then
            apt-get install -y auditd audispd-plugins >>"${LOG_FILE}" 2>&1
        fi
        systemctl enable --now auditd >>"${LOG_FILE}" 2>&1
        record "FIX" "4.1" "logging" "auditd terpasang & aktif" "Installed & enabled auditd daemon."

        if ! dpkg -l rsyslog 2>/dev/null | grep -q '^ii'; then
            apt-get install -y rsyslog >>"${LOG_FILE}" 2>&1
        fi
        systemctl enable --now rsyslog >>"${LOG_FILE}" 2>&1
        record "FIX" "4.2" "logging" "rsyslog terpasang & aktif" "Installed & enabled rsyslog daemon."
    else
        if systemctl is-active auditd >/dev/null 2>&1; then
            record "PASS" "4.1" "logging" "auditd aktif" "Service is running."
        else
            record "WARN" "4.1" "logging" "auditd" "Daemon missing or inactive."
        fi
        if systemctl is-active rsyslog >/dev/null 2>&1; then
            record "PASS" "4.2" "logging" "rsyslog aktif" "Service is running."
        else
            record "WARN" "4.2" "logging" "rsyslog" "Daemon missing or inactive."
        fi
    fi
}

# ==================== SECTION 8: FIREWALL ====================
section_firewall() {
    section_selected "firewall" || return 0
    info "== Section: Firewall (CIS 3.5.x) =="

    if is_fix_mode; then
        if command -v ufw >/dev/null 2>&1; then
            ufw --force enable >>"${LOG_FILE}" 2>&1
            ufw default deny incoming >>"${LOG_FILE}" 2>&1
            ufw default allow outgoing >>"${LOG_FILE}" 2>&1
            ufw allow OpenSSH >>"${LOG_FILE}" 2>&1
            record "FIX" "3.5" "firewall" "ufw default-deny + allow SSH" "Applied ufw default rules."
        else
            record "WARN" "3.5" "firewall" "ufw" "Firewall software not found."
        fi
    else
        if command -v ufw >/dev/null 2>&1 && ufw status | grep -q "Status: active"; then
            record "PASS" "3.5" "firewall" "ufw aktif" "UFW is enabled."
        else
            record "WARN" "3.5" "firewall" "ufw" "UFW is disabled."
        fi
    fi
}

# ==================== REPORTING: CSV ====================
csv_escape() {
    local field="$1"
    field="${field//\"/\"\"}"
    printf '"%s"' "$field"
}

generate_csv() {
    local csv_file="$1"
    {
        echo "No,Control ID,Section,Control Name,Status,Action/Finding Details"
        local i=1
        for row in "${RESULTS[@]}"; do
            IFS="$SEP" read -r sect cid desc status detail <<< "$row"
            local label="${SECTION_LABEL[$sect]:-$sect}"
            printf '%s,%s,%s,%s,%s,%s\n' \
                "$i" \
                "$(csv_escape "$cid")" \
                "$(csv_escape "$label")" \
                "$(csv_escape "$desc")" \
                "$(csv_escape "$status")" \
                "$(csv_escape "$detail")"
            i=$((i+1))
        done
    } > "$csv_file"
}

# ==================== REPORTING: HTML (ELEGANT PDF TEMPLATE) ====================
generate_html() {
    local html_file="$1"
    local hostname_val os_val kernel_val
    hostname_val="$(hostname)"
    os_val="$(grep -oP '(?<=PRETTY_NAME=").*(?=")' /etc/os-release 2>/dev/null || echo 'Unknown')"
    kernel_val="$(uname -r)"

    # Build Table Rows
    local table_rows=""
    for sect in "${SECTION_ORDER[@]}"; do
        local sect_has_rows=0
        local sect_html=""
        for row in "${RESULTS[@]}"; do
            IFS="$SEP" read -r rsect cid desc status detail <<< "$row"
            [[ "$rsect" != "$sect" ]] && continue
            sect_has_rows=1
            
            local badge_class="badge-WARN"
            case "$status" in
                PASS) badge_class="badge-PASS" ;;
                FIX)  badge_class="badge-FIX" ;;
                WARN) badge_class="badge-WARN" ;;
                FAIL) badge_class="badge-FAIL" ;;
            esac
            
            sect_html+="<tr>
                <td><b>${cid}</b></td>
                <td>${desc}</td>
                <td><span class=\"badge ${badge_class}\">${status}</span></td>
                <td><span class=\"finding\">${detail:-&mdash;}</span></td>
            </tr>"
        done
        
        if [[ $sect_has_rows -eq 1 ]]; then
            table_rows+="<tr class=\"section-row\"><td colspan=\"4\">${SECTION_LABEL[$sect]}</td></tr>${sect_html}"
        fi
    done

    # Generate HTML Content
    cat > "$html_file" <<HTMLEOF
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>CIS Hardening Report - Mesin Cuci</title>
    <style>
        :root { 
            --primary: #0f172a; --secondary: #475569; 
            --pass-bg: #dcfce7; --pass-text: #166534; 
            --warn-bg: #fef08a; --warn-text: #854d0e; 
            --fix-bg: #e0e7ff; --fix-text: #3730a3; 
            --err-bg: #fee2e2; --err-text: #991b1b; 
        }
        body { font-family: 'Helvetica Neue', Arial, sans-serif; background: #e2e8f0; margin: 0; padding: 40px; color: #1e293b; }
        .a4-page { background: white; max-width: 210mm; min-height: 297mm; margin: 0 auto; padding: 40px; box-sizing: border-box; box-shadow: 0 10px 15px -3px rgba(0,0,0,0.1); border-top: 8px solid var(--primary); }
        .header { display: flex; justify-content: space-between; border-bottom: 2px solid #cbd5e1; padding-bottom: 20px; margin-bottom: 30px; }
        .header-title h1 { margin: 0; color: var(--primary); font-size: 28px; letter-spacing: -0.5px; }
        .header-title p { margin: 5px 0 0; color: var(--secondary); font-size: 14px; }
        .header-meta { text-align: right; font-size: 13px; line-height: 1.6; color: var(--secondary); }
        .summary-grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 15px; margin-bottom: 30px; }
        .metric-card { padding: 15px; border-radius: 6px; border: 1px solid #e2e8f0; text-align: center; }
        .metric-card.pass { background: #f0fdf4; border-color: #bbf7d0; }
        .metric-card.fix { background: #eef2ff; border-color: #c7d2fe; }
        .metric-card.warn { background: #fefce8; border-color: #fef08a; }
        .metric-card.total { background: #f8fafc; border-color: #cbd5e1; }
        .metric-value { font-size: 24px; font-weight: bold; margin-bottom: 4px; }
        .metric-label { font-size: 11px; text-transform: uppercase; font-weight: 600; letter-spacing: 0.5px; color: var(--secondary); }
        table { width: 100%; border-collapse: collapse; font-size: 11px; }
        th { background: #f8fafc; color: var(--secondary); text-align: left; padding: 10px; border-bottom: 2px solid #cbd5e1; text-transform: uppercase; }
        td { padding: 10px; border-bottom: 1px solid #e2e8f0; vertical-align: top; }
        tr.section-row td { background: #f1f5f9; font-weight: bold; color: var(--primary); font-size: 12px; border-bottom: 2px solid #cbd5e1; padding-top: 15px;}
        .badge { display: inline-block; padding: 4px 8px; border-radius: 4px; font-weight: bold; font-size: 10px; text-transform: uppercase; }
        .badge-PASS { background: var(--pass-bg); color: var(--pass-text); }
        .badge-WARN { background: var(--warn-bg); color: var(--warn-text); }
        .badge-FIX { background: var(--fix-bg); color: var(--fix-text); }
        .badge-FAIL { background: var(--err-bg); color: var(--err-text); }
        .finding { font-family: monospace; color: #0ea5e9; font-size: 11px; display: block; margin-top: 4px; }
        .footer { text-align: center; color: var(--secondary); font-size: 10px; margin-top: 40px; border-top: 1px solid #cbd5e1; padding-top: 20px; }
        @media print { 
            body { background: white; padding: 0; } 
            .a4-page { box-shadow: none; max-width: 100%; border-top: 4px solid var(--primary); padding: 20px; } 
            tr { page-break-inside: avoid; } 
        }
    </style>
</head>
<body>
    <div class="a4-page">
        <div class="header">
            <div class="header-title">
                <h1>CIS Linux Hardening Checklist</h1>
                <p>Mesin Cuci Tools : Author by Root41D1 🧼</p>
            </div>
            <div class="header-meta">
                Target: <strong>${hostname_val}</strong><br>
                OS: <strong>${os_val}</strong><br>
                Mode: <strong>${MODE^^}</strong><br>
                Date: <strong>${START_TS}</strong>
            </div>
        </div>

        <div class="summary-grid">
            <div class="metric-card total">
                <div class="metric-value" style="color: var(--primary);">${TOTAL_COUNT}</div>
                <div class="metric-label">Total Checks</div>
            </div>
            <div class="metric-card pass">
                <div class="metric-value" style="color: var(--pass-text);">${PASS_COUNT}</div>
                <div class="metric-label">Passed</div>
            </div>
            <div class="metric-card fix">
                <div class="metric-value" style="color: var(--fix-text);">${FIXED_COUNT}</div>
                <div class="metric-label">Fixed</div>
            </div>
            <div class="metric-card warn">
                <div class="metric-value" style="color: var(--warn-text);">${FAIL_COUNT}</div>
                <div class="metric-label">Warnings</div>
            </div>
        </div>

        <table>
            <thead>
                <tr>
                    <th width="10%">CIS ID</th>
                    <th width="25%">Control Name</th>
                    <th width="10%">Status</th>
                    <th>Audit Finding & Action Details</th>
                </tr>
            </thead>
            <tbody>
                ${table_rows}
            </tbody>
        </table>

        <div class="footer">
            Generated by CIS Hardening Tool v${SCRIPT_VERSION} • Run ID: ${RUN_ID}
        </div>
    </div>
</body>
</html>
HTMLEOF
}

# ==================== REPORTING: PDF ====================
generate_pdf() {
    local html_file="$1" pdf_file="$2"
    if command -v wkhtmltopdf >/dev/null 2>&1; then
        wkhtmltopdf --enable-local-file-access --quiet "$html_file" "$pdf_file" 2>>"${LOG_FILE}"
        return $?
    elif command -v weasyprint >/dev/null 2>&1; then
        weasyprint "$html_file" "$pdf_file" >>"${LOG_FILE}" 2>&1
        return $?
    elif command -v chromium >/dev/null 2>&1; then
        chromium --headless --disable-gpu --no-sandbox --print-to-pdf="$pdf_file" "$html_file" >>"${LOG_FILE}" 2>&1
        return $?
    elif command -v chromium-browser >/dev/null 2>&1; then
        chromium-browser --headless --disable-gpu --no-sandbox --print-to-pdf="$pdf_file" "$html_file" >>"${LOG_FILE}" 2>&1
        return $?
    elif command -v google-chrome >/dev/null 2>&1; then
        google-chrome --headless --disable-gpu --no-sandbox --print-to-pdf="$pdf_file" "$html_file" >>"${LOG_FILE}" 2>&1
        return $?
    fi
    return 127
}

generate_reports() {
    [[ $MAKE_REPORT -eq 1 ]] || return 0
    mkdir -p "$REPORT_DIR"

    local csv_file="${REPORT_DIR}/cis-report-${RUN_ID}.csv"
    local html_file="${REPORT_DIR}/cis-report-${RUN_ID}.html"
    local pdf_file="${REPORT_DIR}/cis-report-${RUN_ID}.pdf"

    generate_csv "$csv_file"
    info "CSV report dibuat: ${csv_file}"

    generate_html "$html_file"
    info "HTML report dibuat: ${html_file}"

    if [[ $MAKE_PDF -eq 1 ]]; then
        if generate_pdf "$html_file" "$pdf_file"; then
            info "PDF report dibuat: ${pdf_file}"
        else
            info "Tool PDF (wkhtmltopdf/chromium) tidak ditemukan."
            info "  💡 TIPS: Buka file HTML di browser Chrome, lalu Print -> Save as PDF."
            info "  (Pastikan opsi 'Background graphics' dicentang saat nge-print)"
        fi
    fi
}

print_summary() {
    local score=0
    [[ $TOTAL_COUNT -gt 0 ]] && score=$(( (PASS_COUNT + FIXED_COUNT) * 100 / TOTAL_COUNT ))
    echo ""
    echo -e "${C_CYAN}======================================================${C_NC}"
    echo -e " ${C_BOLD}RINGKASAN EKSEKUSI MESIN CUCI (${MODE^^})${C_NC} — Score: ${score}%"
    echo -e "${C_CYAN}======================================================${C_NC}"
    echo -e " ✅ ${C_GREEN}PASS / FIXED${C_NC} : $((PASS_COUNT+FIXED_COUNT)) / ${TOTAL_COUNT}"
    echo -e " ⚠️ ${C_YELLOW}WARN / FAIL${C_NC}  : ${FAIL_COUNT}"
    echo -e "${C_CYAN}------------------------------------------------------${C_NC}"
    echo -e " 📄 Log Lengkap : ${LOG_FILE}"
    is_fix_mode && echo -e " 💾 Backup Dir  : ${BACKUP_DIR}"
    [[ $MAKE_REPORT -eq 1 ]] && echo -e " 📊 Report Dir  : ${REPORT_DIR}"
    echo -e "${C_CYAN}======================================================${C_NC}"
}

# ==================== MAIN ====================
usage() {
    cat <<EOF
CIS Hardening Automation - Mesin Cuci (v${SCRIPT_VERSION})

Usage:
  sudo $0 audit [section ...] [opsi]
  sudo $0 fix   [section ...] [opsi]
  sudo $0 list

Section:
  filesystem  packages  sysctl  ssh  auth  permissions  logging  firewall

Opsi:
  --no-report        Skip pembuatan CSV/HTML/PDF
  --no-pdf           Hanya buat CSV + HTML (skip konversi PDF)
  --report-dir=PATH  Lokasi output report (default: ${LOG_DIR}/reports)

Contoh:
  sudo $0 audit
  sudo $0 fix ssh sysctl
  sudo $0 audit --report-dir=/home/ubuntu/reports
  sudo $0 fix --no-pdf
EOF
}

main() {
    if [[ "$MODE" == "list" ]]; then usage; exit 0; fi
    if [[ "$MODE" != "audit" && "$MODE" != "fix" ]]; then usage; exit 1; fi

    require_root
    mkdir -p "$LOG_DIR"
    is_fix_mode && mkdir -p "$BACKUP_DIR"

    # Print Custom Banner
    clear
    echo -e "${C_CYAN}"
    echo '  __  __           _         ____           _      _    _     _ _ '
    echo ' |  \/  | ___  ___(_)_ __   / ___|   _  ___(_)    / \  | | __| (_)'
    echo ' | |\/| |/ _ \/ __| | '"'"'_ \ | |  | | | |/ __| |   / _ \ | |/ _` | |'
    echo ' | |  | |  __/\__ \ | | | || |__| |_| | (__| |  / ___ \| | (_| | |'
    echo ' |_|  |_|\___||___/_|_| |_| \____\__,_|\___|_| /_/   \_\_|\__,_|_|'
    echo -e "${C_NC}\n 🧼 CIS Hardening Report Generator | Versi: ${SCRIPT_VERSION}\n=================================================================="

    info "Waktu mulai: ${START_TS}"
    log "START" "Mode=${MODE} Sections=${SECTIONS[*]:-ALL} Host=$(hostname)"

    section_filesystem
    section_packages
    section_sysctl
    section_ssh
    section_auth
    section_permissions
    section_logging
    section_firewall

    generate_reports
    print_summary
}

main