#!/usr/bin/env bash
#
# CIS Hardening macOS - Mesin Cuci
# Versi 3.0 - Elegant PDF Checklist
# ------------------------------------------------------------------

set -uo pipefail

readonly SCRIPT_VERSION="3.0 (macOS)"
readonly LOG_DIR="/Users/Shared/cis-hardening"
readonly RUN_ID="$(date +%Y%m%d-%H%M%S)"
readonly HTML_FILE="${LOG_DIR}/mesin-cuci-mac-${RUN_ID}.html"
readonly CSV_FILE="${LOG_DIR}/mesin-cuci-mac-${RUN_ID}.csv"
readonly PDF_FILE="${LOG_DIR}/mesin-cuci-mac-${RUN_ID}.pdf"
readonly START_TS="$(date '+%d %B %Y - %H:%M:%S')"

MODE="${1:-}"
PASS_COUNT=0; FAIL_COUNT=0; FIXED_COUNT=0; TOTAL_COUNT=0
RESULTS=()
readonly SEP=$'\x1f'

# ==================== UTILITAS & LOGGING ====================
print_banner() {
    clear
    echo -e "\033[0;36m"
    echo '  __  __           _         ____           _      _    _     _ _ '
    echo ' |  \/  | ___  ___(_)_ __   / ___|   _  ___(_)    / \  | | __| (_)'
    echo ' | |\/| |/ _ \/ __| | '"'"'_ \ | |  | | | |/ __| |   / _ \ | |/ _` | |'
    echo ' | |  | |  __/\__ \ | | | || |__| |_| | (__| |  / ___ \| | (_| | |'
    echo ' |_|  |_|\___||___/_|_| |_| \____\__,_|\___|_| /_/   \_\_|\__,_|_|'
    echo -e "\033[0m\n 🍏 CIS Hardening Report | macOS Edition v${SCRIPT_VERSION}\n=================================================================="
}

record() {
    local status="$1" cid="$2" desc="$3" detail="${4:-}"
    ((TOTAL_COUNT++))
    RESULTS+=("${cid}${SEP}${desc}${SEP}${status}${SEP}${detail}")

    case "$status" in
        PASS) echo -e "\033[0;32m[PASS]\033[0m  [${cid}] ${desc}"; ((PASS_COUNT++)) ;;
        FIX)  echo -e "\033[0;36m[FIX]\033[0m   [${cid}] ${desc} -> ${detail}"; ((FIXED_COUNT++)) ;;
        WARN) echo -e "\033[0;33m[WARN]\033[0m  [${cid}] ${desc} (${detail})"; ((FAIL_COUNT++)) ;;
    esac
}

is_fix_mode() { [[ "$MODE" == "fix" ]]; }

# ==================== SECTIONS ====================
run_checks() {
    # 1. Gatekeeper
    if spctl --status | grep -q "assessments enabled"; then
        record "PASS" "CIS 2.6.2" "Enable Gatekeeper" "Secure (App Store & Identified Developers)."
    else
        if is_fix_mode; then
            spctl --master-enable
            record "FIX" "CIS 2.6.2" "Enable Gatekeeper" "Executed: spctl --master-enable"
        else
            record "WARN" "CIS 2.6.2" "Enable Gatekeeper" "Gatekeeper is disabled (Malware Risk!)."
        fi
    fi

    # 2. Firewall
    local fw_status=$(/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate | grep -i "enabled")
    if [[ -n "$fw_status" ]]; then
        record "PASS" "CIS 2.5.1" "Application Firewall" "Firewall is enabled."
    else
        if is_fix_mode; then
            /usr/libexec/ApplicationFirewall/socketfilterfw --setglobalstate on >/dev/null
            record "FIX" "CIS 2.5.1" "Application Firewall" "Executed: socketfilterfw --setglobalstate on"
        else
            record "WARN" "CIS 2.5.1" "Application Firewall" "Firewall is turned off."
        fi
    fi

    # 3. Guest Account
    local guest_status=$(defaults read /Library/Preferences/com.apple.loginwindow GuestEnabled 2>/dev/null || echo 0)
    if [[ "$guest_status" == "0" ]]; then
        record "PASS" "CIS 6.1.1" "Disable Guest Account" "Guest account disabled."
    else
        if is_fix_mode; then
            defaults write /Library/Preferences/com.apple.loginwindow GuestEnabled -bool NO
            record "FIX" "CIS 6.1.1" "Disable Guest Account" "Executed: defaults write com.apple.loginwindow GuestEnabled -bool NO"
        else
            record "WARN" "CIS 6.1.1" "Disable Guest Account" "Guest account is enabled."
        fi
    fi

    # 4. Remote Login (SSH)
    local ssh_status=$(systemsetup -getremotelogin 2>/dev/null | grep -i "Off")
    if [[ -n "$ssh_status" ]]; then
        record "PASS" "CIS 2.3.1" "Disable Remote Login" "SSH service is off."
    else
        if is_fix_mode; then
            systemsetup -setremotelogin off -f >/dev/null 2>&1
            record "FIX" "CIS 2.3.1" "Disable Remote Login" "Executed: systemsetup -setremotelogin off"
        else
            record "WARN" "CIS 2.3.1" "Disable Remote Login" "SSH service is currently running."
        fi
    fi
}

# ==================== REPORTING ====================
generate_reports() {
    mkdir -p "$LOG_DIR"
    echo "CIS ID,Control Name,Status,Action Details" > "$CSV_FILE"
    
    local table_rows=""
    for row in "${RESULTS[@]}"; do
        IFS="$SEP" read -r cid desc status detail <<< "$row"
        echo "\"${cid}\",\"${desc}\",\"${status}\",\"${detail//\"/\'}\"" >> "$CSV_FILE"
        
        local badge="badge-WARN"
        [[ "$status" == "PASS" ]] && badge="badge-PASS"
        [[ "$status" == "FIX" ]] && badge="badge-FIX"
        
        table_rows+="<tr>
            <td><b>${cid}</b></td><td>${desc}</td>
            <td><span class=\"badge ${badge}\">${status}</span></td>
            <td><span class=\"finding\">${detail:-&mdash;}</span></td>
        </tr>"
    done

    cat > "$HTML_FILE" <<EOF
<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8"><title>macOS CIS Report</title>
<style>
    :root { --primary: #0f172a; --secondary: #475569; --pass-bg: #dcfce7; --pass-text: #166534; --warn-bg: #fef08a; --warn-text: #854d0e; --fix-bg: #e0e7ff; --fix-text: #3730a3; }
    body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; background: #e2e8f0; margin: 0; padding: 40px; color: #1e293b; }
    .a4-page { background: white; max-width: 210mm; min-height: 297mm; margin: 0 auto; padding: 40px; box-sizing: border-box; box-shadow: 0 10px 15px -3px rgba(0,0,0,0.1); border-top: 8px solid var(--primary); }
    .header { display: flex; justify-content: space-between; border-bottom: 2px solid #cbd5e1; padding-bottom: 20px; margin-bottom: 30px; }
    .header h1 { margin: 0; color: var(--primary); font-size: 28px; letter-spacing: -0.5px; } .header p { margin: 5px 0 0; color: var(--secondary); font-size: 14px; }
    .meta { text-align: right; font-size: 13px; line-height: 1.6; color: var(--secondary); }
    .summary-grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 15px; margin-bottom: 30px; }
    .metric-card { padding: 15px; border-radius: 6px; border: 1px solid #e2e8f0; text-align: center; }
    .metric-card.pass { background: #f0fdf4; border-color: #bbf7d0; color: var(--pass-text); } .metric-card.fix { background: #eef2ff; border-color: #c7d2fe; color: var(--fix-text); } .metric-card.warn { background: #fefce8; border-color: #fef08a; color: var(--warn-text); } .metric-card.total { background: #f8fafc; border-color: #cbd5e1; color: var(--primary); }
    .metric-value { font-size: 24px; font-weight: bold; margin-bottom: 4px; } .metric-label { font-size: 11px; text-transform: uppercase; font-weight: 600; }
    table { width: 100%; border-collapse: collapse; font-size: 12px; } th { background: #f8fafc; color: var(--secondary); text-align: left; padding: 10px; border-bottom: 2px solid #cbd5e1; text-transform: uppercase; } td { padding: 10px; border-bottom: 1px solid #e2e8f0; vertical-align: top; }
    .badge { display: inline-block; padding: 4px 8px; border-radius: 4px; font-weight: bold; font-size: 10px; text-transform: uppercase; } .badge-PASS { background: var(--pass-bg); color: var(--pass-text); } .badge-WARN { background: var(--warn-bg); color: var(--warn-text); } .badge-FIX { background: var(--fix-bg); color: var(--fix-text); }
    .finding { font-family: monospace; color: #0ea5e9; font-size: 11px; display: block; margin-top: 4px; }
    @media print { body { padding: 0; } .a4-page { box-shadow: none; max-width: 100%; border-top: 4px solid var(--primary); padding: 20px; } }
</style>
</head>
<body>
    <div class="a4-page">
        <div class="header">
            <div><h1>macOS CIS Checklist</h1><p>Mesin Cuci 🧼</p></div>
            <div class="meta">Target: <strong>$(hostname)</strong><br>Mode: <strong>${MODE^^}</strong><br>Date: <strong>${START_TS}</strong></div>
        </div>
        <div class="summary-grid">
            <div class="metric-card total"><div class="metric-value">${TOTAL_COUNT}</div><div class="metric-label">Total Checks</div></div>
            <div class="metric-card pass"><div class="metric-value">${PASS_COUNT}</div><div class="metric-label">Passed</div></div>
            <div class="metric-card fix"><div class="metric-value">${FIXED_COUNT}</div><div class="metric-label">Fixed</div></div>
            <div class="metric-card warn"><div class="metric-value">${FAIL_COUNT}</div><div class="metric-label">Warnings</div></div>
        </div>
        <table><thead><tr><th width="15%">CIS ID</th><th width="30%">Control Name</th><th width="15%">Status</th><th>Audit Finding / Actions</th></tr></thead>
        <tbody>${table_rows}</tbody></table>
    </div>
</body></html>
EOF

    # Generate PDF menggunakan Google Chrome Headless (jika terinstal di Mac)
    local chrome_path="/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
    if [[ -f "$chrome_path" ]]; then
        "$chrome_path" --headless --disable-gpu --no-sandbox --print-to-pdf="$PDF_FILE" "$HTML_FILE" >/dev/null 2>&1
        echo -e "\n 📄 PDF Report : ${PDF_FILE}"
    else
        echo -e "\n 🌐 HTML Report: ${HTML_FILE}"
        echo " 💡 Buka di Safari/Chrome lalu Print -> Save as PDF."
    fi
}

if [[ $EUID -ne 0 ]]; then echo "Wajib sudo!"; exit 1; fi
if [[ "$MODE" != "audit" && "$MODE" != "fix" ]]; then echo "Usage: sudo $0 <audit|fix>"; exit 1; fi

print_banner; run_checks; generate_reports