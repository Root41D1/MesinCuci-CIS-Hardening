# 🧼 CIS Hardening Automation: Mesin Cuci

> **Mesin Cuci** is a unified, cross-platform security automation framework designed to **audit** and **harden** operating systems based on the **Center for Internet Security (CIS) Benchmarks**.

Whether you're managing **Linux servers**, **macOS endpoints**, or **Windows workstations**, Mesin Cuci provides a standardized approach to identifying security gaps, applying hardening configurations, and generating professional compliance reports.

---

# ✨ Features

## 🛡️ Cross-Platform Consistency
A unified framework with consistent workflow, reporting, and hardening logic across:

- 🐧 Linux
- 🍏 macOS
- 🪟 Windows

---

## ☯️ Dual Execution Modes

### 🔍 Audit Mode

Performs a **read-only security assessment**.

- No system changes
- Detects CIS compliance gaps
- Generates detailed findings

### 🔧 Fix Mode

Automatically remediates supported CIS findings.

- Applies security configurations
- Logs every modification
- Produces before/after audit evidence

---

## 📊 Audit-Ready Reporting

Every execution generates:

- ✅ CSV compliance report
- ✅ Beautiful A4 Print-Ready HTML report
- ✅ Executive summary
- ✅ Compliance checklist
- ✅ Before / After action evidence

---

## 🔍 Detailed Audit Trail

Each finding includes:

- Current configuration
- Expected CIS configuration
- Remediation performed
- Before → After comparison
- Final compliance status

Perfect for internal audits and external compliance reviews.

---

# 🛠️ Hardening Coverage

| Platform | Security Controls | Enforcement |
|----------|-------------------|-------------|
| 🐧 Linux | Sysctl network tuning, filesystem module restrictions, secure `/tmp` mounting, cron permission locking, SSH hardening | `grep`, `sed`, `chmod`, `chown`, `systemctl` |
| 🍏 macOS | Application Firewall, Gatekeeper, Guest Account restrictions, Remote Login (SSH) | `spctl`, `socketfilterfw`, `defaults` |
| 🪟 Windows | Password Complexity, Minimum Password Length (≥14), Disable SMBv1, Disable Autorun/Autoplay, Disable Built-in Administrator | `secedit.exe`, Local GPO, Windows Registry |

---

# 🚀 Quick Start

## 🐧 Linux (Ubuntu / Debian)

```bash
chmod +x mesincuci_linux_hardening.sh

sudo ./mesincuci_linux_hardening.sh audit
sudo ./mesincuci_linux_hardening.sh fix
```

---

## 🍏 macOS (Intel & Apple Silicon)

```bash
chmod +x mesincuci_macos_hardening.sh

sudo ./mesincuci_macos_hardening.sh audit
sudo ./mesincuci_macos_hardening.sh fix
```

---

## 🪟 Windows (10, 11 & Windows Server)

Open **PowerShell as Administrator**, then execute:

```powershell
Set-ExecutionPolicy Bypass -Scope Process -Force

.\mesincuci_windows_hardening.ps1 -Mode Audit
.\mesincuci_windows_hardening.ps1 -Mode Fix
```

---

# 📂 Output Directory

Reports are generated automatically in a consistent directory structure.

| Platform | Report Location |
|----------|-----------------|
| 🐧 Linux | `/var/log/cis-hardening/reports/` |
| 🍏 macOS | `/Users/Shared/cis-hardening/` |
| 🪟 Windows | `C:\CIS_Hardening\` |

Generated files include:

- HTML Report
- CSV Report
- Execution Log

---

# 📈 Export to PDF

The generated HTML report is optimized for printing.

### Steps

1. Open the generated **HTML report** using:
   - Google Chrome
   - Microsoft Edge

2. Press:

```
Ctrl + P
```

or on macOS:

```
Cmd + P
```

3. Choose:

```
Save as PDF
```

4. Enable:

```
✅ Background Graphics
```

This preserves the report colors and compliance status indicators.

---

# ⚠️ Safety Notice

> **"This washing machine runs on a very high spin cycle." 🧼**

Mesin Cuci modifies critical operating system security settings.

Before running **Fix Mode**:

- Test inside a sandbox or lab environment.
- Validate compatibility with your infrastructure.
- Review the generated audit report.
- Ensure system backups are available.

**Never execute Fix Mode directly in production without proper testing and change management approval.**

---

# 📋 Workflow

```text
            +-------------------+
            |   Target System   |
            +---------+---------+
                      |
                      v
               Audit Mode Scan
                      |
                      v
          Security Findings Report
                      |
          +-----------+-----------+
          |                       |
          |                       |
          v                       v
      Audit Only             Fix Mode
                                  |
                                  v
                     Apply CIS Hardening
                                  |
                                  v
                     Generate Final Report
                                  |
                                  v
                    HTML + CSV + Audit Log
```

---

# ❤️ Maintainer

Maintained with 🍺 and 🚬 by **Root41D1**

---

## ⭐ If this project helps you, consider giving it a Star!
