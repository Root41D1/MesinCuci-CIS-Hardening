# 🧼 CIS Hardening Automation: Mesin Cuci Aldi Edition

![Bash](https://img.shields.io/badge/Script-Bash-4EAA25?style=for-the-badge&logo=gnu-bash&logoColor=white)
![PowerShell](https://img.shields.io/badge/Script-PowerShell-5391FE?style=for-the-badge&logo=powershell&logoColor=white)
![Linux](https://img.shields.io/badge/OS-Linux-FCC624?style=for-the-badge&logo=linux&logoColor=black)
![macOS](https://img.shields.io/badge/OS-macOS-000000?style=for-the-badge&logo=apple&logoColor=white)
![Windows](https://img.shields.io/badge/OS-Windows-0078D6?style=for-the-badge&logo=windows&logoColor=white)

**Mesin Cuci Aldi Edition** is a highly unified, cross-platform security automation framework designed to audit and remediate (*harden*) systems based on the **CIS (Center for Internet Security) Benchmark** standards. 

Whether you are managing Linux servers, MacBook endpoints, or Windows workstations, this framework provides a standardized checklist approach to closing critical security gaps and generating beautiful, auditor-approved compliance documentation.

---

## ✨ Key Features

* 🛡️ **Multi-Platform Consistency**: Unified look, feel, and logic across Linux, macOS, and Windows.
* ☯️ **Dual Execution Modes**:
    * `Audit Mode`: Read-only scanning that evaluates the system and lists security gaps without changing any configurations.
    * `Fix Mode`: Automated remediation that actively patches vulnerabilities and logs the exact actions taken.
* 📊 **Audit-Ready Reporting Layout**: Generates a standard `CSV` data sheet and an ultra-clean, elegant *A4 Print-Ready* `HTML` checklist report.
* 🔍 **Detailed Audit Trail**: The final report includes a dedicated **"Audit Finding & Action Details"** column showing explicit *Before/After* state transformations.

---

## 🛠️ Hardening Capabilities

| Platform | Key Controls Covered | Enforcement Mechanism |
| :--- | :--- | :--- |
| **Linux** | Sysctl network tuning, filesystem modules restriction, secure `/tmp` mounts, cron directories permission locking, and restrictive SSH hardening. | Text parsing (`grep`/`sed`), `chmod`/`chown`, system daemons reload. |
| **macOS** | Application Firewall enforcement, Gatekeeper configuration, Guest Account restrictions, and SSH Remote Login disabling. | Native Apple binaries (`spctl`, `socketfilterfw`, `defaults`). |
| **Windows** | Enforcing strict Password Complexity & Minimum Length (>= 14 characters), blocking USB Autorun/Autoplay malware vectors, disabling SMBv1, and deactivating the built-in Administrator. | `secedit.exe` Security Database configuration, Local GPO syncing, Registry manipulation. |

---

## 🚀 Quick Start Guide

### 🐧 1. Linux (Ubuntu / Debian)
```bash
chmod +x mesincuci_linux_hardening.sh
sudo ./mesincuci_linux_hardening.sh audit
sudo ./mesincuci_linux_hardening.sh fix