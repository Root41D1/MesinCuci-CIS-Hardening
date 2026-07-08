<#
.SYNOPSIS
CIS Hardening Windows - Mesin Cuci
Version 4.0 - Advanced PDF Checklist (Auditor Approved)
#>
param ([Parameter(Mandatory=$true)][ValidateSet("Audit", "Fix")][string]$Mode)

if (-NOT ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Warning "Please run PowerShell as Administrator!"
    exit
}

$ScriptVersion = "4.0 (Windows - Advanced)"
$LogDir = "C:\CIS_Hardening"
if (!(Test-Path $LogDir)) { New-Item -ItemType Directory -Path $LogDir | Out-Null }
$RunId = Get-Date -Format "yyyyMMdd-HHmmss"
$HtmlFile = "$LogDir\mesin-cuci-win-$RunId.html"
$CsvFile = "$LogDir\mesin-cuci-win-$RunId.csv"
$PdfFile = "$LogDir\mesin-cuci-win-$RunId.pdf"
$StartTs = Get-Date -Format "dd MMMM yyyy - HH:mm:ss"

$global:PassCount = 0; $global:WarnCount = 0; $global:FixCount = 0; $global:TotalCount = 0
$global:TableRows = ""

Clear-Host
Write-Host "  __  __           _         ____           _      _    _     _ _ " -ForegroundColor Cyan
Write-Host " |  \/  | ___  ___(_)_ __   / ___|   _  ___(_)    / \  | | __| (_)" -ForegroundColor Cyan
Write-Host " | |\/| |/ _ \/ __| | '_ \ | |  | | | |/ __| |   / _ \ | |/ _`` | |" -ForegroundColor Cyan
Write-Host " | |  | |  __/\__ \ | | | || |__| |_| | (__| |  / ___ \| | (_| | |" -ForegroundColor Cyan
Write-Host " |_|  |_|\___||___/_|_| |_| \____\__,_|\___|_| /_/   \_\_|\__,_|_|" -ForegroundColor Cyan
Write-Host "`n 🪟 CIS Hardening Report | Windows Edition v$ScriptVersion" -ForegroundColor Cyan
Write-Host "=================================================================="

Set-Content -Path $CsvFile -Value "CIS ID,Control Name,Status,Action Details" -Encoding UTF8

function Log-Record($CisId, $Control, $Status, $Detail) {
    $global:TotalCount++
    if ($Status -eq "PASS") { $global:PassCount++; Write-Host "[PASS]  [$CisId] $Control" -ForegroundColor Green }
    if ($Status -eq "WARN") { $global:WarnCount++; Write-Host "[WARN]  [$CisId] $Control ($Detail)" -ForegroundColor Yellow }
    if ($Status -eq "FIX")  { $global:FixCount++;  Write-Host "[FIX]   [$CisId] $Control -> $Detail" -ForegroundColor Cyan }

    $CleanDetail = $Detail -replace '"', "'"
    Add-Content -Path $CsvFile -Value "`"$CisId`",`"$Control`",`"$Status`",`"$CleanDetail`"" -Encoding UTF8
    
    $BadgeClass = "badge-WARN"
    if ($Status -eq "PASS") { $BadgeClass = "badge-PASS" }
    if ($Status -eq "FIX") { $BadgeClass = "badge-FIX" }

    $global:TableRows += "<tr><td><b>$CisId</b></td><td>$Control</td><td><span class=`"badge $BadgeClass`">$Status</span></td><td><span class=`"finding`">$Detail</span></td></tr>"
}

# ==================== CIS CHECKS & REMEDIATIONS ====================

# 1. Password Policy: Minimum Password Length (CIS 1.1.1) & Complexity (CIS 1.1.4)
# We use secedit to securely export and import local group policies
$SecEditCfg = "$env:TEMP\secedit_policy.inf"
$SecEditLog = "$env:TEMP\secedit_log.log"
if (Test-Path $SecEditCfg) { Remove-Item $SecEditCfg }

# Export current security policy
secedit /export /cfg $SecEditCfg /areas SECURITYPOLICY | Out-Null
$CurrentMinLength = 0
$CurrentComplexity = 0

if (Test-Path $SecEditCfg) {
    $CfgContent = Get-Content $SecEditCfg
    if ($CfgContent -match "MinimumPasswordLength\s*=\s*(\d+)") { $CurrentMinLength = [int]$Matches[1] }
    if ($CfgContent -match "PasswordComplexity\s*=\s*(\d+)") { $CurrentComplexity = [int]$Matches[1] }
}

if ($CurrentMinLength -ge 14 -and $CurrentComplexity -eq 1) {
    Log-Record "CIS 1.1.x" "Password Complexity & Min Length" "PASS" "Password length is $CurrentMinLength (>=14) and complexity is enabled."
} else {
    if ($Mode -eq "Fix") {
        # Update policy structure safely
        $CfgContent = $CfgContent -replace "MinimumPasswordLength\s*=\s*\d+", "MinimumPasswordLength = 14"
        $CfgContent = $CfgContent -replace "PasswordComplexity\s*=\s*\d+", "PasswordComplexity = 1"
        
        # In case the directives didn't exist, inject them under [System Access]
        if (-not ($CfgContent -match "MinimumPasswordLength")) {
            $CfgContent = $CfgContent -replace "\[System Access\]", "[System Access]`r`nMinimumPasswordLength = 14"
        }
        if (-not ($CfgContent -match "PasswordComplexity")) {
            $CfgContent = $CfgContent -replace "\[System Access\]", "[System Access]`r`nPasswordComplexity = 1"
        }
        
        Set-Content -Path $SecEditCfg -Value $CfgContent
        # Apply the new policy
        secedit /configure /db "$env:TEMP\secedit.sdb" /cfg $SecEditCfg /areas SECURITYPOLICY /log $SecEditLog | Out-Null
        gpupdate /force | Out-Null
        Log-Record "CIS 1.1.x" "Password Complexity & Min Length" "FIX" "Enforced via Local Policy Wrapper: MinLength=14, Complexity=Enabled."
    } else {
        Log-Record "CIS 1.1.x" "Password Complexity & Min Length" "WARN" "Min Length: $CurrentMinLength, Complexity: $CurrentComplexity. Expected: >=14 & Enabled."
    }
}
if (Test-Path $SecEditCfg) { Remove-Item $SecEditCfg }


# 2. Disable USB Autorun / Autoplay (CIS 18.8.24.1)
$AutorunPath = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer"
if (!(Test-Path $AutorunPath)) { New-Item -Path $AutorunPath -Force | Out-Null }
$NoDriveTypeAutoRun = (Get-ItemProperty -Path $AutorunPath -Name "NoDriveTypeAutoRun" -ErrorAction SilentlyContinue).NoDriveTypeAutoRun

if ($NoDriveTypeAutoRun -eq 255) {
    Log-Record "CIS 18.8.24.1" "Disable USB Autorun" "PASS" "Autorun is disabled for all drive types (0xFF)."
} else {
    if ($Mode -eq "Fix") {
        Set-ItemProperty -Path $AutorunPath -Name "NoDriveTypeAutoRun" -Value 255 -Type DWord
        Log-Record "CIS 18.8.24.1" "Disable USB Autorun" "FIX" "Set Registry DWORD Explorer\NoDriveTypeAutoRun = 255."
    } else {
        Log-Record "CIS 18.8.24.1" "Disable USB Autorun" "WARN" "Autorun is allowed. Current value: $NoDriveTypeAutoRun (Expected: 255)."
    }
}


# 3. Disable SMBv1 Protocol (CIS 18.8.31.1)
$Smb1 = Get-WindowsOptionalFeature -Online -FeatureName SMB1Protocol
if ($Smb1.State -eq 'Disabled') {
    Log-Record "CIS 18.8.31.1" "Disable SMBv1" "PASS" "SMBv1 is strictly disabled."
} else {
    if ($Mode -eq "Fix") {
        Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -NoRestart | Out-Null
        Log-Record "CIS 18.8.31.1" "Disable SMBv1" "FIX" "Executed: Disable-WindowsOptionalFeature -FeatureName SMB1Protocol"
    } else {
        Log-Record "CIS 18.8.31.1" "Disable SMBv1" "WARN" "SMBv1 is active (WannaCry vulnerability)."
    }
}


# 4. Disable Built-in Administrator Account (CIS 2.2.2)
$AdminAcc = Get-LocalUser -Name "Administrator" -ErrorAction SilentlyContinue
if ($AdminAcc -and $AdminAcc.Enabled -eq $false) {
    Log-Record "CIS 2.2.2" "Disable Local Admin" "PASS" "Built-in Administrator is disabled."
} else {
    if ($Mode -eq "Fix") {
        Disable-LocalUser -Name "Administrator"
        Log-Record "CIS 2.2.2" "Disable Local Admin" "FIX" "Executed: Disable-LocalUser -Name Administrator"
    } else {
        Log-Record "CIS 2.2.2" "Disable Local Admin" "WARN" "Built-in Administrator account is active."
    }
}


# 5. Windows Firewall Status (CIS 9.1.1)
$FwProfiles = Get-NetFirewallProfile | Where-Object Enabled -eq $false
if (-not $FwProfiles) {
    Log-Record "CIS 9.1.1" "Enable Windows Firewall" "PASS" "Firewall is active on all profiles."
} else {
    if ($Mode -eq "Fix") {
        Set-NetFirewallProfile -Profile Domain,Public,Private -Enabled True
        Log-Record "CIS 9.1.1" "Enable Windows Firewall" "FIX" "Executed: Set-NetFirewallProfile -Enabled True"
    } else {
        Log-Record "CIS 9.1.1" "Enable Windows Firewall" "WARN" "Firewall is disabled on some profiles."
    }
}


# ==================== HTML / PDF CORE RENDERING ====================
$HtmlContent = @"
<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8"><title>Windows CIS Report</title>
<style>
    :root { --primary: #0f172a; --secondary: #475569; --pass-bg: #dcfce7; --pass-text: #166534; --warn-bg: #fef08a; --warn-text: #854d0e; --fix-bg: #e0e7ff; --fix-text: #3730a3; }
    body { font-family: 'Segoe UI', Arial, sans-serif; background: #e2e8f0; margin: 0; padding: 40px; color: #1e293b; }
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
    .finding { font-family: Consolas, monospace; color: #0ea5e9; font-size: 11px; display: block; margin-top: 4px; }
    @media print { body { padding: 0; } .a4-page { box-shadow: none; max-width: 100%; border-top: 4px solid var(--primary); padding: 20px; } }
</style>
</head>
<body>
    <div class="a4-page">
        <div class="header">
            <div><h1>Windows CIS Hardening</h1><p>Mesin Cuci 🧼</p></div>
            <div class="meta">Target: <strong>$env:COMPUTERNAME</strong><br>Mode: <strong>$($Mode.ToUpper())</strong><br>Date: <strong>$StartTs</strong></div>
        </div>
        <div class="summary-grid">
            <div class="metric-card total"><div class="metric-value">$global:TotalCount</div><div class="metric-label">Total Checks</div></div>
            <div class="metric-card pass"><div class="metric-value">$global:PassCount</div><div class="metric-label">Passed</div></div>
            <div class="metric-card fix"><div class="metric-value">$global:FixCount</div><div class="metric-label">Fixed</div></div>
            <div class="metric-card warn"><div class="metric-value">$global:WarnCount</div><div class="metric-label">Warnings</div></div>
        </div>
        <table><thead><tr><th width="15%">CIS ID</th><th width="30%">Control Name</th><th width="15%">Status</th><th>Audit Finding / Action Details</th></tr></thead>
        <tbody>$global:TableRows</tbody></table>
    </div>
</body></html>
"@
Set-Content -Path $HtmlFile -Value $HtmlContent -Encoding UTF8

Write-Host "`n==================================================================" -ForegroundColor Cyan
# Generate PDF using native Microsoft Edge Headless engine
$EdgePath = "C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"
if (Test-Path $EdgePath) {
    Start-Process -FilePath $EdgePath -ArgumentList "--headless --print-to-pdf=`"$PdfFile`" `"$HtmlFile`"" -Wait -WindowStyle Hidden
    Write-Host " 📄 PDF Report : $PdfFile" -ForegroundColor Green
} else {
    Write-Host " 🌐 HTML Report: $HtmlFile" -ForegroundColor Yellow
    Write-Host " 💡 Open the HTML file in Chrome/Edge and choose Print -> Save as PDF." -ForegroundColor Yellow
}