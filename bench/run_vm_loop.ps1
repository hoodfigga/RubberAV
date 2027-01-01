<#
.SYNOPSIS
    Host orchestrator for one full air-gapped Hyper-V red-team round:
    Revert CleanBase -> Push RubberAV-1.4.0-Setup.exe & suite over VMBus -> Run -> Pull JSON scorecard.
#>
param(
    [string]$VMName = "RubberTestVM",
    [string]$SnapshotName = "CleanBase",
    [string]$GuestUser = "RubberAV",
    [string]$GuestPass = "RubberTest123!",
    [string]$Installer = (Join-Path $PSScriptRoot '..\dist\RubberAV-1.4.0-Setup.exe'),
    [string]$OutReport = (Join-Path $PSScriptRoot 'last_vm_report.json')
)

$ErrorActionPreference = 'Stop'
if (-not (Test-Path $Installer)) { throw "Installer missing: $Installer" }
$suiteLocal = Join-Path $PSScriptRoot 'vm_redteam_suite.ps1'

Write-Host "[1/5] Reverting '$VMName' to checkpoint '$SnapshotName'..." -ForegroundColor Cyan
Restore-VMSnapshot -VMName $VMName -Name $SnapshotName -Confirm:$false
if ((Get-VM -Name $VMName).State -ne 'Running') {
    Start-VM -Name $VMName
}

$sec = ConvertTo-SecureString $GuestPass -AsPlainText -Force
$cred = New-Object System.Management.Automation.PSCredential($GuestUser, $sec)

Write-Host "[2/5] Waiting for PowerShell Direct over VMBus..." -ForegroundColor Cyan
$ready = $false
for ($i = 0; $i -lt 30; $i++) {
    try {
        $pong = Invoke-Command -VMName $VMName -Credential $cred -ScriptBlock { 'PONG' } -ErrorAction Stop
        if ($pong -eq 'PONG') { $ready = $true; break }
    } catch { Start-Sleep -Seconds 2 }
}
if (-not $ready) { throw "Timed out waiting for PowerShell Direct on '$VMName'." }

Write-Host "[3/5] Pushing installer and red-team suite over VMBus (zero network)..." -ForegroundColor Cyan
Copy-VMFile -VMName $VMName -SourcePath (Resolve-Path $Installer).Path -DestinationPath 'C:\RubberTest\RubberAV-1.4.0-Setup.exe' -FileSource Host -CreateFullPath -Force
Copy-VMFile -VMName $VMName -SourcePath (Resolve-Path $suiteLocal).Path -DestinationPath 'C:\RubberTest\vm_redteam_suite.ps1' -FileSource Host -CreateFullPath -Force

Write-Host "[4/5] Executing 6-tier live red-team suite inside '$VMName'..." -ForegroundColor Yellow
Invoke-Command -VMName $VMName -Credential $cred -ScriptBlock {
    param($u)
    & 'C:\RubberTest\vm_redteam_suite.ps1' -TestUser $u
} -ArgumentList $GuestUser

Write-Host "[5/5] Pulling JSON scorecard back to host..." -ForegroundColor Cyan
$jsonText = Invoke-Command -VMName $VMName -Credential $cred -ScriptBlock {
    Get-Content 'C:\RubberTest\report.json' -Raw
}
[IO.File]::WriteAllText($OutReport, $jsonText)

$r = $jsonText | ConvertFrom-Json
$t1Total = @($r.tier1_realtime_drops).Count
$t1Hit = @($r.tier1_realtime_drops | Where-Object { $_.auto_quarantined }).Count
$t1Missed = @($r.tier1_realtime_drops | Where-Object { -not $_.auto_quarantined } | ForEach-Object { "$($_.name)($($_.fallback_severity):$($_.fallback_score))" })
$t2Missed = @($r.tier2_live_behavior_etw.checks | Where-Object { -not $_.detected } | ForEach-Object { $_.name })
$t3Missed = @($r.tier3_live_memscan.checks | Where-Object { -not $_.detected } | ForEach-Object { "$($_.mode)(score=$($_.score))" })

Write-Host "`n================ RubberAV Live VM Red-Team Scorecard ================" -ForegroundColor Yellow
Write-Host ("  Tier 0 Install/Service  : exit={0} svc={1} etw={2} watch={3} ransom={4}" -f $r.tier0_install.installer_exit_code, $r.tier0_install.service_status, $r.tier0_install.etw_active, $r.tier0_install.watched_dirs, $r.tier0_install.ransom_dirs)
Write-Host ("  Tier 1 RT Auto-Quar     : {0}/{1} quarantined{2}" -f $t1Hit, $t1Total, $(if ($t1Missed.Count) { " | MISSED: " + ($t1Missed -join ', ') } else { "" }))
Write-Host ("  Tier 2 Live Beh + ETW   : {0}/{1} detected (delta={2}){3}" -f $r.tier2_live_behavior_etw.detected_count, $r.tier2_live_behavior_etw.total_attacks, $r.tier2_live_behavior_etw.alerts_delta, $(if ($t2Missed.Count) { " | MISSED: " + ($t2Missed -join ', ') } else { "" }))
Write-Host ("  Tier 3 Live Memscan     : {0}/{1} detected{2}" -f $r.tier3_live_memscan.detected_count, $r.tier3_live_memscan.total_tests, $(if ($t3Missed.Count) { " | MISSED: " + ($t3Missed -join ', ') } else { "" }))
Write-Host ("  Tier 4 Live Ransomware  : {0}/{1} docs restored intact (alerts={2})" -f $r.tier4_live_ransomware.restored_intact, $r.tier4_live_ransomware.total_docs, $r.tier4_live_ransomware.ransom_alerts_delta)
Write-Host ("  Tier 5 Self-Protection  : std_stop_blocked={0} std_proc_blocked={1} scm_respawn={2} (etw={3})" -f $r.tier5_self_protection.non_admin_sc_stop_blocked, $r.tier5_self_protection.non_admin_openprocess_blocked, $r.tier5_self_protection.scm_respawned, $r.tier5_self_protection.etw_active_after_respawn)
Write-Host ("  Tier 6 Clean FP & RAM   : {0} FPs (ps={1}, sys32={2}/{3}) | Service RAM = {4} MiB" -f $r.tier6_clean_fp_and_perf.false_positives, $r.tier6_clean_fp_and_perf.ps_module_fps, $r.tier6_clean_fp_and_perf.sys32_exe_fps, $r.tier6_clean_fp_and_perf.sys32_exe_scanned, $r.tier6_clean_fp_and_perf.service_ram_mb)
Write-Host "=====================================================================" -ForegroundColor Yellow
Write-Host "Full JSON saved -> $OutReport"
