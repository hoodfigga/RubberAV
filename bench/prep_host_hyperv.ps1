<#
.SYNOPSIS
    Host-side Hyper-V setup helper for RubberAV isolated red-team VM testing.
    Run in an elevated (Administrator) PowerShell on the HOST machine.
.EXAMPLE
    .\bench\prep_host_hyperv.ps1 -FixBoot
    .\bench\prep_host_hyperv.ps1 -FixBoot -DisableSecureBoot
    .\bench\prep_host_hyperv.ps1 -Finalize -GuestUser tester -GuestPass 'RubberTest123!'
#>
param(
    [string]$VMName = "",
    [switch]$FixBoot,
    [switch]$DisableSecureBoot,
    [switch]$Finalize,
    [string]$GuestUser = "tester",
    [string]$GuestPass = "RubberTest123!",
    [string]$SnapshotName = "CleanBase"
)

$ErrorActionPreference = 'Stop'

$id = [Security.Principal.WindowsIdentity]::GetCurrent()
$pr = New-Object Security.Principal.WindowsPrincipal($id)
if (-not $pr.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Run this script from an Administrator PowerShell window."
}

$allVms = @(Get-VM)
if ($allVms.Count -eq 0) {
    throw "No Hyper-V VMs found. Create one in Hyper-V Manager first."
}
if ([string]::IsNullOrWhiteSpace($VMName)) {
    if ($allVms.Count -eq 1) {
        $VMName = $allVms[0].Name
        Write-Host "Auto-selected VM: $VMName" -ForegroundColor Cyan
    } else {
        $names = ($allVms | ForEach-Object { $_.Name }) -join ', '
        throw "Multiple VMs exist ($names). Pass -VMName <name>."
    }
}

$vm = Get-VM -Name $VMName
Write-Host "Target VM: $($vm.Name) | Gen=$($vm.Generation) | State=$($vm.State)" -ForegroundColor Cyan

# Ensure current user is in Hyper-V Administrators so non-elevated sessions can drive test loops after re-login.
$hvGroup = "Hyper-V Administrators"
$me = "$env:COMPUTERNAME\$env:USERNAME"
$members = @(Get-LocalGroupMember -Group $hvGroup -ErrorAction SilentlyContinue | ForEach-Object { $_.Name })
if ($members -notcontains $me) {
    Add-LocalGroupMember -Group $hvGroup -Member $env:USERNAME
    Write-Host "[OK] Added $env:USERNAME to '$hvGroup' (takes effect in new terminals after Windows sign-out/sign-in)." -ForegroundColor Green
}

Enable-VMIntegrationService -VMName $VMName -Name "Guest Service Interface" -ErrorAction SilentlyContinue
Write-Host "[OK] Enabled VMBus Guest Service Interface." -ForegroundColor Green

if ($FixBoot) {
    if ($vm.State -ne 'Off') {
        Write-Host "Stopping VM to adjust firmware/hardware..."
        Stop-VM -Name $VMName -TurnOff -Force
    }
    Set-VMMemory -VMName $VMName -StartupBytes 4GB -DynamicMemoryEnabled $false
    Set-VMProcessor -VMName $VMName -Count ([Math]::Max(2, [Math]::Min(4, [Environment]::ProcessorCount / 2)))
    if ($vm.Generation -eq 2) {
        $dvd = Get-VMDvdDrive -VMName $VMName | Select-Object -First 1
        if ($dvd -and $dvd.Path) {
            Set-VMFirmware -VMName $VMName -FirstBootDevice $dvd
            Write-Host "[OK] Set SCSI DVD ($($dvd.Path)) as first boot device." -ForegroundColor Green
        } else {
            Write-Warning "No ISO attached to VM DVD drive. Attach your Windows ISO in Hyper-V Settings."
        }
        if ($DisableSecureBoot) {
            Set-VMFirmware -VMName $VMName -EnableSecureBoot Off
            Write-Host "[OK] Secure Boot disabled (for custom/non-MS ISOs)." -ForegroundColor Yellow
        } else {
            Set-VMFirmware -VMName $VMName -EnableSecureBoot On -SecureBootTemplate 'MicrosoftWindows'
            Set-VMKeyProtector -VMName $VMName -NewLocalKeyProtector -ErrorAction SilentlyContinue
            Enable-VMTPM -VMName $VMName -ErrorAction SilentlyContinue
            Write-Host "[OK] Enabled Secure Boot (MicrosoftWindows) + vTPM for Windows 11." -ForegroundColor Green
        }
    }
    Start-VM -Name $VMName
    Write-Host "`nVM started! Open Hyper-V Connect window immediately and press SPACE/ENTER when 'Press any key to boot from CD or DVD...' appears." -ForegroundColor Yellow
    exit 0
}

if ($Finalize) {
    # 1. Air-gap completely
    Disconnect-VMNetworkAdapter -VMName $VMName -ErrorAction SilentlyContinue
    Write-Host "[OK] Disconnected VM network adapter (air-gapped)." -ForegroundColor Green

    if ($vm.State -ne 'Running') {
        Start-VM -Name $VMName
        Start-Sleep -Seconds 8
    }

    # 2. Configure guest via PowerShell Direct (no network needed)
    $sec = ConvertTo-SecureString $GuestPass -AsPlainText -Force
    $cred = New-Object System.Management.Automation.PSCredential($GuestUser, $sec)
    Write-Host "Configuring guest via PowerShell Direct (user=$GuestUser)..."
    Invoke-Command -VMName $VMName -Credential $cred -ScriptBlock {
        New-Item -Path 'C:\RubberTest' -ItemType Directory -Force | Out-Null
        Set-ExecutionPolicy -Scope LocalMachine -ExecutionPolicy Bypass -Force -ErrorAction SilentlyContinue
        try {
            Set-MpPreference -DisableRealtimeMonitoring $true -DisableBehaviorMonitoring $true -DisableIOAVProtection $true -DisableScriptScanning $true -ErrorAction Stop
            Write-Output "DEFENDER_DISABLED=OK"
        } catch {
            Write-Output "DEFENDER_WARN=$($_.Exception.Message) (turn off Tamper Protection in Windows Security UI inside VM first)"
        }
    }

    # 3. Take clean golden checkpoint
    Get-VMSnapshot -VMName $VMName -Name $SnapshotName -ErrorAction SilentlyContinue | Remove-VMSnapshot -Confirm:$false
    Checkpoint-VM -Name $VMName -SnapshotName $SnapshotName
    Write-Host "`n[DONE] Saved golden checkpoint '$SnapshotName' on air-gapped VM '$VMName'." -ForegroundColor Green
    Write-Host "Run a live red-team round anytime with: .\bench\run_vm_loop.ps1 -VMName `"$VMName`"" -ForegroundColor Cyan
}
