#define MyAppName "RubberAV"
#define MyAppVersion "1.4.0"
#define MyAppPublisher "RubberAV (Open-Source AGPL-3.0)"
#define MyAppURL "https://github.com/hoodfigga/RubberAV"
#define MyAppExeName "rubber.exe"

[Setup]
AppId={{8E9B3C41-72A4-4F1D-9C6E-5A2F1B8D4E01}}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppVerName={#MyAppName} {#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
AppSupportURL={#MyAppURL}/issues
AppUpdatesURL={#MyAppURL}/releases
DefaultDirName={autopf}\{#MyAppName}
DefaultGroupName={#MyAppName}
DisableProgramGroupPage=yes
LicenseFile=..\LICENSE
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir=..\dist
OutputBaseFilename=RubberAV-{#MyAppVersion}-Setup
SetupIconFile=..\assets\rubber.ico
UninstallDisplayIcon={app}\{#MyAppExeName}
UninstallDisplayName={#MyAppName} {#MyAppVersion}
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern
CloseApplications=force
RestartApplications=no

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "autostart"; Description: "Auto-launch RubberAV system tray at Windows startup (recommended)"
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"

[Files]
Source: "..\target\release\{#MyAppExeName}"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\LICENSE"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\README.md"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Parameters: "app --show"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Parameters: "app --show"; Tasks: desktopicon

[Registry]
; Auto-launch silent tray UI at Windows login for all users (no UAC prompt on login).
Root: HKLM; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "RubberAV"; ValueData: """{app}\{#MyAppExeName}"" app --arm"; Flags: uninsdeletevalue; Tasks: autostart

[Run]
; 1. Install or upgrade the LOCAL SYSTEM Windows Service (1s/2s/5s SCM crash-recovery + hardened DACL).
Filename: "{app}\{#MyAppExeName}"; Parameters: "service install"; StatusMsg: "Installing RubberAV LOCAL SYSTEM protection service..."; Flags: runhidden waituntilterminated
; 2. Start real-time protection immediately by default (File Shield + Auto-Quarantine + Behavior + 12-provider ETW + Ransomware Rollback + WFP).
Filename: "{app}\{#MyAppExeName}"; Parameters: "service start"; StatusMsg: "Starting RubberAV real-time protection service..."; Flags: runhidden waituntilterminated
; 3. Launch silent tray UI in the user's desktop session with zero UAC prompt.
Filename: "{app}\{#MyAppExeName}"; Parameters: "app --arm"; Description: "Launch RubberAV in system tray"; Flags: nowait postinstall runasoriginaluser

[UninstallRun]
Filename: "{app}\{#MyAppExeName}"; Parameters: "service stop"; Flags: runhidden waituntilterminated; RunOnceId: "RubberAVStopSvc"
Filename: "{app}\{#MyAppExeName}"; Parameters: "service uninstall"; Flags: runhidden waituntilterminated; RunOnceId: "RubberAVUninstSvc"
Filename: "{sys}\taskkill.exe"; Parameters: "/F /IM {#MyAppExeName}"; Flags: runhidden waituntilterminated; RunOnceId: "RubberAVKillTray"

[Code]
function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  ResultCode: Integer;
  ExistingExe: String;
begin
  // Gracefully stop the LOCAL SYSTEM service (waits up to 5s for SERVICE_STOPPED so SCM
  // crash-recovery does not respawn rubber.exe mid-upgrade), then close any user tray UI.
  ExistingExe := ExpandConstant('{app}\{#MyAppExeName}');
  if FileExists(ExistingExe) then
    Exec(ExistingExe, 'service stop', '', SW_HIDE, ewWaitUntilTerminated, ResultCode)
  else
    Exec(ExpandConstant('{sys}\sc.exe'), 'stop RubberAV', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec(ExpandConstant('{sys}\taskkill.exe'), '/F /IM {#MyAppExeName}', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Sleep(400);
  Result := '';
end;
