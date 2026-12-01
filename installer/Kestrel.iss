[Setup]
AppId={{508AAE45-1A8D-4AF4-9DA5-77632B892CB9}
AppName=Kestrel
AppVersion=0.1.0
AppPublisher=Nexaridev
AppPublisherURL=https://github.com/nexaridev/Kestrel
DefaultDirName={autopf}\Kestrel
DefaultGroupName=Kestrel
OutputDir=..\dist\installer
OutputBaseFilename=Kestrel-Setup-0.1.0-x64
Compression=lzma2
SolidCompression=yes
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=admin
MinVersion=10.0.19041
UninstallDisplayIcon={app}\Kestrel.exe

[Tasks]
Name: "sandbox"; Description: "Enable Windows Sandbox (Windows Pro/Enterprise/Education, may require restart)"; Flags: unchecked
Name: "desktopicon"; Description: "Create a desktop shortcut"; Flags: unchecked

[Files]
Source: "..\dist\Kestrel\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "..\dist\KestrelAgent\*"; DestDir: "{app}\agent"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{group}\Kestrel"; Filename: "{app}\Kestrel.exe"
Name: "{autodesktop}\Kestrel"; Filename: "{app}\Kestrel.exe"; Tasks: desktopicon

[Run]
Filename: "{app}\Kestrel.exe"; Description: "Open Kestrel"; Flags: nowait postinstall skipifsilent

[Code]
var
  SandboxRestartNeeded: Boolean;

procedure CurStepChanged(CurStep: TSetupStep);
var
  ExitCode: Integer;
begin
  if (CurStep = ssPostInstall) and WizardIsTaskSelected('sandbox') then
  begin
    if Exec(ExpandConstant('{sys}\dism.exe'), '/Online /Enable-Feature /FeatureName:Containers-DisposableClientVM /All /NoRestart', '', SW_HIDE, ewWaitUntilTerminated, ExitCode) then
    begin
      if ExitCode = 3010 then
        SandboxRestartNeeded := True
      else if ExitCode <> 0 then
        MsgBox('Windows Sandbox could not be enabled. Windows Pro/Enterprise/Education, virtualization support and administrator access are required. Kestrel static inspection remains available. DISM exit code ' + IntToStr(ExitCode), mbError, MB_OK);
    end
    else
      MsgBox('Could not start Windows feature setup. Enable Windows Sandbox through Windows Features.', mbError, MB_OK);
  end;
end;

function NeedRestart(): Boolean;
begin
  Result := SandboxRestartNeeded;
end;
