#ifndef MyAppVersion
  #define MyAppVersion "1.0.4"
#endif
#ifndef PublishDir
  #define PublishDir "publish"
#endif
#ifndef OutputDir
  #define OutputDir "..\dist"
#endif

[Setup]
AppId={{8E4C7A92-3F1D-4B6A-9E82-51D90C4B7E11}
AppName=CCMonitor
AppVersion={#MyAppVersion}
AppPublisher=CCMonitor Contributors
DefaultDirName={autopf}\CCMonitor
DefaultGroupName=CCMonitor
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
OutputDir={#OutputDir}
OutputBaseFilename=CCMonitor-v{#MyAppVersion}-Windows-x64-Setup
SetupIconFile=Assets\app.ico
UninstallDisplayIcon={app}\CCMonitor.exe
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
CloseApplications=yes

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut / 创建桌面快捷方式"; GroupDescription: "Options:"
Name: "autostart"; Description: "Start in system tray on login / 开机自动在系统托盘常驻巡检"; GroupDescription: "Options:"

[Files]
Source: "{#PublishDir}\CCMonitor.exe"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\CCMonitor"; Filename: "{app}\CCMonitor.exe"
Name: "{autodesktop}\CCMonitor"; Filename: "{app}\CCMonitor.exe"; Tasks: desktopicon

[Registry]
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "CCMonitor"; ValueData: """{app}\CCMonitor.exe"" --background"; Flags: uninsdeletevalue; Tasks: autostart

[Run]
Filename: "{app}\CCMonitor.exe"; Description: "Launch CCMonitor / 立即启动 CCMonitor"; Flags: nowait postinstall skipifsilent
