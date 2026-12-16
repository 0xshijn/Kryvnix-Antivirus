; Kryvnix Antivirus — Inno Setup Windows Installer Script (Inno Setup 6)
; Build tu thu muc goc du an, sau khi publish vao publish\win-x64:
;   iscc installer\KryvnixAntivirus.iss
;   iscc "/DMyAppVersion=3.0.0" installer\KryvnixAntivirus.iss   (CI truyen phien ban tu tag)

#define MyAppName "Kryvnix Antivirus"
#ifndef MyAppVersion
  #define MyAppVersion "3.0.0"
#endif
#define MyAppPublisher "Kryvnix Security"
#define MyAppURL "https://github.com/0xshijn/Kryvnix-Antivirus"
#define MyAppExeName "KryvnixAntivirus.exe"

[Setup]
AppId={{7E8E6E74-9F42-4B55-9D5E-1A2B3C4D5E6F}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
DefaultDirName={autopf}\{#MyAppName}
DefaultGroupName={#MyAppName}
DisableProgramGroupPage=yes
OutputDir=output
OutputBaseFilename=KryvnixAntivirus-Setup-v{#MyAppVersion}-win-x64
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequiredOverridesAllowed=dialog

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "Create a Desktop shortcut"; GroupDescription: "Additional icons:"

[Files]
Source: "..\publish\win-x64\KryvnixAntivirus.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\engine\bin\kryvnix_engine.exe"; DestDir: "{app}"; Flags: ignoreversion skipifsourcedoesntexist
Source: "..\samples\*"; DestDir: "{app}\samples"; Flags: ignoreversion recursesubdirs
Source: "..\demo\*"; DestDir: "{app}\demo"; Excludes: "_src\*"; Flags: ignoreversion recursesubdirs skipifsourcedoesntexist
Source: "..\help\*"; DestDir: "{app}\help"; Flags: ignoreversion recursesubdirs skipifsourcedoesntexist

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"
Name: "{group}\Hướng dẫn sử dụng {#MyAppName}"; Filename: "{app}\help\KryvnixHelp.html"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "Launch {#MyAppName}"; Flags: nowait postinstall skipifsilent
