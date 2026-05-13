#define MyAppName "ZMFF"
#define MyAppPublisher "ZMFF"
#define MyAppVersion "0.2.0"

#ifndef SourceDir
#define SourceDir "..\dist"
#endif

#ifndef OutputDir
#define OutputDir "output"
#endif

[Setup]
AppId={{43D42F0D-4818-489A-B5BF-282D27603F6A}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
DefaultDirName={localappdata}\Programs\ZMFF
DefaultGroupName=ZMFF
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
OutputDir={#OutputDir}
OutputBaseFilename=ZMFF-Setup
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
UninstallDisplayIcon={app}\ZMFF-Web.exe
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Files]
Source: "{#SourceDir}\ZMFF-Web.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#SourceDir}\ZMFF-CLI.exe"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\ZMFF Web UI"; Filename: "{app}\ZMFF-Web.exe"; WorkingDir: "{app}"
Name: "{group}\ZMFF CLI"; Filename: "{app}\ZMFF-CLI.exe"; WorkingDir: "{app}"
Name: "{group}\Uninstall ZMFF"; Filename: "{uninstallexe}"
Name: "{autodesktop}\ZMFF Web UI"; Filename: "{app}\ZMFF-Web.exe"; WorkingDir: "{app}"; Tasks: desktopicon

[Run]
Filename: "{app}\ZMFF-Web.exe"; Description: "Launch ZMFF Web UI"; Flags: nowait postinstall skipifsilent
