#ifndef WireSiftVersion
  #error WireSiftVersion must be supplied by build.ps1
#endif
#ifndef WireSiftPayload
  #error WireSiftPayload must be supplied by build.ps1
#endif

[Setup]
AppId=morzelowski.WireSift
AppName=WireSift
AppVersion={#WireSiftVersion}
AppPublisher=WireSift
AppPublisherURL=https://github.com/morzelowski/WireSift
ArchitecturesAllowed=x64os
ArchitecturesInstallIn64BitMode=x64os
PrivilegesRequired=lowest
DefaultDirName={localappdata}\Programs\WireSift
DisableProgramGroupPage=yes
UninstallDisplayIcon={app}\WireSift.exe
OutputBaseFilename=WireSift-Setup-{#WireSiftVersion}-windows-x64
Compression=lzma2
SolidCompression=yes
WizardStyle=modern

[Languages]
Name: en; MessagesFile: "compiler:Default.isl"
Name: pl; MessagesFile: "compiler:Languages\Polish.isl"
Name: de; MessagesFile: "compiler:Languages\German.isl"
Name: fr; MessagesFile: "compiler:Languages\French.isl"
Name: pt_BR; MessagesFile: "compiler:Languages\BrazilianPortuguese.isl"

[Files]
Source: "{#WireSiftPayload}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{userprograms}\WireSift"; Filename: "{app}\WireSift.exe"; WorkingDir: "{app}"
