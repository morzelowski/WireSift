#ifndef WireSiftVersion
  #error WireSiftVersion must be supplied by build.ps1
#endif
#ifndef WireSiftPayload
  #error WireSiftPayload must be supplied by build.ps1
#endif

#ifdef WireSiftHtml
  #define ProductId "morzelowski.WireSift.Html"
  #define ProductName "WireSift HTML"
  #define ProductFolder "WireSift HTML"
  #define ProductExe "WireSiftHtml.exe"
  #define ProductOutput "WireSift-HTML-Setup"
#else
  #define ProductId "morzelowski.WireSift"
  #define ProductName "WireSift"
  #define ProductFolder "WireSift"
  #define ProductExe "WireSift.exe"
  #define ProductOutput "WireSift-Setup"
#endif

[Setup]
AppId={#ProductId}
AppName={#ProductName}
AppVersion={#WireSiftVersion}
AppPublisher=WireSift
AppPublisherURL=https://github.com/morzelowski/WireSift
ArchitecturesAllowed=x64os
ArchitecturesInstallIn64BitMode=x64os
PrivilegesRequired=lowest
DefaultDirName={localappdata}\Programs\{#ProductFolder}
DisableProgramGroupPage=yes
UninstallDisplayIcon={app}\{#ProductExe}
OutputBaseFilename={#ProductOutput}-{#WireSiftVersion}-windows-x64
Compression=lzma2
SolidCompression=yes
WizardStyle=modern

[Languages]
Name: en; MessagesFile: "compiler:Default.isl"
Name: pl; MessagesFile: "compiler:Languages\Polish.isl"
Name: de; MessagesFile: "compiler:Languages\German.isl"
Name: fr; MessagesFile: "compiler:Languages\French.isl"
Name: pt_BR; MessagesFile: "compiler:Languages\BrazilianPortuguese.isl"

#ifdef WireSiftHtml
[InstallDelete]
Type: filesandordirs; Name: "{app}\Chromium"; Check: HasInstalledChromium
Type: filesandordirs; Name: "{app}\licenses\Chromium"; Check: HasInstalledChromium
  #ifndef WireSiftNativeCapture
Type: files; Name: "{app}\Runtime\_internal\wiresift\_native_capture.pyd"
  #endif
#endif

[Files]
Source: "{#WireSiftPayload}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{userprograms}\{#ProductName}"; Filename: "{app}\{#ProductExe}"; WorkingDir: "{app}"

#ifdef WireSiftHtml
[Code]
function HasInstalledChromium: Boolean;
begin
  Result := FileExists(ExpandConstant('{app}\licenses\Chromium\Payload.json'));
end;
#endif
