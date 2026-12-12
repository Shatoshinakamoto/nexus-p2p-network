; Inno Setup script for the P2P-AI Node Windows installer (per-user, no administrator rights).
;
; Purpose: install the PyInstaller one-folder build (p2p-node-manager.exe + p2pnode.exe) for the current user,
; add a Start menu shortcut that opens the Node Manager with its tray icon, and optionally start it at sign-in.
; Built by build.ps1:  ISCC.exe /DAppVersion=0.1.0 /DDistDir=<dist>\P2P-AI-Node /DNotices=<file> /DLicenseFile=<file>
;                      /O<output dir> installer.iss
; Inputs: the build folder (trusted: built from hash-pinned packages by build.ps1). Output: one setup .exe.
;
; Security choices (each also noted inline):
; - PrivilegesRequired=lowest: installs into the user's own %LOCALAPPDATA%\Programs, never asks for administrator
;   rights, and nothing runs elevated (least privilege, NIST AC-6; CIS "no unnecessary admin").
; - The node's data folder %LOCALAPPDATA%\P2P-AI-Node lives in the user's profile, whose default ACL gives access
;   only to that user, SYSTEM and Administrators, so the identity key, node.json and enroll.token are not readable
;   by other users (NIST SC-28, CWE-732). It is kept on uninstall so the node keeps its identity; the uninstaller
;   says where it is.
; - Autostart uses the per-user Run key (HKCU), not a service or scheduled task with higher rights.
; - No network access during install; nothing is downloaded. Ollama is not bundled: the installer only checks for it
;   and points to the official download page.
; - Code signing is done by build.ps1 with signtool before and after this step (the .exe files inside and the setup
;   itself); this script carries no signing secrets.

#ifndef AppVersion
  #error AppVersion must be passed: /DAppVersion=x.y.z
#endif
#ifndef DistDir
  #error DistDir must be passed: /DDistDir=<PyInstaller dist>\P2P-AI-Node
#endif
#ifndef Notices
  #error Notices must be passed: /DNotices=<THIRD-PARTY-NOTICES.txt>
#endif
#ifndef LicenseFile
  #error LicenseFile must be passed: /DLicenseFile=<repository LICENSE>
#endif
#ifndef OutputName
  #define OutputName "P2P-AI-Node-Setup-v" + AppVersion
#endif

#define AppName "P2P-AI Node"
#define ManagerExe "p2p-node-manager.exe"
; The shortcut, the autostart entry and the post-install run all pass the same fixed arguments:
;   --config "%LOCALAPPDATA%\P2P-AI-Node\node.json" --tray
; Nothing user-controlled reaches the command line.

[Setup]
; Fixed AppId: lets upgrades replace the previous version in place. Never change it.
AppId={{D9088300-5722-445E-B965-8971A6E8847C}
AppName={#AppName}
AppVersion={#AppVersion}
AppVerName={#AppName} {#AppVersion}
AppPublisher=P2P-AI
AppPublisherURL=https://github.com/Shatoshinakamoto/nexus-p2p-network
VersionInfoVersion={#AppVersion}
; SECURITY: per-user install, never elevated.
PrivilegesRequired=lowest
DefaultDirName={localappdata}\Programs\P2P-AI Node
DisableProgramGroupPage=yes
DisableDirPage=auto
LicenseFile={#LicenseFile}
OutputBaseFilename={#OutputName}
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
; 64-bit Windows 10/11 only (the Python build is x64).
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
UninstallDisplayIcon={app}\{#ManagerExe}
UninstallDisplayName={#AppName}
; Ask running copies to close before files are replaced.
CloseApplications=yes
RestartApplications=no
SetupLogging=yes

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Messages]
; Deprecation notice on the welcome page (ADR-025, 2026-11-17): the P2P-AI desktop app replaces the Node Manager.
; Fixed text; the installer still works so existing users can upgrade or repair until the removal release.
WelcomeLabel2=This installs the P2P-AI Node and its Node Manager on your computer.%n%nThe Node Manager is deprecated and will be removed in a later release. For new setups, use the P2P-AI desktop app instead.%n%nIt is recommended that you close all other applications before continuing.

[Tasks]
Name: "autostart"; Description: "Start {#AppName} when I sign in to Windows (starts the node too)"; Flags: unchecked

[Dirs]
; The node's data folder (config, identity key, enrollment token, logs). Kept on uninstall: it holds the node's
; identity, and deleting it would make the node a new peer to every gateway.
Name: "{localappdata}\P2P-AI-Node"; Flags: uninsneveruninstall

[Files]
Source: "{#DistDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "{#LicenseFile}"; DestDir: "{app}"; DestName: "LICENSE.txt"; Flags: ignoreversion
Source: "{#Notices}"; DestDir: "{app}"; DestName: "THIRD-PARTY-NOTICES.txt"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\{#AppName}"; Filename: "{app}\{#ManagerExe}"; Parameters: "--config ""{localappdata}\P2P-AI-Node\node.json"" --tray"; WorkingDir: "{localappdata}\P2P-AI-Node"; Comment: "Open the P2P-AI Node dashboard and tray icon"
Name: "{autoprograms}\{#AppName} - third-party notices"; Filename: "{app}\THIRD-PARTY-NOTICES.txt"

[Registry]
; SECURITY: per-user Run key only (no service, no elevated task). Removed on uninstall.
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "P2P-AI Node"; ValueData: """{app}\{#ManagerExe}"" --config ""{localappdata}\P2P-AI-Node\node.json"" --tray --start-node --no-browser"; Flags: uninsdeletevalue; Tasks: autostart

[Run]
Filename: "{app}\{#ManagerExe}"; Parameters: "--config ""{localappdata}\P2P-AI-Node\node.json"" --tray"; WorkingDir: "{localappdata}\P2P-AI-Node"; Description: "Open {#AppName} now"; Flags: postinstall nowait skipifsilent

[UninstallRun]
; Stop the manager and the node it started (/T ends the child process tree) before their files are removed.
; taskkill comes from System32 by full path (no PATH lookup, CWE-426). p2pnode.exe is not killed by name, so a node
; the user runs from somewhere else is left alone.
Filename: "{sys}\taskkill.exe"; Parameters: "/F /T /IM {#ManagerExe}"; Flags: runhidden; RunOnceId: "StopManager"

[Code]
{ Ollama runs the models. It is a separate program from its own publisher, so it is not bundled; tell the user if
  it looks missing. The check only looks at the usual per-user and machine-wide install folders. }
function OllamaFound(): Boolean;
begin
  Result := FileExists(ExpandConstant('{localappdata}\Programs\Ollama\ollama.exe')) or
            FileExists(ExpandConstant('{commonpf64}\Ollama\ollama.exe'));
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if (CurStep = ssPostInstall) and (not OllamaFound()) then
    SuppressibleMsgBox('Ollama was not found on this computer. The node needs it to run models.' + #13#10 + #13#10 +
      'Install it from https://ollama.com/download, then start the node from the dashboard.',
      mbInformation, MB_OK, IDOK);
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usPostUninstall then
    SuppressibleMsgBox('The node''s settings and identity key were kept in:' + #13#10 +
      ExpandConstant('{localappdata}\P2P-AI-Node') + #13#10 + #13#10 +
      'Delete that folder yourself if you will not use this node again.', mbInformation, MB_OK, IDOK);
end;
