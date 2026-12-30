; BloodTest InnoSetup Windows Installer Script
#define AppName "BloodTest"
#define AppVersion "1.0.0"
#define AppPublisher "499apps"
#define AppURL "https://github.com/499apps/bloodtest"

[Setup]
AppId={{B100D7E5-7499-4A01-9F10-499000000001}
AppName={#AppName}
AppVersion={#AppVersion}
AppPublisher={#AppPublisher}
AppPublisherURL={#AppURL}
DefaultDirName={autopf}\BloodTest
DefaultGroupName=BloodTest
OutputBaseFilename=BloodTest-Setup-{#AppVersion}
Compression=lzma2
SolidCompression=yes
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=admin

[Files]
Source: "..\..\target\bloodtest.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\target\bloodtest-daemon.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\LICENSE"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\BloodTest Security Dashboard"; Filename: "{app}\bloodtest.exe"; Parameters: "ui"
Name: "{autodesktop}\BloodTest"; Filename: "{app}\bloodtest.exe"; Parameters: "ui"

[Registry]
; Explorer Context Menu: "Scan with BloodTest"
Root: HKCR; Subkey: "*\shell\BloodTestScan"; ValueType: string; ValueData: "Scan with BloodTest"; Flags: uninsdeletekey
Root: HKCR; Subkey: "*\shell\BloodTestScan\command"; ValueType: string; ValueData: """{app}\bloodtest.exe"" scan ""%1"""
Root: HKCR; Subkey: "Directory\shell\BloodTestScan"; ValueType: string; ValueData: "Scan with BloodTest"; Flags: uninsdeletekey
Root: HKCR; Subkey: "Directory\shell\BloodTestScan\command"; ValueType: string; ValueData: """{app}\bloodtest.exe"" scan ""%1"""
