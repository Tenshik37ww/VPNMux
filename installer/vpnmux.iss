; Inno Setup 6.3+ — установщик vpnmux (Windows x64).
; Перед компиляцией выполните: cargo tauri build  (получится src-tauri\target\release\vpnmux-app.exe)
; Компиляция: открыть файл в Inno Setup Compiler -> Build -> Compile (Ctrl+F9). Результат: installer\output\

#define MyAppName "vpnmux"
#define MyAppVersion "0.1.0"
#define MyAppPublisher "Tenshik37ww"
#define MyAppURL "https://github.com/Tenshik37ww/VPNMux"
#define MyAppExeName "vpnmux-app.exe"
#define BuildDir "..\src-tauri\target\release"

[Setup]
; Уникальный идентификатор приложения. НЕ МЕНЯЙТЕ его между версиями — по нему работают обновление и удаление.
AppId={{787AAB55-D4E6-45BA-B901-BB12E7D07225}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppVerName={#MyAppName} {#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
AppSupportURL={#MyAppURL}
AppUpdatesURL={#MyAppURL}
DefaultDirName={autopf}\{#MyAppName}
DefaultGroupName={#MyAppName}
DisableProgramGroupPage=yes
OutputDir=output
OutputBaseFilename=vpnmux-setup-{#MyAppVersion}
SetupIconFile=..\src-tauri\icons\icon.ico
UninstallDisplayIcon={app}\{#MyAppExeName}
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
; приложению нужны права администратора (TUN, маршруты, брандмауэр)
PrivilegesRequired=admin
; сборка x86_64 (на Windows ARM64 работает через эмуляцию)
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
; закрыть запущенное приложение при обновлении
CloseApplications=yes
RestartApplications=no

[Languages]
Name: "russian"; MessagesFile: "compiler:Languages\Russian.isl"
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Files]
; Интерфейс и иконки уже вшиты в exe, отдельные файлы не нужны
Source: "{#BuildDir}\{#MyAppExeName}"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "{cm:LaunchProgram,{#MyAppName}}"; Flags: nowait postinstall skipifsilent

[UninstallRun]
; снять блокировку kill-switch, если она осталась включённой
Filename: "{app}\{#MyAppExeName}"; Parameters: "--ks-off"; Flags: runhidden; RunOnceId: "vpnmux_ks_off"

[UninstallDelete]
; загруженные компоненты и служебное состояние
Type: filesandordirs; Name: "{commonappdata}\vpnmux"

[Code]
const
  WebView2Guid = '{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}';

function WebView2Installed: Boolean;
var
  V: String;
begin
  Result := False;
  if RegQueryStringValue(HKLM, 'SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\' + WebView2Guid, 'pv', V) then
    Result := (V <> '') and (V <> '0.0.0.0');
  if (not Result) and RegQueryStringValue(HKCU, 'Software\Microsoft\EdgeUpdate\Clients\' + WebView2Guid, 'pv', V) then
    Result := (V <> '') and (V <> '0.0.0.0');
end;

function InitializeSetup: Boolean;
begin
  Result := True;
  if not WebView2Installed then
    if MsgBox('Не найден Microsoft Edge WebView2 Runtime — без него окно приложения не откроется.' + #13#10 +
              'Он входит в Windows 11 и актуальную Windows 10; при необходимости скачайте его на microsoft.com (Evergreen Runtime).' + #13#10#13#10 +
              'Продолжить установку?', mbConfirmation, MB_YESNO) = IDNO then
      Result := False;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usPostUninstall then
    if MsgBox('Удалить также сохранённые профили и настройки (включая ключи)?', mbConfirmation, MB_YESNO or MB_DEFBUTTON2) = IDYES then
      DelTree(ExpandConstant('{userappdata}\app.vpnmux.client'), True, True, True);
end;
