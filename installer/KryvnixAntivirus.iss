; Kryvnix Antivirus — Inno Setup Windows Installer Script (Inno Setup 6.1+)
; Tu dong kiem tra, tai ve va cai dat cac thu vien he thong con thieu:
;   - .NET 10 Desktop Runtime (x64)
;   - Microsoft Visual C++ 2015-2022 Redistributable (x64, >= 14.44)
;
; Build tu thu muc goc du an sau khi publish:
;   dotnet publish desktop/KryvnixAntivirus.Desktop/KryvnixAntivirus.Desktop.csproj -c Release -r win-x64 --self-contained false -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -o publish/win-x64-fdd
;   iscc "/DMyAppVersion=3.1.0" installer\KryvnixAntivirus.iss

#define MyAppName "Kryvnix Antivirus"
#ifndef MyAppVersion
  #define MyAppVersion "3.1.0"
#endif
#ifndef MyAppSourceDir
  #define MyAppSourceDir "..\publish\win-x64-fdd"
#endif
#define MyAppPublisher "Kryvnix Security"
#define MyAppURL "https://github.com/0xshijn/Kryvnix-Antivirus"
#define MyAppExeName "KryvnixAntivirus.exe"

#define DotNet10DesktopUrl "https://aka.ms/dotnet/10.0/windowsdesktop-runtime-win-x64.exe"
#define DotNet10DesktopFile "windowsdesktop-runtime-10-win-x64.exe"
#define VcRedistX64Url "https://aka.ms/vs/17/release/vc_redist.x64.exe"
#define VcRedistX64File "vc_redist.x64.exe"

[Setup]
AppId={{7E8E6E74-9F42-4B55-9D5E-1A2B3C4D5E6F}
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
OutputDir=output
OutputBaseFilename=KryvnixAntivirus-Setup-v{#MyAppVersion}-win-x64
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
MinVersion=10.0.17763
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=admin
CloseApplications=force
RestartApplications=no
UninstallDisplayIcon={app}\{#MyAppExeName}

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Types]
Name: "full"; Description: "Full installation (App + Native C++ Engine + Demo & Samples)"
Name: "compact"; Description: "Compact installation (Desktop App only)"
Name: "custom"; Description: "Custom installation"; Flags: iscustom

[Components]
Name: "core"; Description: "Kryvnix Antivirus Desktop App (.NET 10 WPF)"; Types: full compact custom; Flags: fixed
Name: "engine"; Description: "Native C++20 Scanning Engine (kryvnix_engine.exe)"; Types: full
Name: "samples"; Description: "Demo Sandbox & 7-Step PE Analysis Samples (demo/, samples/)"; Types: full
Name: "help"; Description: "Offline User Guide (help/KryvnixHelp.html)"; Types: full compact

[Tasks]
Name: "desktopicon"; Description: "Create a Desktop shortcut"; GroupDescription: "Additional icons:"

[Files]
Source: "{#MyAppSourceDir}\KryvnixAntivirus.exe"; DestDir: "{app}"; Components: core; Flags: ignoreversion
Source: "..\engine\bin\kryvnix_engine.exe"; DestDir: "{app}"; Components: engine; Flags: ignoreversion skipifsourcedoesntexist
Source: "..\samples\*"; DestDir: "{app}\samples"; Components: samples; Flags: ignoreversion recursesubdirs
Source: "..\demo\*"; DestDir: "{app}\demo"; Excludes: "_src\*"; Components: samples; Flags: ignoreversion recursesubdirs skipifsourcedoesntexist
Source: "..\help\*"; DestDir: "{app}\help"; Components: help; Flags: ignoreversion recursesubdirs skipifsourcedoesntexist

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"
Name: "{group}\Hướng dẫn sử dụng {#MyAppName}"; Filename: "{app}\help\KryvnixHelp.html"; Components: help
Name: "{group}\Gỡ cài đặt {#MyAppName}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "Launch {#MyAppName}"; Flags: nowait postinstall skipifsilent runasoriginaluser

[Code]
var
  DownloadPage: TDownloadWizardPage;
  NeedDotNet10: Boolean;
  NeedVcRedist: Boolean;

function HasDotNet10InRegistry(RootKey: Integer): Boolean;
var
  SubKey: String;
  Names: TArrayOfString;
  I: Integer;
  Val: Cardinal;
begin
  Result := False;
  SubKey := 'SOFTWARE\dotnet\Setup\InstalledVersions\x64\sharedfx\Microsoft.WindowsDesktop.App';
  if RegGetValueNames(RootKey, SubKey, Names) then
  begin
    for I := 0 to GetArrayLength(Names) - 1 do
    begin
      if Pos('10.', Names[I]) = 1 then
      begin
        if RegQueryDWordValue(RootKey, SubKey, Names[I], Val) and (Val = 1) then
        begin
          Result := True;
          Exit;
        end;
      end;
    end;
  end;
end;

function HasDotNet10OnDisk: Boolean;
var
  FindRec: TFindRec;
begin
  Result := False;
  if FindFirst(ExpandConstant('{commonpf64}\dotnet\shared\Microsoft.WindowsDesktop.App\10.*'), FindRec) then
  begin
    try
      repeat
        if (FindRec.Attributes and FILE_ATTRIBUTE_DIRECTORY) <> 0 then
        begin
          Result := True;
          Exit;
        end;
      until not FindNext(FindRec);
    finally
      FindClose(FindRec);
    end;
  end;
end;

function IsDotNet10DesktopInstalled: Boolean;
begin
  Result := HasDotNet10InRegistry(HKLM32) or HasDotNet10InRegistry(HKLM64) or HasDotNet10OnDisk;
end;

function IsVcRedist2022Installed: Boolean;
var
  Installed, Major, Minor: Cardinal;
begin
  Result := False;
  if RegQueryDWordValue(HKLM64, 'SOFTWARE\Microsoft\VisualStudio\14.0\VC\Runtimes\x64', 'Installed', Installed) and (Installed = 1) then
  begin
    if RegQueryDWordValue(HKLM64, 'SOFTWARE\Microsoft\VisualStudio\14.0\VC\Runtimes\x64', 'Major', Major) and
       RegQueryDWordValue(HKLM64, 'SOFTWARE\Microsoft\VisualStudio\14.0\VC\Runtimes\x64', 'Minor', Minor) then
    begin
      if (Major > 14) or ((Major = 14) and (Minor >= 44)) then
        Result := True;
    end;
  end;
end;

procedure RefreshPrerequisites;
begin
  NeedDotNet10 := not IsDotNet10DesktopInstalled;
  NeedVcRedist := WizardIsComponentSelected('engine') and (not IsVcRedist2022Installed);
end;

function OnDownloadProgress(const Url, FileName: String; const Progress, ProgressMax: Int64): Boolean;
begin
  if Progress = ProgressMax then
    Log('Successfully downloaded ' + FileName + ' (' + IntToStr(ProgressMax) + ' bytes)');
  Result := True;
end;

procedure InitializeWizard;
begin
  DownloadPage := CreateDownloadPage(
    'Đang tải các thư viện hệ thống còn thiếu',
    'Vui lòng đợi trong khi trình cài đặt tải các gói runtime cần thiết từ Microsoft...',
    @OnDownloadProgress);
  DownloadPage.ShowBaseNameInsteadOfUrl := True;
end;

function UpdateReadyMemo(Space, NewLine, MemoUserInfoInfo, MemoDirInfo, MemoTypeInfo, MemoComponentsInfo, MemoGroupInfo, MemoTasksInfo: String): String;
var
  S: String;
begin
  RefreshPrerequisites;
  S := '';
  if MemoDirInfo <> '' then
    S := S + MemoDirInfo + NewLine + NewLine;
  if MemoTypeInfo <> '' then
    S := S + MemoTypeInfo + NewLine + NewLine;
  if MemoComponentsInfo <> '' then
    S := S + MemoComponentsInfo + NewLine + NewLine;
  if MemoGroupInfo <> '' then
    S := S + MemoGroupInfo + NewLine + NewLine;
  if MemoTasksInfo <> '' then
    S := S + MemoTasksInfo + NewLine + NewLine;

  S := S + 'Kiểm tra thư viện hệ thống (Runtime Prerequisites):' + NewLine;
  if NeedDotNet10 then
    S := S + Space + '• .NET 10 Desktop Runtime (x64): Chưa có -> sẽ tự động tải về và cài đặt' + NewLine
  else
    S := S + Space + '• .NET 10 Desktop Runtime (x64): Đã cài đặt sẵn' + NewLine;

  if WizardIsComponentSelected('engine') then
  begin
    if NeedVcRedist then
      S := S + Space + '• Visual C++ 2015-2022 Redistributable (x64): Chưa có / cần cập nhật -> sẽ tự động tải về và cài đặt' + NewLine
    else
      S := S + Space + '• Visual C++ 2015-2022 Redistributable (x64): Đã cài đặt sẵn' + NewLine;
  end;

  Result := S;
end;

function NextButtonClick(CurPageID: Integer): Boolean;
begin
  Result := True;
  if CurPageID = wpReady then
  begin
    RefreshPrerequisites;
    if NeedDotNet10 or NeedVcRedist then
    begin
      DownloadPage.Clear;
      if NeedDotNet10 then
        DownloadPage.Add('{#DotNet10DesktopUrl}', '{#DotNet10DesktopFile}', '');
      if NeedVcRedist then
        DownloadPage.Add('{#VcRedistX64Url}', '{#VcRedistX64File}', '');

      DownloadPage.Show;
      try
        try
          DownloadPage.Download;
          Result := True;
        except
          if DownloadPage.AbortedByUser then
            Log('Prerequisite download aborted by user.')
          else
            SuppressibleMsgBox(
              'Không thể tải thư viện hệ thống còn thiếu (' + DownloadPage.LastBaseNameOrUrl + ').' + #13#10 +
              'Chi tiết: ' + GetExceptionMessage + #13#10#13#10 +
              'Vui lòng kiểm tra kết nối Internet và thử lại, hoặc tải bản portable KryvnixAntivirus.exe từ GitHub Releases.',
              mbCriticalError, MB_OK, IDOK);
          Result := False;
        end;
      finally
        DownloadPage.Hide;
      end;
    end;
  end;
end;

function InstallPrerequisite(const DisplayName, ExePath, Params: String; var NeedsRestart: Boolean): String;
var
  ResultCode: Integer;
begin
  Result := '';
  WizardForm.PreparingLabel.Visible := True;
  WizardForm.PreparingLabel.Caption := 'Đang cài đặt ' + DisplayName + '... Vui lòng đợi trong giây lát.';
  Log('Installing prerequisite: ' + DisplayName + ' (' + ExePath + ' ' + Params + ')');
  if not Exec(ExePath, Params, '', SW_HIDE, ewWaitUntilTerminated, ResultCode) then
  begin
    Result := 'Không thể chạy trình cài đặt ' + DisplayName + ' (mã lỗi hệ thống: ' + IntToStr(ResultCode) + ').';
    Exit;
  end;

  Log(DisplayName + ' exited with code ' + IntToStr(ResultCode));
  if ResultCode = 3010 then
  begin
    NeedsRestart := True;
  end
  else if (ResultCode <> 0) and (ResultCode <> 1638) and (ResultCode <> 1641) then
  begin
    Result := 'Cài đặt ' + DisplayName + ' thất bại (mã thoát: ' + IntToStr(ResultCode) + '). ' +
              'Vui lòng kiểm tra Windows Update hoặc thử cài lại với quyền Quản trị viên.';
  end;
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  DummyCode: Integer;
begin
  Result := '';

  // Stop any background native engine or tray instance so files can be updated cleanly
  Exec(ExpandConstant('{sys}\taskkill.exe'), '/F /IM kryvnix_engine.exe', '', SW_HIDE, ewWaitUntilTerminated, DummyCode);
  Exec(ExpandConstant('{sys}\taskkill.exe'), '/F /IM KryvnixAntivirus.exe', '', SW_HIDE, ewWaitUntilTerminated, DummyCode);

  if NeedDotNet10 then
  begin
    Result := InstallPrerequisite(
      '.NET 10 Desktop Runtime (x64)',
      ExpandConstant('{tmp}\{#DotNet10DesktopFile}'),
      '/install /quiet /norestart',
      NeedsRestart);
    if Result <> '' then Exit;
  end;

  if NeedVcRedist then
  begin
    Result := InstallPrerequisite(
      'Microsoft Visual C++ 2015-2022 Redistributable (x64)',
      ExpandConstant('{tmp}\{#VcRedistX64File}'),
      '/install /quiet /norestart',
      NeedsRestart);
    if Result <> '' then Exit;
  end;
end;
