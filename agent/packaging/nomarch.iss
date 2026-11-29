#define AppName "NOMARCH Agent"
#define AppVer "1.0.0"
; Server baked at build time. Override per deployment with:
;   ISCC.exe /DServer=https://nomarch.example.com nomarch.iss
#ifndef Server
  #define Server "http://localhost:8000"
#endif

[Setup]
AppId={{7B2E5C10-9A3D-4F6B-8E21-6F2A9C4D1B30}}
AppName={#AppName}
AppVersion={#AppVer}
AppPublisher=NOMARCH
AppPublisherURL={#Server}
DefaultDirName={autopf}\NOMARCH Agent
DisableProgramGroupPage=yes
DisableDirPage=yes
PrivilegesRequired=admin
OutputBaseFilename=NomarchAgentSetup
OutputDir=C:\Users\User\innobuild
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
UninstallDisplayName={#AppName}
UninstallDisplayIcon={app}\readme.txt

[Files]
Source: "readme.txt"; DestDir: "{app}"; Flags: ignoreversion

[Code]
var
  TokenPage: TInputQueryWizardPage;
  PasteButton: TNewButton;

function ParamToken(): String;
var i: Integer; s: String;
begin
  Result := '';
  for i := 1 to ParamCount do
  begin
    s := ParamStr(i);
    if Pos('/TOKEN=', Uppercase(s)) = 1 then
      Result := Copy(s, 8, Length(s));
  end;
end;

function EffectiveToken(): String;
begin
  Result := ParamToken();
  if Result = '' then
    Result := Trim(TokenPage.Values[0]);
end;

{ Server address: baked at build time via {#Server}, overridable at run time
  with /SERVER=https://host for fleet deploys against a different deployment. }
function EffectiveServer(): String;
var i: Integer; s: String;
begin
  Result := '{#Server}';
  for i := 1 to ParamCount do
  begin
    s := ParamStr(i);
    if Pos('/SERVER=', Uppercase(s)) = 1 then
      Result := Copy(s, 9, Length(s));
  end;
  while (Length(Result) > 0) and (Result[Length(Result)] = '/') do
    Result := Copy(Result, 1, Length(Result) - 1);
end;

{ Read the current clipboard text via PowerShell (Windows-only installer).
  Exec can't capture stdout, so write to a temp file and read it back. }
function GetClipboardText(): String;
var TmpFile: String; Code: Integer; S: AnsiString;
begin
  Result := '';
  TmpFile := ExpandConstant('{tmp}\nomarch-clip.txt');
  if Exec('powershell.exe',
      '-NoProfile -Command "Get-Clipboard | Out-File -Encoding ASCII -FilePath ''' + TmpFile + '''"',
      '', SW_HIDE, ewWaitUntilTerminated, Code) and (Code = 0) then
    if LoadStringFromFile(TmpFile, S) then
      Result := Trim(String(S));
end;

{ Enrollment tokens are secrets.token_urlsafe(24): 30-50 chars of A-Za-z0-9-_
  with no whitespace. Use that to decide whether clipboard text is safe to
  auto-fill (so we don't dump an unrelated paragraph into the field). }
function LooksLikeToken(const S: String): Boolean;
var i: Integer; c: Char;
begin
  Result := False;
  if (Length(S) < 16) or (Length(S) > 200) then Exit;
  for i := 1 to Length(S) do
  begin
    c := S[i];
    if not (((c >= 'A') and (c <= 'Z')) or ((c >= 'a') and (c <= 'z')) or
            ((c >= '0') and (c <= '9')) or (c = '-') or (c = '_')) then
      Exit;
  end;
  Result := True;
end;

procedure PasteButtonClick(Sender: TObject);
var Clip: String;
begin
  Clip := GetClipboardText();
  if Clip <> '' then
    TokenPage.Values[0] := Clip
  else
    MsgBox('The clipboard is empty. Copy the enrollment token from your NOMARCH dashboard first.', mbInformation, MB_OK);
end;

procedure InitializeWizard;
begin
  TokenPage := CreateInputQueryPage(wpWelcome,
    'Connect to your organization',
    'Enter your NOMARCH enrollment token',
    'Open your NOMARCH dashboard, go to Agents > Add an agent, and copy the enrollment token. It is pasted in for you automatically; if not, click Paste or press Ctrl+V. (Admins can skip this by running with /TOKEN=... /VERYSILENT.)');
  TokenPage.Add('Enrollment token:', False);
  if ParamToken() <> '' then
    TokenPage.Values[0] := ParamToken();

  { A visible Paste button next to the field, in case Ctrl+V is finicky. }
  PasteButton := TNewButton.Create(WizardForm);
  PasteButton.Parent := TokenPage.Surface;
  PasteButton.Caption := 'Paste';
  PasteButton.Width := ScaleX(75);
  PasteButton.Height := TokenPage.Edits[0].Height + ScaleY(2);
  PasteButton.Top := TokenPage.Edits[0].Top - ScaleY(1);
  PasteButton.Left := TokenPage.Edits[0].Left + TokenPage.Edits[0].Width - PasteButton.Width;
  PasteButton.OnClick := @PasteButtonClick;
  { Make room for the button so it doesn't overlap the edit text. }
  TokenPage.Edits[0].Width := TokenPage.Edits[0].Width - PasteButton.Width - ScaleX(6);
end;

{ When the token page opens, if it's still empty and the clipboard already
  holds something token-shaped, fill it in automatically. }
procedure CurPageChanged(CurPageID: Integer);
var Clip: String;
begin
  if CurPageID = TokenPage.ID then
  begin
    if Trim(TokenPage.Values[0]) = '' then
    begin
      Clip := GetClipboardText();
      if LooksLikeToken(Clip) then
        TokenPage.Values[0] := Clip;
    end;
    WizardForm.ActiveControl := TokenPage.Edits[0];
  end;
end;

function NextButtonClick(CurPageID: Integer): Boolean;
begin
  Result := True;
  if (CurPageID = TokenPage.ID) and (Trim(TokenPage.Values[0]) = '') then
  begin
    MsgBox('Please paste your enrollment token to continue.', mbError, MB_OK);
    Result := False;
  end;
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  Code: Integer;
  PsFile, DlArgs, RunArgs: String;
begin
  if CurStep = ssPostInstall then
  begin
    WizardForm.StatusLabel.Caption := 'Installing the NOMARCH agent (downloading, this can take a minute)...';
    PsFile := ExpandConstant('{tmp}\nomarch-install.ps1');
    { Download the installer to a file, then run the file. Never pipe to iex —
      antivirus/AMSI blocks download-execute cradles. }
    DlArgs := '-NoProfile -Command "try { Invoke-WebRequest -UseBasicParsing ''' + EffectiveServer() + '/v1/install.ps1?token=' + EffectiveToken() + ''' -OutFile ''' + PsFile + ''' } catch { exit 1 }"';
    if (not Exec('powershell.exe', DlArgs, '', SW_HIDE, ewWaitUntilTerminated, Code)) or (Code <> 0) then
    begin
      if not WizardSilent then
        MsgBox('Could not download the installer from the server. Check the address and your network, then re-run.', mbError, MB_OK);
      Exit;
    end;
    RunArgs := '-NoProfile -ExecutionPolicy Bypass -File "' + PsFile + '"';
    if not Exec('powershell.exe', RunArgs, '', SW_HIDE, ewWaitUntilTerminated, Code) then
    begin
      if not WizardSilent then
        MsgBox('Could not run the installer.', mbError, MB_OK);
    end
    else if (Code <> 0) and (not WizardSilent) then
      MsgBox('The setup ran but enrollment may not have completed (exit ' + IntToStr(Code) + '). Verify the token and that Python is available, then re-run.', mbInformation, MB_OK);
  end;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var Code: Integer;
begin
  if CurUninstallStep = usUninstall then
  begin
    Exec('schtasks.exe', '/Delete /TN "NomarchAgent" /F', '', SW_HIDE, ewWaitUntilTerminated, Code);
    DelTree(ExpandConstant('{commonappdata}\NomarchAgent'), True, True, True);
  end;
end;
