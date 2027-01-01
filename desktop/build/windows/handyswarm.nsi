Unicode true
RequestExecutionLevel user
ManifestDPIAware true

!include "MUI2.nsh"
!include "LogicLib.nsh"
!include "FileFunc.nsh"

!ifndef VERSION
  !define VERSION "0.1.0-alpha"
!endif
!ifndef STAGE
  !define STAGE "stage"
!endif
!ifndef OUTFILE
  !define OUTFILE "HandySwarm-setup.exe"
!endif

Name "HandySwarm ${VERSION}"
OutFile "${OUTFILE}"
InstallDir "$LOCALAPPDATA\Programs\HandySwarm"
InstallDirRegKey HKCU "Software\HandySwarm" "InstallDir"
BrandingText "HandySwarm"
Icon "${STAGE}\handyswarm.ico"
UninstallIcon "${STAGE}\handyswarm.ico"
ShowInstDetails show
ShowUninstDetails show

!define MUI_ICON "${STAGE}\handyswarm.ico"
!define MUI_UNICON "${STAGE}\handyswarm.ico"
!define MUI_ABORTWARNING

!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_COMPONENTS
!insertmacro MUI_PAGE_INSTFILES
!define MUI_FINISHPAGE_RUN "$INSTDIR\HandySwarm.exe"
!define MUI_FINISHPAGE_RUN_TEXT "Start HandySwarm"
!insertmacro MUI_PAGE_FINISH

!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES

!insertmacro MUI_LANGUAGE "English"


Var DesktopShortcut

Function .onInit
  StrCpy $DesktopShortcut "0"
  ${GetParameters} $R0
  ClearErrors
  ${GetOptions} $R0 "/DESKTOP" $R1
  ${IfNot} ${Errors}
    StrCpy $DesktopShortcut "1"
  ${EndIf}
FunctionEnd


; Close a running HandySwarm (and its engine) installed in $INSTDIR before
; replacing or removing files. Asks the app window to close first, then stops
; it if it is still running (for example when it sits in the tray). Only
; processes started from $INSTDIR are touched.
!macro CloseRunningApp UN
Function ${UN}CloseRunningApp
  ${UN}close_again:
  IfFileExists "$INSTDIR\HandySwarm.exe" 0 ${UN}close_done
  DetailPrint "Closing HandySwarm if it is running..."
  InitPluginsDir
  System::Call 'kernel32::SetEnvironmentVariable(t "HS_CLOSE_DIR", t "$INSTDIR")'
  FileOpen $3 "$PLUGINSDIR\hs-close-dir.txt" w
  FileWrite $3 "$INSTDIR"
  FileClose $3
  FileOpen $2 "$PLUGINSDIR\hs-close.ps1" w
  FileWrite $2 "$$ErrorActionPreference = 'SilentlyContinue'$\r$\n"
  FileWrite $2 "$$dir = (Get-Content -Raw -LiteralPath (Join-Path $$PSScriptRoot 'hs-close-dir.txt')).Trim()$\r$\n"
  FileWrite $2 "if (-not $$dir) { exit 0 }$\r$\n"
  FileWrite $2 "$$dir = [IO.Path]::GetFullPath($$dir).TrimEnd('\')$\r$\n"
  FileWrite $2 "function Ours { Get-Process | Where-Object { try { $$p = $$_.Path; $$p -and ([IO.Path]::GetDirectoryName($$p).TrimEnd('\') -ieq $$dir) -and ($$_.ProcessName -ieq 'HandySwarm' -or $$_.ProcessName -ieq 'handyswarm-engine') } catch { $$false } } }$\r$\n"
  FileWrite $2 "$$all = @(Ours)$\r$\n"
  FileWrite $2 "if ($$all.Count -eq 0) { exit 0 }$\r$\n"
  FileWrite $2 "foreach ($$p in $$all) { if ($$p.ProcessName -ieq 'HandySwarm') { [void]$$p.CloseMainWindow() } }$\r$\n"
  FileWrite $2 "for ($$i = 0; $$i -lt 20; $$i++) { Start-Sleep -Milliseconds 500; if (@(Ours).Count -eq 0) { exit 0 } }$\r$\n"
  FileWrite $2 "foreach ($$p in @(Ours)) { Stop-Process -Id $$p.Id -Force }$\r$\n"
  FileWrite $2 "Start-Sleep -Milliseconds 800$\r$\n"
  FileWrite $2 "if (@(Ours).Count -eq 0) { exit 0 }$\r$\n"
  FileWrite $2 "exit 1$\r$\n"
  FileClose $2
  nsExec::ExecToStack '"$WINDIR\Sysnative\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -File "$PLUGINSDIR\hs-close.ps1"'
  Pop $0
  Pop $1
  ${If} $0 != "0"
    DetailPrint "HandySwarm is still running (code $0)."
    IfSilent ${UN}close_fail
    MessageBox MB_RETRYCANCEL|MB_ICONEXCLAMATION "HandySwarm is still running and could not be closed.$\r$\n$\r$\nPlease quit HandySwarm (right-click its tray icon and choose Quit), then click Retry." /SD IDCANCEL IDRETRY ${UN}close_retry
    ${UN}close_fail:
      SetErrorLevel 3
      Abort "HandySwarm is still running. Quit it and run the installer again."
    ${UN}close_retry:
      Goto ${UN}close_again
  ${EndIf}
  ${UN}close_done:
FunctionEnd
!macroend

!insertmacro CloseRunningApp ""
!insertmacro CloseRunningApp "un."


; Windows paths contain backslashes, which JSON treats as escapes. Double them
; before writing paths into desktop.json, or the app cannot read the file.
Var JsonInstDir
Var JsonAppData

Function JsonEscapeBackslashes
  Exch $R0
  Push $R1
  Push $R2
  Push $R3
  StrCpy $R1 ""
  StrCpy $R2 0
  json_esc_loop:
    StrCpy $R3 $R0 1 $R2
    StrCmp $R3 "" json_esc_done
    StrCmp $R3 "\" 0 json_esc_copy
      StrCpy $R1 "$R1\\"
      Goto json_esc_next
    json_esc_copy:
      StrCpy $R1 "$R1$R3"
    json_esc_next:
    IntOp $R2 $R2 + 1
    Goto json_esc_loop
  json_esc_done:
  StrCpy $R0 $R1
  Pop $R3
  Pop $R2
  Pop $R1
  Exch $R0
FunctionEnd

Function PrepareJsonPaths
  Push $INSTDIR
  Call JsonEscapeBackslashes
  Pop $JsonInstDir
  Push $APPDATA
  Call JsonEscapeBackslashes
  Pop $JsonAppData
FunctionEnd


; A settings file that is not valid JSON (for example one written with raw
; Windows backslashes) would stop the app from starting. Move it aside so
; this install can write fresh defaults. A valid existing file is kept.
Function ReplaceUnreadableSettings
  IfFileExists "$APPDATA\SkeinWorks\desktop.json" 0 replace_settings_done
  nsExec::ExecToStack '"$SYSDIR\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -EncodedCommand JABFAHIAcgBvAHIAQQBjAHQAaQBvAG4AUAByAGUAZgBlAHIAZQBuAGMAZQAgAD0AIAAnAFMAdABvAHAAJwAKACQAcAAgAD0AIABKAG8AaQBuAC0AUABhAHQAaAAgACQAZQBuAHYAOgBBAFAAUABEAEEAVABBACAAJwBTAGsAZQBpAG4AVwBvAHIAawBzAFwAZABlAHMAawB0AG8AcAAuAGoAcwBvAG4AJwAKAGkAZgAgACgALQBuAG8AdAAgACgAVABlAHMAdAAtAFAAYQB0AGgAIAAtAEwAaQB0AGUAcgBhAGwAUABhAHQAaAAgACQAcAApACkAIAB7ACAAZQB4AGkAdAAgADAAIAB9AAoAdAByAHkAIAB7ACAARwBlAHQALQBDAG8AbgB0AGUAbgB0ACAALQBSAGEAdwAgAC0ATABpAHQAZQByAGEAbABQAGEAdABoACAAJABwACAAfAAgAEMAbwBuAHYAZQByAHQARgByAG8AbQAtAEoAcwBvAG4AIAB8ACAATwB1AHQALQBOAHUAbABsADsAIABlAHgAaQB0ACAAMAAgAH0AIABjAGEAdABjAGgAIAB7ACAAZQB4AGkAdAAgADIAIAB9AAoA'
  Pop $0
  Pop $1
  StrCmp $0 "2" 0 replace_settings_done
    IfFileExists "$APPDATA\SkeinWorks\desktop.json.unreadable" 0 move_unreadable
      Rename "$APPDATA\SkeinWorks\desktop.json.unreadable" "$APPDATA\SkeinWorks\desktop.json.unreadable-earlier"
    move_unreadable:
    Rename "$APPDATA\SkeinWorks\desktop.json" "$APPDATA\SkeinWorks\desktop.json.unreadable"
    DetailPrint "Existing settings could not be read; moved aside and writing fresh defaults."
  replace_settings_done:
FunctionEnd

Section "HandySwarm" SecMain
  Call CloseRunningApp
  SectionIn RO
  SetShellVarContext current
  SetOutPath "$INSTDIR"

  File "${STAGE}\HandySwarm.exe"
  File "${STAGE}\handyswarm-engine.exe"
  File "${STAGE}\handyswarm.ico"
  File /nonfatal "${STAGE}\LICENSE"
  File /nonfatal "${STAGE}\NOTICE"
  SetOutPath "$INSTDIR\licenses"
  File /nonfatal "${STAGE}\licenses\LICENSE-*"
  SetOutPath "$INSTDIR"
  SetOutPath "$INSTDIR\dist"
  File /r "${STAGE}\dist\*.*"
  SetOutPath "$INSTDIR"

  WriteUninstaller "$INSTDIR\Uninstall.exe"

  CreateDirectory "$SMPROGRAMS\HandySwarm"
  CreateShortcut "$SMPROGRAMS\HandySwarm\HandySwarm.lnk" "$INSTDIR\HandySwarm.exe" "" "$INSTDIR\handyswarm.ico" 0
  CreateShortcut "$SMPROGRAMS\HandySwarm\Uninstall HandySwarm.lnk" "$INSTDIR\Uninstall.exe" "" "$INSTDIR\handyswarm.ico" 0

  ${If} $DesktopShortcut == "1"
    CreateShortcut "$DESKTOP\HandySwarm.lnk" "$INSTDIR\HandySwarm.exe" "" "$INSTDIR\handyswarm.ico" 0
  ${EndIf}

  WriteRegStr HKCU "Software\HandySwarm" "InstallDir" "$INSTDIR"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\HandySwarm" "DisplayName" "HandySwarm"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\HandySwarm" "DisplayVersion" "${VERSION}"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\HandySwarm" "Publisher" "HandySwarm"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\HandySwarm" "DisplayIcon" "$INSTDIR\handyswarm.ico"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\HandySwarm" "InstallLocation" "$INSTDIR"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\HandySwarm" "UninstallString" '"$INSTDIR\Uninstall.exe"'
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\HandySwarm" "QuietUninstallString" '"$INSTDIR\Uninstall.exe" /S'
  WriteRegDWORD HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\HandySwarm" "NoModify" 1
  WriteRegDWORD HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\HandySwarm" "NoRepair" 1

  Call PrepareJsonPaths
  Call ReplaceUnreadableSettings
  IfFileExists "$APPDATA\SkeinWorks\desktop.json" settings_done
  CreateDirectory "$APPDATA\SkeinWorks"
  FileOpen $0 "$APPDATA\SkeinWorks\desktop.json" w
  FileWrite $0 '{"node":{"binary":"$JsonInstDir\\handyswarm-engine.exe","dist":"$JsonInstDir\\dist","state":"$JsonAppData\\SkeinWorks\\node-state","socket":"$JsonAppData\\SkeinWorks\\node-state\\run\\node.sock","signing_host":"localhost"},"device_tier":"personal","background_mode":false,"quit_policy":"allowed","start_hidden":false}$\r$\n'
  FileClose $0
  settings_done:
SectionEnd

Section /o "Desktop shortcut" SecDesktop
  SetShellVarContext current
  CreateShortcut "$DESKTOP\HandySwarm.lnk" "$INSTDIR\HandySwarm.exe" "" "$INSTDIR\handyswarm.ico" 0
SectionEnd

!insertmacro MUI_FUNCTION_DESCRIPTION_BEGIN
  !insertmacro MUI_DESCRIPTION_TEXT ${SecMain} "Install HandySwarm and its local node for this user."
  !insertmacro MUI_DESCRIPTION_TEXT ${SecDesktop} "Add a HandySwarm shortcut on the desktop."
!insertmacro MUI_FUNCTION_DESCRIPTION_END

Section "Uninstall"
  Call un.CloseRunningApp
  SetShellVarContext current
  Delete "$INSTDIR\HandySwarm.exe"
  Delete "$INSTDIR\handyswarm-engine.exe"
  Delete "$INSTDIR\handyswarm.ico"
  Delete "$INSTDIR\LICENSE"
  Delete "$INSTDIR\NOTICE"
  Delete "$INSTDIR\licenses\LICENSE-*"
  RMDir "$INSTDIR\licenses"
  Delete "$INSTDIR\Uninstall.exe"
  RMDir /r "$INSTDIR\dist"
  RMDir "$INSTDIR"

  Delete "$SMPROGRAMS\HandySwarm\HandySwarm.lnk"
  Delete "$SMPROGRAMS\HandySwarm\Uninstall HandySwarm.lnk"
  RMDir "$SMPROGRAMS\HandySwarm"
  Delete "$DESKTOP\HandySwarm.lnk"

  DeleteRegKey HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\HandySwarm"
  DeleteRegValue HKCU "Software\HandySwarm" "InstallDir"
  DeleteRegKey /ifempty HKCU "Software\HandySwarm"
  ReadRegStr $0 HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "HandySwarm"
  ${If} $0 == '"$INSTDIR\HandySwarm.exe" --tray'
    DeleteRegValue HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "HandySwarm"
  ${EndIf}
  ReadRegStr $0 HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "SkeinWorks"
  ${If} $0 == '"$INSTDIR\HandySwarm.exe" --tray'
    DeleteRegValue HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "SkeinWorks"
  ${EndIf}
SectionEnd
