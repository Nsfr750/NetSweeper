; NSIS Installer Script for NetSweeper
; Packages the Nuitka onefile build (dist\NetSweeper.exe) into a Setup exe.
;
; Build:
;   python INST\compile.py           # produces dist\NetSweeper.exe (signed)
;   makensis INST\installer.nsi      # produces dist\NetSweeper-vX.Y.Z.0-Setup.exe
;   makensis /DVERSION=1.2.0.0 INST\installer.nsi   # override version
;
; Optional: sign the Setup too
;   python INST\sign.py --exe dist\NetSweeper-v1.2.0.0-Setup.exe
;
; Per-user install into %LOCALAPPDATA%\Programs (no admin required): the app
; writes config.json and logs/ next to the exe, so it needs a writable dir.
;
; Requires NSIS 3.x (https://nsis.sourceforge.io)

!include "MUI2.nsh"
!include "FileFunc.nsh"
!include "LogicLib.nsh"
!include "x64.nsh"
!include "WinVer.nsh"
!include "nsDialogs.nsh"
!include "Sections.nsh"

; --------------------------------
; Version Information (keep in sync with version.py, or /DVERSION=…)
; --------------------------------
!ifndef VERSION
  !define VERSION "1.2.0.0"
!endif
!define APPNAME "NetSweeper"
!define FULLNAME "NetSweeper"
!define FULLDESC "NetSweeper - network and vulnerability scanner"
!define PUBLISHER "Nsfr750"
!define COMPANY "Tuxxle"
!define WEBSITE "https://github.com/Nsfr750/NetSweeper"
!define UPDATE_URL "${WEBSITE}/releases/latest"
!define SUPPORT_EMAIL "nsfr750@yandex.com"
!define EXESRC "..\dist\NetSweeper.exe"
!define COPYRIGHT "© Copyright 2024-2026 Nsfr750 - All rights reserved."
!define UNINSTKEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\${APPNAME}"

; --------------------------------
; Installer Attributes
; --------------------------------
Name "${FULLNAME}"
OutFile "..\dist\${APPNAME}-v${VERSION}-Setup.exe"
InstallDir "$LOCALAPPDATA\Programs\${APPNAME}"
InstallDirRegKey HKCU "${UNINSTKEY}" "InstallLocation"
RequestExecutionLevel user
ShowInstDetails show
ShowUninstDetails show
BrandingText "${FULLDESC} v${VERSION}"

; --------------------------------
; Version Info for the installer
; --------------------------------
VIProductVersion "${VERSION}"
VIAddVersionKey "ProductName" "${FULLNAME}"
VIAddVersionKey "CompanyName" "${COMPANY}"
VIAddVersionKey "LegalCopyright" "${COPYRIGHT}"
VIAddVersionKey "FileDescription" "${FULLDESC} Installer"
VIAddVersionKey "FileVersion" "${VERSION}"
VIAddVersionKey "ProductVersion" "${VERSION}"

; --------------------------------
; Interface Settings
; --------------------------------
!define MUI_ABORTWARNING
!define MUI_ICON "..\assets\icon.ico"
!define MUI_UNICON "..\assets\icon.ico"
!define MUI_HEADERIMAGE
!define MUI_HEADERIMAGE_BITMAP "${NSISDIR}\Contrib\Graphics\Header\orange.bmp"
!define MUI_HEADERIMAGE_UNBITMAP "${NSISDIR}\Contrib\Graphics\Header\orange-uninstall.bmp"
!define MUI_HEADERIMAGE_RIGHT
!define MUI_WELCOMEFINISHPAGE_BITMAP "${NSISDIR}\Contrib\Graphics\Wizard\orange.bmp"
!define MUI_WELCOMEFINISHPAGE_UNBITMAP "${NSISDIR}\Contrib\Graphics\Wizard\orange-uninstall.bmp"
!define MUI_UNWELCOMEFINISHPAGE_BITMAP "${NSISDIR}\Contrib\Graphics\Wizard\orange.bmp"
!define MUI_FINISHPAGE_NOAUTOCLOSE
!define MUI_UNFINISHPAGE_NOAUTOCLOSE

; --------------------------------
; Pages
; --------------------------------
!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_LICENSE "..\LICENSE"
!insertmacro MUI_PAGE_COMPONENTS
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES

!define MUI_FINISHPAGE_RUN "$INSTDIR\${APPNAME}.exe"
!define MUI_FINISHPAGE_RUN_TEXT "Run ${FULLNAME} now"
!define MUI_FINISHPAGE_RUN_FUNCTION "LaunchApplication"
!define MUI_FINISHPAGE_SHOWREADME "$INSTDIR\README.md"
!define MUI_FINISHPAGE_SHOWREADME_TEXT "View README"
!define MUI_FINISHPAGE_LINK "${WEBSITE}"
!define MUI_FINISHPAGE_LINK_LOCATION "${WEBSITE}"
!insertmacro MUI_PAGE_FINISH

; Uninstaller pages
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_UNPAGE_FINISH

; --------------------------------
; Languages
; --------------------------------
!insertmacro MUI_LANGUAGE "English"
!insertmacro MUI_LANGUAGE "Italian"

; --------------------------------
; Variables
; --------------------------------
Var CreateDesktopSC

; --------------------------------
; Installer Sections
; --------------------------------
Section "!${FULLNAME}" SecMain
  SectionIn RO

  ; Set output path to the installation directory
  SetOutPath "$INSTDIR"

  ; Nuitka onefile build: single signed exe
  File "${EXESRC}"
  ; Signature sidecars, if produced by INST\sign_build.py (Ed25519)
  !if /FileExists "..\dist\NetSweeper.exe.sig"
    File "..\dist\NetSweeper.exe.sig"
  !endif
  !if /FileExists "..\dist\NetSweeper.exe.sha256"
    File "..\dist\NetSweeper.exe.sha256"
  !endif
  !if /FileExists "..\dist\build_pubkey.hex"
    File "..\dist\build_pubkey.hex"
  !endif
  File "..\LICENSE"
  File "..\README.md"
  File "..\CHANGELOG.md"

  ; Create uninstaller
  WriteUninstaller "$INSTDIR\Uninstall.exe"

  ; Create start menu shortcuts
  CreateDirectory "$SMPROGRAMS\${FULLNAME}"
  CreateShortCut "$SMPROGRAMS\${FULLNAME}\${FULLNAME}.lnk" "$INSTDIR\${APPNAME}.exe" "" "$INSTDIR\${APPNAME}.exe,0"
  CreateShortCut "$SMPROGRAMS\${FULLNAME}\Uninstall.lnk" "$INSTDIR\Uninstall.exe"

  ; Create desktop shortcut if selected
  ${If} $CreateDesktopSC == 1
    CreateShortCut "$DESKTOP\${FULLNAME}.lnk" "$INSTDIR\${APPNAME}.exe" "" "$INSTDIR\${APPNAME}.exe,0"
  ${EndIf}

  ; Write registry keys for Add/Remove Programs (per-user)
  WriteRegStr HKCU "${UNINSTKEY}" "DisplayName" "${FULLNAME}"
  WriteRegStr HKCU "${UNINSTKEY}" "UninstallString" '"$INSTDIR\Uninstall.exe"'
  WriteRegStr HKCU "${UNINSTKEY}" "QuietUninstallString" '"$INSTDIR\Uninstall.exe" /S'
  WriteRegStr HKCU "${UNINSTKEY}" "DisplayIcon" "$INSTDIR\${APPNAME}.exe,0"
  WriteRegStr HKCU "${UNINSTKEY}" "DisplayVersion" "${VERSION}"
  WriteRegStr HKCU "${UNINSTKEY}" "Publisher" "${PUBLISHER} - ${COMPANY}"
  WriteRegStr HKCU "${UNINSTKEY}" "URLInfoAbout" "${WEBSITE}"
  WriteRegStr HKCU "${UNINSTKEY}" "HelpLink" "${WEBSITE}"
  WriteRegStr HKCU "${UNINSTKEY}" "URLUpdateInfo" "${UPDATE_URL}"
  WriteRegStr HKCU "${UNINSTKEY}" "InstallLocation" "$INSTDIR"
  WriteRegDWORD HKCU "${UNINSTKEY}" "NoModify" 1
  WriteRegDWORD HKCU "${UNINSTKEY}" "NoRepair" 1

  ; Calculate installation size
  ${GetSize} "$INSTDIR" "/S=0K" $0 $1 $2
  IntFmt $0 "0x%08X" $0
  WriteRegDWORD HKCU "${UNINSTKEY}" "EstimatedSize" "$0"

SectionEnd

; Optional section for desktop shortcut
Section /o "Desktop Shortcut" SecDesktopShortcut
  StrCpy $CreateDesktopSC 1
SectionEnd

; --------------------------------
; Uninstaller Section
; --------------------------------
Section "Uninstall"
  ; Remove installed files (whole folder: exe, sidecars, config, logs)
  RMDir /r "$INSTDIR"

  ; Remove shortcuts
  Delete "$SMPROGRAMS\${FULLNAME}\${FULLNAME}.lnk"
  Delete "$SMPROGRAMS\${FULLNAME}\Uninstall.lnk"
  RMDir "$SMPROGRAMS\${FULLNAME}"
  Delete "$DESKTOP\${FULLNAME}.lnk"

  ; Remove registry keys
  DeleteRegKey HKCU "${UNINSTKEY}"

SectionEnd

; --------------------------------
; Functions
; --------------------------------
Function .onInit
  StrCpy $CreateDesktopSC 0

  ; Check for previous installation
  ReadRegStr $R0 HKCU "${UNINSTKEY}" "UninstallString"
  StrCmp $R0 "" done

  MessageBox MB_YESNO|MB_ICONQUESTION "${FULLNAME} is already installed. $\n$\nDo you want to uninstall the previous version before continuing with the installation?" IDYES uninst
  Abort

  uninst:
    ClearErrors
    ExecWait '$R0 _?=$INSTDIR'
    IfErrors no_remove_uninstaller
    Delete $R0
    RMDir $INSTDIR

  no_remove_uninstaller:
    IfErrors no_remove_folder
    RMDir /r $INSTDIR

  no_remove_folder:

  done:
FunctionEnd

Function LaunchApplication
  ExecShell "" "$INSTDIR\${APPNAME}.exe"
FunctionEnd

; --------------------------------
; Section Descriptions
; --------------------------------
!insertmacro MUI_FUNCTION_DESCRIPTION_BEGIN
  !insertmacro MUI_DESCRIPTION_TEXT ${SecMain} "Core application files (required)."
  !insertmacro MUI_DESCRIPTION_TEXT ${SecDesktopShortcut} "Create a desktop shortcut for easy access."
!insertmacro MUI_FUNCTION_DESCRIPTION_END
