; NSIS installer hooks (wired via bundle.windows.nsis.installerHooks).
;
; On a real uninstall, remove everything this version stored: its app-data
; directories (hosts.json, known_hosts, WebView2 cache) and its saved
; passwords in Windows Credential Manager (targets ending in ".simplessh2",
; e.g. "pw:user@host:22.simplessh2"). simplessh v1's data is left alone.
;
; $UpdateMode guards all of it: an upgrade re-runs the uninstaller with
; /UPDATE and must never wipe user data.

!macro NSIS_HOOK_POSTUNINSTALL
  ${If} $UpdateMode <> 1
    SetShellVarContext current
    RmDir /r "$APPDATA\${BUNDLEID}"
    RmDir /r "$LOCALAPPDATA\${BUNDLEID}"

    DeleteRegKey SHCTX "${MANUPRODUCTKEY}"
    DeleteRegKey /ifempty SHCTX "${MANUKEY}"
    DeleteRegValue HKCU "${MANUPRODUCTKEY}" "Installer Language"
    DeleteRegKey /ifempty HKCU "${MANUPRODUCTKEY}"
    DeleteRegKey /ifempty HKCU "${MANUKEY}"

    ; cmdkey /list prints "Target: LegacyGeneric:target=<name>".
    nsExec::ExecToLog `powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "cmdkey /list | Select-String 'target=(.+\.simplessh2)\s*$$' | ForEach-Object { cmdkey /delete:($$_.Matches[0].Groups[1].Value) }"`
    Pop $0
  ${EndIf}
!macroend
