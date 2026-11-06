; NSIS installer hooks (wired via bundle.windows.nsis.installerHooks).
;
; Tauri's uninstaller already removes this version's app-data directories
; (hosts.json, known_hosts, WebView2 cache) and its registry keys, but only
; when the user ticks "Delete the application data". This hook follows the
; same choice for the saved passwords in Windows Credential Manager (targets
; ending in ".simplessh2", e.g. "pw:user@host:22.simplessh2"), which Tauri
; doesn't know about. simplessh v1's data is left alone.
;
; $UpdateMode guards it too: an upgrade re-runs the uninstaller with /UPDATE
; and must never wipe user data.

!macro NSIS_HOOK_POSTUNINSTALL
  ${If} $DeleteAppDataCheckboxState = 1
  ${AndIf} $UpdateMode <> 1
    ; cmdkey /list prints "Target: LegacyGeneric:target=<name>"; deleting by
    ; the bare <name> works for these generic credentials.
    nsExec::ExecToLog `powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "cmdkey /list | Select-String 'target=(.+\.simplessh2)\s*$$' | ForEach-Object { cmdkey /delete:($$_.Matches[0].Groups[1].Value) }"`
    Pop $0
  ${EndIf}
!macroend
