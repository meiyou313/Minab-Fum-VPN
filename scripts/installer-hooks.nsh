; Minab Fum VPN — NSIS installer hooks (Tauri `installerHooks`).
;
; The NSIS installer is perMachine, so these hooks run elevated.
; They manage only the Windows service registration; all tunnel
; state (routes, DNS, kill switch) is owned by the service itself
; and rolled back by it, never by the installer.
;
; Service name: MinabFumService (crates/service/src/service_install.rs).
; The service binary ships beside the app exe via Tauri resources
; (staging/ -> install dir, see scripts/stage_packaging.py).
;
; MSI note: Tauri's WiX bundle has no equivalent hook file. MSI
; installs rely on the app's first-run repair flow
; (install_service_elevated, one UAC prompt) until a WiX custom
; action fragment is added; see docs/identity-packaging.md.

!macro NSIS_HOOK_PREINSTALL
  ; Upgrade path: stop a running service so its exe/sidecars are not
  ; locked while files are replaced. Fresh installs: sc.exe fails
  ; harmlessly and the result is ignored.
  DetailPrint "Stopping Minab Fum VPN service (upgrade)..."
  nsExec::ExecToLog 'sc.exe stop MinabFumService'
  Pop $0
  Sleep 2000
!macroend

!macro NSIS_HOOK_POSTINSTALL
  ; Register (or repair) the service, then start it. Registration
  ; is idempotent in the service binary. A failure here does not
  ; abort the install: the app offers the same repair flow with a
  ; UAC prompt, and the UI reports the missing service honestly.
  DetailPrint "Installing Minab Fum VPN service..."
  nsExec::ExecToLog '"$INSTDIR\minab-fum-service.exe" --install'
  Pop $0
  StrCmp $0 "0" +3
    DetailPrint "Service install returned $0; use the repair option in the app."
    Goto minab_fum_postinstall_done
  nsExec::ExecToLog 'sc.exe start MinabFumService'
  Pop $0
  minab_fum_postinstall_done:
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  ; Stop and unregister the service before files are removed. The
  ; service's own uninstall stops it first and leaves no routes,
  ; DNS settings or firewall filters behind. Identity files under
  ; %ProgramData%\MinabFum are user data and are kept.
  DetailPrint "Removing Minab Fum VPN service..."
  nsExec::ExecToLog '"$INSTDIR\minab-fum-service.exe" --uninstall'
  Pop $0
  StrCmp $0 "0" +2
    DetailPrint "Service uninstall returned $0; continuing with file removal."
!macroend

!macro NSIS_HOOK_POSTUNINSTALL
  DetailPrint "Minab Fum VPN removed. Identity data in %ProgramData%\MinabFum was kept."
!macroend
