@echo off
REM ============================================================================
REM  vmctl :: Windows XP artwork debloat / quiet-down script   (OPTIONAL)
REM ----------------------------------------------------------------------------
REM  Mount the ISO that carries this file (CD / fakeCD) and run it inside the
REM  guest. It silences XP's nags (balloon tips, the "tour", Security Center,
REM  auto-update prompts) and makes the box behave for an always-on artwork
REM  (no screensaver, never sleeps, no autoplay, no crash dialogs).
REM
REM  Everything here is reversible and OPTIONAL. Sections are grouped; comment
REM  out anything you want to keep. Run as an administrator. Reboot (or log off)
REM  for all of it to take effect.
REM ============================================================================
echo.
echo  vmctl XP artwork debloat - applying tweaks...
echo.

REM --- Balloon tips (taskbar popups) ------------------------------------------
reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced" /v EnableBalloonTips /t REG_DWORD /d 0 /f

REM --- "Take a tour of Windows XP" balloon ------------------------------------
reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Applets\Tour" /v RunCount /t REG_DWORD /d 0 /f

REM --- Security Center: stop the antivirus/firewall/update warning balloons ---
reg add "HKLM\SOFTWARE\Microsoft\Security Center" /v AntiVirusDisableNotify /t REG_DWORD /d 1 /f
reg add "HKLM\SOFTWARE\Microsoft\Security Center" /v FirewallDisableNotify /t REG_DWORD /d 1 /f
reg add "HKLM\SOFTWARE\Microsoft\Security Center" /v UpdatesDisableNotify /t REG_DWORD /d 1 /f
reg add "HKLM\SOFTWARE\Microsoft\Security Center" /v AntiVirusOverride /t REG_DWORD /d 1 /f
reg add "HKLM\SOFTWARE\Microsoft\Security Center" /v FirewallOverride /t REG_DWORD /d 1 /f

REM --- Automatic Updates: no prompts (artwork VMs don't phone home) -----------
reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update" /v AUOptions /t REG_DWORD /d 1 /f
reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update" /v NoAutoUpdate /t REG_DWORD /d 1 /f

REM --- Error reporting / Dr. Watson dialogs (no crash popups) -----------------
reg add "HKLM\SOFTWARE\Microsoft\PCHealth\ErrorReporting" /v DoReport /t REG_DWORD /d 0 /f
reg add "HKLM\SOFTWARE\Microsoft\PCHealth\ErrorReporting" /v ShowUI /t REG_DWORD /d 0 /f

REM --- "Low disk space" balloon ----------------------------------------------
reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer" /v NoLowDiskSpaceChecks /t REG_DWORD /d 1 /f

REM --- Autoplay off (no popup when a CD/fakeCD is inserted) -------------------
reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer" /v NoDriveTypeAutoRun /t REG_DWORD /d 255 /f
reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer" /v NoDriveTypeAutoRun /t REG_DWORD /d 255 /f

REM --- Screensaver OFF (artwork stays on screen) -----------------------------
reg add "HKCU\Control Panel\Desktop" /v ScreenSaveActive /t REG_SZ /d 0 /f
reg add "HKCU\Control Panel\Desktop" /v SCRNSAVE.EXE /t REG_SZ /d "" /f

REM --- Never sleep / never blank the monitor / never spin down disks ----------
powercfg /HIBERNATE OFF >nul 2>&1
powercfg /CHANGE "Home/Office Desk" /monitor-timeout-ac 0 /disk-timeout-ac 0 /standby-timeout-ac 0 /hibernate-timeout-ac 0 >nul 2>&1
powercfg /CHANGE "Always On" /monitor-timeout-ac 0 /disk-timeout-ac 0 /standby-timeout-ac 0 /hibernate-timeout-ac 0 >nul 2>&1

REM --- Stop noisy / unneeded services (OPTIONAL debloat) ----------------------
REM  Comment any line you want to keep. These are safe for a kiosk artwork VM.
for %%S in (wuauserv ERSvc wscsvc Messenger helpsvc) do (
  sc config %%S start= disabled >nul 2>&1
  net stop %%S >nul 2>&1
)
REM  --- more aggressive (uncomment if the artwork doesn't need them) ---
REM  for %%S in (Spooler cisvc SrvcSurg TermService) do ( sc config %%S start= disabled >nul 2>&1 & net stop %%S >nul 2>&1 )

REM --- Apply Explorer-level changes without a full reboot ---------------------
echo.
echo  Done. Restarting Explorer to apply the desktop tweaks...
taskkill /F /IM explorer.exe >nul 2>&1
start explorer.exe
echo.
echo  vmctl debloat complete. A full reboot is recommended for service changes.
echo.
