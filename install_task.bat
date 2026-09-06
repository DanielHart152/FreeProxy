@echo off
rem Registers a scheduled task that starts the Free Proxy Automator (hidden) whenever you log on,
rem and starts it now. Run uninstall_task.bat to remove it. No admin rights needed.
cd /d "%~dp0"
powershell -NoProfile -ExecutionPolicy Bypass -Command ^
  "$a = New-ScheduledTaskAction -Execute 'wscript.exe' -Argument '\"%~dp0start_hidden.vbs\"' -WorkingDirectory '%~dp0';" ^
  "$t = New-ScheduledTaskTrigger -AtLogOn -User $env:USERNAME;" ^
  "Register-ScheduledTask -TaskName 'FreeProxyAutomator' -Action $a -Trigger $t -Force | Out-Null;" ^
  "Start-ScheduledTask -TaskName 'FreeProxyAutomator'"
if errorlevel 1 (echo Could not create the task. & exit /b 1)
echo Task "FreeProxyAutomator" installed: the app starts at logon and is running now on http://127.0.0.1:8765
