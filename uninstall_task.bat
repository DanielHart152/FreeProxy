@echo off
rem Removes the logon task created by install_task.bat (does not stop a running server).
powershell -NoProfile -ExecutionPolicy Bypass -Command "Unregister-ScheduledTask -TaskName 'FreeProxyAutomator' -Confirm:$false -ErrorAction SilentlyContinue"
echo Task "FreeProxyAutomator" removed.
