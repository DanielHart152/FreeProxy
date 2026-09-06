' Starts the Free Proxy Automator without a console window and appends output to server.log.
' Used by the "FreeProxyAutomator" scheduled task (see install_task.bat); double-click to start it manually.
Set sh = CreateObject("WScript.Shell")
Set fso = CreateObject("Scripting.FileSystemObject")
dir = fso.GetParentFolderName(WScript.ScriptFullName)
sh.CurrentDirectory = dir
sh.Run "cmd /c """"" & dir & "\run_server.bat"" >> """ & dir & "\server.log"" 2>&1""", 0, False
