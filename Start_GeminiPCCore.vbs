Set sh = CreateObject("WScript.Shell")
Set fso = CreateObject("Scripting.FileSystemObject")
here = fso.GetParentFolderName(WScript.ScriptFullName)
localAppData = sh.ExpandEnvironmentStrings("%LOCALAPPDATA%")
py = here & "\runtime\python\pythonw.exe"
If Not fso.FileExists(py) Then py = localAppData & "\GeminiPCCore\runtime\python\pythonw.exe"
If Not fso.FileExists(py) Then py = "pythonw.exe"
cmd = """" & py & """ """ & here & "\run_core.py"" --port 18095 --start-line none --open-browser"
sh.Run cmd, 0, False
