' Starts the agent of Key Manager without a console window. It is off by
' default. To start it when you log in, put a shortcut to this file into the
' folder that opens with Win+R and `shell:startup`.
Set files = CreateObject("Scripting.FileSystemObject")
folder = files.GetParentFolderName(WScript.ScriptFullName)
CreateObject("WScript.Shell").Run """" & folder & "\keymanager.exe"" agent run", 0, False
