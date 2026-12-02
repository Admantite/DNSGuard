@echo off
rem  OPTIONAL: puts a "DNSGuard" shortcut on your Desktop.
rem  Advanced use: pass a folder to create the shortcut there instead.
setlocal
set "DG_FOLDER=%~dp0"
set "DG_TARGET=%~1"

powershell -NoProfile -Command "$ErrorActionPreference='Stop'; $to=$env:DG_TARGET; if(-not $to){$to=[Environment]::GetFolderPath('Desktop')}; $link=(New-Object -ComObject WScript.Shell).CreateShortcut((Join-Path $to 'DNSGuard.lnk')); $link.TargetPath=Join-Path $env:DG_FOLDER 'Start DNSGuard.bat'; $link.WorkingDirectory=$env:DG_FOLDER; $link.Description='DNSGuard local DNS sinkhole'; $link.Save(); Write-Host ('Shortcut created in ' + $to)"
if errorlevel 1 echo  Could not create the shortcut.
pause
