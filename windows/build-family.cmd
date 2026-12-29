@echo off
setlocal
cd /d "%~dp0.."
if not exist ".venv\Scripts\python.exe" python -m venv .venv
set "PY=.venv\Scripts\python.exe"
"%PY%" -m pip install --disable-pip-version-check "pyinstaller>=6" "uvicorn[standard]>=0.35" -r server/requirements.txt -r agent/requirements.txt || exit /b 1
if /I "%1"=="parent" goto parent
call :child || exit /b 1
if /I "%1"=="child" exit /b 0
:parent
if not exist build\web\node_modules\.bin\tailwindcss.cmd call npm.cmd install --prefix build/web --ignore-scripts --no-audit --no-fund --prefer-offline tailwindcss@3.4.17 htmx.org@1.9.12 chart.js@4.4.9 || exit /b 1
set "MOD=build\web\node_modules"
if not exist build\vendor mkdir build\vendor
call "%MOD%\.bin\tailwindcss.cmd" --content "dashboard/templates/**/*.html" --minify -o build/vendor/style.css || exit /b 1
copy /Y "%MOD%\chart.js\dist\chart.umd.js" build\vendor\ >nul || exit /b 1
copy /Y "%MOD%\htmx.org\dist\htmx.min.js" build\vendor\ >nul || exit /b 1
copy /Y "%MOD%\chart.js\LICENSE.md" build\vendor\chart-license.txt >nul || exit /b 1
copy /Y "%MOD%\htmx.org\LICENSE" build\vendor\htmx-license.txt >nul || exit /b 1
copy /Y "%MOD%\tailwindcss\LICENSE" build\vendor\tailwind-license.txt >nul || exit /b 1
"%PY%" -m PyInstaller --paths . --noconfirm --windowed --onefile --name OGK-Parent ^
  --add-data "dist/OGK-Setup.exe;." --add-data "build/vendor;dashboard/static/vendor" ^
  --specpath . --add-data "dashboard;dashboard" --add-data "agent/net_sync/catalog_200.json;agent/net_sync" ^
  --hidden-import uvicorn.protocols.websockets.websockets_sansio_impl windows\ogk_parent.py || exit /b 1
exit /b 0
:child
"%PY%" -m PyInstaller --paths . --noconfirm --windowed --onedir --name OGK-Agent ^
  --collect-data customtkinter --collect-data publicsuffix2 --hidden-import pystray._win32 ^
  --hidden-import win32timezone --hidden-import servicemanager --hidden-import win32serviceutil ^
  --add-data "agent/os_tray/assets;agent/os_tray/assets" --add-data "agent/net_sync/catalog_200.json;agent/net_sync" ^
  windows\ogk_child.py || exit /b 1
"%PY%" -c "import shutil; shutil.make_archive('build/payload','zip','dist/OGK-Agent')" || exit /b 1
"%SystemRoot%\Microsoft.NET\Framework64\v4.0.30319\csc.exe" /nologo /codepage:65001 /platform:x64 /target:winexe /win32manifest:windows\admin.manifest /out:dist\OGK-Setup.exe /resource:build\payload.zip,payload /r:System.ServiceProcess.dll /r:System.IO.Compression.dll /r:System.IO.Compression.FileSystem.dll windows\Setup.cs
