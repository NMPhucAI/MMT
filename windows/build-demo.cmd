@echo off
setlocal
cd /d "%~dp0.."
if not exist ".venv\Scripts\python.exe" python -m venv .venv
set "PY=.venv\Scripts\python.exe"
"%PY%" -m pip install --disable-pip-version-check pyinstaller -r server/requirements.txt -r agent/requirements.txt || exit /b 1
"%PY%" -m PyInstaller --paths . --onefile --windowed --name OGK-Demo --specpath . ^
  --collect-data customtkinter --hidden-import pystray._win32 ^
  --hidden-import uvicorn.logging --hidden-import uvicorn.loops.asyncio ^
  --hidden-import uvicorn.protocols.http.h11_impl --hidden-import uvicorn.lifespan.on ^
  --add-data "dashboard;dashboard" --add-data "agent/os_tray/assets;agent/os_tray/assets" ^
  --add-data "agent/shared/mock_policy.json;agent/shared" ^
  --add-data "agent/net_sync/catalog_200.json;agent/net_sync" windows\ogk_demo.py
