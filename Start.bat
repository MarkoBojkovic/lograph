@echo off
cd /d "%~dp0"
docker info >nul 2>&1
if errorlevel 1 (
  echo Start Docker Desktop, wait for it to be ready, then try again.
  pause
  exit /b 1
)
docker compose up --build --wait
if errorlevel 1 (
  pause
  exit /b 1
)
for /f "delims=" %%A in ('docker compose port grafana 3000') do start "" "http://%%A/"
