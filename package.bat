@echo off
chcp 65001 >nul
setlocal EnableExtensions
title SISRC - package build

rem Windows 原生入口：从任意工作目录双击或执行，都定位到本项目的 tools 目录。
set "PS1=%~dp0tools\package.ps1"
if not exist "%PS1%" (
    echo [x] package.ps1 not found: "%PS1%"
    echo.
    pause
    exit /b 1
)

set "SHOW_HELP="
if /i "%~1"=="--help" set "SHOW_HELP=1"
if /i "%~1"=="-h" set "SHOW_HELP=1"
if /i "%~1"=="-help" set "SHOW_HELP=1"
if "%~1"=="/?" set "SHOW_HELP=1"

if defined SHOW_HELP (
    powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%PS1%" -Help
) else (
    powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%PS1%" %*
)
set "RC=%ERRORLEVEL%"

echo.
if not "%RC%"=="0" (
    echo [x] build failed, exit code %RC%. Scroll up for the error details.
) else (
    echo [ok] done.
)
echo.
pause
exit /b %RC%
