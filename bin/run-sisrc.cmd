@echo off
chcp 936 >nul
setlocal EnableExtensions EnableDelayedExpansion
rem SISRC Windows start/stop script.
rem This file must use GBK encoding and CRLF line endings.
rem Default: bin\run-sisrc.cmd
rem Stop:    bin\run-sisrc.cmd --stop
rem Custom:  bin\run-sisrc.cmd -h 0.0.0.0 -p 5173

set "HERE=%~dp0"
pushd "%HERE%.."
set "ROOT=%CD%"
set "SISRC_HOST=127.0.0.1"
set "SISRC_PORT=5173"
set "SISRC_PROXY=127.0.0.1:8788"
set "DO_STOP=0"
set "SKIP_CHECK=0"

:parse
if "%~1"=="" goto :parsed
if /i "%~1"=="-p" goto :arg_port
if /i "%~1"=="--port" goto :arg_port
if /i "%~1"=="-h" goto :arg_host
if /i "%~1"=="--host" goto :arg_host
if /i "%~1"=="--stop" goto :flag_stop
if /i "%~1"=="--no-check" goto :flag_nocheck
if /i "%~1"=="--help" goto :usage
if /i "%~1"=="/?" goto :usage
echo [x] 未知参数：%~1
goto :usage

:arg_port
if "%~2"=="" (
    echo [x] -p 需要一个端口号，例如：-p 5173
    goto :usage
)
set "SISRC_PORT=%~2"
shift
shift
goto :parse

:arg_host
if "%~2"=="" (
    echo [x] -h 需要一个监听地址，例如：-h 0.0.0.0
    goto :usage
)
set "SISRC_HOST=%~2"
shift
shift
goto :parse

:flag_stop
set "DO_STOP=1"
shift
goto :parse

:flag_nocheck
set "SKIP_CHECK=1"
shift
goto :parse

:parsed
set "SISRC_DATA_DIR=%ROOT%\data"
set "BASE_HOST=%SISRC_HOST%"
if "%BASE_HOST%"=="0.0.0.0" set "BASE_HOST=127.0.0.1"
set "BASE_URL=http://%BASE_HOST%:%SISRC_PORT%/"
set "OUT_LOG=%SISRC_DATA_DIR%\sisrc.out.log"
set "ERR_LOG=%SISRC_DATA_DIR%\sisrc.err.log"
if not exist "%SISRC_DATA_DIR%" mkdir "%SISRC_DATA_DIR%" >nul 2>&1
title SISRC - %SISRC_HOST%:%SISRC_PORT%

if not exist "%HERE%sisrc.exe" (
    echo [x] 找不到 %HERE%sisrc.exe
    pause
    goto :end
)

if "%DO_STOP%"=="1" (
    call :do_stop
    goto :end
)

rem 只显示数据库主机、端口和库名，不读取或回显账号密码。
set "DB_HOST=127.0.0.1"
set "DB_PORT=5432"
set "DB_NAME=sisrc"
for /f "tokens=1,2,3" %%A in ('powershell -NoProfile -Command "$p='%HERE%config.json'; if(Test-Path -LiteralPath $p){$j=Get-Content -LiteralPath $p -Raw ^| ConvertFrom-Json; $d=$j.database; if($d.host){$h=$d.host}else{$h='127.0.0.1'}; if($d.port){$n=$d.port}else{$n=5432}; if($d.dbname){$b=$d.dbname}else{$b='sisrc'}; \"$h $n $b\"}else{'127.0.0.1 5432 sisrc'}" 2^>nul') do (
    set "DB_HOST=%%A"
    set "DB_PORT=%%B"
    set "DB_NAME=%%C"
)

echo.
echo ============================================================
echo   SISRC 启动检查         %date%  %time%
echo   项目目录： %ROOT%
echo   数据库：   %DB_HOST%:%DB_PORT%/%DB_NAME%
echo   访问地址： %BASE_URL%
echo ============================================================

if "%SKIP_CHECK%"=="1" (
    echo   [--] 已跳过数据库连通性检查
    goto :check_instance
)

set "DBOK=0"
for /f "usebackq" %%R in (`powershell -NoProfile -Command "$c=New-Object System.Net.Sockets.TcpClient; try{$t=$c.ConnectAsync('%DB_HOST%',%DB_PORT%); if($t.Wait(1500) -and $c.Connected){'1'}else{'0'}}catch{'0'}finally{$c.Dispose()}" 2^>nul`) do set "DBOK=%%R"
if "%DBOK%"=="1" (
    echo   [1/2] 数据库   %DB_HOST%:%DB_PORT%    [ok] 可连接
) else (
    echo   [1/2] 数据库   %DB_HOST%:%DB_PORT%    [注意] 连不上
    echo         若使用 WSL PostgreSQL，可执行：wsl -d kali-linux sudo service postgresql start
)
echo.

:check_instance
set "OLDPID="
for /f "tokens=2" %%P in ('tasklist /FI "IMAGENAME eq sisrc.exe" /NH 2^>nul ^| findstr /i "sisrc.exe"') do set "OLDPID=%%P"
if not defined OLDPID goto :check_port

call :probe
if "%HEALTH%"=="1" (
    echo   [2/2] 实例     已运行，PID=%OLDPID%
    echo.
    echo   [ok] SISRC 已经在运行：%BASE_URL%
    start "" "%BASE_URL%"
    ping -n 6 127.0.0.1 >nul
    goto :end
)

echo   [x] 检测到 sisrc.exe，但 %BASE_URL%api/health 无响应。
echo       如需重启，请先运行：bin\run-sisrc.cmd --stop
pause
goto :end

:check_port
set "BUSY="
for /f "tokens=4,5" %%A in ('netstat -ano 2^>nul ^| findstr /c:":%SISRC_PORT% "') do (
    if /i "%%A"=="LISTENING" if not defined BUSY set "BUSY=%%B"
)
if defined BUSY (
    echo   [2/2] 端口     %SISRC_PORT%    [注意] 被其它进程占用，PID=!BUSY!
    echo         查看：netstat -ano ^| findstr :%SISRC_PORT%
    pause
    goto :end
)
echo   [2/2] 端口     %SISRC_PORT%    [ok] 空闲
echo.

echo   正在启动 SISRC ...
start "" /b "%HERE%sisrc.exe" -addr "%SISRC_HOST%:%SISRC_PORT%" -proxy "%SISRC_PROXY%" -data "%SISRC_DATA_DIR%" 1>>"%OUT_LOG%" 2>>"%ERR_LOG%"

for /l %%N in (1,1,25) do (
    ping -n 2 127.0.0.1 >nul
    call :probe
    if "!HEALTH!"=="1" goto :started
)

echo   [x] 服务未能启动，最近日志：
echo   --------------------------------------------------------
call :tail_log 25
echo   --------------------------------------------------------
echo   完整日志：%ERR_LOG%
pause
goto :end

:started
echo.
echo ============================================================
echo   [ok] SISRC 已启动
echo   访问地址：%BASE_URL%
echo   运行日志：%ERR_LOG%
echo   停止服务：bin\run-sisrc.cmd --stop
echo   浏览器已打开，本窗口每 15 秒刷新状态
echo ============================================================
start "" "%BASE_URL%"

:monitor
ping -n 16 127.0.0.1 >nul
tasklist /FI "IMAGENAME eq sisrc.exe" /NH 2>nul | findstr /i "sisrc.exe" >nul
if errorlevel 1 goto :monitor_dead
call :probe
if "%HEALTH%"=="1" (
    echo   [ok] %time:~0,8%  运行中   %BASE_URL%
) else (
    echo   [注意] %time:~0,8%  进程在，但 HTTP 无响应，请查看运行日志
)
goto :monitor

:monitor_dead
echo.
echo   [x] SISRC 进程已退出，最近日志：
echo   --------------------------------------------------------
call :tail_log 25
echo   --------------------------------------------------------
pause
goto :end

:probe
set "HEALTH=0"
curl -s -f -o nul --max-time 3 "%BASE_URL%api/health" >nul 2>&1
if not errorlevel 1 set "HEALTH=1"
goto :eof

:tail_log
chcp 65001 >nul
powershell -NoProfile -Command "[Console]::OutputEncoding=[Text.Encoding]::UTF8; if(Test-Path -LiteralPath '%ERR_LOG%'){Get-Content -LiteralPath '%ERR_LOG%' -Tail %~1 -Encoding UTF8}"
chcp 936 >nul
goto :eof

:do_stop
echo.
echo 正在停止 SISRC ...
tasklist /FI "IMAGENAME eq sisrc.exe" /NH 2>nul | findstr /i "sisrc.exe" >nul
if errorlevel 1 (
    echo [--] 没有发现运行中的 sisrc.exe
) else (
    taskkill /IM sisrc.exe /T /F >nul 2>&1
    ping -n 2 127.0.0.1 >nul
    tasklist /FI "IMAGENAME eq sisrc.exe" /NH 2>nul | findstr /i "sisrc.exe" >nul
    if errorlevel 1 (echo [ok] 已结束 SISRC 及其子进程) else (echo [x] 结束失败，请用管理员身份运行)
)
set "STILL="
netstat -ano | findstr ":%SISRC_PORT% " | findstr /i "LISTENING" >nul 2>&1
if not errorlevel 1 set "STILL=1"
if defined STILL (echo [注意] 端口 %SISRC_PORT% 仍被占用) else (echo [ok] 端口 %SISRC_PORT% 已释放)
echo.
goto :eof

:usage
echo.
echo SISRC Windows 启动脚本
echo.
echo   bin\run-sisrc.cmd                    启动，默认 127.0.0.1:5173
echo   bin\run-sisrc.cmd -h 0.0.0.0 -p 5173 指定监听地址和端口
echo   bin\run-sisrc.cmd --stop             停止 SISRC
echo   bin\run-sisrc.cmd --no-check         跳过数据库连通性检查
echo   bin\run-sisrc.cmd --help             显示帮助
echo.
echo 配置：bin\config.json；日志：data\sisrc.out.log 和 data\sisrc.err.log
echo.

:end
popd
endlocal
