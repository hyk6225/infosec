@echo off
REM =====================================================================
REM  B 侧隧道 · socat 版本
REM  作用：TCP-LISTEN:4450  --  TCP:192.168.56.30:445
REM  前提：socat.exe 已放到 B 上（例如 C:\tools\socat.exe）
REM  用法：管理员 CMD 里运行；Ctrl+C 停止
REM =====================================================================

setlocal

set SOCAT=C:\tools\socat.exe
set LISTEN_PORT=4450
set C_IP=192.168.56.30
set TARGET_PORT=445

if not exist "%SOCAT%" (
    echo [!] 找不到 %SOCAT%，请先把 socat.exe 放过去
    echo     静态编译版可从 https://github.com/3ndG4me/socat/releases 获取
    pause
    exit /b 1
)

echo [*] 启动转发：0.0.0.0:%LISTEN_PORT% --^> %C_IP%:%TARGET_PORT%
echo [i] fork=每条连接独立进程，reuseaddr=避免 TIME_WAIT 占用
echo [i] 按 Ctrl+C 停止；日志会打印每条连接的收发字节数
echo.

"%SOCAT%" -d -d TCP-LISTEN:%LISTEN_PORT%,fork,reuseaddr TCP:%C_IP%:%TARGET_PORT%

echo.
echo [*] 已停止。
pause
