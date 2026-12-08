@echo off
REM =====================================================================
REM  B 侧隧道 · netsh portproxy 版本（Windows 自带，零依赖）
REM  作用：把 A 发到 B:4450 的连接，转发到 C:445（C 在 NET2 内网）
REM  用法：右键「以管理员身份运行」
REM  作者：见 docs/07-分工与AI声明.md
REM =====================================================================

setlocal

REM ---- 按自己环境改这几行 ----
set B_NET1=10.199.26.20
set C_IP=192.168.56.30
set LISTEN_PORT=4450
set TARGET_PORT=445
REM ---------------------------

echo [*] 检查 IP Helper 服务（portproxy 依赖它）...
sc query iphlpsvc | findstr /I "RUNNING" >nul
if errorlevel 1 (
    echo [!] iphlpsvc 未运行，尝试启动...
    net start iphlpsvc
)

echo [*] 清理同端口的旧规则（避免重复添加报错）...
netsh interface portproxy delete v4tov4 listenaddress=%B_NET1% listenport=%LISTEN_PORT% >nul 2>&1

echo [*] 添加转发规则 %B_NET1%:%LISTEN_PORT% --^> %C_IP%:%TARGET_PORT%
netsh interface portproxy add v4tov4 listenaddress=%B_NET1% listenport=%LISTEN_PORT% connectaddress=%C_IP% connectport=%TARGET_PORT%
if errorlevel 1 (
    echo [!] 添加失败，请确认以管理员身份运行
    pause
    exit /b 1
)

echo.
echo [*] 当前所有转发规则：
netsh interface portproxy show all

echo.
echo [*] 本机监听状态：
netstat -ano | findstr :%LISTEN_PORT%

echo.
echo [+] 完成。在 A 上执行：nc -vz %B_NET1% %LISTEN_PORT%
echo [+] 或直接：python3 scan/ms17010_probe.py %B_NET1% -p %LISTEN_PORT%
echo.
echo [i] 删除规则：netsh interface portproxy delete v4tov4 listenaddress=%B_NET1% listenport=%LISTEN_PORT%
pause
