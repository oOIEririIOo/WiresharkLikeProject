@echo off
setlocal
title WebWireshark 终极修复助手

:: 1. 加载环境
set VS_ENV="C:\Program Files\Microsoft Visual Studio\2022\Community\Common7\Tools\VsDevCmd.bat"
call %VS_ENV% -arch=amd64

:: 2. 设置绝对路径
set ROOT_DIR=%~dp0
set SRC_DIR=%ROOT_DIR%WiresharkLike\WiresharkLike
set HTML_SOURCE=%SRC_DIR%\frontend\index.html

:: 3. 核心修复：同步 HTML 文件
echo [*] 正在检查资源位置...
if exist "%HTML_SOURCE%" (
    echo [*] 发现 HTML: %HTML_SOURCE%
    :: 强制拷贝到源码目录（即编译出的 exe 所在目录）
    copy /Y "%HTML_SOURCE%" "%SRC_DIR%\index.html"
    echo [*] 同步成功！
) else (
    echo [错误] 找不到源码中的 index.html，路径为: %HTML_SOURCE%
    pause
    exit
)

:: 4. 编译并生成 exe
cd /d "%SRC_DIR%"
cl.exe /EHsc /std:c++17 main.cpp /I"%ROOT_DIR%npcapSdk\Include" /link /LIBPATH:"%ROOT_DIR%npcapSdk\Lib\x64" wpcap.lib Packet.lib /OUT:main.exe

if %ERRORLEVEL% NEQ 0 (
    echo [错误] 编译失败！
    pause
    exit
)

:: 5. 以管理员身份运行
echo [*] 启动服务...
powershell -Command "Start-Process 'main.exe' -Verb RunAs"

echo ======================================================
echo 访问: http://localhost:8080
echo ======================================================
pause