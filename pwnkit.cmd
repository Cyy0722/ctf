@echo off
setlocal
set "HERE=%~dp0"
cd /d "%HERE%"
if exist "%HERE%python\python.exe" (
  "%HERE%python\python.exe" -m pwnkit %*
  exit /b %ERRORLEVEL%
)
where python >nul 2>&1
if errorlevel 1 (
  echo [pwnkit] 没找到嵌入式 Python，也没有系统 Python。
  echo          换用带 runtime 的完整版，或安装 Python 3.11+ 后重试。
  exit /b 2
)
python -m pwnkit %*
exit /b %ERRORLEVEL%
