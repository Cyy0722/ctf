@echo off
rem gdb (no plugin) - run inside WSL (路径由 bat 自身位置推导，不依赖 /mnt/d/pwn)
set "HERE=%~dp0"
for /f "delims=" %%i in ('wsl wslpath -a "%HERE%gdb.sh"') do set "SH=%%i"
wsl bash "%SH%" %*
