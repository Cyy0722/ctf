"""路径工具：Windows <-> WSL 路径互转。

D:\\pwn 下的工具都是 Linux x86_64 二进制，通过 WSL2 执行；
IDA 是 Windows 原生程序。同一份配置要在两种后端下都能工作，
所以路径统一在"执行前"按后端转换。
"""
from __future__ import annotations

import os
import re
import subprocess

_WIN_ABS = re.compile(r"^[A-Za-z]:[\\/]")


def is_win_abs(p: str) -> bool:
    return bool(_WIN_ABS.match(p or ""))


def win_to_wsl(p: str) -> str:
    """D:\\pwn\\GDB\\gdb.sh -> /mnt/d/pwn/GDB/gdb.sh"""
    if not p:
        return p
    if not is_win_abs(p):
        return p.replace("\\", "/")
    drive = p[0].lower()
    rest = p[2:].replace("\\", "/").lstrip("/")
    return f"/mnt/{drive}/{rest}"


def wsl_to_win(p: str) -> str:
    """ /mnt/c/Users/x -> C:\\Users\\x"""
    m = re.match(r"^/mnt/([a-zA-Z])(?:/(.*))?$", p or "")
    if not m:
        return p
    drive = m.group(1).upper()
    rest = (m.group(2) or "").replace("/", "\\")
    return f"{drive}:\\{rest}" if rest else f"{drive}:\\"


def to_native_exe(p: str | None) -> str | None:
    """native 模块的可执行文件路径（给 execve 用）。

    Linux/WSL 里执行 Windows 的 .exe 靠 interop，必须给 /mnt/... 形式；
    参数里的路径则相反，要给 Windows 形式（见 to_backend(..., "native")）。
    """
    if p is None:
        return None
    p = str(p)
    if os.name != "nt":
        if is_win_abs(p):
            return win_to_wsl(p)
        return p.replace("\\", "/")
    return p


def _wslpath_win(p: str) -> str:
    """把非 /mnt 的 Linux 路径（如 /tmp/...）转成 Windows 能访问的 UNC 路径。"""
    try:
        r = subprocess.run(["wslpath", "-w", p], capture_output=True, text=True,
                           timeout=5)
        if r.returncode == 0 and r.stdout.strip():
            return r.stdout.strip()
    except (OSError, subprocess.SubprocessError):
        pass
    return p


def to_backend(p: str | None, backend: str) -> str | None:
    """把 Windows 侧路径转成目标后端可用的形式（给参数/环境变量用）。"""
    if p is None:
        return None
    p = str(p)
    if backend == "wsl":
        return win_to_wsl(p)
    if backend == "local":
        # 在 Linux/WSL 里跑 local 后端时，Windows 风格的路径也要翻成 /mnt/x/...
        if os.name != "nt" and is_win_abs(p):
            return win_to_wsl(p)
        return p.replace("\\", "/")
    if backend == "native" and os.name != "nt":
        # Linux 里跑 native（Windows exe）模块：参数必须是 Windows 程序能读的路径。
        # /mnt/c/... -> C:\...；/tmp/...（隔离沙箱）-> \\wsl.localhost\...\tmp\...
        if is_win_abs(p):
            return p
        if p.startswith("/mnt/"):
            return wsl_to_win(p)
        if p.startswith("/"):
            return _wslpath_win(p)
        return p.replace("\\", "/")
    return p


def splitext_name(p: str) -> str:
    name = (p or "").replace("\\", "/").rstrip("/").split("/")[-1]
    return name
