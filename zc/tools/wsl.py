"""WSL 辅助：Windows 主机上跑 Linux pwn 工具链的统一入口。

Windows 上没有 gdb / objdump / /lib/x86_64-linux-gnu/libc.so.6，
但 WSL(Ubuntu) 里有。这里集中处理：
  - Windows 路径 → /mnt/<drive>/... 的映射
  - wsl.exe 调用时保留 SYSTEMROOT（clean_env 白名单里没有它，缺了会 RPC 不可用）
  - 探测 WSL 是否可用 / 有哪些工具（doctor 用）
"""
from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path
from typing import Iterable

from .output import clean_env


def is_windows() -> bool:
    return os.name == "nt"


def to_wsl_path(path: str | Path) -> str:
    """D:\\a\\b → /mnt/d/a/b；本来就像 POSIX 路径的原样返回。"""
    p = str(path)
    if len(p) >= 2 and p[1] == ":" and p[0].isalpha():
        return "/mnt/" + p[0].lower() + p[2:].replace("\\", "/")
    return p.replace("\\", "/")


def _env(extra: dict[str, str] | None = None) -> dict[str, str]:
    env = clean_env(dict(os.environ))
    # wsl.exe 依赖 SYSTEMROOT 才能连上 WSL 服务
    if "SYSTEMROOT" in os.environ:
        env["SYSTEMROOT"] = os.environ["SYSTEMROOT"]
    if extra:
        env.update({str(k): str(v) for k, v in extra.items()})
    return env


def build_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    """子进程环境：白名单脱敏 + 保留 SYSTEMROOT（wsl.exe 需要）。"""
    return _env(extra)


def wsl_argv(args: Iterable[str], cwd: str | Path | None = None) -> list[str]:
    argv: list[str] = ["wsl.exe"]
    if cwd is not None:
        argv += ["--cd", to_wsl_path(cwd)]
    argv.append("-e")
    argv += [str(a) for a in args]
    return argv


def run_wsl(
    args: Iterable[str],
    *,
    cwd: str | Path | None = None,
    timeout: float = 30,
    env_extra: dict[str, str] | None = None,
    input_bytes: bytes | None = None,
) -> subprocess.CompletedProcess:
    """在 WSL 里执行 argv（不经 shell），返回 CompletedProcess(bytes)。"""
    kwargs: dict = dict(
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=timeout,
        env=_env(env_extra),
    )
    if input_bytes is None:
        kwargs["stdin"] = subprocess.DEVNULL
    else:
        kwargs["input"] = input_bytes
    return subprocess.run(wsl_argv(args, cwd), **kwargs)


_WSL_STATE: dict = {"checked": False, "ok": False, "why": ""}


def wsl_available() -> bool:
    """探测 wsl.exe 是否真的能起一个 Linux 进程（结果缓存）。"""
    if not is_windows():
        return False
    if _WSL_STATE["checked"]:
        return bool(_WSL_STATE["ok"])
    _WSL_STATE["checked"] = True
    if shutil.which("wsl.exe") is None:
        _WSL_STATE["why"] = "找不到 wsl.exe"
        return False
    try:
        r = run_wsl(["true"], timeout=12)
        _WSL_STATE["ok"] = r.returncode == 0
        if not _WSL_STATE["ok"]:
            _WSL_STATE["why"] = (r.stderr or b"").decode("utf-8", "replace")[:200] or f"exit={r.returncode}"
    except (OSError, subprocess.SubprocessError) as e:
        _WSL_STATE["why"] = f"{type(e).__name__}: {e}"
    return bool(_WSL_STATE["ok"])


def wsl_why() -> str:
    return str(_WSL_STATE.get("why") or "")


def probe_wsl_tools(names: Iterable[str]) -> dict[str, bool]:
    """一次 WSL 调用查多个命令是否存在（不依赖 sh 的 for 语法，逐行 command -v）。"""
    parts = []
    for n in names:
        parts.append(f"command -v {n} >/dev/null 2>&1 && echo 'OK {n}' || echo 'NO {n}'")
    script = "; ".join(parts)
    out = {n: False for n in names}
    try:
        r = run_wsl(["sh", "-c", script], timeout=20)
    except (OSError, subprocess.SubprocessError):
        return out
    for line in (r.stdout or b"").decode("utf-8", "replace").splitlines():
        line = line.strip()
        if line.startswith("OK "):
            out[line[3:].strip()] = True
    return out
