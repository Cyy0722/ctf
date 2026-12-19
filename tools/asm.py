#!/usr/bin/env python3
"""汇编 -> 十六进制字节串。

用法:
  python3 asm.py "<code>" [--arch amd64]        # 单条
  python3 asm.py --batch snippets.txt            # 每行一条，一次进程跑完
  python3 asm.py --clear-cache                   # 清空缓存

性能说明（实测）：
  * 每次 asm() 都会起 as + ld 两个子进程，约 0.8s；循环里反复 asm() 会很慢
  * 这里做了磁盘缓存：同一条 (arch, code) 第二次直接命中
  * 批量场景请用 --batch：省掉每条一次 Python/pwntools 的启动
  * 还要更快就"汇编一次模板 + 直接 patch 字节"（索引/掩码这类只改 1~4 字节的 shellcode）
  * context.arch 是线程局部的：多线程里要各自重设，否则会退回 i386
"""
from __future__ import annotations

import hashlib
import os
import sys
from pathlib import Path

from pwn import asm, context

context.log_level = "error"
CACHE_DIR = Path(os.environ.get("PWNKIT_ASM_CACHE", Path.home() / ".cache" / "pwnkit" / "asm"))


def _cache_path(arch: str, code: str) -> Path:
    key = hashlib.sha1(f"{arch}\x00{code}".encode()).hexdigest()
    return CACHE_DIR / arch / key


def assemble(arch: str, code: str) -> str:
    cache = _cache_path(arch, code)
    if cache.is_file():
        return cache.read_text(encoding="ascii").strip()
    context.clear(arch=arch)          # 线程局部：每个调用点都要设，不能只设一次
    out = asm(code).hex()
    try:
        cache.parent.mkdir(parents=True, exist_ok=True)
        cache.write_text(out, encoding="ascii")
    except OSError:
        pass
    return out


def main() -> int:
    argv = sys.argv[1:]
    if not argv:
        print(__doc__.strip())
        return 2
    arch = "amd64"
    if "--arch" in argv:
        i = argv.index("--arch")
        arch = argv[i + 1]
        del argv[i:i + 2]
    if "--clear-cache" in argv:
        import shutil
        shutil.rmtree(CACHE_DIR, ignore_errors=True)
        print(f"已清空 {CACHE_DIR}")
        return 0
    if "--batch" in argv:
        i = argv.index("--batch")
        path = Path(argv[i + 1])
        lines = [ln.strip() for ln in path.read_text(encoding="utf-8").splitlines()
                 if ln.strip() and not ln.lstrip().startswith("#")]
        for line in lines:
            code = line.replace(";", "\n")
            try:
                print(f"{assemble(arch, code)}  # {line}")
            except Exception as exc:  # noqa: BLE001
                print(f"ERROR  # {line}  ({type(exc).__name__}: {exc})")
        return 0

    code = argv[0].replace(";", "\n")
    try:
        print(assemble(arch, code))
    except Exception as exc:  # noqa: BLE001
        print(f"汇编失败: {type(exc).__name__}: {exc}")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
