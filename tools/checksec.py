#!/usr/bin/env python3
"""checksec：输出保护信息（pwntools 环境内运行）。

用法: python3 checksec.py <binary> [更多文件...]
"""
import sys

from pwn import ELF, context

context.log_level = "error"


def main() -> int:
    if len(sys.argv) < 2:
        print(__doc__.strip())
        return 2
    bad = 0
    for path in sys.argv[1:]:
        try:
            e = ELF(path, checksec=False)
            print(f"== {path}")
            print(f"   arch={e.arch} bits={e.bits} endian={e.endian} type={e.elftype}")
            print(f"   {e.checksec()}")
        except Exception as exc:  # noqa: BLE001
            print(f"== {path}\n   解析失败: {type(exc).__name__}: {exc}")
            bad += 1
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main())
