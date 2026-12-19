#!/usr/bin/env python3
"""十六进制字节串 -> 汇编。用法: python3 disasm.py "4831f6" [--arch amd64]"""
import sys

from pwn import context, disasm

context.log_level = "error"


def main() -> int:
    if len(sys.argv) < 2:
        print(__doc__.strip())
        return 2
    try:
        data = bytes.fromhex(sys.argv[1].replace(" ", ""))
    except ValueError:
        print(f"不是合法的十六进制串: {sys.argv[1]!r}")
        return 2
    arch = sys.argv[sys.argv.index("--arch") + 1] if "--arch" in sys.argv else "amd64"
    context.clear(arch=arch)
    print(disasm(data))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
