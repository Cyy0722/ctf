#!/usr/bin/env python3
"""ELF 结构信息：入口、段、PLT/GOT、符号。

用法: python3 elf_info.py <binary> [--plt] [--got] [--symbol NAME] [--strings KEY]
"""
import sys

# pwntools 导入时会按它自己的规则改写 sys.argv（实测会把 --strings GNU 的 GNU 吞掉），
# 所以先保存原始参数再 import pwn。
_RAW_ARGV = list(sys.argv[1:])

from pwn import ELF, context  # noqa: E402

context.log_level = "error"


def main() -> int:
    args = list(_RAW_ARGV)
    if not args:
        print(__doc__.strip())
        return 2
    path = args[0]
    flags = set(a for a in args[1:] if a.startswith("--"))
    sym = None
    if "--symbol" in args:
        i = args.index("--symbol")
        if i + 1 < len(args):
            sym = args[i + 1]
    key = None
    for flag in ("--strings", "--grep"):
        if flag in args:
            i = args.index(flag)
            if i + 1 < len(args) and not args[i + 1].startswith("--"):
                key = args[i + 1]
                break

    e = ELF(path, checksec=True)
    print(f"arch={e.arch} bits={e.bits} endian={e.endian} type={e.elftype}")
    print(f"entry=0x{e.entry:x}  pie={'yes' if e.pie else 'no'}  canary={e.canary}")
    if e.libc is not None:
        print(f"libc 已解析: {e.libc.path}")

    if "--plt" in flags or not flags:
        print("\n[PLT]")
        for name, addr in sorted(e.plt.items(), key=lambda kv: kv[1]):
            print(f"  {name:24s} 0x{addr:x}")
    if "--got" in flags:
        print("\n[GOT]")
        for name, addr in sorted(e.got.items(), key=lambda kv: kv[1]):
            print(f"  {name:24s} 0x{addr:x}")
    if sym:
        addr = None
        if sym in e.symbols:
            addr = e.symbols[sym]
        elif sym in e.plt:
            addr = e.plt[sym]
        elif sym in e.got:
            addr = e.got[sym]
        if addr is None:
            print(f"\n符号 {sym} 未找到")
            return 1
        print(f"\n{sym} = 0x{addr:x}")
    if key:
        print(f"\n[字符串含 {key!r}]")
        # pwntools 4.15 的 ELF 没有 .strings 属性；e.search() 返回命中的虚拟地址列表
        needle = key.encode("utf-8", "replace")
        addrs = list(e.search(needle))[:40]
        for a in addrs:
            print(f"  0x{a:x}: {key}")
        if not addrs:
            print("  无")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
