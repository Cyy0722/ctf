#!/usr/bin/env python3
"""静态解码二进制里的 seccomp BPF，直接打印允许的 syscall 集合（不运行程序）。

用法: python3 seccomp_static.py <binary>
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from pwnkit.evidence import elfread  # noqa: E402
from pwnkit.evidence.probe import SYSCALL_NAMES, _decode_bpf  # noqa: E402


def main() -> int:
    if len(sys.argv) < 2:
        print(__doc__.strip())
        return 2
    path = Path(sys.argv[1])
    try:
        data = elfread.load(path).data
    except elfread.ElfError as exc:
        print(f"读取失败: {exc}")
        return 1
    res = _decode_bpf(data)
    if not res["count"]:
        print("未找到可静态解码的 seccomp BPF（可能是运行时动态生成，或用了复杂指令）")
        return 1
    print(f"BPF 指令数: {res['count']}  来源: {res['source']}")
    print("允许的 syscall:")
    for n in res["allowed"]:
        print(f"  {n:3d}  {SYSCALL_NAMES.get(n, '?')}")
    print("\n被封的常见 syscall:")
    common = [0, 1, 2, 9, 10, 59, 60, 231, 257, 322]
    blocked = [n for n in common if n not in res["allowed"]]
    print("  " + (", ".join(f"{SYSCALL_NAMES.get(n, n)}({n})" for n in blocked) or "无"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
