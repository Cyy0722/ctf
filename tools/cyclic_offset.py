#!/usr/bin/env python3
"""De Bruijn 序列生成 / 偏移反查。

用法:
  python3 cyclic_offset.py gen <length>
  python3 cyclic_offset.py find <pattern>
    pattern 可以是 0x6161616b（按目标位数转字节）或直接给 ASCII（如 kaaa）
    注意：pwntools 的 n= 参数是字母表大小，不是搜索长度，这里不再透传
"""
import sys

from pwn import context, cyclic, cyclic_find

context.log_level = "error"


def main() -> int:
    if len(sys.argv) < 3:
        print(__doc__.strip())
        return 2
    mode = sys.argv[1]
    if mode == "gen":
        n = int(sys.argv[2])
        sys.stdout.write(cyclic(n).decode())
        return 0
    if mode == "find":
        pat = sys.argv[2]
        if pat.startswith("0x"):
            val = int(pat, 16)
            width = 8 if val > 0xFFFFFFFF else 4
            raw = val.to_bytes(width, "little").rstrip(b"\x00")
        else:
            raw = pat.encode()
        off = cyclic_find(raw)
        if off < 0:
            print(f"未找到（pattern={pat}）")
            return 1
        print(off)
        return 0
    print(f"未知模式: {mode}")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
