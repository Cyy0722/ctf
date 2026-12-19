#!/usr/bin/env python3
"""shellcraft 模板 -> 汇编。

用法:
  python3 shellcraft.py <模板名> [参数...] [--arch amd64] [--show-asm]

模板是 pwnlib.shellcraft 上的属性（不是字符串表达式），例如：
  sh / execve / open / read / write / connect / cat
若模板需要参数，跟在模板名后面即可，如 `execve /bin/sh`。

注意：pwntools 4.15 没有 shellcraft.cpp，别再用它了（见 D27）。
"""
import sys

from pwn import context, shellcraft

context.log_level = "error"


def main() -> int:
    argv = [a for a in sys.argv[1:]]
    if not argv:
        print(__doc__.strip())
        return 2
    arch = "amd64"
    if "--arch" in argv:
        arch = argv[argv.index("--arch") + 1]
        del argv[argv.index("--arch"):argv.index("--arch") + 2]
    hidden = "--show-asm" in argv
    if hidden:
        argv.remove("--show-asm")

    tmpl, extra = argv[0], argv[1:]
    context.clear(arch=arch, os="linux")

    fn = getattr(shellcraft, tmpl, None)
    if not callable(fn):
        close = [n for n in dir(shellcraft)
                 if not n.startswith("_") and tmpl.split("_")[0] in n][:8]
        print(f"没有模板 {tmpl!r}；相近的有: {', '.join(close) or '（无）'}")
        return 1
    try:
        code = fn(*extra)
    except Exception as exc:  # noqa: BLE001
        print(f"模板 {tmpl} 生成失败: {type(exc).__name__}: {exc}")
        print("提示：需要参数的模板把参数跟在名字后面，例如 `execve /bin/sh`")
        return 1

    text = code if isinstance(code, str) else str(code)
    print(text.rstrip())
    if not hidden:
        try:
            from pwn import asm as _asm
            print(f"\n# 字节数: {len(_asm(text, arch=arch))}")
        except Exception:  # noqa: BLE001
            pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
