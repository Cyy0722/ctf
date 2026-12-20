#!/bin/bash
# source <pwnkit>/vendor/pwn/env.sh  —— 把 pwn 工具启动器加进当前 shell（bash）
# 不再依赖固定的 /mnt/d/pwn：PWN_HOME 由本脚本所在位置推导，pwnkit 根目录向上一级找。
if [ -n "${BASH_SOURCE[0]:-}" ]; then
  PWN_HOME="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
else
  PWN_HOME="${PWN_HOME:-$(cd "$(dirname "$0")" && pwd)}"
fi
export PWN_HOME
case ":$PATH:" in *":$PWN_HOME/bin:"*) ;; *) export PATH="$PWN_HOME/bin:$PATH" ;; esac

gdb()        { "$PWN_HOME/GDB/gdb.sh" "$@"; }
gdb-pwndbg() { "$PWN_HOME/GDB/gdb-pwndbg.sh" "$@"; }
gdb-gef()    { "$PWN_HOME/GDB/gdb-gef.sh" "$@"; }
gdb-peda()   { "$PWN_HOME/GDB/gdb-peda.sh" "$@"; }
pwn()        { "$PWN_HOME/pwntools/pwn.sh" "$@"; }
checksec()   { "$PWN_HOME/pwntools/pwn.sh" -m pwnlib.commandline.checksec "$@"; }
ropgadget()  { "$PWN_HOME/ROPgadget/ROPgadget.sh" "$@"; }
one_gadget() { "$PWN_HOME/one_gadget/one_gadget.sh" "$@"; }
libcdb()     { "$PWN_HOME/libc search/libcdb.sh" "$@"; }
seccomp-tools() { "$PWN_HOME/seccomp/seccomp-tools.sh" "$@"; }

_pwnkit_root() {
  local d="$PWN_HOME"
  while [ "$d" != "/" ]; do
    [ -f "$d/pwnkit/cli.py" ] && { printf '%s\n' "$d"; return 0; }
    d="$(dirname "$d")"
  done
  return 1
}
pwnkit() {
  local r; r="$(_pwnkit_root)" || { echo "找不到 pwnkit 包根目录（从 $PWN_HOME 往上）" >&2; return 1; }
  PYTHONPATH="$r${PYTHONPATH:+:$PYTHONPATH}" python3 -m pwnkit "$@"
}

echo "[pwn] PWN_HOME=$PWN_HOME  (pwnkit 根: $(_pwnkit_root 2>/dev/null || echo '未找到'))"
echo "[pwn] 可用命令: gdb gdb-pwndbg gdb-gef gdb-peda pwn checksec ropgadget one_gadget libcdb seccomp-tools pwnkit"
