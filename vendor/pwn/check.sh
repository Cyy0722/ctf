#!/bin/bash
# 一键自检 pwn 工具（路径由脚本自身位置推导，不依赖 /mnt/d/pwn）
B="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ok(){ printf "  [OK]   %s\n" "$1"; }
ng(){ printf "  [FAIL] %s\n" "$1"; }
echo "工具根目录: $B"
echo "== GDB =="
v=$("$B/GDB/gdb.sh" --version 2>&1 | head -1); [ -n "$v" ] && ok "$v" || ng gdb
v=$("$B/GDB/gdbserver.sh" --version 2>&1 | head -1); [ -n "$v" ] && ok "gdbserver: $v" || ng gdbserver
echo "== GDB 插件 =="
r=$("$B/GDB/gdb-pwndbg.sh" -q -batch -ex "starti" /bin/true 2>&1 | sed 's/\x1b\[[0-9;]*m//g' | grep -o 'loaded [0-9]* pwndbg commands')
[ -n "$r" ] && ok "pwndbg: $r" || ng pwndbg
r=$("$B/GDB/gdb-gef.sh" -q -batch -ex "vmmap" /bin/true 2>&1 | sed 's/\x1b\[[0-9;]*m//g' | tr -d '\000' | grep -ac "GEF for linux ready")
[ "$r" -gt 0 ] && ok "gef: ready" || ng gef
r=$("$B/GDB/gdb-peda.sh" -q -batch -ex "starti" /bin/true 2>&1 | sed 's/\x1b\[[0-9;]*m//g' | tr -d '\000' | grep -aci "registers")
[ "$r" -gt 0 ] && ok "peda: context 已启用" || ng peda
echo "== pwntools =="
r=$("$B/pwntools/pwn.sh" -c "
from pwn import *
context.arch='amd64'
print('pwntools', pwnlib.version, '| asm', asm('ret').hex(), '| cyclic', cyclic(8).decode())
" 2>&1 | tail -1); [[ "$r" == pwntools* ]] && ok "$r" || ng "$r"
echo "== one_gadget =="
r=$("$B/one_gadget/one_gadget.sh" --version 2>&1 | head -1); [[ "$r" == *OneGadget* ]] && ok "$r" || ng "$r"
r=$("$B/one_gadget/one_gadget.sh" /lib/x86_64-linux-gnu/libc.so.6 2>&1 | grep -c '^0x')
[ "$r" -gt 0 ] && ok "本地 libc 找到 $r 个 one_gadget" || ng "one_gadget 未找到 gadget"
echo "== seccomp-tools =="
r=$("$B/seccomp/seccomp-tools.sh" --version 2>&1 | head -1); [[ "$r" == *SeccompTools* ]] && ok "$r" || ng "$r"
echo "== libc-database =="
r=$("$B/libc search/libcdb.sh" find printf 0x64e10 2>&1 | head -1)
[[ "$r" == *libc-2.31* ]] && ok "find printf 0x64e10 -> $(echo "$r" | sed 's#.*/##')" || ng "$r"
n=$(ls "$B/libc search/db/"*.symbols 2>/dev/null | wc -l)
ok "数据库里 $n 个 libc"
echo "== ROPgadget =="
r=$("$B/ROPgadget/ROPgadget.sh" --version 2>&1 | grep -i version)
[ -n "$r" ] && ok "$r" || ng ropgadget
n=$("$B/ROPgadget/ROPgadget.sh" --binary /bin/true 2>&1 | grep -c '0x')
[ "$n" -gt 0 ] && ok "ROPgadget 在 /bin/true 上找到 $n 条 gadget" || ng "ROPgadget 运行失败"
