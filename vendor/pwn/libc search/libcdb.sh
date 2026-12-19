#!/bin/bash
# libc-database 调度器（自动带上 <工具根>/GDB 的 gdb，identify 需要它）
#
# GDB 路径由脚本自身位置推导：<脚本目录>/../GDB。不再硬编码 /mnt/d/pwn/GDB，
# 也不再往工具目录里 mkdir/ln —— 那会把只读目录写脏，而且换个盘符就失效。
#
# 用法:
#   ./libcdb.sh get ubuntu          下载 ubuntu 的 libc 库到 db/（首次使用，体积较大）
#   ./libcdb.sh find printf 0x1234  按符号偏移查 libc
#   ./libcdb.sh identify libc.so.6  按 build-id 反查
#   ./libcdb.sh dump ./libc.so.6 0x1234（或 dump ./libc.so.6 printf）
#   ./libcdb.sh add ./libc.so.6     把本地 libc 加入数据库

D="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
G="$(cd "$D/../GDB" 2>/dev/null && pwd || true)"
if [ -z "$G" ] || [ ! -x "$G/gdb.sh" ]; then
  echo "找不到 GDB：预期 $D/../GDB/gdb.sh" >&2
  exit 1
fi
export LD_LIBRARY_PATH="$G/rootfs/usr/lib/x86_64-linux-gnu:$G/rootfs/lib/x86_64-linux-gnu:${LD_LIBRARY_PATH:-}"

# identify 会调用名为 gdb 的命令。这里用临时目录放一个包装脚本，退出即清理，
# 不再在工具目录里留 .bin/gdb 这种软链。
WRAP="$(mktemp -d "${TMPDIR:-/tmp}/libcdb-gdb.XXXXXX")"
cleanup() { rm -rf "$WRAP"; }
trap cleanup EXIT INT TERM
printf '#!/bin/sh\nexec "%s" "$@"\n' "$G/gdb.sh" > "$WRAP/gdb"
chmod +x "$WRAP/gdb"
export PATH="$WRAP:$PATH"

cmd="${1:-}"
[ -z "$cmd" ] && { sed -n '2,14p' "${BASH_SOURCE[0]}"; exit 1; }
shift || true
cd "$D" || exit 1
"./$cmd" "$@"
