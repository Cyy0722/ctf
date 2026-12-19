#!/bin/bash
# GDB 17.1 (Ubuntu resolute) portable launcher for WSL / Linux
# 用法: ./gdb.sh [gdb 参数]    例: ./gdb.sh -q ./pwn
#   插件: PWN_GDB_PLUGIN=pwndbg|gef|peda ./gdb.sh ...   (默认不加载插件)
#         或直接用 ./gdb-pwndbg.sh / ./gdb-gef.sh / ./gdb-peda.sh
D="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export LD_LIBRARY_PATH="$D/rootfs/usr/lib/x86_64-linux-gnu:$D/rootfs/lib/x86_64-linux-gnu:$LD_LIBRARY_PATH"

PLUGIN_ARGS=()
case "${PWN_GDB_PLUGIN:-}" in
  pwndbg) PLUGIN_ARGS=(-iex "source $D/plugins/pwndbg/gdbinit.py") ;;
  gef)    PLUGIN_ARGS=(-iex "source $D/plugins/gef/gef.py") ;;
  peda)   PLUGIN_ARGS=(-iex "source $D/plugins/peda/peda.py") ;;
  ""|none) ;;
  *) echo "未知插件: $PWN_GDB_PLUGIN (可选 pwndbg|gef|peda|none)" >&2; exit 1 ;;
esac

exec "$D/rootfs/usr/bin/gdb" --data-directory="$D/rootfs/usr/share/gdb" \
     "${PLUGIN_ARGS[@]}" "$@"
