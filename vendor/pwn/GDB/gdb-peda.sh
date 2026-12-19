#!/bin/bash
# GDB + peda
export PWN_GDB_PLUGIN=peda
exec "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/gdb.sh" "$@"
