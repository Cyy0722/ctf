#!/bin/bash
# GDB + pwndbg
export PWN_GDB_PLUGIN=pwndbg
exec "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/gdb.sh" "$@"
