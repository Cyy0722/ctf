#!/bin/bash
# GDB + gef
export PWN_GDB_PLUGIN=gef
exec "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/gdb.sh" "$@"
