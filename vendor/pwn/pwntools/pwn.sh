#!/bin/bash
# 带 pwntools 环境的 python3
# 用法: ./pwn.sh script.py   |   ./pwn.sh -c "from pwn import *; print(cyclic(10))"
D="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export PYTHONPATH="$D/lib:$PYTHONPATH"
export PATH="$D/toolchain/usr/bin:$PATH"
export LD_LIBRARY_PATH="$D/toolchain/usr/lib/x86_64-linux-gnu:$LD_LIBRARY_PATH"
exec python3 "$@"
