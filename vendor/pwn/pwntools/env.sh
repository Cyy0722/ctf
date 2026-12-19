#!/bin/bash
# pwntools 4.15.1 portable env (source 本文件, 或直接用 ./pwn.sh)
D="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export PWNTools_HOME="$D"
export PYTHONPATH="$D/lib:$PYTHONPATH"
export PATH="$D/toolchain/usr/bin:$PATH"          # cpp (asm()/shellcraft 需要)
export LD_LIBRARY_PATH="$D/toolchain/usr/lib/x86_64-linux-gnu:$LD_LIBRARY_PATH"
