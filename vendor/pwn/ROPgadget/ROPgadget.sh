#!/bin/bash
# ROPgadget 7.7 portable launcher (自带 capstone 5.0.9)
# 用法: ./ROPgadget.sh --binary ./pwn --only "pop|ret"
D="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export PYTHONPATH="$D/lib:$PYTHONPATH"
exec python3 "$D/lib/bin/ROPgadget" "$@"
