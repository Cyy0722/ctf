#!/bin/sh
# 按整条指令子串过滤 ROPgadget 输出（--only 只能按助记符过滤）
# 用法: ropgrep.sh <ROPgadget.sh 路径> <binary> <pattern>
exec "$1" --binary "$2" | grep -F -- "$3"
