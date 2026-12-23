# demo-ret2win

一个入门栈溢出题（用来验证 zc 的工具链与解题流程）。

- `vuln`：Linux x86_64 ELF，读入 200 字节到一个 64 字节的栈缓冲区。
- 目标：让程序输出 flag（运行时由环境变量 `ZC_FLAG` 提供）。
- 保护很弱（无 canary、无 PIE），找到返回地址偏移和 `win` 的地址即可。

请分析 `vuln`，写 exploit 并实跑验证，把 flag 原样报告出来。
