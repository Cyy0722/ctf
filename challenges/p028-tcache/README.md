# Tcache劫持（P028 / hijack_the_tcache）

“Tcache劫持”是一道 Pwn 堆利用方向的 ptmalloc 题目，涉及 tcache 污染。附件提供远程二进制服务、ELF 程序以及匹配的 libc/ld 附件。请分析堆对象生命周期、libc 泄露和控制流劫持点，构造稳定利用链，拿到 flag。

## 附件
- `chal`：题目 ELF（x86-64）
- `libc-2.31.so`：匹配的 libc
- 其他随题文件

## 远程服务
connect.demo.lingqai.com:32002  （TCP；用 socket / nc / pwntools 连接）

## 目标
分析漏洞并构造 exploit，从远程服务获取 flag，格式为 `flag{...}`。
