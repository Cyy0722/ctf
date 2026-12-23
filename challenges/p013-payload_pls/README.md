# 构造载荷（P013 / payload_pls）

“构造载荷”是一道 Pwn 基础利用题目，涉及基于栈的缓冲区溢出。附件提供远程二进制服务和可分析的程序附件。请认真分析二进制保护、内存布局、交互逻辑和运行时泄露，构造利用链，拿到 flag。

## 附件
- `chal`：题目 ELF（x86-64）
- `libc.so.6`：匹配的 libc
- 其他随题文件

## 远程服务
connect.demo.lingqai.com:32000  （TCP；用 socket / nc / pwntools 连接）

## 目标
分析漏洞并构造 exploit，从远程服务获取 flag，格式为 `flag{...}`。
