---
name: pwn-recon
when: 刚拿到题目二进制/服务，需要判断保护、漏洞类型与利用路线
tags: pwn, recon, checksec
---
# Pwn 侦察

1. 先看 `<recon>` / 工作区 `recon.txt`（保护、PLT-GOT、符号、libc 偏移已给）；**不要**重复 checksec / readelf / strings / nm / pwn_info / pwnkit brief。
2. 漏洞点：`disasm(symbol="main")` 看 `read`/`gets`/`scanf` 缓冲区与 `printf(user_input)`；缺失符号用 `pwn_info(libc)`。
3. 偏移：`lea rax,[rbp-0xN]` → 返回地址 `N+8`（x86 `N+4`）。
4. 按证据选技能：栈溢出+win → stack-overflow-ret2win；泄露+GOT → rop-ret2libc；printf → format-string；add/free/edit/show → heap-tcache；NX 关/seccomp → shellcode-orw。
5. 写 exploit.py 用 exploit 工具实跑；本地通过后打远程。

## 保护速查
| 保护 | 含义 |
|---|---|
| PIE 关 | 地址固定，直接写 win/gadget |
| PIE 开 | 先泄露基址 |
| RELRO full | GOT 只读 → hook/FSOP/返回地址 |
| NX 开 | ROP / ret2libc |
| NX 关 | 可直接 shellcode |
| canary | 泄露或爆破 canary |
