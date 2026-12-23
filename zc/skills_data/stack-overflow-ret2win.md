---
name: stack-overflow-ret2win
when: 栈溢出（ret2win / 跳 win / 跳 shellcode / canary 处理 / 栈对齐）
tags: pwn, stack, overflow, ret2win
---
# 栈溢出 / ret2win

1. **偏移**：反汇编找 `lea rax,[rbp-0xN]` → 返回地址偏移 `N+8`（x86 `sub esp,N` → `N+4`）；不确定用 `cyclic` 实测 + `cyclic_find`。
2. **目标地址**：非 PIE 用 `win` 符号（`ELF('./vuln').symbols['win']` 或 pwn_info）；PIE 先泄露基址。
3. **payload**：`flat(b'A'*offset, win_addr)`；带参数 `flat(b'A'*offset, pop_rdi_ret, arg, win_addr)`。
4. **栈对齐**：崩在 `movaps` → 链里插一个 `ret` gadget（`gadgets(filter="ret")`）。
5. **canary**：`stack smashing` → `%p` 泄露 / fork 爆破（7 字节，低位 `\x00`）/ 绕开栈溢出。
6. **坏字符**：payload 含 `\n` 或空格用 `send` 不用 `sendline`；按行读就避开。
7. 写 exploit.py 用 exploit 工具实跑；控制流到 win/marker 后打远程。
