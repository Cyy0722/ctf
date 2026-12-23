---
name: format-string
when: printf(user_input) 类格式化字符串漏洞（泄露栈/写 GOT/任意地址写）
tags: pwn, format, string, got
---
# 格式化字符串

1. **确认/泄露**：`printf(buf)` 无格式串；发 `%1$p %2$p ... %20$p` 找参数位置（x86_64 前 6 个在寄存器，缓冲区通常从第 6 个参数起；改前缀长度要重算槽位）。泄露 libc 用 `%<idx>$s`。
2. **64 位 NUL 截断**：`p64(addr)` 含 `\x00`，`printf` 到首个 NUL 就停 → 格式说明符在前、`'A'` 补齐 8 字节对齐、地址表放最后；32 位才可把地址放开头。
3. **任意写**：`%n` 写已输出字符数，`%hn` 2 字节，`%hhn` 1 字节。GOT 已是 libc 地址时只改低 2 字节不够 → `%hhn` 逐字节写 8 字节，或 `%hn` 清零高位。
4. **写原语公式**：对目标 8 字节按字节累加计数，令每字节达到目标值（回绕用 `(b-cur)&0xff`）；参数号 `arg_base + 地址偏移//8`，格式串补齐 8 字节后参数号会平移，迭代到不动点。`%<n>c` 调计数 + `%<idx>$hhn` 写字节。
5. **常用路线**：GOT 覆写（Partial RELRO、非 PIE 最简）→ 挑 printf 返回后马上被调用的 GOT 改成 win/system；有基址可写 `__free_hook`/`__malloc_hook`；可改返回地址做栈迁移。
6. **canary**：`%p` 找低位 `00` 的 8 字节值。
7. 远程/本地都要实跑确认；shell 收尾别用 `2>/dev/null`，直接 `ls -la; cat flag*`。
