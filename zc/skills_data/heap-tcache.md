---
name: heap-tcache
when: 堆题 / 菜单式 add-delete-edit-show（UAF、double free、tcache poisoning）
tags: pwn, heap, tcache, glibc
---
# 堆与 tcache

1. **环境**：libc 版本和 `system/puts/__free_hook/__malloc_hook/binsh` 偏移已在 `<recon>`；缺的用 `pwn_info(libc)` 或 `pwnkit(libcdb:dump)`。2.26–2.31 无 safe-linking；2.32+ 指针 `fd ^ (chunk>>12)` 需 heap 泄露；2.34+ hook 移除 → FSOP/exit_funcs/返回地址。
2. **画功能**：disasm 看 add/delete/edit/show：free 后是否置 NULL（UAF）、有无 double-free 检查、edit 长度能否越界、show 能否泄露。
3. **tcache poisoning**：
```python
add(0x68); free(0)
edit(0, p64(target ^ (chunk_A >> 12) if safe_linking else target))
add(0x68); add(0x68)          # 第二次 malloc 返回 target
edit(2, p64(system)); free(...)  # 触发 system('/bin/sh')
```
- 每 bin tcache 上限 7；满了进 fastbin。double free 绕过 key 检查：先改 key，或 `free(a);free(b);free(a)`。
4. **libc 泄露**：>0x408 chunk free 进 unsorted bin，show fd/bk → main_arena+96；或 tcache fd。
5. **overflow/off-by-one**：改下一 chunk size 造成 overlapping；off-by-null 改 P 位做 backward consolidation。
6. 可用 `pwnkit(libcdb:tcache)` 自动算 safe-linking/对齐；本地验通再打远程；shell 收尾别用 `2>/dev/null`。
