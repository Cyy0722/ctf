# 第六轮拆包（v0.2.11 现状）—— disasm / 工具输出 / 拒绝清单 / recon 摘要

本轮用「构造场景 + 真跑」找问题：非 PIE 的 disasm、`.env` 在 grep 下的可见性、
`<recon>` 摘要到底含什么、`py`/`session` 大输出有没有落盘、二进制 read_file 的 artifact 体积。
214 tests OK 基线；5 个真 bug + 5 个次一级，全部有复现。

---

## 一、真 bug

### 1. ★★★ `disasm` 对非 PIE ELF 打的是**文件偏移**，不是虚拟地址；后端降级链有 3 处不认范围
- **位置**：`zc/tools/disasm.py` handler（`code = fh.read(size)` 后把 `start`（文件偏移）直接喂
  `_try_capstone(arch, code, start, …)`）；`_try_llvm_objdump` 把文件偏移当 `--start-address`；
  `_try_objdump(path, arch, limit)` 干脆**忽略 start/size**。
- **复现**（`challenges/demo-ret2win/vuln`，非 PIE，`main` 的 vaddr=0x401214 / 文件偏移 0x1214）：
  ```
  [disasm] symbol main @va 0x401214 → 文件偏移 0x1214（按符号大小 106 字节）
  [disasm] backend=capstone arch=x86_64 @0x1214 +0x6a → 6 条指令
  0x1214: endbr64            ← 应该是 0x401214
  ```
  PIE 的 `p028-tcache/chal` 因为文件偏移恰好==vaddr（0x181e）所以看不出问题——**3 道非 PIE 题全部命中**。
  `_try_objdump` 实测：请求 main（0x401214）→ 返回第一行是 `0x401000`（.text 开头），
  而 `_ok()` 的头部还写着 `@0x1214`。`_try_llvm_objdump` 在 ELF 上拿到 0x1214（< .text 的 0x401000）
  → 无输出 → 降级；本机没装 llvm-objdump 无法实跑，但参数语义是错的（`--start-address` 要 vaddr）。
  没装 capstone 的机器（新 WSL/Windows 常见）→ 整条降级链等于坏掉：要么空、要么给出错地址。
- **改法**：handler 里算出「本次切片的 vaddr 起点」并传下去：
  ```python
  vaddr = _file_off_to_vaddr(elf, start) if is_elf else None      # 查 PT_LOAD
  base_addr = vaddr if vaddr is not None else start
  lines = _try_capstone(arch, code, base_addr, limit)
  ...
  _try_llvm_objdump(p, arch, vaddr, size, limit)
  _try_objdump(p, arch, vaddr, size, limit)      # objdump -d --start-address=0x.. --stop-address=0x..
  ```
  输出行里统一打 vaddr（非 ELF raw 仍打文件偏移，并在 `_ok` 头部注明）。
- **回归测试**：`disasm(path="vuln", symbol="main")` 断言含 `0x401214`；`_try_objdump(p,"x86_64",0x401214,106,3)`
  首行 `0x401214`。

### 2. ★★★ `grep` 显式 `path=.env` 绕过拒绝清单，能把 API key 打出来
- **位置**：`zc/tools/search_tools.py::grep_workspace` —— `target = files.resolve(workspace, path, deny=())`
  （空 deny），`if target.is_file(): files_list.append((target, rel))` 没有 `_is_denied` 检查；
  拒绝检查只在 `_iter_files()` 遍历目录那条路上。
- **复现**：
  ```
  read_file(.env)                              -> 拒绝 ✓
  grep(pattern="secret")          默认路径      -> 0 命中（遍历时 .env 被跳过）✓
  grep(pattern="secret", path=".env")          -> 命中 .env ✗
  grep(pattern="API_KEY", path=".env", output_mode="content")
      -> .env:1:DEEPSEEK_API_KEY=sk-super-secret-123      ← 明文泄漏
  ```
  （`run`/`chat` 期间 ROOT 的 `.env` 会被 hide，但 workspace 里的 `.env`、或 `--workdir` 直接指到含 `.env`
  的目录就漏了——`files.DEFAULT_DENY` 存在的意义就是防这个。）
- **改法**：`target` 是文件时也判拒绝名单：
  ```python
  if target.is_file():
      rel = target.relative_to(ws)
      if _is_denied(rel.parts, deny):
          return render_text("grep", f"路径命中拒绝清单：{path}", exit_code=1)
  ```
  （或 `files.resolve(workspace, path, deny=deny)` 统一处理——但目录分支要放行 `.env` 子目录里的普通文件时再按 rel 判。）
- **回归测试**：`grep(path=".env")` 返回 exit=1 / 拒绝文案。

### 3. ★★ `<recon>` 摘要（2KB）把 libc 偏移块整段切掉了
- **位置**：`zc/drivers/recon.py::collect_recon` 拼装顺序 `[pwnkit brief] + [libc 精简偏移]`，
  `slim_recon(text, limit=2048)` 从头截 → 只保留 brief 的前 1.8KB。
- **复现**（3 道带 libc 的题）：
  ```
  p016-fmt: full=4750B  slim=1780B  | 二级标题只有 "## pwnkit brief"，libc.system/puts/binsh 全不在 slim 里
  p013:     full=5039B  slim=1757B  （同上）
  p028:     full=5121B  slim=1754B  （同上）
  ```
  而 README 写的是「约 2KB 摘要（保护/PLT-GOT/符号/libc 偏移）」、系统提示也这么告诉模型。
  **旁证**：28 次历史 run 里剩下的 5 次 `pwn_info` 调用**全部**是 `pwn_info(libc)`（`libc.so.6`×2、`libc-2.31.so`×3）
  ——正是这笔偏移不在 prompt 里导致的额外步骤；或者模型得花一步 `read_file recon.txt`（4.7KB）。
- **改法**（两步，都很小）：
  1. `collect_recon` 里把「libc 精简偏移」块**放到 brief 之前**，`slim_recon` 默认 limit 2048 → 4096；
  2. 系统提示那句「约 2KB」改成动态数字（或把 limit 写进 README）。
  成本：系统提示多 ~2KB，但整段是前缀缓存命中（0.04 元/M）→ 每 run 多花不到 0.001 元，省一整步（~3 秒+输出）。

### 4. ★★ `py` / `session` 的大输出被截断后没有 artifact 可回溯
- **位置**：`zc/tools/py_session.py::run` 的 `render(tool="py", …)` 与
  `zc/tools/session.py::SessionTool.recv` 的 `render(tool="session", …)` 都没传 `art_sink=ctx.dump`
  （其他工具 exec / read_file / pwn_info / disasm / gadgets / pwnkit 都传了）。
- **复现**：`py` 打印 80KB、`session` 输出 80KB → 返回里**没有**「全量见 …artifacts…」，中间 10KB+ 永久丢失
  （`render` 上限 50KB 头 + 10KB 尾）；再想拿只能重跑。
- **改法**：`PySession(workspace, art_sink=ctx.dump)`、`SessionTool(workspace, session_env, art_sink=ctx.dump)`，
  `render(..., art_sink=self.art_sink)`。`tests` 里加一条 80KB 输出断言有「全量见」。

### 5. ★★ `read_file` 读二进制会把整个文件复制进 artifacts
- **位置**：`zc/tools/files.py::read_file` 二进制分支 `raw = p.read_bytes()` →
  `render(data=raw, art_sink=art_sink)` → `total > HEXDUMP_BYTES` 必然触发 `art_sink` → 落盘一整份副本。
- **复现**：1.2MB 的 `big.bin` → `.artifacts/0001-read_file.txt` **1,200,000 字节**（原文件本来就在工作区里），
  20MB 二进制就是 20MB 副本；返回文案还写着「建议用 exec 跑 file / binwalk / strings」。
- **改法**：二进制分支不传 `art_sink`（或只 dump 前 2KB hexdump 文本），提示里直接写「原文件在工作区：<path>」。
  文本分支保留 art_sink（截断时 dump 被读到的部分才合理）。

---

## 二、次一级

6. **`session` 的 `timeout=0` 被吞**：`SessionTool.recv` 用 `float(args.get("timeout") or 1.0)` →
   显式 `timeout: 0` 变 1.0（想做非阻塞读做不到）。改成 `1.0 if args.get("timeout") is None else float(...)`。
7. **`make_escape` 换一次工具就永久关闭脱困**：`make_escape` 的 `if tool != st["tool"]: st["n"] = max_times` →
   第一次提醒后模型换了工具、后来又卡住时再也不会注入。建议改成「换工具只重置冷却/计数，不关总闸」，
   或 `cooldown` 之后再允许一轮。
8. **`pwnkit` 的 `extra` 可绕开「gdb 交互不开放」的承诺**：`pwnkit(action="run", module="gdb", op="batch",
   extra=["-ex","shell id"])` 会在 gdb 里执行 shell（`-ex` 本意是给断点用，指南里就举了 `-ex b main`）。
   不是权限边界（exec 本来就是宿主权限），但和 pwnkit 桥文档「gdb:debug/attach 不开放」自相矛盾；
   建议白名单 `-ex` 只放 `b/tbreak/run/c/info/x/bt/disas`，或文档写明「batch + -ex 等价于可执行命令」。
9. **`grep` 早停后 header 数字是部分统计**：`[grep] … 匹配 200 处 / 200 文件` 其实是「扫到上限就停了」。
   建议截断时 header 写 `≥ 200 处（已到 head_limit，未扫完）`。
10. **本轮 3 个 bug 都没有测试**：建议补——`disasm` 非 PIE 断言 `0x401214`；`grep(path=".env")` 断言被拒；
    `recon.slim_recon` 断言含 `libc.system`。以及 `py`/`session` 80KB 输出断言有 artifact。
11. **`disasm._ok()` 头部 `@0x{start:x}`** 和 `gadgets`/`pwn_info` 的地址体系不一致（非 PIE 时是文件偏移）——
    跟 #1 一起改掉；`va_note`（`@va 0x401214 → 文件偏移 0x1214`）写得很清楚，但指令行打的是另一个数，
    模型很容易抄错。

---

## 三、复核确认没问题的点

- `session recv timeout` 的默认值逻辑（除了 0 这个边角）：`timeout` 缺省 1.0 ✓。
- `files.resolve` 对 symlink 越界、`edit` 的 pre-read/重叠、`write_file` 的 deny 都正常；
  `glob` 走 `_is_denied` 正常（`glob(".env*")` → 0 命中 ✓）。
- `pwn_info`/`gadgets`/`disasm` 的 handler 对 `.env` 走 `files.resolve` 默认 deny ✓（只有 grep 那条漏）。
- `compact` / `record` / `multi` / `bench` 在上一轮改动后行为正确（sha ok_rate、checkpoint 重建、软停）。
- 技能两份拷贝一致；`skills_data` 进 wheel 后 `doctor` 能列 7 个技能（上轮已验）。
- `elfread` 对截断/坏偏移 ELF 不崩；`zc_pwn` 的 `recvuntil` 分片行为正确。
- `output.render` 的截断/行数/tip 组装正确（只差 #4 #5 的 art_sink 接线）。

---

## 四、建议顺序

1. **#1 disasm vaddr**（非 PIE 题必中，且降级链坏）+ #11 一起改 + 回归测试。
2. **#2 grep 绕过 deny**（一行修复）+ 回归测试。
3. **#3 recon 摘要含 libc**（改拼接顺序/limit，直接省步省钱）+ 断言。
4. **#4 py/session art_sink**、**#5 read_file 二进制不落盘**。
5. **#6~#9** 边角。
