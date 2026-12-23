# 第八轮拆包（v0.2.14）—— 证据层对抗测试（真 seccomp 过滤器 / 静态二进制 / ELF32-BE）+ 记录层崩溃恢复

r7 的 6 P1 + 5 P2 已核对落地（`tests/test_round7.py` 13 条；`main` 接 KeyboardInterrupt、bench hint 校验、
probe `_first_message`/`_dicts`、`offset_to_vaddr`+libc.binsh、escape_after 非负、时间断言 0.75）。
本轮不读代码猜，而是**编真样本回来打**：静态/动态 seccomp 过滤器（gcc -O2）、`-static` 二进制、手搓 ELF32 LE/BE、
半截 transcript。261 tests OK 基线；5 个 P1 + 4 个 P2。

---

## 一、P1

### 1. ★★★ seccomp 过滤器只要「中途有 RET」（标准写法）→ `allowed` 被解成空集
- **位置**：`zc/tools/pwnkit_ev/probe.py::_decode_bpf()` 形态 1（rodata）：
  ```python
  for count in range(4, 65):
      insns = _bpf_prog_at(data, base, count)
      if insns is None: break
      if insns[-1][0] == 0x06:          # ← 第一个以 RET 结尾的 count 就当整段
          allowed = [nr for nr in range(0, 512) if _bpf_ret(insns, nr) == 0x7FFF0000]
          return {...}
  ```
- **样本**（静态 `sock_filter[]` 放 `.rodata`，9 条：`arch` 检查 → 不是 x86_64 则 `RET KILL` → 放行 read(0)/write(1)/exit(60)）：
  ```
  count=8 last_code=0x6 allowed=[]          ← 当前实现取到这个（结束在中间的 RET KILL）
  count=9 last_code=0x6 allowed=[0, 1, 60]  ← 真正的程序
  _decode_bpf -> {'allowed': [], 'count': 8, 'source': 'rodata'}
  ```
  `pwn_info` 实际输出：
  ```json
  "risk.seccomp_bpf": ["AUDIT_ARCH_X86_64", "SECCOMP_RET_ALLOW", "BPF_LD|BPF_W|BPF_ABS"],
  "risk.seccomp_allowed": [],
  ```
  `if arch != x86_64: return KILL` 是 seccomp 滤镜的教科书写法 → 绝大多数 seccomp 题都会踩。
  「allowed = []」比「解不出来」更糟：模型会以为全禁（连 read/write 都没），直接影响 ORW 路线判断。
- **改法**：遍历所有合法 count 收集候选，取 `allowed` 最大者（或最后一个合法 count）：
  ```python
  best = None
  for count in range(4, 65):
      insns = _bpf_prog_at(data, base, count)
      if insns is None:
          break
      if insns[-1][0] == 0x06:
          allowed = [nr for nr in range(0, 512) if _bpf_ret(insns, nr) == 0x7FFF0000]
          cand = {"allowed": allowed, "count": count, "source": "rodata"}
          if best is None or len(allowed) > len(best["allowed"]):
              best = cand
  if best is not None:
      return best
  ```
- **回归**：把 `sc2.c`（静态 filter 9 条）编进测试，断言 `risk.seccomp_allowed` 含 `read/write/exit`（无 gcc 则 skip）。

### 2. ★★ gcc -O2 在**栈上现拼**的 filter 解不出来（`allowed=None`）
- **位置**：`_decode_bpf()` 形态 2（stack/movabs）只认：
  `48 B8..BF imm64`、`48 89 44 24 disp`（带 disp8 的 `mov [rsp+d], reg`）、`48 C7 44 24 disp imm32`、
  `66 C7 04 24 imm16`（prog_len）、`48 8D 44 24 disp`（lea → base_off）。
- **样本**（`sc3.c`：非 static 局部 `sock_filter filter[]` + `sock_fprog`）gcc -O2 生成：
  ```
  48 b8 20 00 00 00 04 00 00 00   movabs rax, 0x400000020
  48 c7 04 24 06 00 00 00         mov QWORD PTR [rsp], 0x6          ← modrm 0x04（SIB、无 disp）
  48 89 44 24 10                  mov QWORD PTR [rsp+0x10], rax
  48 8d 44 24 10                  lea rax, [rsp+0x10]
  ```
  → 解码器读不到 `[rsp+0]` 槽（没处理 `mov [rsp], imm32` 的 modrm 0x04）、也读不到 `prog_len`
  （gcc 不把 `sock_fprog.len` 落成 `66 C7 04 24`）→ `probe_binary` 只给 `seccomp_bpf` 强命中、
  `risk.seccomp_allowed` 缺失。
- **改法**：补三种编码——
  `48 C7 04 24 imm32`（`mov QWORD [rsp], imm32`）、`48 C7 84 24 disp32 imm32`、`48 89 04 24`（`mov [rsp], rax`）；
  `prog_len` 缺省时由「连续已填槽位数」推断（`max_idx+1`）；无 `lea` 时 `base_off` 取最小已填槽位。
  另外 `_bpf_ret` 忽略 `SECCOMP_RET_ERRNO/TRACE/TRAP/LOG` 的语义没问题（只把 `==0x7FFF0000` 算允许）。

### 3. ★★ `-static` 二进制 `prot.canary` 判错（VERIFIED 的假事实）
- **位置**：`probe_binary()`：`canary = any(s.name == "__stack_chk_fail" for s in elf.dynsym)`。
- **样本**：`gcc -O2 -static -fstack-protector-all`：
  ```
  dynsym 有 __stack_chk_fail: False | symtab 有: True | 机器码 fs:0x28: True
  probe prot.canary = False    detail: 无 __stack_chk_fail
  ```
  静态链接没有 dynsym（`elf.imports()` 空）；symtab（未 strip）与机器码都能证明有 canary，
  但 fact 以 VERIFIED 报「无」。静态链接题（re2win/ORW 常见）会直接判错保护。
- **改法**：
  ```python
  canary = any(s.name == "__stack_chk_fail" for s in (*elf.dynsym, *elf.symtab))
  if not canary:
      canary = b"\x64\x48\x8b\x04\x25\x28\x00\x00\x00" in data    # mov rax, fs:0x28
  conf = VERIFIED if elf.dynsym or elf.symtab else DERIVED
  ```
  （机器码匹配只在有 `.text` 的静态二进制上命中；动态二进制仍由 dynsym 判。）

### 4. ★★ Recover：transcript 有「半截行」时，下一次 `Recorder.append` 会把新行粘到坏行后面 → 新消息丢失
- **位置**：`zc/core/record.py::Recorder.__init__`：`self._fh = self.path.open("a", encoding="utf-8")` 直接追加。
- **复现**：
  ```
  正常写一行 → 手工追加半截 JSON（无换行，模拟崩溃/断电）→ Recorder(path).append(message "after-crash")
  read_events 行数: 1 | 新写入的 'after-crash' 还能读回: False
  文件尾部: ...{"kind":"message","data":{"role":"usa{"v":1,"run_id":...,"content":"after-crash"}}\n
  ```
  半截行 + 新行拼成一行 → `json.loads` 失败被跳过 → **整条新记录消失**（并且 `seq` 已递增 → 后续行号的连续性也被打断）。
- **改法**：
  ```python
  self._fh = self.path.open("a", encoding="utf-8")
  if self.path.stat().st_size:
      with self.path.open("rb") as fh:
          fh.seek(-1, 2)
          if fh.read(1) != b"\n":
              self._fh.write("\n")
  ```
  更稳：追加前先 `_fsync`/写一行 `{"kind":"truncated_recovery"}` 标记，便于事后诊断。

### 5. ★ `Kernel._record` 不接 Recorder 写失败（磁盘满 / 只读挂载）
- **复现**：`recorder.append` 抛 `OSError("No space left on device")` → 从 `kernel.run` 冒泡（实测），
  本步的 usage/工具结果全丢，`summary.json` 也不会写（`runner` 的 finally 只做 cleanup/unhide）。
- **改法**：`_record` 里 try/except → `_emit("record_error", ...)` 并置 `self._record_broken=True`；
  主循环见标志就走 `_finish` 收尾（至少保证返回 Result、不 traceback）。也可以只计数一次告警。

---

## 二、P2

6. **`_scan_code` 的 syscall 号归属是启发式**（syscall `0f 05` 前 64 字节里最近的「mov imm→eax/rax」），
   函数里有多个 syscall 共享寄存器初始化时会错配/串号；建议 detail 加一句「启发式，可能错配」，
   或只在窗口内只有一个 syscall 时才把号标为 VERIFIED（其余 DERIVED）。
7. **ELF32 / ELF32-BE 合成样本通过**：`elfread.load`（bits=32, endian=BE）、`probe_binary`（31 facts）、
   `zc_pwn.ELF.checksec()` 都不崩、字段合理 —— 32 位路径的可信度可以放心；可以把它固化成测试
   （现在没有 32 位样本测试）。
8. **`_bpf_ret` 的返回码语义**：只把 `0x7FFF0000` 算 ALLOW（`SECCOMP_RET_ERRNO`/`TRACE`/`TRAP`/`LOG`
   都归为「不允许」）。对 ORW 判定这是保守且合理的；但可以把「非 ALLOW 的 RET 值」也作为事实给出
   （例如 `SECCOMP_RET_ERRNO|EPERM` 说明被禁但非杀进程），帮助模型判断能否用错误码绕。
9. **覆盖率（本轮实测）**：`wsl.py` 36%（Windows-only）、`pwn/bridge.py` 58%、`disasm.py` 59%、`chat.py` 61%、
   `kernel.py` 63%、`llm.py` 66%。证据层本轮靠「真编译样本」找到了 3 个 bug——建议把这种
   「gcc 现场编样本（无 gcc 就 skip）」的做法推广到 `test_round8.py`：seccomp 过滤器（rodata/stack）、
   `-static -fstack-protector-all`、`-D_FORTIFY_SOURCE=2`（r5 已做）、去节表、ELF32。

---

## 三、复核确认没问题的点

- `gdb:batch` 的 `-ex` 白名单：13 种绕法（`shell`、`-ex=shell`、`-exshell`、`--eval-command shell`、
  `python`、`py`、`source`、`call system()`、`--args`、`-iex shell` 等）**全部被拒** ✓。
- `bench --hint` 写错 → 明确报错「没有 hint 档 Z（可用：A, B, C）」✓；`--only` 不匹配 → 「(没有可跑的题)」✓。
- `disasm` 四条路径（文件偏移/vaddr/`va=True`/`start=0`）地址一致 ✓；`session timeout=0` 已修 ✓；
  `edit` CRLF+BOM 往返 ✓；`llm.parse_text_calls` 9 种形态 ✓。
- `run_capped` / `shell.run_command` 进程树 kill（POSIX killpg / Windows taskkill）✓；
  `probe` 畸形 `choices:[null]` / `tool_calls:[null]` 不再崩 ✓（r7 修复后复测）。
- 测试不污染仓库 `.cache`；仓库根无残留；`skills/` 与 `zc/skills_data/` 逐字节一致 ✓。

---

## 四、建议顺序

1. **#1 `_decode_bpf` 取最大 allowed 的候选**（一行循环改动，seccomp 题直接受益）+ 真样本回归。
2. **#3 静态 canary**（三行）+ 回归。
3. **#4 Recorder 半截行补换行**（五行）+ 回归（写半截行→新开 Recorder→新消息可读回）。
4. **#5 `_record` 容错**、**#2 栈上 filter 解码**（改动稍大）。
5. **#6~#9** 边角与测试固化。
