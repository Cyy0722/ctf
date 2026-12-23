# 第五轮拆包（v0.2.11 现状）—— 往「证据层 / 运行时 / 夹具」里挖

复核方式：214 tests OK（8.9 s）；上轮 15 条逐条验证；这轮重点看**前四轮没深挖的模块**：
`pwnkit_ev/{elfread,probe}`、`runtime/{zc_pwn.py,fakeflag.c}`、`core/{llm,record}`、`drivers/compact`、
`cli/{probe,multi,bench}`、`skills/*.md`，并用构造样本做了对抗测试（去节表 ELF、fortify 编译、孤儿进程）。

上轮 15 条确认全部落地（ROOT 强标记 `zc/paths.py` + `ROOT_SOURCE`、技能进包 `zc/skills_data/`（7 个 md，
与根 `skills/` 逐字节一致）、显式 `--tag` 报错而自动 tag 才加后缀、缓存走 `ZC_CACHE_DIR`、未知键 warnings、
`--tools` 校验、batch/bench 单题容错、runner 拆 `_RunState`、disasm 去重、probe 常量动态化、CHANGELOG 去 BOM、
version 0.2.11、README 205 tests）。包安装实测：`pip install --target /tmp/zcinst .` 后
`PYTHONPATH=/tmp/zcinst python -m zc doctor` 能跑，技能 7 个、ROOT 来源=package。

---

## 一、真 bug（都有复现）

### 1. ★★★ 本地夹具漏 `__open_2`：`-D_FORTIFY_SOURCE` 编译的题，`open("/flag")` 读不到占位
- **位置**：`zc/runtime/fakeflag.c`（只导出了 `open/open64/openat/openat64/…`，没有 glibc fortify 的 `__open_2` 族）。
- **复现**：
  ```c
  int fl = (argc > 1) ? O_RDONLY|O_CLOEXEC : O_RDONLY;
  int fd = open("/flag", fl);      // 编译：gcc -O2 -D_FORTIFY_SOURCE=2
  ```
  `nm -D` 看到 `U __open_2@GLIBC_2.7`；带 `LD_PRELOAD=fakeflag.so ZC_FAKE_FLAG=./flag` 跑：
  `stat size=29`（命中重定向）、`access ok`（命中）、**`open: No such file or directory`**（没命中）。
  Ubuntu 的 gcc 在 `-O2` 默认就开 `_FORTIFY_SOURCE=3`，CTF 题用 2 个参数的 `open("/flag", flags)`
  且 flags 不是编译期常量时就走 `__open_2` → 本地验证「链通了但读不到 flag」的假阴性。
- **改法**：在 fakeflag.c 补 4 个转发（符号版本无关，LD_PRELOAD 按名匹配）：
  ```c
  int __open_2(const char *p, int f) { return open(p, f); }
  int __open64_2(const char *p, int f) { return open64(p, f); }
  int __openat_2(int d, const char *p, int f) { return openat(d, p, f); }
  int __openat64_2(int d, const char *p, int f) { return openat64(d, p, f); }
  ```
  顺手：`freopen/freopen64` 也转发一下（现在只拦 fopen/fopen64）。

### 2. ★★★ 超时/超限的子进程只杀直接子进程 → 孤儿泄漏 + 多等 2~4 秒
- **位置**：`zc/tools/shell.py::run_command`（`proc.kill()`）、`zc/tools/output.py::run_capped`（`_kill()` 同样）；
  两者都没 `start_new_session=True`，杀的是 `sh` / `python3`，它派的孙进程还活着并**占着 stdout 管道**。
- **复现**：
  - `exec` 超时 1s：`run_command("python3 -c \"...Popen(['sleep','37']); time.sleep(30)\"", timeout=1)`
    → 实际 **3.0 s**（`t.join(timeout=2)` 等满），且 `sleep 37` 仍存活；
  - `run_capped` 超时 1s → 实际 **5.0 s**（两个 reader 线程各 join 2s），孙进程仍存活。
  pwn 场景里 `./chal` 就是这样被留下的（exploit 脚本超时被杀、它起的进程活着），反复超时会攒一堆。
- **改法**（两处同改）：
  ```python
  proc = subprocess.Popen(argv, start_new_session=True, **kwargs)   # POSIX
  def _kill():
      try: os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
      except Exception:
          try: proc.kill()
          except Exception: pass
  ```
  `run_capped` 里 `for t in threads: t.join(timeout=2)` 改成「共享一个 deadline」（总等待 ≤2s，而不是每个 2s）。
  Windows 上退回 `proc.kill()`（`wsl.exe` 的孙进程本来就杀不到，已有行为）。

### 3. ★★ `risk.seccomp_bpf` 在 4 道题上全部误报（含最简 ret2win）
- **位置**：`zc/tools/pwnkit_ev/probe.py` `_scan_code()` 的 `BPF_MAGICS`：
  `(0x80000000, "BPF_LD|BPF_W|BPF_ABS")` → 字节 `00 00 00 80`，任何二进制里都常见（demo 的 `vuln` 有 6 处）。
- **复现**：`probe_binary` 对 `demo-ret2win/vuln`、`p013/p016/p028` 的 `chal` 都产出
  `Fact("risk.seccomp_bpf", ['BPF_LD|BPF_W|BPF_ABS'])` + `Hypothesis("risk:seccomp_bpf", "medium", weight=80)`，
  而 `_decode_bpf()` 返回 `count=0`（根本没有 BPF 程序）、也没有 `AUDIT_ARCH_X86_64` 常量。
  `<recon>` 里把这条当 VERIFIED 证据给模型 → 会浪费步骤去查 seccomp。
- **改法**：把「强信号」定成 `bpf_dec["count"] > 0 or "AUDIT_ARCH_X86_64" in asm["bpf"]`；
  只有弱常量命中时 fact 写「仅见通用 4 字节常量（可能误报）」、hypothesis 权重降到 30 或不生成：
  ```python
  strong_bpf = bool(bpf_dec["count"]) or "AUDIT_ARCH_X86_64" in asm["bpf"]
  if strong_bpf: ... Hypothesis(..., weight=80)
  ```
  另外 `BPF_MAGICS` 里 `0x7FFF0000`(`00 00 ff 7f`)、`0x80000000` 都太通用，建议只留 `0xC000003E` 作为强命中。

### 4. ★★ `libc.build_id` 永远是 None
- **位置**：`zc/tools/pwnkit_ev/probe.py::probe_libc`：`bid = re.search(rb"GNU\x00([0-9a-f]{40})", data)`。
  build-id 是 **20 字节二进制**（`.note.gnu.build-id` 的 desc），不是 40 个 hex 字符。
- **复现**：`readelf -n libc.so.6` → `Build ID: 8e9fd827446c24067541ac5390e6f527fb5947bb`；
  `probe_libc(...)` → `libc.build_id = None (未找到)`（3 个 libc 全部如此）。
- **改法**：解析 note 区（`.note.gnu.build-id` 节或 PT_NOTE）：`namesz=4 descsz=20 type=3 name='GNU'`
  → `desc.hex()`：
  ```python
  sec = next((s for s in elf.sections if s.name == ".note.gnu.build-id"), None)
  if sec and sec.size >= 16:
      _, descsz, ntype = struct.unpack_from("<III", data, sec.offset)
      desc = data[sec.offset + 16: sec.offset + 16 + descsz]
      if ntype == 3 and descsz == 20:
          ev.facts.append(Fact("libc.build_id", desc.hex(), VERIFIED, ".note.gnu.build-id"))
  ```
  这条对 `libcdb:identify`/libc 数据库匹配很关键，白丢可惜。

### 5. ★★ 去节表（section headers stripped）的 ELF：PLT/GOT 事实全丢 + dynsym 读出一堆垃圾
- **位置**：`zc/tools/pwnkit_ev/elfread.py`
  - `plt_map()` 依赖 `.plt.sec/.plt` 节、`got_map()` 依赖 `.rela.plt/.rela.dyn` 节 → 节表没了就是空；
  - `load()` 的 dynsym 条数：没有 `.dynsym` 节 + 没 DT_HASH 时用 `limit=2048` 的「连续 8 个零项就停」启发式。
- **复现**（把 `e_shoff/e_shnum/e_shstrndx` 清零，p016 的 `chal`）：
  ```
  原版   facts=52  plt=10  got=10  imports=12
  去节表 facts=30  plt=0   got=0   imports=14   # 多出 's','s','s','s','stdin'×8 之类垃圾导入
  dynsym 条目：原版 16 vs 去节表 48
  ```
  而 PT_DYNAMIC 里明明有 `DT_JMPREL(0x4006b0) / DT_PLTRELSZ(0xf0) / DT_SYMTAB(0x4003d0) / DT_STRTAB(0x400550) / DT_SYMENT(24)`；
  `(DT_STRTAB - DT_SYMTAB)/DT_SYMENT = 16` 正好等于真实 dynsym 条数。
- **改法**：
  - dynsym 条数：`sym_count = (dt(DT_STRTAB) - dt(DT_SYMTAB)) // dt(DT_SYMENT)`（作为 `.dynsym` 节缺失时的首选，DT_HASH 次之）；
  - jmprel/relocs：无 `.rela.plt` 节时用 `DT_JMPREL + DT_PLTRELSZ`（`(DT_PLTREL==DT_RELA)` 时 24B/项）读重定位；
    `.plt` 节缺失时按 `DT_PLTGOT` + 重定位顺序推（`plt_resolved=False`，confidence=DERIVED，已有这条降级路径）；
  - `elf.stripped` 改报「无节表（.symtab 不可达）」，别和「真的 stripped」混为一谈。

### 6. ★★ pip 安装后把「运行态数据」写进安装目录（site-packages）
- **证据**：`pip install --target /tmp/zcinst .` 后 `doctor` → `ROOT=/tmp/zcinst（来源：package）`、
  `缓存：/tmp/zcinst/.cache`；`runs/` 也会落在那里。`pip install .`（非 `--target`）就是往 site-packages
  写 `.cache/`、`runs/`、`.zc-hide-*`（还可能在只读目录里直接失败）。
- **改法**：把「只读资源根」与「可写状态根」分开：`zc/paths.py` 再加 `state_root()` ——
  `ZC_STATE_DIR`/`ZC_ROOT` → cwd 强标记 → `~/.zc`（安装态），`runs/`、`.cache/`、`.zc-work*` 用它；
  `skills_data`、`runtime/` 继续用包目录。`doctor` 两行都打印。

---

## 二、低危 / 边角

7. **并发 `zc run` 的 auto-tag 竞态**：`if run_dir.exists(): … while run_dir.exists(): tag+="-2"`
   然后 `mkdir(exist_ok=True)` —— 两个进程同时跑同一题会算出同一个 `-2`，一起写进同一目录（transcript 混）。
   改法：循环里 `try: run_dir.mkdir(parents=False) except FileExistsError: n += 1; continue`（原子占位）。
8. **`looks_readonly` 白名单含 `awk`**：`awk 'BEGIN{system("rm -rf x")}'` 会被判只读（无写重定向/无黑名单词）
   → 和别的工具并发。建议把 `awk`/`find` 从白名单拿掉（`find` 现在靠 `-exec` 黑名单挡，`find … -delete` 没挡）。
9. **`setuptools` 新版本对 `license = {text = "MIT"}` 打 deprecation**（`pip install` 时实测
   `self._finalize_license_expression()` 警告）：改成 PEP 639 的 `license = "MIT"` + `license-files`（setuptools>=77）。
10. **`elf.stripped` 语义**（见 #5）：无节表但 `.symtab` 存在时不该叫 stripped；建议拆
    `elf.has_sections` / `elf.has_symtab`。
11. **`zc_pwn.ELF.checksec()` 的 `_bind_now()` 只读 `.dynamic` 节**：无节表的 ELF 上 full RELRO 会被报成
    partial（`elfread` 里同一判断走的是 PT_DYNAMIC，是对的）。建议 `_bind_now` 用 `self.segments` 里的
    PT_DYNAMIC（`p_type==2`）扫，或直接复用 `elfread` 的 `relro_kind()`。
12. **`zc_pwn.ELF` 的 `symbols` 不带 `_delta`，而 `bss()`/`search()`/`read()` 带**：设过 `elf.address = base`
    之后 `elf.bss()` 是重定位后的、`elf.symbols['x']` 是原始值 → 容易算错。要么 symbols 也加 delta
    （pwntools 行为），要么文档里写死「symbols/plt/got 始终是文件内 vaddr，自己加 base」。
13. **`zc_pwn.process()` 忽略 `**kwargs`**（`shell=True` 传了也没用，`Process.__init__` 有 shell 参数但
    `process()` 不转发）。小修：`Process(argv, cwd=cwd, env=env, **kwargs)`。
14. **`cli/probe.py` 覆盖率 29%**：`probe()` 里 7 个 post 分支只测了纯函数（`usage_paths/profiles`）。可加
    monkeypatch `post` 的离线用例，覆盖每个 `checks[...]` 的形状（现在一旦某个字段名变了只有实测能发现）。
15. **`skills/` 与 `zc/skills_data/` 两份拷贝**：现在逐字节一致且有测试；但以后改技能容易只改一份。
    建议留一个 `scripts/sync_skills.py` 或在测试里加 assert 两份目录文件集合+内容一致（一行的事）。

---

## 三、复核时确认没问题的点（省得再查）

- `elfread` 对截断 ELF（200 字节）、坏 `e_phoff/e_shoff=0xFFFFFF` 都不抛异常，返回 errors/部分事实（边界检查到位）。
- `zc_pwn.Tube.recvuntil` 增量查找（上上轮改的）跨 chunk 分片行为正确（test_zc_pwn 覆盖）。
- `compact._compact` 的 `keep_recent` 单元预算、`_flatten` 截断、熔断计数逻辑正确。
- `record._rebuild` 从最近 checkpoint 起算 + `seq` 过滤正确；`errors="replace"` 后坏行跳过。
- `skills/format-string.md` 等 7 份内容技术点核对无明显错误（`ljust(8,b'\0')`、`movaps` 对齐、64 位 NUL 截断等都对）。
- `multi.run_multi` 软停/winner 逻辑、`bench.collect_from_runs` 的 sha 修复后 ok_rate 正确。
- `files.resolve` 的 symlink 越界（`resolve()` 后判 `workspace in parents`）是对的；`edit` 的 pre-read/重叠检查正常。
- 并发安全工具里 `grep/glob/pwn_info/disasm/gadgets/read_file/list_dir/skill` 都是纯读；`exec` 只读白名单的写操作拦截有效。

---

## 四、建议顺序

1. **#1 fakeflag `__open_2`**（本地验证假阴性，pwn 题最容易踩）+ 一个用 `-D_FORTIFY_SOURCE=2` 编译的小 C 回归测试。
2. **#2 子进程进程组**（孤儿 + 每次超时多 2~4s）—— `shell.run_command` 与 `output.run_capped` 各改 6 行 + 测孤儿。
3. **#3 seccomp 误报**、**#4 build_id**（证据层可信度，改动都很小）。
4. **#5 去节表 ELF**（CTF 常见反分析；dynsym 计数 + DT_JMPREL 恢复 PLT/GOT）。
5. **#6 状态根分离**（安装态别写 site-packages）。
6. **#7~#15** 边角清理。
