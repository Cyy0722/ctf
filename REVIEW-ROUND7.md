# 第七轮拆包（v0.2.13 现状）—— CLI 参数/边界、probe 健壮性、证据一致性

214→247 tests（r5/r6 修复均已核对：fakeflag `__open_2`、killpg 进程树、seccomp 强信号、build_id、
去节表 ELF 的 dynsym/DT_JMPREL、state_root、disasm vaddr、grep deny、recon 顺序/slim 3293B 含 libc、py/session art_sink）。
本轮 6 个 P1 + 5 个 P2，全部可复现（**没有再做联网冒烟**；唯一一次真实调用见文末说明）。

---

## 一、P1

### 1. ★★ `cli/probe.py` 遇畸形响应直接崩（`zc probe` 整体失败）
- **位置**：`probe()` 里 `(data.get("choices") or [{}])[0].get("message")`、`calls[0].get("function")`；
  `probe_cross()` 的 `calls[0].get("id")`。`llm.py::_read_stream` 有 `isinstance(choice, dict)` 防护，
  这里没有。
- **复现**（monkeypatch `post` 返回畸形结构）：
  ```
  choices: [null]              → probe() 抛 AttributeError: 'NoneType' object has no attribute 'get'
  message.tool_calls: [null]   → probe() 崩；probe_cross() 同样崩
  ```
  真实供应商返回 `choices:[null]`（限流/内容过滤时偶发）就会让整个体检中断，已测过的 provider 结果也不落盘。
- **改法**：两个小 helper：
  ```python
  def _first_message(data) -> dict:
      ch = data.get("choices") if isinstance(data, dict) else None
      c0 = ch[0] if isinstance(ch, list) and ch else None
      msg = c0.get("message") if isinstance(c0, dict) else None
      return msg if isinstance(msg, dict) else {}

  def _dicts(seq) -> list[dict]:
      return [x for x in seq if isinstance(x, dict)] if isinstance(seq, list) else []
  ```
  `probe()`/`probe_cross()` 全走这两个；顺手 `run()` 里单个 provider 的 `probe(p)` 包 try/except → 记一条失败继续下一个。

### 2. ★★ `zc bench --hint <写错>` 会静默去跑「基线里的另一个档」
- **位置**：`zc/cli/bench.py::bench()`：
  ```python
  hint_names = list(hints) if hints else list(hints_src)
  hint_names = [h for h in hint_names if h in ch.hints]
  if not hint_names:
      hint_names = list(hints_src)        # ← 过滤成空就回退成全部
  ```
- **复现**：`bench.bench("challenges", baseline, only=["demo-ret2win"], hints=["Z"])`
  → 实际 `run_once` 收到 `hint_name='A'`（上面 monkeypatch 计数实测 `[('deepseek-flash','A',…)]`）。
  用户打错档位不但没提示，还会**花真金白银跑 A 档**。
- **同类**：`cmd_run --hint Z` → `plan_reps` 为空，打印「共 0 组、0 次请求」exit 0（实测），也不提示可用档位。
- **改法**：两处都在过滤后为空时直接报错（与 `--only` 的行为对齐）：
  ```python
  if hints and not hint_names:
      raise RunnerError(f"没有匹配的 hint：{hints}（可用：{', '.join(sorted(ch.hints))}）")
  ```
  `cmd_run` 里同理（`hint_names` 无匹配 → 打印可用档位并 return 2）。

### 3. ★★ `libc.binsh` 是文件偏移，却被放进「libc_base + 该值」的偏移块
- **位置**：`probe_libc()` 的 `off = data.find(b"/bin/sh\x00")` → `Fact("libc.binsh", hex(off), …, "文件偏移 …")`；
  `pwn_info._libc_payload` 把全部 `libc.*` 塞进 `libc` 字典并标 `"offset_basis": "libc_base + 该值"`。
- **对比**：`probe_binary` 的 `strings.binsh` 已经用 `_section_addr(elf, off)` 做了「文件偏移 → vaddr」；
  libc 这里没做。本仓库 3 个 libc 碰巧 `p_vaddr == p_offset`（1cb42f / 1b45bd 都对），
  但带 `-Ttext-segment` / 对齐不同的 libc、ld-linux、musl 就会差一个常量 → 模型 `base + binsh` 必错。
- **改法**：`elfread.ELF` 加 `offset_to_vaddr(off)`（与 `vaddr_to_offset` 互逆），`probe_libc` 里
  `vaddr = elf.offset_to_vaddr(off)`，Fact 值用 vaddr、detail 记「文件偏移 …→ vaddr …」。

### 4. ★★ Ctrl-C 会被 `main()` 漏出去 → traceback
- **位置**：`zc/cli/main.py::main()` 只捕获 `(config.ConfigError, runner.RunnerError)`。
- **复现**：把 `cmd_run` 换成抛 `KeyboardInterrupt` 后调 `main(["run", …])` → 直接冒泡（实测）。
  `zc run` / `zc bench` / `zc probe` 中途 Ctrl-C 都是整屏 traceback（数据安全：`run_once` 的 finally 会
  unhide / 关 kernel / 释放生命周期，已核对）。
- **改法**：
  ```python
      except KeyboardInterrupt:
          print("\n已中断（Ctrl-C）。已落盘的历史可用 `python -m zc resume <run_dir>` 续跑。",
                file=sys.stderr)
          return 130
  ```

### 5. ★★ `escape_after` / `stagnation_*` 允许负数，脱困从第 2 步就狂触发
- **位置**：`cli/config.py::validate` 只校验了 budget / hint_budget 非负；`escape_after`、`stagnation_threshold`、
  `stagnation_window` 直接 `int(...)`。
- **复现**：`escape_after: -5` → `validate` 通过 → `make_escape(after_steps=-5)`，`step=2` 就命中
  （`step >= after_steps` 恒真）；每 run 最多 3 次注入、每次 ~30 token，还会把模型的注意力带偏。
- **改法**：validate 里补
  ```python
  for name, val in (("escape_after", c.escape_after), ("stagnation_threshold", c.stagnation_threshold),
                    ("stagnation_window", c.stagnation_window), ("hint_budget", c.hint_budget)):
      if val is not None and val < 0:
          raise ConfigError(f"{c.path} 的 {name} 不能为负：{val}")
  ```
  并允许 `escape_after == 0` 表示「只按卡住判定」或在文档写清语义。

### 6. ★ 时间敏感测试余量太小（易 flake）
- **位置**：`tests/test_improvements.py:361` `assertLess(elapsed, 0.30)`，而两个并行 `dispatch` 各 `sleep(0.15)`
  —— 并行下限就是 0.15，留的余量只有 0.15 s；在慢机/Windows/CI 上线程调度 + `Kernel.run` 开销很容易超。
- **改法**：`sleep(0.4)` + `assertLess(elapsed, 0.75)`；或只保留行为断言
  `self.assertEqual(kinds[:2], ["start", "start"])`（这是真正在测「并发交错」，与墙钟无关）。
  同类还有 `tests/test_llm_stream.py:122`（idle 0.15 s，<1.5 s，余量够）；`test_regressions.py:429`（<5 s，够）。

---

## 二、P2

7. **`Kernel` 复用时 `run()` 不清 `_recent` / `_recent_counts` / `_escape_texts` / `_stuck_streak`**：
   同一个 Kernel 第二次 `run()` 时重复计数会带上上次的窗口、上次注入过的脱困文本不再注入。
   现在每次 run 都新建 Kernel，所以只是潜在问题（`tests` 里有人复用吗？没有）；建议 `run()` 开头一并重置。
8. **`probe.run()` 单个 provider 失败不落盘**：`probe(p)` 抛异常（见 #1）会让 `results` 全部丢失；
   包 try/except 记 `{"provider":..., "checks":{"exception": {...}}}` 并继续。
9. **`zc/tools/files.py` 文档 vs 实现**：`DEFAULT_DENY` 的注释说「现实里 .env 常被一起打包」——本轮 grep 修好后，
   建议在 `files.py` 加一条测试锁住「所有读取入口都过 deny」（`read_file/grep/glob/edit/write_file/list_dir` 各一条）。
10. **`Kernel._maybe_stage_review` 的触发条件**：28 次历史 run 只触发过 1 次（`dup>=3 or fails>=4`，每 8 个
    工具结果判一次）；`_review_window` 是 `deque(maxlen=review_every)`，触发后 `_last_review_at` 更新——
    但窗口里是「最近 8 个」跨整个 run 滑动的，连续两次触发之间最多间隔 8 步（不是 8 个 *新* 工具结果）。
    小：把 dup/fails 的统计窗口与「距上次复核」解耦或文档写清。
11. **覆盖率现状（本轮实测）**：最低 `tools/wsl.py` 36%（Windows-only，可接受）、`pwn/bridge.py` 58%、
    `disasm.py` 59%、`cli/chat.py` 61%、`core/kernel.py` 63%、`core/llm.py` 66%（新增的 33 个测试主要补在
    probe/elfread/disasm/recon 路径）。下一批值得补的：`kernel` 的预算/盲区/stalled 分支、`llm._chat_once`
    （非流式/降级/`retryable` 分类）、`bridge.py` 的 `Hub` 剩余 op（`close_all/openat2` 等）。

---

## 三、复核确认没问题的点

- `disasm`（r6 修复后）：`start=0x1000(文件偏移) → 0x401000(vaddr)`、`start=0x401000 → 转换提示 + 0x401000`、
  `start=0` → `0x400000`（PT_LOAD 起点）都自洽；`symbol`/`va` 路径都打 vaddr。
- `session`：`timeout=0` 已改 `raw_timeout in (None,"") → 1.0 else float(...)`（非阻塞读可用）；
  未知 sid / 空命令的错误文案正常；`py` 的 `reset`/状态保持正常。
- `edit_tool`：CRLF + BOM 文件往返无损（`\r\n` 保留、BOM 保留、跨行 old_text 用 `\n` 也能匹配）。
- `llm.parse_text_calls`：`<tool_call>` 内字符串含 `}`、嵌套 arguments、多段调用、`Action:` 行、
  `arguments` 是 JSON 字符串、正文夹带假 call（不认）——9 个形态全部解析正确。
- `bench --only 不存在` → 「(没有可跑的题)」✓；`--tools` 拼错 → 明确报错并列出可用工具 ✓（实测）。
- 测试套件不污染仓库缓存/目录（跑完 `.cache` 无新增、仓库根无残留）；`state_root` 三处（runs/.cache/alias）一致。

---

## 四、附：一次真实调用说明

复现 CLI 行为时执行过 `zc resume runs/bench1-c01-deepseek-flash-A --steps 0`——该 run 已有 flag 在 transcript 里，
`resume` 直接走了一步模型调用（deepseek-flash，1 次请求）才判成功，并在该 run 的 `transcript.jsonl` 追加了
seq 31~35（`summary.json` 未改动）。除此之外本轮所有验证都是离线/monkeypatch 的，没有再联网。

---

## 五、建议顺序

1. #2（`bench --hint` 打错就花钱跑别的档）+ #1（probe 崩）——都小改动、行为明确。
2. #4 Ctrl-C + #5 负数校验 + #6 时间断言（三处各几行）。
3. #3 `libc.binsh` 转 vaddr（加 `offset_to_vaddr`）。
4. #7~#11 跟进。
