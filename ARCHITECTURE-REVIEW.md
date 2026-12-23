# Zc 拆包解读 + 第三轮改进建议（v0.2.10 现状）

体检手段：全量通读 + AST 依赖图 + 进程内行覆盖（自写 sys.settrace 采集，跑完整 143 个测试）
+ 针对性复现脚本（下面每条「已复现」都是真跑出来的）。

---

## 一、拆包：四层 + 两个运行时件

```
python -m zc  →  zc/cli/main.py (argparse: run/chat/resume/report/batch/compare/bench/probe/doctor)
                        │
        zc/cli/runner.py  ── 一次 run 的全流程编排（RunSpec / 生命周期 / 缓存 / 写 summary）
                        │
        ┌───────────────┼─────────────────────────────────────────────┐
   zc/core/         zc/tools/                                  zc/drivers/
   kernel.py  ←→    registry + 各工具（dispatch 只会返回字符串）      pwn.py（prompt/判据/守卫/注记/writeup）
   llm.py           pwnkit_ev/（elfread 解析 + probe 证据）          recon.py（起跑侦察 + 本地夹具）
   record.py        pwn/bridge.py（会话桥，独立进程）                compact.py（微压缩/整段压缩）
   providers.py     wsl.py / output.py（共享底座）
   events.py
```

**分层规矩（代码里守得住）**
- `core/` 不知道 pwn、不知道工具：只认 `LLM.chat` 协议 + `dispatch(name,args)->str` + 6 个钩子
  （`before_call` / `microcompact` / `force_compact` / `before_dispatch` / `after_dispatch` / `escape_after`）。
- `tools/` 不 import `core`、不 import `drivers`：工具靠 `BuildContext`（workspace / dump / deny / extras）拿依赖，
  注册进 `Registry` 后连 `spec` 一起吐给内核。`registry.py` 是 fan-in 最高的模块（13 处）。
- `drivers/` 知道 pwn 语义，但不碰具体工具实现（除 `tools.build` 的产物 dispatch）。
- `cli/` 是唯一知道「怎么把前三个粘起来」的地方。

**两个「不在包内跑」的运行时件**
- `zc/runtime/zc_pwn.py`（756 行）：pwntools 缺位时的备用库，由 `exploit` 通过 `PYTHONPATH` 注入到
  exploit 脚本进程里 —— 所以进程内覆盖 0% 不代表没测，测试是走子进程的（实测覆盖问题见建议 12）。
- `zc/runtime/fakeflag.c`（195 行）：编译成 `LD_PRELOAD` stub，把 `/flag`、`/flag.txt` 重定向到 `./flag`。
  现在产物缓存在 `<项目根>/.cache/fakeflag-<源码哈希>.so`。

### 一次 `zc run` 的真正流程（runner.py::_run_once_impl）

1. `_lifecycle_enter`（恢复上次残留的 `.zc-hide-*`）→ `load_env()` → `provider_of/key_for` → 建 `runs/<tag>/`
2. `prepare_workspace` 复制题目（排除 `challenge.yaml` / `secret_files`）→ `scan_for_leak` 扫 expect
3. 建 `.zc-work` 别名（`cwd_alias`）→ 载入技能 → `recon.prepare_fixture`（`./flag` 占位 + `fakeflag.so` 缓存）
4. `tools.build(...)` → `(specs, dispatch)`；`dispatch` 挂了 `parallel_tools` / `is_concurrent_safe` / `cleanup`
5. `recon.collect_recon`（`pwnkit brief` 或 `pwn_info`）→ `<recon>` 摘要（2KB）+ `workspace/recon.txt`
6. `OpenAILLM` + `Recorder` + `Compactor` → `Kernel(...)`（6 个钩子全部接线）→ `system_prompt(...)`
7. `_lifecycle_acquire_hide`：把 `challenges/` 和 `.env` 挪到父目录 `.zc-hide-xxx`
8. `kernel.run(Task(success=make_check(...), budget=...))` ← 真正的循环在 `core/kernel.py:561`
9. `_finish` → `summary.json` + `writeup.md` → 还原隐藏目录 → `dispatch.cleanup()`

### 内核循环（kernel.py:run 340 行）每一步做什么

```
步首：步数/秒/费用预算检查 → before_call(微压缩→整段压缩) → 阶段复核注入 → 外部用量入账
    → 交互式收件箱 → escape_after 脱困注入
调模型：_chat_with_retry（指数退避；上下文超长→反应式压缩一次；401/403 不重试）
记账：  usage 归一(extract_usage) → Budget.charge；缺 usage 时保守估算 + 连续 3 次止损
清洗：  sanitize(msg) → tool_calls_of(msg)（含文本伪调用兜底）
执行：  [无调用] → 判成功 / answer / 交互等待 / L3 stalled 提示
        [有调用] → 并行（整批都并发安全）或串行；每个调用过 before_dispatch 守卫、
                   重复失败拦截、after_dispatch 注记；结果连同 tool_call 配对写回历史
判停：  _mark_solved（判据只看 run_tail，压缩动不了）→ tokens/cost/seconds 预算
退出：  _finish（补孤儿 tool 消息、写 done、算 metrics）→ Result
```

不变量（改代码别破）：tool_call/tool 严格配对、历史只追加（压缩走 before_call + check_rewrite 校验）、
预算单点计数、任何异常不逃出内核、任何时刻 messages 可序列化。

---

## 二、体检数据

**规模**：`zc/` 48 个 .py，约 1.0 万行（kernel 1639、drivers/pwn 958、runner 825、pwnkit_ev/probe 825、
zc_pwn 756、llm 722、main 523、disasm 521、elfread 513、bridge 480）。
**测试**：143 个，全套 4.0s；`tests/` 6 个文件 + 新增 `test_improvements.py`。
**静态扫描**：无 mutable default、无裸 `except:`；`except Exception` 70 处（几乎都是「观测/清理不能影响主流程」的刻意降级）；
无遗留 TODO/FIXME。

**进程内行覆盖（跑完整测试套件；bridge.py / zc_pwn.py 走子进程，进程内天然 0%）**

| 覆盖 | 模块 |
|---|---|
| 0% | `tools/hint_tool.py`、`cli/probe.py`、`tools/pwn/bridge.py`*、`runtime/zc_pwn.py`* |
| 6–30% | `cli/main.py` 6%、`cli/doctor.py` 11%、`cli/chat.py` 27%、`tools/wsl.py` 36% |
| 30–60% | `core/llm.py` 42%、`tools/disasm.py` 44%、`cli/bench.py` 53%、`core/kernel.py` 62%、`pwnkit_ev/probe.py` 63% |
| 60–85% | skip 若干 65–84%：比如 `shell` 82%、`tools/__init__` 82%、`elfread` 84% |
| >85% | `tools/registry.py` 89%、`todo_tool` 91%、`core/providers.py` 94%、`drivers/pwn.py` 86% |

> \* 子进程执行，不算「没测」，但确实没有进程内单测。

---

## 三、改进建议（按优先级，全部是这轮新发现）

### P0 功能 bug（都有复现）

#### 1. `py` 工具：输出没有换行结尾 → 等到超时（默认 60s）杀解释器、输出丢、状态清空
- **位置**：`zc/tools/py_session.py:140` 的 `if line.strip() == _DONE_B:`；driver 在 `:62` 直接写哨兵。
- **复现**：`PySession().run({"code": "print('hello', end='')", "timeout": 5})`
  → 5.1 s、0 字节输出、「超时 5s 被杀，解释器已重启，状态清空」。
  原因：`hello` 与 `@@ZC_PY_DONE@@\n` 拼成同一行 → `line.strip()` 不等于哨兵 → `_done` 永不 set。
  `print(..., end='')` / `sys.stdout.write` 在 exploit 调试里极常见。
- **改法**（保留输出、零语义变化）：
  ```python
  # zc/tools/py_session.py  _read()
  idx = line.find(_DONE_B)
  if idx != -1:
      prefix = line[:idx]
      if prefix:
          room = MAX_OUT_BYTES - len(self._buf)
          if room > 0:
              self._buf.extend(prefix[:room])
          else:
              self._dropped += len(prefix)
      if self.proc is proc:
          self._done.set()
      continue
  ```
  顺手：哨兵带上进程随机串（`_DONE = f"@@ZC_PY_DONE_{os.urandom(4).hex()}@@"`，driver 用格式化拼），
  免得用户输出里真出现哨兵字符串。加单测：无换行输出 / 正常输出 / 超时。

#### 2. `writeup.md`：一步里多个 tool_call 时结果配错
- **位置**：`zc/drivers/pwn.py:898-899` `elif d.get("role") == "tool" and calls and calls[-1]["out"] is None: calls[-1]["out"] = ...`
- **复现**：一步并行 `read_file` + `list_dir` 的合成 transcript → writeup 里 `read_file` 没有输出、
  `list_dir` 显示的是 `read_file` 的结果，`list_dir` 的结果丢了（因为 `calls[-1]` 一直是最后一个）。
- **改法**：按 `tool_call_id` 配对：
  ```python
  by_id: dict[str, dict] = {}
  # assistant 分支：
  rec = {"step": ..., "tool": name, "args": ..., "out": None}
  calls.append(rec); by_id[c.get("id")] = rec
  # tool 分支：
  rec = by_id.get(d.get("tool_call_id"))
  if rec is not None and rec["out"] is None:
      rec["out"] = d.get("content")
  ```
  （老数据没有 id 时退回原来的顺序游标。）

#### 3. `sha256` 判据的「假 expect」串到了 resume / bench / ZC_FLAG
- **位置**：`runner.py` 写 summary 时 `"expect": spec.expect or f"sha256:{spec.expect_sha256[:12]}"`；
  `cli/main.py:387`（`cmd_resume` 把这个串当明文 expect 传给 `make_check`）、
  `cli/main.py:311-313`（`session_env["ZC_FLAG"] = s.get("expect")` → 把 `sha256:ab12…` 当 flag 注入给 exploit！）、
  `cli/bench.py:66-73` `_is_ok(summary, expect)` 用 `flag == expect`。
- **复现**：`bench._is_ok({"reason":"success","flag":None,"expect":"sha256:abcdef012345"}) == False`
  → `collect_from_runs()` 对 sha256 题 `ok_rate` 恒为 0；`make_check("sha256:abcdef012345", None)` 永远不命中。
- **改法**：
  1. summary 增存完整 `"expect_sha256": spec.expect_sha256`；
  2. `_is_ok` / `cmd_resume` 遇到 `str(expect).startswith("sha256:")` 就视为**没有明文 expect**（走 reason / sha 分支）；
  3. `cmd_resume` 的 `ZC_FLAG` 只在 `s["flag"]`（真实 flag）非空时注入，不要用 `expect` 兜底。

#### 4. `zc batch` 没有 `--force` / `--tag`：同一天重跑整批全部撞已有 run 目录
- **位置**：`cli/main.py:159` tag 固定 `f"{ch.name}-{m}-{k}"`，`cmd_batch` 的 `RunSpec` 不传 `force`（`cmd_run` 同理，
  默认 tag 也是 `{ch.name}-{m}-{k}`）；`runner._run_once_impl` 见目录存在且 `not force` 直接抛 `RunnerError`。
- **现象**：第二次 `python -m zc batch challenges` 每道题都打印 `! run 目录已存在…`，`rows` 为空、aggregate.md 不生成。
- **改法**：`batch` 加 `--force` / `--tag`（同 `run`），或 `runner` 在目录已存在且未 `--force` 时自动加 `-2` 后缀并提示。

#### 5. `hide._restore_manifest`：还原冲突时会把还没还原的隐藏数据删掉
- **位置**：`zc/cli/hide.py:63-69`
  ```python
  for dst, orig in moved:
      if d.exists() and not o.exists(): os.rename(d, o); fixed.append(orig)
  shutil.rmtree(hide, ignore_errors=True)      # ← 有没还原的也照样删
  ```
- **场景**：隐藏期间 `challenges/` 或 `.env` 被重新创建 → `o.exists()` 为真 → 跳过 rename → `rmtree` 把藏起来的
  原始副本删了（真实丢数据）。
- **改法**：`if len(fixed) == len(moved): shutil.rmtree(hide, ...)` 否则保留目录并把 `hide` 路径写进返回值/日志。

#### 6. `chat` 模式没有守卫、也没有隐藏
- **位置**：`zc/cli/chat.py` 全文没有 `make_guard` / `hide_paths`（`grep` 为 0 命中）；`Kernel(...)` 没传 `before_dispatch`。
- **后果**：交互模式下模型可以 `cat challenges/*/challenge.yaml`、读 `.env`、读 zc 源码 —— `run` 里这些都拦了/藏了。
- **改法**：`chat` 的 Kernel 加 `before_dispatch=make_guard(fixture=False, recon=False, workspace=ws)`；
  会话期间包一层 `hide_paths(ROOT)`，`finally` 里 `unhide`（`hide.py` 已有 stale 自动恢复）。

### P1 健壮性 / 资源

#### 7. `exploit` / `pwnkit` 全量捕获子进程输出，没有上限（内存打满）
- `tools/exploit.py:76/170/183`、`tools/pwnkit_bridge.py:162` 都是 `subprocess.run(stdout=PIPE, stderr=PIPE)`；
  `shell.run_command` 有 2MB 上限 + 立即 kill，这两处没有。一段 `while True: print(...)` 的 exploit
  会先吃满内存，`render()` 的截断是在内存分配之后才发生的。
- **改法**：把 `shell.run_command` 的「逐块读 + 超限 kill」抽成 `output.run_capped(argv, ...)`，
  `exploit` / `pwnkit` / `disasm._run` 共用。

#### 8. `record.read_events` 硬解码 UTF-8
- `zc/core/record.py:107` `p.read_text(encoding="utf-8")`：transcript 里只要有一个坏字节（手工编辑、磁盘问题、
  旧版本产物），`resume` / `load_state` 直接 `UnicodeDecodeError` 崩掉。
- **改法**：`encoding="utf-8", errors="replace"`（JSON 行解析本身有 try/except 跳过坏行）。

### P2 配置校验（把「跑完才发现」提前到 `validate`）

#### 9. `config.load` 的数值字段直接 `int()/float()` → 抛裸 ValueError，CLI 打印 traceback
- **复现**：`budget: {steps: abc}` → `ValueError: invalid literal for int() with base 10: 'abc'`；
  `hint_budget: lots` 同理。`main()` 只捕获 `(ConfigError, RunnerError)`。
- **改法**：加 `_int(raw, key, default, path)` / `_float(...)` 包装成 `ConfigError(f"{p}: {key} 必须是整数，收到 …")`；
  顺便校验 `>= 0`。

#### 10. `validate()` 漏检四类「静默失效」
- **已复现**：
  * `expect_sha256: 'abc123'` 通过校验 → 永远不会命中的判据（应为 64 位 hex）；
  * `tools: [pwninfo, files]` 通过校验 → 工具名拼错时静默少挂一个工具（`build()` 按名字 `if x in enabled` 忽略未知）；
  * `budget.cost: -1` → `Budget.cost` 为负 → 第 1 步就判超支（未校验非负）；
  * `remote` 写了但解析失败（如无端口）→ `_parse_remote` 静默返回 `{}`。
- **改法**：`validate` 补四条：`re.fullmatch(r"[0-9a-f]{64}", c.expect_sha256)`；`tools` 与
  `tools.OPTIONAL_TOOLS`（+ `BASE_TOOL_NAMES`）比对，未知名抛 `ConfigError`；budget 字段 `>= 0`；
  `remote` 原文非空但解析为空 → 报错。

#### 11. `.env` 值不去引号
- `runner.parse_env_file`（`cli/runner.py:66`）：`DEEPSEEK_API_KEY="sk-..."` → 值带着引号 → 401。
- **改法**：`v.strip().strip('"').strip("'")`（只剥成对引号）。

### P3 测试补齐（按覆盖表缺口）

#### 12. 建议新增的测试（对应上表 0%/低覆盖）
- **CLI 冒烟**（`cli/main.py` 6%）：直接 `main(["run", "challenges/demo-ret2win", "--dry"])`、
  `main(["compare", str(r1), str(r2)])`、`main(["report", str(run), "--force"])`、
  `main(["bench", "--save-only", "--baseline", str(tmp)])`、`batch`（monkeypatch `runner.run_once`）、
  `resume`（monkeypatch `OpenAILLM`）——能抓住上面 3/4 这类接线 bug。
- **`pwn/bridge.py` 进程内单测**（现在 0%）：直接 `from zc.tools.pwn.bridge import Hub, recv_loop`，
  用 `sys.executable -c "print(1)"` / `socket.socketpair()` 测 spawn/send/recv/wait/EOF/close/list；
  `recv_loop` 的 `wait` 提前返回、超时、EOF。
- **`zc_pwn` 进程内单测**（现在 0%）：把 `zc/runtime` 加进 `sys.path` 后测 `p64/u64/cyclic_find` 反查、
  `ELF.symbols/plt/got/search`、`Tube.recvuntil` 跨 chunk 分片（刚好覆盖上次改的增量查找）、`recvn` 超时。
- **`llm.py` 流式分支**（42%）：reasoning delta、tool_call 分片（index 乱序/缺 id）、usage-only 块、`[DONE]`、
  坏 JSON、空流、`_iter_stream_lines` 的 idle 超时（`ZC_STREAM_IDLE_TIMEOUT=0.1`）。
- **`hint_tool`**（0%）：未知 scope / 预算耗尽 / 正常取；**`disasm`**（44%）：monkeypatch `_run` 依次返回
  "未安装"、exit≠0、空输出，验证降级链与最终提示；**`cli/probe.py`**（0%）：只测 `usage_paths` / `profiles` 纯函数。
- **`pwnkit_ev/probe.py`**（63%，825 行最大黑盒）：表驱动用例 —— 复用 `challenges/` 的 3 个二进制 +
  自制小 ELF（无 DT_HASH、stripped、无 .symtab），断言 `prot.*` / `syscall_nums` / `_decode_bpf` 结果。

#### 13. `grep` 到 head_limit 之后还在扫整个工作区（还有一段空分支占位）
- **位置**：`zc/tools/search_tools.py:206-209`
  ```python
  if len(hits) >= limit and mode in ("content", "files_with_matches"):
      # 再扫一下确认是否还有更多？…仅在已满时继续会多花时间
      pass
  ```
- **改法**：`truncated = True; break`（要精确总数就改成计数但不做 per-line 正则），并删掉空分支。

#### 14. 打包 / 入口
- 没有 `pyproject.toml`：`python -m zc` 只能在仓库根目录跑（已复现 `/tmp` 下 `No module named zc`）；
  且 `runner.ROOT = Path(__file__).resolve().parent.parent.parent`，真装进 site-packages 后
  `runs/`、`.env` 会写到 site-packages 里。
- **改法**：加 `pyproject.toml`（`[project.scripts] zc = "zc.cli.main:main"`、`dependencies=["pyyaml>=6.0"]`）；
  `ROOT` 解析顺序改成 `ZC_ROOT` > 当前目录含 `challenges/` 或 `.env` 则用 cwd > 包祖父目录（保持现有行为）。

#### 15. `except Exception` 70 处
- 大部分是刻意的（观测/清理不能影响主流程），不建议批量收紧。只建议：`_read_stream` / `_iter_stream_lines` /
  `Bridge._readline` 这类「吞掉异常后要给出可读错误」的位置，把异常类型/信息带进返回文本（现在多数已带）。

### P4 文档/小项

| 项 | 位置 | 说明 |
|---|---|---|
| bench 例子路径不一致 | `README.md` 命令表 / `zc/cli/bench.py:1-11` docstring | 写的是 `--baseline bench_baseline.json`，默认实际是 `tests/bench_baseline.json` |
| `tests/test_preflight.py:4,18` | 未用 import（json / make_check） | 小清理 |
| `cli/doctor.py` | 不打印 zc 版本与 `.cache` 状态 | 建议顺带打印 `zc.__version__` / 缓存目录 / pwnkit 是否可用 |
| `zc/tools/hint_tool.py` | 没进任何 `challenge.yaml` 的 `hint_library` 测试 | README 里有格式说明，但 4 道题都没用 |
| `tools/__init__.py::_next_seq` | 每次 build 扫 artifacts 目录 | 当前几十个文件，可不动 |

---

## 四、动手顺序（每条独立可验证）

1. **#1 py 无换行输出**（功能 bug，用户可感知）＋ 单测。
2. **#2 writeup 配错结果**、**#3 sha256 假 expect 三连**、**#4 batch/run 重跑撞目录**、**#5 hide 删数据**（都能写出回归测试）。
3. **#6 chat 守卫**、**#7 exploit/pwnkit 输出上限**、**#8 record 容错**（健壮性）。
4. **#9/#10/#11 配置校验**（用户体验：错误提前、带字段名）。
5. **#12 测试补齐**（先 CLI 冒烟 + bridge 进程内 + zc_pwn 单测，这三块最大空白）。
6. **#13/#14/#15 + P4 小项**（顺手）。

> 之前三轮已落地、这里不再重复：缓存（fakeflag/recon/detect_env）、session 桥超时、LLM 硬超时 close、
> 重复调用提示、只读 exec 并发、pwn_info 主二进制拦截、RunSpec.from_challenge、bridge 会话去重、
> WSL 路径归一、provider 占位符路由、压缩估算缓存、transcript tool_end + slowest_calls、bench 基线文件。
> 仍挂着的旧条目：两套越界判定合并（PATCH-SUGGESTIONS 建议 1）、`Kernel.run` 拆分（建议 4）、`MODEL_PRICES` 补 MiniMax-M4、`probe.PROVIDERS` 复用 BASES。
