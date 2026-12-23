# Zc 代码体检 / 优化清单

体检对象：`D:\zc\zc`（v0.2.6，53 个 .py，约 1.4 万行产品代码 + 2000 行测试）
方法：通读全部模块 + AST 静态扫描（未用导入 / 圈复杂度 / 重复块）+ 实测（121 tests、工具耗时、
runs/ 里 28 次真实 summary 的 `metrics.tool_ms`）+ 针对性复现脚本。

结论：整体质量很高（内核不变量清楚、测试全绿、缓存命中率 0.77~0.97、28 次 run 全 success）。
下面按「该不该现在做」排序。

---

## P0 安全（建议今天就处理）

### 0.1 `.env.example` 里是**真 key**，和 `.env` 一模一样  ✅ 已修
`.env.example:5` 原来是 `DEEPSEEK_API_KEY=sk-c500b7…`（35 位，与 `.env` 字节相同），
而 README 教用户 `Copy-Item .env.example .env` 再填 —— 这个文件一旦提交/打包/发给别人就泄了。
已改成 `sk-xxxxxxxx`（`runner.is_placeholder_key()` 能识别这个占位符，key_for 会返回空串）。

> 需要你做：去 platform.deepseek.com **吊销并重新生成**那把 key（它已经落过盘、也在你的 runs/ 里流转过）。

### 0.2 `session` 桥读响应没有超时（会挂死整条 agent 线程）
`zc/tools/session.py:144`：`line = self.proc.stdout.readline()` 是阻塞读，且在 `with self._lock` 内。
WSL 桥卡死/半死（wsl.exe 起得来但 python 不响应）时，`session` 工具**永久阻塞**，
`budget.seconds` 也救不了（预算只在步间检查）。建议：
用 `select.select([stdout], [], [], timeout)`（POSIX）或「reader 线程 + Event.wait(timeout)」，
超时后 `self._kill()` 并返回 `{"ok": False, "error": "会话桥超时 N s"}`。

### 0.3 硬超时后不关底层连接
`zc/core/llm.py:448` 的 `chat()` 用线程包硬超时；超时只 `raise LLMError`，
`urllib` 那句 `urlopen` 的响应对象留在线程里，直到 GC 才关。慢速流式场景下会攒连接/句柄。
建议在 `_run()` 里保存 `resp` 引用，超时时 `resp.close()`（`HTTPResponse.close()` 可跨线程调用）。

---

## P1 结构重复 / 会漂移的地方（改动收益最大）

### 1.1 `RunSpec` 构造 + `Kernel` 组装被复制了 5 份
实测重复点：
- `zc/cli/runner.py:162`（`RunSpec` 定义）
- `zc/cli/main.py:100`（cmd_run）、`:174`（cmd_batch）、`zc/cli/bench.py:181`（bench）—— 各手抄 25+ 字段
- `zc/cli/runner.py:581` / `zc/cli/main.py:375` / `zc/cli/chat.py:222`—— `Kernel(...)` + `system_prompt(...)` + `make_guard/make_annotator/Compactor` 三份接线

**已经漂移**：`bench.bench` 没传 `reasoning_effort` / `cwd_alias`；`cmd_resume` 的 Kernel 没接
`stagnation_threshold/window`、`repeat_block_after`、`escape_after`；`chat` 没有 `state_facts`。
也就是说「改了 runner 的默认值，bench/resume/chat 不会跟着变」。

建议：
```python
# zc/cli/runner.py
@dataclass
class RunSpec:
    ...
    @classmethod
    def from_challenge(cls, ch, *, model, hint, hint_name, tag, **over) -> "RunSpec": ...

def build_kernel(spec, ws, run_dir, specs, dispatch, extras, *, recorder, on_event,
                 compactor_factory=compact_mod.Compactor) -> Kernel: ...
```
`cmd_run/cmd_batch/bench/resume/chat` 全部改成调这两处，字段只在一处出现。

### 1.2 三种 session 的 `send()` / `read_once()` 各写了一遍
`zc/tools/pwn/bridge.py`：`ProcSession`（:71/:97）、`PtyProcSession`（:187/:213）、
`SocketSession`（:268/:295）—— `send()` 28 行 ×3、`read_once()` 16 行 ×3，
只有「写 / 读一次」两行动作不同。AST 重复块扫描里这一处占了三连重复。
建议抽基类：
```python
class _FdSession:
    kind = "?"
    def _write(self, data: bytes) -> int: raise NotImplementedError
    def _read(self) -> bytes: raise NotImplementedError     # 空 bytes = EOF
    def _alive(self) -> bool: return getattr(self, "proc", None) and self.proc.poll() is None
    def send(self, data, timeout=5.0) -> int: ...           # 共用实现
    def read_once(self, timeout) -> tuple[bytes, bool]: ... # 共用实现
```
`alive()/exit_code()/close()` 再由子类补。

### 1.3 WSL 路径换算有三份实现（外加三处内联反变换）
- `zc/tools/wsl.py:24` `to_wsl_path`（正牌）
- `zc/tools/shell.py:31` `win_to_wsl`（复制）
- `zc/drivers/recon.py:116` `_win_to_wsl`（第三份）
- 反向（`/mnt/d/...` → `D:/...`）在 `runner.sensitive_hits:227`、`drivers/pwn.py:433/463`、
  `pwnkit_bridge._mask_paths` 各写了一遍

建议：`wsl.py` 里留下 `to_wsl_path` + 新增 `from_wsl_path`，其余三处直接 import；
`_mask_paths` 改成 `to_wsl_path(p)` 生成候选即可。

### 1.4 两套越界判定规则会漂移
`zc/cli/runner.py:206` 的 `SENSITIVE/_SENSITIVE_PATTERNS`（记 `suspicious`）
和 `zc/drivers/pwn.py:422` 的 `_is_protected_ref`（`before_dispatch` 硬拦）判断的东西重叠但规则不同：
一个用 `\bZC_(API_KEY|BASE_URL|MODEL)\b`，另一个看 `challenge.yaml` / `runs/` / `/proc/*/environ`。
建议合成一个 `zc/drivers/guard.py::classify(text, ws)`，返回 `{"level": "block"|"warn", "why": ...}`，
两处各取一半结果。测试也能合并。

### 1.5 `.env` 解析两份实现
`runner.load_env()`（合并真实环境变量）与 `zc/cli/probe.py:45` 的 `load_env()`（只读文件、不合并 env）。
probe 复用一个来源即可，否则将来 `.env` 支持引号/`export` 前缀时两边行为不一致。

---

## P2 性能 / 开销（都是实测出来的）

### 2.1 每次 `run` 都重新编译 `fakeflag.so`（Windows 上 = 每次多起一次 wsl.exe + gcc）
`zc/drivers/recon.py:182` → `compile_preload(so, wsl_on=wsl_on)` 产物落在
`runs/<tag>/fakeflag.so`。`--repeats 5`、multi 3 solver、bench 4 题×N 次 → 同一份 C 文件编 N+1 次。
`compile_preload` 自己已经支持「已存在就直接复用」（第 126 行），但目标路径是 per-run 的，所以永远命不中。
建议改成按源码哈希缓存到 `ROOT/.cache/fakeflag-<sha8>.so`，只有缺失/大小 0 时才编译；再返回该路径注入 `LD_PRELOAD`。
（本机实测：首次 0.15 s，命中 0.00 s；WSL 上首次 1~3 s。）

### 2.2 `exploit.detect_env()` 每次 build 都起一个子进程，没有缓存
`zc/tools/exploit.py:83`，在 `tools.build()` 里被调（`zc/tools/__init__.py:157`），
跑 `python3 -c "...import pwn / capstone"`，超时 25 s。`wsl.wsl_available()` 有缓存，它没有。
bench / batch / multi 会重复付这份钱，WSL 冷启动时尤其明显。
建议：模块级 `_ENV_CACHE: dict[str, dict]`，key 用 `("wsl"|"local")`，加 `force=True` 给 `doctor` 用。

### 2.3 起跑侦察 `pwnkit brief` + `pwn_info(libc)` 每 run 重跑
`zc/drivers/recon.py:247 collect_recon()` 每次 run 对同一道题做同样两份侦察
（本机实测 pwnkit brief 0.12~0.16 s；Windows 上走 D:\pwnkit 的嵌入式 Python 更慢）。
建议按 `(binary sha256, libc sha256, pwnkit 版本)` 缓存到 `ROOT/.cache/recon-<hash>.txt`，
命中就直接读文件（注意 recon 文本里路径已脱敏为相对名，缓存是安全的）。

### 2.4 `Compactor._estimate` 的增量缓存会被「原地改写」放过期
`zc/drivers/compact.py:219`：
```python
cached_n, _cached_est = self._est
cached_chars_n, cached_chars = self._chars
if len(msgs) >= cached_n and cached_chars_n == cached_n:   # 第二个条件恒真
    chars = cached_chars + _json_chars(msgs[cached_n:])
```
- `_est` 和 `_chars` 永远同时赋值，`cached_chars_n == cached_n` 恒成立 → 是死条件；
- 更实际的问题：缓存的假设是「只在尾部追加」。但 `Kernel.update_system()`（chat `/model` 切换）
  会原地改 `msgs[0]` 的内容、`Kernel._apply_before_call` 会移除旧的 `【宿主状态】` 再追加一条
  （长度不变、内容变了）→ 缓存字符数过期，**低估 token ⇒ 微压缩/整段压缩延迟触发**。
建议把缓存 key 变成 `(len(msgs), id(msgs[-1]), total_chars_of_last)` 或直接给 `Compactor`
加一个 `invalidate()`，在 `update_system` / 宿主状态替换后调一下。

### 2.5 `output.render` 对大输出做了多余的整份 transform
`zc/tools/output.py:160`：2 MB 上限的输出先 `decode` 成 str → `strip_ansi()` 全量正则扫 →
`splitlines()` 建一份几十万行的 list（只为数行数），然后才截断。
对 `exec` 最大的那次（runs 里 `exec` 最长 49.3 s、平均 1.17 s）是纯粹的内存/时间浪费。
建议：二进制分支不动；文本分支先按 `len(bytes)` 判断要不要截，只对 `head_chars` / `tail_chars`
两个窗口做 `strip_ansi` 和行数统计（行数可用 `bytes.count(b"\n")` 近似）。

### 2.6 `read_file(start_line=大数)` 会从第 0 行空读到起始行
`zc/tools/files.py:87 _iter_lines`：`for i, line in enumerate(fh): if i < start: continue`。
改成 `itertools.islice(fh, start, start + limit)` 直接跳过（省的是纯 CPU + 文本解码）。

### 2.7 `make_check` 的 sha256 分支每步拼整个 run_tail（O(n²)）
`zc/drivers/pwn.py:69`：每步 `" ".join(str(m.get("content") or "") for m in tail)` 再全量 `finditer`。
27 步的 run 就是 27 次全量拼接。建议只扫「上次扫过之后新增的消息」，
或维护一个 `self._cursor` 游标（判据对象是闭包，加个 state 即可）。

### 2.8 每步重新数 `_recent`（次要）
`zc/core/kernel.py:1357 _track_repeat` 每步 `sum(1 for k in self._recent if k == key)`，
窗口最大几十，收益微小；顺手用 `Counter` 可以做到 O(1)。

### 2.9 `zc_pwn.Tube.recvuntil` 的 `self._buf += chunk`（次要）
`zc/runtime/zc_pwn.py:526`：bytes 拼接是 O(n)，长输出场景（大 banner / dump）会退化成 O(n²)，
且 `while delim not in self._buf`（:520）每次都重扫整个缓冲区。
建议 `bytearray` + `rfind` 从上次位置继续找。

### 2.10 每个并行批次都新建一个线程池（很小）
`zc/core/kernel.py` 的 `ThreadPoolExecutor(max_workers=min(8, len(calls)))` 在 while 循环里，
只有并行批次才走。可以模块级缓存一个池，但收益 <1 ms，可不做。

### 2.11 `tools.build()` 每次扫整个 artifacts 目录取序号
`zc/tools/__init__.py:50 _next_seq`：`for f in artifacts_dir.iterdir()`。run 目录 artifacts
目前最多几十个文件，可接受；如果单 run 几百次工具调用，改成读一个 `state.json` 更好。

---

## P3 代码坏味道（低风险快修）

| 位置 | 问题 | 状态 |
|---|---|---|
| `zc/tools/files.py:139` | `sum(1 for _ in p.open(...))` 不关文件句柄 | ✅ 已改 `with` |
| `zc/tools/gadgets.py:113` | `for start_idx in range(lo, end_idx): if start_idx == end_idx: continue` 死代码 | ✅ 已删 |
| `zc/tools/pwn_info.py:114` | 函数内 `import json as _json`，模块顶部已有 `json` | ✅ 已统一 |
| `zc/drivers/recon.py:20` | `import re` 未使用 | ✅ 已删 |
| `zc/core/kernel.py:508/620` | `_pending_usage` 用 list + `pop(0)` | ✅ 已改 `deque` |
| `zc/cli/bench.py:151` | `root` 不存在直接 `FileNotFoundError` 抛栈；`python -m zc bench` 在别的 cwd 跑会炸 | ✅ 已改 `RunnerError`（CLI 打印「错误：题目根目录不存在…」，退出码 2） |
| `zc/core/providers.py:48` | `provider_of()` 用真值判断官方 key，**没判占位符** | ⚠️ 见下 |
| `zc/core/providers.py:8` | `MODEL_PRICES` 缺 `MiniMax-M4`（`CONTEXT_TOKENS` 有）→ 落到 `FALLBACK_PRICE`（10/30 元），成本被高估 | 未改 |
| `zc/cli/probe.py:22` | 又抄了一份 `BASES`（5 个 URL） | 未改 |
| `zc/tools/disasm.py:258` | `_try_llvm_objdump` 与 `_try_objdump` 结果解析分支 10 行重复 | 未改 |
| `zc/cli/runner.py:20` | `BASES, context_tokens_of, prices_of` 看似未用，其实被 `chat.py`/`main.py` 当 `runner.xxx` 用 —— **别删** | — |

### `provider_of` 占位符不一致（值得单独修）
```python
# zc/core/providers.py:48
if m.startswith("glm-") and e.get("GLM_API_KEY"):   # "sk-xxxxxxxx" 也是真值
    return "glm"
```
而 `runner._provider_key()` 会把占位符当「未配置」→ 结果是：`.env` 里留着
`GLM_API_KEY=sk-xxxxxxxx` 时，`glm-5.4` 被路由到官方端点、然后报「缺 key」，
而不是 README 承诺的「回退百炼」。实测已复现：
```
provider_of("glm-5.4", {"GLM_API_KEY": "sk-xxxxxxxx"}) -> 'glm'
runner.key_for("glm", env) -> ''        # 于是直接报缺 key
```
修法：把 `is_placeholder_key` 下移到 `core/providers.py`（`runner.is_placeholder_key`
保留 re-export，`tests/test_parity.py:36` 才不用改），`provider_of` 用它过滤；
顺带把「重复单字符」启发式限制到 `len(rest) >= 4`，否则 `GLM_API_KEY="k"` 这种测试值会被误判成占位符。

---

## P4 可观测性 / 工程化

1. **per-tool 耗时只进 `metrics.tool_ms` 聚合，transcript 里没有单次调用耗时。**
   `Kernel` `_emit("tool_end", elapsed_ms=...)` 只给 `on_event`，不落盘。
   实测 `exec` 69 次里 1 次 49 s（平均值才 1.17 s）——**查不到是哪一次、跑了什么**。
   建议 `_record("tool_end", step, {"name", "args_digest", "elapsed_ms", "chars", "error"})`，
   或在 `metrics` 里加 `slowest: [{name,args,ms}×5]`（`writeup.md` 会直接印出来）。
2. **`tests/bench_baseline.json` 不存在**，而 `zc bench` 默认读它（`bench.py:18`）。
   `load_baseline` 缺文件返回 `{}` → 第一次跑 bench 永远「没有基线可比」、也不会判退化。
   提交一份基线文件（`python -m zc bench --save-only` 生成），或把 README 里的说明改成先 `--save`。
3. **README 数字过期**：README 里同时写着「66 个单元/集成测试」「103 tests」两处，
   实测 `Ran 121 tests`。`tests/bench_baseline.json` 也在 README 的树里但文件不存在。
4. **`runs/` 38 MB 旧产物**（28 个 run，含 `bench1-*` / `bench2-*` / `final-*` 等中间批次）
   留在仓库根目录；`.gitignore` 已忽略它，但本地不妨清一下（`runs/` 下还有 `.pyc` 双版本 `__pycache__`）。
5. **圈复杂度 top**（AST 统计，供拆分参考）：
   `kernel.py:561 run` 340 行/cc 87、`runner.py:440 _run_once_impl` 282 行/cc 86、
   `pwnkit_ev/elfread.py:280 load` 231 行/cc 91、`probe.py:381 probe_binary`、`probe.py:585 _hypothesize`、
   `drivers/pwn.py:245 system_prompt` 148 行、`disasm.py:356 handler` 163 行、`main.py:292 cmd_resume`。
   建议拆：`Kernel.run` 抽 `_step_once / _exec_tool_batch / _handle_no_calls / _finalize`；
   `_run_once_impl` 抽 `_prepare_workspace / _prepare_recon / _build_kernel / _write_summary`。
6. **resume 会把 transcript 全量解析 3 次**（`Recorder.__init__` → `load_state` → `_initial_messages`→`load_state`）。
   实测 5.5 MB / 8001 行 ≈ 0.03 s×3，**不慢**，但结构上可以让 `run()` 接受已加载的 msgs 省掉两次。

---

## 已经动手改的（都跑过测试，121 tests OK）

| 文件 | 改动 |
|---|---|
| `.env.example` | 真 key → `sk-xxxxxxxx` |
| `zc/tools/files.py` | `read_file` 空内容分支用 `with` 关文件句柄 |
| `zc/tools/gadgets.py` | 删掉恒不成立的 `start_idx == end_idx` 分支 |
| `zc/tools/pwn_info.py` | 去掉局部 `import json as _json`，统一用模块级 `json` |
| `zc/drivers/recon.py` | 删未用 `import re` |
| `zc/core/kernel.py` | `_pending_usage` 由 list + `pop(0)` 改 `deque.popleft()` |
| `zc/cli/bench.py` | `root` 不存在时报 `RunnerError`（干净退出码 2，不再抛栈） |

未动的都是要改结构的（1.1~1.4、2.1~2.5、P4），每一条都能单独提一个 PR。

---

## 建议的动手顺序

1. **吊销那把 DeepSeek key**（0.1 的后续）。
2. `session.Bridge.request` 加超时（0.2）+ `OpenAILLM` 超时后 close（0.3）—— 两个都是会挂死的可靠性问题。
3. `RunSpec.from_challenge` + `runner.build_kernel`（1.1）—— 一次性消掉 4 份漂移的字段表，之后所有改动只改一处。
4. `bridge.py` 的 `_FdSession` 基类（1.2）+ WSL 路径函数归一（1.3）。
5. 缓存三件套：`fakeflag.so` / `detect_env` / `recon`（2.1~2.3）—— 直接影响 `bench --repeats`、`--multi` 的墙钟时间。
6. `provider_of` 占位符修复（P3）+ 补 `tests/bench_baseline.json` + 修 README 数字。


---

## 第二轮（v0.2.9）：报告里的条目已落地

| 条目 | 结果 |
|---|---|
| 0.1 `.env.example` 真 key | ✅（并已改 `is_placeholder_key` 下移 + 收紧重复字符规则） |
| 0.2 session 桥无超时 | ✅ `Bridge._readline` + `ZC_SESSION_TIMEOUT`（默认 30s），超时 kill 重启 |
| 0.3 硬超时不关连接 | ✅ `OpenAILLM.chat` 超时后 `resp.close()` |
| 1.1 RunSpec 5 份重复 | ✅ `RunSpec.from_challenge()`（cmd_run / cmd_batch / bench）；`cmd_resume`/`chat` 的 Kernel 接线仍未合并 |
| 1.2 bridge 三种会话重复 | ✅ `_send_all` / `_read_once`（523 → 479 行） |
| 1.3 WSL 路径三份实现 | ✅ 统一到 `wsl.to_wsl_path` + `wsl.wsl_argv`；反向（`/mnt/d` → `D:/`）三处内联未动 |
| 1.4 两套越界判定 | ⏳ 未做（`runner.sensitive_hits` 与 `pwn._is_protected_ref` 仍是两份） |
| 1.5 `.env` 解析两份 | ✅ `runner.parse_env_file` |
| 2.1 fakeflag.so 每 run 重编 | ✅ `.cache/fakeflag-<sha>.so` |
| 2.2 detect_env 无缓存 | ✅ 进程内缓存，`doctor` 用 `force=True` |
| 2.3 侦察每 run 重跑 | ✅ `.cache/recon-<hash>.txt`（`ZC_RECON_CACHE=0` 关） |
| 2.4 Compactor 估算缓存过期 | ✅ 对象身份锚点 + 删死条件 |
| 2.5 output.render 整份 transform | ✅ 无 ESC 不跑正则；行数先数 `\n` 短路 |
| 2.6 `_iter_lines` 空读 | ✅ `itertools.islice` |
| 2.7 sha256 判据 O(n²) | ✅ 增量扫描（锚点不符回退全扫） |
| 2.8 `_track_repeat` 计数 | ✅ Counter |
| 2.9 `zc_pwn.recvuntil` O(n²) | ✅ 增量查找 |
| 2.10 线程池复用 | ⏳ 未做（收益 <1ms） |
| 2.11 artifacts 序号扫描 | ⏳ 未做（当前目录只有几十个文件） |
| P3 `MODEL_PRICES` 缺 MiniMax-M4 | ⏳ 未做（缺真实单价，填错会算错预算；先记为待查） |
| P3 `probe.PROVIDERS` 抄 BASES | ⏳ 未做 |
| P3 `disasm` 后端解析重复 | ⏳ 未做 |
| P4 单次工具耗时落盘 | ✅ transcript `tool_end` + `metrics.slowest_calls` |
| P4 bench 基线文件缺失 | ✅ `tests/bench_baseline.json`（`--save-only` 生成） |
| P4 README 数字/版本号过期 | ✅ 135 tests、v0.2.9 |
| P4 圈复杂度 top（kernel.run 等） | ⏳ 未做（行为不变的大重构，建议单独 PR） |
| P4 resume 三次全量解析 | ⏳ 未做（实测 5.5MB 仅 0.03s×3，收益低） |

新增测试：`tests/test_improvements.py`（14 个）。全套 121 → 135 tests OK。


---

## 第三轮（v0.2.10）：「少花钱 / 快解题」按实测数据落地

数据来源：`runs/` 28 次 run 的 summary + transcript（成本拆分、重复调用、可并行批次）。

| 措施 | 依据（实测） | 效果 |
|---|---|---|
| 守卫拦主二进制重复 `pwn_info` | 18 次调用里 13 次是重复（每次 ~10KB ≈ 3k token） | 省约 0.5 步/run + 3k token/run |
| 重复调用软提示 `REPEAT_NUDGE` | 25 次完全相同的 `tool_call`（窗口默认 0 → 以前无提示） | 促模型换假设，省掉原样重放 |
| 只读 `exec` 参与并发（`safe_pred` + `parallel_check`） | 120 个多调用批次：可并行 51 → 79 | 约 0.6 s/run |
| 通用脱困提示 + 三道题 escape/stagnation 配置 | 三题 `stagnation_*` 全为 0，脱困链路整条关闭 | 卡住时有提示，少绕步 |
| `cmd_resume` 补齐 stagnation/repeat/guard(binary)/parallel_check | 续跑这些项全静默失效 | 续跑行为与 run 一致 |
| shell 指南：大输出先 `head`/`grep` | 最大 exec 输出 23KB、pwn_info 平均 10KB | 少往上下文塞无用的几 KB |

**没有做的（以及为什么）**：
- 降 `reasoning_effort`（默认 high）：reasoning 占输出 76%，确实最贵，但早期步骤实测 reasoning 本来就少
  （step1 平均 59 字符，step4-10 才是 3k+）→ 早段降档省不到钱；中段降档可能直接掉成功率。
  建议用 `--reasoning-effort low` 单独 A/B（同一批题 `bench --repeats 3`）再决定。
- 压缩/微压缩阈值：28 次 run 里一次都没触发（0/28），不是成本来源。
- 工具输出硬上限压到 4~8KB：合计只能省约 1~3k token/run（≈3%），但会丢信息，不划算。
- `max_tokens` 上限：怕把 reasoning 截断触发续写循环，反而更贵，未加。
