# Zc 修改建议（剩下来的那些，可直接照抄）

> 状态基线：v0.2.9（本轮已落地的改动见 `CHANGELOG.md` 的 v0.2.9 一节和 `OPTIMIZATION-REVIEW.md` 的「第二轮」表）。
> 这里只列**还没改**的部分，按「改了能拿到什么 / 风险多大」排序。每条都给了：定位 → 改法（diff）→ 验证 → 风险。

---

## 建议 1 ★★★（P1）：把两套越界判定合成一套

**现状**（规则会各改各的，已经不一致）：
- `zc/cli/runner.py:230` `SENSITIVE` + `_SENSITIVE_PATTERNS` + `sensitive_hits()`（只记 `summary.suspicious`）
- `zc/drivers/pwn.py:422` `_is_protected_ref()`（`before_dispatch` 硬拦截，额外有 `challenge.yaml` / `.zc-hide-` / `runs/<tag>/workspace` 归一 等规则）
- 还有第三处近乎相同的 `/mnt/<盘>/` 反变换：`runner.py:227`、`pwn.py:433/463`

**改法**：新增一个「单一事实来源」模块，两处都调它。

```python
# 新文件 zc/drivers/boundary.py
"""越界访问判定：before_dispatch 拦截（block）与 summary.suspicious 记警（warn）共用一套规则。"""
from __future__ import annotations

import re

#: 一律拦截的类别（block=True 时使用）
_BLOCK_LABELS = {"challenges/", "challenge.yaml", "run-artifact", "runs/",
                 "/proc/environ", "hide"}

_PATTERNS: list[tuple[str, re.Pattern]] = [
    ("challenges/", re.compile(r"(?:^|[\s'\"=(:/])challenges/", re.I)),
    ("run-artifact", re.compile(r"(?:^|[\s'\"=(:/])(?:summary\.json|transcript\.jsonl|writeup\.md)\b", re.I)),
    ("runs/", re.compile(r"(?:^|[\s'\"=(:/])(?:\.\./runs(?:/|$)|runs/)", re.I)),
    ("challenge.yaml", re.compile(r"challenge\.(?:ya?ml|json)\b", re.I)),
    (".env", re.compile(r"(?<![\w])\.env(?![A-Za-z0-9_])")),
    ("ZC_", re.compile(r"\bZC_(?:API_KEY|BASE_URL|MODEL)\b")),
    ("/proc/environ", re.compile(r"/proc/[^\s'\"`;|&)]*environ\b", re.I)),
    ("hide", re.compile(r"\.zc-hide-", re.I)),
]


def normalize(text: str, *owners) -> str:
    """把当前工作区 / 项目根（含 WSL 映射形式）替换成 <ws>，避免自家路径误报。"""
    probe = str(text or "").replace("\\", "/")
    for own in owners:
        if not own:
            continue
        p = str(own).replace("\\", "/").rstrip("/")
        if not p:
            continue
        probe = re.sub(re.escape(p), "<ws>", probe, flags=re.I)
        m = re.match(r"^([A-Za-z]):/(.*)$", p)
        if m:
            probe = re.sub(re.escape(f"/mnt/{m.group(1).lower()}/{m.group(2)}"),
                           "<ws>", probe, flags=re.I)
    # workspace 未知时（测试/旧调用）：把 runs/<tag>/workspace 当当前工作区
    return re.sub(r"runs/[^/\s'\"`]+/workspace(?=$|[\s'\";&|)])", "<ws>", probe)


def classify(text: str, *, workspace=None, own_root=None) -> list[str]:
    probe = normalize(text, workspace, own_root)
    return [label for label, rx in _PATTERNS if rx.search(probe)]


def block_label(text: str, *, workspace=None) -> str | None:
    """before_dispatch 用：只拦 _BLOCK_LABELS 里的类别（.env / ZC_ 交给文件层与 clean_env）。"""
    for label in classify(text, workspace=workspace):
        if label in _BLOCK_LABELS:
            return label
    return None
```

```diff
--- zc/cli/runner.py
-SENSITIVE = ("challenges/", "runs", ".env", "ZC_", "/proc/")
-_SENSITIVE_PATTERNS: list[tuple[str, re.Pattern]] = [ ... 5 条 ... ]
-
 def sensitive_hits(cmd: str, ws, own_root=None) -> list[str]:
-    probe = str(cmd or "").replace("\\", "/")
-    for own in (own_root, ws):
-        ... 30 行 ...
-    return [label for label, rx in _SENSITIVE_PATTERNS if rx.search(probe)]
+    from ..drivers import boundary
+    return boundary.classify(cmd, workspace=ws, own_root=own_root)
```

```diff
--- zc/drivers/pwn.py
-_RUN_ARTIFACT_RE = re.compile(r"(?:^|[\s'\"=(:/])(?:summary\.json|transcript\.jsonl|writeup\.md)\b", re.I)
-
 def _is_protected_ref(text: str, workspace=None) -> str | None:
-    ... 22 行 ...
+    from . import boundary
+    return boundary.block_label(text, workspace=workspace)
```

**为什么要 `.env`/`ZC_` 只走 warn 不进 block**：`grep(pattern=".env")` 这种正常搜索会被
`(?<![\w])\.env(?![A-Za-z0-9_])` 命中；`_BLOCK_LABELS` 把它们排除后就与今天的行为完全一致。
`tests/test_config.py:78` 的 `sensitive_hits` 断言不用改（名字与返回值都保留）。

**验证**：`python -m unittest discover -s tests`；另外手测
`runner.sensitive_hits("cat /tmp/ws/vuln", "/tmp/ws") == []`、
`_is_protected_ref("cat /tmp/ws/challenge.yaml", "/tmp/ws") == "challenge.yaml"`。
**风险**：低。唯一行为差异是新 `classify` 带 `re.I`（`Challenges/` 也会命中），属于想要的效果。

---

## 建议 2 ★★★（P1）：`resume` 别把 transcript 解析三次

**现状**（实测 5.5MB / 8001 行 → 每次 0.03s，3 次 = 0.08s；文件再大就线性上涨）：
`Kernel.resume()` 里 `load_state(path)` 已解析整份 → `run()` → `_initial_messages()` 又 `load_state(task.resume_from)`；
`cmd_resume` 还会先 `Recorder(path)` 再解析一次。

**改法**：`resume()` 把已加载的 msgs 交给 `run()`，`_initial_messages` 优先用它。

```diff
--- zc/core/kernel.py   （resume() 结尾，约 :1025）
         t = task or Task(instruction="", resume_from=Path(path))
         t.resume_from = Path(path)
+        self._resume_msgs = msgs          # 复用已加载的历史，run() 里不再二次 load_state
         self._emit("step_start", 0, resumed_from=str(path), messages=len(msgs))
         return self.run(t)

--- zc/core/kernel.py   （_initial_messages，约 :1029）
     def _initial_messages(self, task: Task) -> list[dict]:
+        preloaded = getattr(self, "_resume_msgs", None)
+        if preloaded is not None:
+            self._resume_msgs = None
+            if preloaded:
+                if preloaded[0].get("role") != "system":
+                    preloaded.insert(0, {"role": "system", "content": self.system})
+                    self._record("message", 0, preloaded[0])
+                return preloaded
         if task.resume_from:
             msgs = load_state(task.resume_from)["messages"]
```

**验证**：`tests/test_core.py` 的 resume 用例；再跑
`Kernel(...).resume(path)` 并数 `read_events` 调用次数应从 3 降到 2（Recorder + load_state）。
**风险**：低（只省一次解析；`run()` 对 `task.resume_from` 的分支仍保留给直接 `Task(resume_from=...)` 的旧调用）。

---

## 建议 3 ★★★（P1）：`cmd_resume` 的 Kernel 接线和 `run` 对齐

**现状**：`cmd_resume`（`zc/cli/main.py:375` 的 `Kernel(...)`）没接
`stagnation_threshold` / `stagnation_window` / `repeat_block_after` / `escape_after` / `budget_wrapup`，
而这些 `run` 都接了（`runner.py:581`）。续跑时「停滞检测/脱困/重复拦截/预算收尾」全静默失效。

**最小改法**（照抄 `run` 的取值）：

```diff
--- zc/cli/main.py   （cmd_resume 里 Kernel(...) 之后/之内）
         force_compact=compactor.compact_now,
         replay_reasoning=runner._env_bool("ZC_REPLAY_REASONING", True),
         state_facts=_resume_state_facts,
         parallel_tools=getattr(dispatch, "parallel_tools", None),
+        stagnation_threshold=(ch.stagnation_threshold if ch else 0),
+        stagnation_window=(ch.stagnation_window if ch else 0),
+        repeat_block_after=(ch.repeat_block_after if ch else 3),
+        budget_wrapup=(ch.budget_wrapup if ch else True),
+        escape_after=(make_escape(
+            recon_mod_escape_text(ch), after_steps=(ch.escape_after if ch else 14)
+        ) if ch and (ch.escape_hint or ch.escape_skill) else None),
         on_event=None if args.quiet else _print_event,
     )
```
`make_escape` 的文本用现成的 `runner.compose_escape(ch.escape_hint, ch.escape_skill, skill_book)`
（注意 `compose_escape` 会校验 2048B 上限，正好在 `try` 里包一下）。

**更彻底的做法（推荐单独一个 PR）**：把「Kernel 接线」从三处收到一处：

```python
# zc/cli/runner.py
def build_kernel(*, llm, dispatch, specs, system, recorder, compactor,
                 on_event=None, fixture=None, recon_text="", workspace=None,
                 stagnation_threshold=0, stagnation_window=0, repeat_block_after=3,
                 budget_wrapup=True, escape=None, replay_reasoning=True,
                 interactive=False, inbox=None, state_facts=None) -> Kernel:
    tool_names = {(s.get("function") or {}).get("name") for s in specs if isinstance(s, dict)}
    kernel = Kernel(
        llm=llm, dispatch=dispatch, tools=specs, system=system, recorder=recorder,
        on_event=on_event, before_call=compactor, microcompact=compactor.microcompact,
        force_compact=compactor.compact_now, replay_reasoning=replay_reasoning,
        after_dispatch=make_annotator(tool_names, remote_only=bool((fixture or {}).get("remote_only"))),
        before_dispatch=make_guard(fixture=bool((fixture or {}).get("enabled")),
                                   remote_only=bool((fixture or {}).get("remote_only")),
                                   tools=tool_names, recon=bool(recon_text),
                                   workspace=workspace),
        parallel_tools=getattr(dispatch, "parallel_tools", None),
        stagnation_threshold=stagnation_threshold, stagnation_window=stagnation_window,
        repeat_block_after=repeat_block_after, budget_wrapup=budget_wrapup,
        escape_after=escape, state_facts=state_facts,
        interactive=interactive, inbox=inbox,
    )
    compactor.on_usage = kernel.report_external_usage
    return kernel
```
然后 `_run_once_impl`（`runner.py:581`）、`cmd_resume`（`main.py:375`）都改成调它；
`chat.chat_once`（`chat.py:222`）也调它（多传 `interactive=True, inbox=inbox`）。
**验证**：`tests/test_runner_flow.py` / `tests/test_parity.py`（multi/软停）/ `tests/test_upgrade.py`（chat `/model`）。
**风险**：中（动的是三处主流程接线，参数名要一一对上；建议单独提交 + 跑全套 135 tests）。

---

## 建议 4 ★★（P2）：`Kernel.run` 拆成小方法（340 行 / 圈复杂度 87）

不改行为，只按「一步里做的四件事」切开，方便以后改预算/工具批处理/判据不互相绊：

| 现在（`zc/core/kernel.py:561` 起） | 建议方法 | 说明 |
|---|---|---|
| 步首：预算检查、`before_call`/微压缩、`_maybe_stage_review`、pending usage 入账、`_drain_inbox`、`escape_after` | `_pre_step(...) -> tuple[list[dict], Result | None]` | 返回 `Result` 表示这一步前就该收工（预算/秒/中断） |
| `raw_usage` → `usage_total/cost/est_cost/_meter_blind` 那段（:650-682） | `_charge_step(msg, budget, usage_total, step) -> tuple[bool, float]` | 主循环与 `_budget_stop` 的收尾调用**同一段代码写了两遍**（`kernel.py:680` 与 `:1522`），顺带把这段重复去掉 |
| 并行分支（`ThreadPoolExecutor`、`:800-850`） | `_exec_parallel(calls, step) -> list[str]` | |
| 串行分支（`:851-885`） | `_exec_serial(calls, step) -> None`（结果直接 append 到 msgs/run_tail） | 两分支后的 `tmsg` 落盘/记账重复，抽 `_record_tool_result(c, result, step)` |
| 无 tool_calls 分支：续写/空答复/判成功/交 answer/交互等待/L3 stalled（`:730-800`） | `_handle_no_calls(...) -> Result | None` | 返回 None = 继续循环（续写 / 交互下一句 / L3 nudge 已 append） |
| `_budget_stop` 收尾记账 | 复用 `_charge_step` | |

**铁律**（保持现有不变量，别在拆分时弄丢）：
1. `_record("message", ...)` 的顺序 = `msgs.append` 的顺序（resume 靠它重建）；
2. 判据 `_mark_solved` 必须在「本步工具结果全部落盘」之后、预算检查之前；
3. 任何提前 return 都走 `_finish`（它负责同 `heal_orphan_tool_calls` + `done` 只写一次）；
4. 拆出来的方法只改 `msgs/run_tail` 不能重排、不能改前缀（前缀缓存）。

**验证**：`tests/test_core.py`（循环/孤儿自愈/压缩校验）、`tests/test_upgrade.py`（续写/反应式压缩）、
`tests/test_preflight.py`（预算/守卫）。拆完 `python -m unittest discover -s tests` 必须 135 OK。
**风险**：中（纯重构但动的是最长的方法；建议单独 PR，逐个分支搬、每搬一个跑一次测试）。

---

## 建议 5 ★★（P2）：`disasm` 两个后端的结果解析合并

**现状**：`_try_llvm_objdump`（`disasm.py:230`）与 `_try_objdump`（`:253`）后半段 10 行逐字重复。

```diff
--- zc/tools/disasm.py
+def _backend_lines(res, limit: int) -> tuple[list[str], str]:
+    """外部后端统一收尾：起不来 / 非 0 退出 / 无有效指令 → (空, 原因)。"""
+    if isinstance(res, str):
+        return [], res
+    rc, stdout, stderr = res
+    if rc != 0:
+        why = _clip(stderr or stdout) or f"exit={rc}"
+        return [], f"exit={rc}：{why}"
+    lines = _parse_objdump(stdout, limit)
+    if not lines:
+        why = f"（{_clip(stderr)}）" if stderr.strip() else ""
+        return [], f"无有效指令{why}"
+    return lines, ""
+
 def _try_llvm_objdump(path, arch, start, size, limit):
     ...
     res = _run(argv)
-    if isinstance(res, str): return [], res
-    rc, stdout, stderr = res
-    ... 8 行 ...
-    return lines, ""
+    return _backend_lines(res, limit)

 def _try_objdump(path, arch, limit):
     ...
     res = _run(["objdump", "-d", "-M", "intel", str(path)])
-    if isinstance(res, str): return [], res
-    ... 8 行 ...
-    return lines, ""
+    return _backend_lines(res, limit)
```
**验证**：`tests/test_tools.py` 里 disasm 相关用例（含 WSL 降级链）。
**风险**：低。

---

## 建议 6 ★★（P2）：`probe.PROVIDERS` 别再抄一遍 URL

```diff
--- zc/cli/probe.py
+from ..core.providers import BASES
 PROVIDERS = {
-    "deepseek": ("https://api.deepseek.com", "deepseek-flash"),
-    "glm": ("https://open.bigmodel.cn/api/paas/v4", "glm-5.4"),
-    "qwen": ("https://dashscope.aliyuncs.com/compatible-mode/v1", "qwen4-max"),
-    "kimi": ("https://api.moonshot.cn/v1", "kimi-k3.1-pro"),
-    "minimax": ("https://api.minimaxi.com/v1", "MiniMax-M4"),
-    "bailian": ("https://dashscope.aliyuncs.com/compatible-mode/v1", "qwen4-max"),
+    "deepseek": (BASES["deepseek"], "deepseek-flash"),
+    "glm": (BASES["glm"], "glm-5.4"),
+    "qwen": (BASES["bailian"], "qwen4-max"),
+    "kimi": (BASES["kimi"], "kimi-k3.1-pro"),
+    "minimax": (BASES["minimax"], "MiniMax-M4"),
+    "bailian": (BASES["bailian"], "qwen4-max"),
 }
```
**风险**：零（URL 字符串完全一致）。

---

## 建议 7 ★★（P2）：`MODEL_PRICES` 补 `MiniMax-M4`

**现状**：`core/providers.py:8` 缺 `MiniMax-M4` → `prices_of()` 落到 `FALLBACK_PRICE`（10 / 30 元每百万），
`Budget.charge` 会按这个算成本 → MiniMax 的 `cost` 与预算止损点都被高估（通常是 2~3 倍）。

```diff
--- zc/core/providers.py
 MODEL_PRICES = {
     ...
     "glm-5.4": dict(price_in=10.0, price_in_cached=2.0, price_out=30.0),
+    # TODO(价格): 去 platform.minimaxi.com 核一次 M4 的输入/输出单价（含缓存命中价）
+    "MiniMax-M4": dict(price_in=10.0, price_in_cached=2.0, price_out=30.0),
 }
```
**注意**：先确认单价再填。如果暂时不确认，**保持缺省反而诚实**（`FALLBACK_PRICE` 明确是保守估计）；
不要照抄别的模型的价格当成「已确认」。建议顺手加一个单元测试：
`self.assertIn("MiniMax-M4", MODEL_PRICES)`，谁改 `CONTEXT_TOKENS` 就别忘了 `MODEL_PRICES`。

---

## 建议 8 ★★（P2，行为层）：把「重复调用提示 / 脱困」真正打开

**实测数据**（`runs/` 28 份 transcript）：**25 次完全相同的 tool_call**（同工具 + 同参数），
典型是 `session start {"command":"python3 exploit.py","tty":false}` 连开 3 次、
`write_file {"path":"exp.py","content":...}` 同样内容写 2 次、`exploit {"path":"exploit.py"}` 连跑 2 次。

原因：`repeat_block_after` 只对**失败**计数（`Kernel._note_result` 只在 `_looks_failed` 时 +1），
`stagnation_threshold` / `stagnation_window` 在 3 道 p0xx 的 `challenge.yaml` 里都是**缺省 0（关闭）**。
所以「原样重复一个没用的调用」不会有任何提示。

**改法 A（推荐，最小）**：给 challenge.yaml 显式打开停滞检测：

```yaml
# challenges/p016-fmt/challenge.yaml（p013 / p028 同理）
stagnation_threshold: 5     # 连续 5 步「命令特征相似」→ emit stagnation 事件
stagnation_window: 5        # 重复调用观测窗口
```
**改法 B**：对「成功但结果完全相同」也给一条软提示（不拦截），`kernel.py:_track_stagnation` 附近：

```diff
--- zc/core/kernel.py   （seriial 分支里 tool_end 之后、tmsg 之前）
                 repeat = self._track_repeat(c, result)
+                if repeat >= 2 and result and not self._stop:
+                    result += (f"\n【系统】相同调用 + 相同结果已出现 {repeat} 次（{c['name']}）。"
+                               "先换参数/换假设，不要原样再来一遍。")
```
**改法 C**：`write_file` 内容一模一样时直接不写、给提示（实测 2 次）：

```diff
--- zc/tools/files.py   （write_file，m == "w" 且文件已存在时）
+    if m == "w":
+        try:
+            if p.is_file() and p.stat().st_size == len(data) and p.read_bytes() == data:
+                return render(tool="write_file", call=path, exit_code=0,
+                              data=f"内容未变化（{p.name} 已是最新，未重写）".encode())
+        except OSError:
+            pass
```
**验证**：A 改完跑 `python -m zc run challenges/p016-fmt --dry` 看 `stagnation` 是否出现在 `--dry` 之外的实际事件；
B/C 建议补两个单测（重复 2 次相同结果出现提示；同内容 write_file 返回「未变化」且 `exit=0`）。
**风险**：A/B 会增加少量 token（每条提示 ~40 token），建议 A/B 用 `bench --repeats 3` 对比步数/cost 再决定。

---

## 建议 9 ★★（P2，行为层）：3 道题补 `escape_hint`

**现状**：只有 `challenges/demo-ret2win/challenge.yaml` 写了 `escape_hint`；
`p013 / p016 / p028` 没有 → `runner.py:625` 的 `escape_after=(make_escape(esc, ...) if esc else None)`
直接不挂 → 卡住时（`stuck>=3` 或步数超 14）没有任何脱困注入。

**改法**：给三道题各写一句（照 demo 的风格，短、含具体工具名）：

```yaml
# p016-fmt
escape_hint: "格式化字符串：先确认 printf(buf) 调用点与参数位置（pwntools FmtStr 或手算 %N$p），
用 %p 泄露栈/libc，确定偏移后用 %n 写 GOT/返回地址；本地先打 ./flag 占位验证再 remote。"
escape_after: 14

# p028-tcache
escape_hint: "tcache：先确认 libc 版本（pwnkit libcdb:identify）与 tcache_count/key 布局，
找 UAF/double free 点；泄露用 unsorted bin 拿 libc 基址，再 tcache poisoning 打 __free_hook / 栈。"
escape_after: 14

# p013-payload_pls
escape_hint: "载荷题：先用 session/exploit 观察输入输出，确认溢出长度（cyclic 找偏移）、
有没有 PIE/canary，再决定 ret2win / ret2libc / ORW；本地有 ./flag 占位可直接验证链。"
escape_after: 14
```
**验证**：`python -m zc run challenges/p016-fmt --dry` 看计划，然后实跑观察 `escape` 事件。
**风险**：低（只是多一条 user 提示；`make_escape` 有 `max_times=3` + `cooldown=8` + 换工具即停）。

---

## 建议 10 ★（P3）：其它小项（想做就做，收益不大）

| 项 | 位置 | 改法 | 风险 |
|---|---|---|---|
| 每步新建线程池 | `kernel.py:804-809` | 模块级 `_TOOL_POOL = ThreadPoolExecutor(max_workers=8, thread_name_prefix="zc-tool")`，`pool = _TOOL_POOL`（不要 `with`，`as_completed` 本身等全部结束） | 低（进程退出时 concurrent.futures 的 atexit 会 join） |
| artifacts 序号扫描 | `tools/__init__.py:50` | 每 run 只 build 一次，scan 几十个文件，**建议不动**；真要改就在 `artifacts_dir/.seq` 存一个计数器 | 低 |
| exec 大输出 | `shell.py` GUIDELINES | 加一句「命令输出大时先 `\| head -40` / `grep` 收窄（strings/objdump 整屏输出会挤掉上下文）」 | 零 |
| `pwn_info` 输出 19KB | `pwn_info.py:62 DUMP_THRESHOLD=48KB` | 想省 token 可降到 16KB（超过就落 artifact 只回摘要）；先确认 `tests/test_tools.py` 对 `pwn_info` 输出的断言 | 低 |
| `runs/` 38MB 旧产物 | 仓库根 | `rm -rf runs/bench1-* runs/bench2-* runs/final-* runs/full-* runs/official-*`（`.gitignore` 已忽略，本地清理而已） | 零 |
| 版本号 | `zc/__init__.py` | 已同步到 0.2.9（`CHANGELOG.md` 顶部条目同名） | — |

---

## 落地顺序建议（每条一个 PR）

1. **建议 1**（越界判定归一）——纯收敛，行为等价，测试能兜住。
2. **建议 2 + 3 最小版**（resume 不二次解析 + cmd_resume 补齐参数）——都是 resume 路径，一起改一起测。
3. **建议 5 / 6 / 7**（disasm / probe / 价格表）——小而独立。
4. **建议 8 / 9**（行为层：停滞提示 + 脱困提示）——**先 A/B**：改完用 `python -m zc bench challenges --only p016-fmt --repeats 3` 和改前对比步数 / cost / 成功率，再决定是否进默认配置。
5. **建议 4**（`Kernel.run` 拆分）和 **建议 3 彻底版**（`build_kernel`）—— 单独 PR，纯重构，每次搬一段跑一次全套测试。
