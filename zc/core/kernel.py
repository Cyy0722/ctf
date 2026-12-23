"""Zc 内核：一个循环、一份消息历史、一次模型调用。

内核只做四件事：维护历史、调模型、分派、判断停。
它不知道任何具体工具，不知道 CTF，不知道 flag —— 那些都在外面。

必须守住的不变量：
  1. 每个 tool_call 必有对应的 tool 结果消息（顺序与 id 一致）
  2. 历史只追加，永不重排、永不改写前缀（前缀缓存的前提）
  3. reasoning 内容默认只记 event 不回放；replay_reasoning=True 时按 reasoning_content 回放
  4. 任何时刻 messages 可序列化（可 resume）
  5. 预算单点计数
  6. 异常不逃逸：工具异常回填给模型；模型异常退避重试后降级

两个视图：
  msgs      模型视图，可被 before_call 压缩（管缓存与上下文长度）
  run_tail  判据视图，本次 run 每条新消息都 append，压缩无权动它
"""
from __future__ import annotations

import copy
import itertools
import json
import re
import queue
import statistics
import time
import uuid
from collections import Counter, deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Protocol

from .events import Event
from .llm import LLMError, extract_usage, sanitize, tool_calls_of
from .record import FormatError, Recorder, load_state

ORPHAN_TEXT = "[未执行：run 已中止，此调用没有结果]"

#: 微压缩（microcompact）：清掉旧 tool 结果内容时写入的占位符（对齐 Claude Code 的
#: "[Old tool result content cleared]" 思路）。只改 tool 消息的 content，结构不动。
CLEARED_TOOL_RESULT = (
    "[Old tool result content cleared to save context. "
    "Re-run the tool if you need this result again.]"
)

#: 输出撞 token 上限时的续写提示（对齐 Claude Code 的 max_output_tokens recovery）
OUTPUT_LIMIT_NUDGE = (
    "Output token limit hit. Resume directly — no apology, no recap of what you were doing. "
    "Pick up mid-thought if that is where the cut happened. Break remaining work into smaller pieces."
)
MAX_OUTPUT_RECOVERY = 3

#: 兼容旧调用方的黑名单（未传 parallel_tools 时使用）；新路径由 Registry 的
#: concurrency_safe 元数据决定（对齐 Claude Tool.isConcurrencySafe / Pi executionMode）。
SEQUENTIAL_TOOLS = {"session", "pty", "pty_session", "py"}

#: 相同调用 + 相同结果第 N 次出现时追加到 tool 结果尾部（不拦截，只提示换思路）。
#: 实测 28 次 run 里有 25 次「同工具同参数」原样重放 —— 既费钱又拖时间。
REPEAT_NUDGE = (
    "\n【系统】相同调用 + 相同结果已出现 {n} 次（{name}）。"
    "不要原样重放：换参数/换假设，或先写下「已排除什么、下一步最小验证是什么」。"
)


def is_prompt_too_long_error(err: object) -> bool:
    """LLMError 是否属于「上下文超长 / prompt too long」——走反应式压缩而不是普通重试。"""
    text = str(err or "")
    return bool(re.search(
        r"maximum context length|context_length_exceeded|context length|prompt is too long|"
        r"prompt_too_long|too many tokens|reduce the length of the messages|"
        r"input is too long|tokens? exceed",
        text, re.I))


def is_retryable_llm_error(err: object) -> bool:
    """是否值得退避重试：401/403/400/404/422 等确定性错误不重试（省时间、省调用）。"""
    text = str(err or "")
    if re.search(r"HTTP\s*(400|401|403|404|422)\b", text):
        return False
    if re.search(r"invalid_api_key|insufficient[ _]?(quota|balance)|unauthorized|"
                 r"authentication fail", text, re.I):
        return False
    if is_prompt_too_long_error(text):
        return False
    return True


def check_microcompact_rewrite(old_msgs: list[dict], new_msgs: list[dict]) -> tuple[bool, str]:
    """校验微压缩改写：条数/顺序/角色/id 全不变，只允许把旧 tool 的 content 清成占位符。"""
    if len(old_msgs) != len(new_msgs):
        return False, "微压缩不允许改变消息条数"
    for i, (a, b) in enumerate(zip(old_msgs, new_msgs)):
        if a == b:
            continue
        if not isinstance(a, dict) or not isinstance(b, dict):
            return False, f"第 {i} 条被改动且类型异常"
        if a.get("role") != "tool" or b.get("role") != "tool":
            return False, f"第 {i} 条不是 tool 消息，不允许改"
        if a.get("tool_call_id") != b.get("tool_call_id") or a.get("name") != b.get("name"):
            return False, f"第 {i} 条 tool 消息的 id/name 被改"
        if b.get("content") != CLEARED_TOOL_RESULT:
            return False, f"第 {i} 条 tool 消息只能清成固定占位符"
    return True, "clear"

#: 命令特征提取时忽略的高频词（Python 关键字、常用模块名之外的功能词）
_SIG_STOP = {
    "import", "from", "print", "open", "read", "write", "file", "for", "while",
    "def", "return", "with", "as", "if", "else", "elif", "try", "except",
    "python", "python3", "bin", "usr", "echo", "cat", "the", "and", "not",
    "true", "false", "none", "self", "len", "str", "int", "bytes",
}


class LLM(Protocol):
    def chat(self, messages: list[dict], tools: list[dict]) -> dict: ...


# ---------------------------------------------------------------- 数据结构
def _safe_count(value: object) -> int:
    """把任意 usage 计数安全转成非负 int（畸形值 → 0）。"""
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return max(0, value)
    if isinstance(value, float):
        return max(0, int(value)) if value == value and value not in (float("inf"), float("-inf")) else 0
    if isinstance(value, str):
        try:
            return max(0, int(value.strip(), 10))
        except ValueError:
            return 0
    return 0


@dataclass
class Budget:
    """预算：步数 / token / 秒 / 钱，任一超限即收尾。

    price_* 单位是「元 / 百万 token」。cache_hit 单价单独给，
    因为 DeepSeek 缓存命中比未命中便宜约 50 倍。

    meter_blind_limit / meter_blind_ratio：缺 usage 的两种止损。
    缺 usage 时按估算值计费（不是 0）——记 0 只会低估真实成本，
    让预算被静默击穿，恰好反了「防超支」的初衷。
    """

    steps: int | None = None           # None = 不限步数
    tokens: int | None = None
    seconds: float | None = None
    cost: float | None = None
    price_in: float = 0.0
    price_out: float = 0.0
    price_in_cached: float | None = None   # None = 与 price_in 相同（保守）
    meter_blind_limit: int = 3             # 连续缺 usage 的止损阈值，0 = 不限
    meter_blind_ratio: float = 0.3         # 估算成本占比超过它 → metering unreliable

    def charge(self, usage: dict) -> float:
        """把一次 usage 折算成钱。畸形值一律当 0——记账不能崩。"""
        prompt = _safe_count(usage.get("prompt_tokens"))
        completion = _safe_count(usage.get("completion_tokens"))
        cache_hit = _safe_count(usage.get("cache_hit_tokens"))
        cache_hit = max(0, min(cache_hit, prompt))
        cached_price = self.price_in if self.price_in_cached is None else self.price_in_cached
        return (
            (prompt - cache_hit) * self.price_in
            + cache_hit * cached_price
            + completion * self.price_out
        ) / 1_000_000


@dataclass
class Task:
    instruction: str
    workspace: Path = field(default_factory=lambda: Path("."))
    # 成功判据：内核把「本次 run 新增的消息」交给它，与压缩无关。
    success: Callable[[list[dict]], bool] | None = None
    budget: Budget = field(default_factory=Budget)
    resume_from: Path | None = None


@dataclass
class Result:
    """一次 run 的结果。

    注意 `messages` 是**模型视图**（压缩之后的 `msgs`），不是完整轨迹：
    成功判据用的是未压缩的 `run_tail`，两者可能不一致。要完整历史请回放
    `transcript.jsonl`（`read_events` / `load_messages`）。
    """

    reason: str            # answer | success | steps | budget | interrupted | stalled | fatal
    answer: str | None
    messages: list[dict] = field(default_factory=list)
    steps: int = 0
    usage: dict = field(default_factory=dict)
    cost: float = 0.0
    error: str | None = None
    metrics: dict = field(default_factory=dict)

    @property
    def ok(self) -> bool:
        return self.reason in ("answer", "success")

    @property
    def reasoning_tokens(self) -> int:
        return _safe_count(self.usage.get("reasoning_tokens"))

    @property
    def cache_hit_tokens(self) -> int:
        return _safe_count(self.usage.get("cache_hit_tokens"))

    @property
    def cache_miss_tokens(self) -> int:
        return _safe_count(self.usage.get("cache_miss_tokens"))

    @property
    def last_text(self) -> str | None:
        """非 answer/success 终态时，最后一段有用正文在这里，不在 answer。"""
        for m in reversed(self.messages):
            if m.get("role") == "assistant" and m.get("content"):
                return m["content"]
        return None

    @property
    def cache_hit_rate(self) -> float:
        """只统计有用量测的步：盲区步不进分母。"""
        total = self.cache_hit_tokens + self.cache_miss_tokens
        return round(self.cache_hit_tokens / total, 4) if total else 0.0


# ---------------------------------------------------------------- 不变量工具
def heal_orphan_tool_calls(msgs: list[dict]) -> list[dict]:
    """给所有没有应答的 tool_calls 补哨兵 tool 消息。

    从后往前扫每一个 assistant-with-tool_calls（不是只补最后一个），
    插在该 assistant 的 tool 块末尾，保持顺序与 id 一致。
    """
    inserts: list[tuple[int, int, dict]] = []
    for i in range(len(msgs) - 1, -1, -1):
        m = msgs[i]
        if not isinstance(m, dict):
            continue
        calls = m.get("tool_calls")
        if m.get("role") != "assistant" or not isinstance(calls, list) or not calls:
            continue
        j = i + 1
        while j < len(msgs) and isinstance(msgs[j], dict) and msgs[j].get("role") == "tool":
            j += 1
        answered = {msgs[k].get("tool_call_id") for k in range(i + 1, j)
                    if isinstance(msgs[k], dict)}
        for c in calls:
            if not isinstance(c, dict):
                continue
            cid = c.get("id") or ""
            if cid in answered:
                continue
            inserts.append((j, len(inserts), {
                "role": "tool",
                "tool_call_id": cid,
                "name": (c.get("function") or {}).get("name", "")
                        if isinstance(c.get("function"), dict) else "",
                "content": ORPHAN_TEXT,
            }))
    added: list[dict] = []
    # 同一位置有多个哨兵时，按原顺序倒着插，插完才是正序（insert 会右推）
    for pos, order, msg in sorted(inserts, key=lambda x: (-x[0], -x[1])):
        msgs.insert(pos, msg)
        added.append(msg)
    return added


def verify_pairing(msgs: list[dict]) -> str | None:
    """检查 tool_call 与 tool 消息是否自洽。返回问题描述或 None。"""
    open_calls: list[str] = []
    for i, m in enumerate(msgs):
        if not isinstance(m, dict):
            continue
        role = m.get("role")
        if role == "assistant":
            calls = m.get("tool_calls")
            for c in (calls if isinstance(calls, list) else []):
                if isinstance(c, dict):
                    open_calls.append(c.get("id") or f"?{i}")
        elif role == "tool":
            cid = m.get("tool_call_id")
            if cid in open_calls:
                open_calls.remove(cid)
            else:
                return f"第 {i} 条 tool 消息引用了不存在的 tool_call_id={cid}"
    if open_calls:
        return f"{len(open_calls)} 个 tool_call 没有对应 tool 消息: {open_calls[:3]}"
    return None


def units_of(msgs: list[dict]) -> list[list[dict]]:
    """把历史切成不可分割的单元：一个 assistant turn + 它的全部 tool 消息。"""
    units: list[list[dict]] = []
    i = 0
    while i < len(msgs):
        m = msgs[i]
        if m.get("role") == "assistant" and m.get("tool_calls"):
            unit = [m]
            j = i + 1
            while j < len(msgs) and msgs[j].get("role") == "tool":
                unit.append(msgs[j])
                j += 1
            units.append(unit)
            i = j
        else:
            units.append([m])
            i += 1
    return units


def _is_subsequence(kept: list[list[dict]], old: list[list[dict]]) -> bool:
    """kept 是否按顺序、逐字节相等地出现在 old 里。"""
    pos = 0
    for unit in kept:
        found = False
        while pos < len(old):
            if old[pos] == unit:
                pos += 1
                found = True
                break
            pos += 1
        if not found:
            return False
    return True


def _unit_ids(unit: list[dict]) -> set[str]:
    ids: set[str] = set()
    for m in unit:
        if m.get("tool_call_id"):
            ids.add(str(m["tool_call_id"]))
        for c in m.get("tool_calls") or []:
            if c.get("id"):
                ids.add(str(c["id"]))
    return ids


def check_rewrite(
    old_msgs: list[dict], new_msgs: list[dict], keep_last_units: int = 0
) -> tuple[bool, str]:
    """压缩钩子的合法性检查。返回 (是否接受, how)。

    how ∈ noop / prune / append / prune+append / 拒绝原因。

    允许：保留一段旧单元（逐字节相等、可跳着删整单元）+ 末尾追加若干全新单元。
    拒绝：中间插入、原地改保留字节、同时删改、追加复用旧 id、删头、破坏 keep_last。

    keep_last_units 比对的是**保留段（kept）的尾部**，不是整条新历史的尾部：
    否则「保留旧单元 + 追加摘要」这种标准压缩会被追加单元顶掉位置、必然违规。
    """
    if new_msgs == old_msgs:
        return True, "noop"

    old_units = units_of(old_msgs)
    new_units = units_of(new_msgs)
    if not new_units:
        return False, "新历史为空"

    # 头部保护：system 与首条 user 删掉 = 模型失锚或丢掉题面
    head_len = min(2, len(old_units))
    if new_units[:head_len] != old_units[:head_len]:
        return False, "头部单元（system / 首条 user）不可删除或修改"

    old_ids: set[str] = set()
    for m in old_msgs:
        old_ids |= _unit_ids([m])

    reasons: list[str] = []
    for split in range(len(new_units), -1, -1):
        kept, added = new_units[:split], new_units[split:]
        if any(_unit_ids(unit) & old_ids for unit in added):
            reasons.append("追加单元复用了旧的 tool_call id")
            continue
        if not _is_subsequence(kept, old_units):
            reasons.append("保留部分不是旧单元的按序子集（可能原地改了字节）")
            continue
        if keep_last_units:
            k = min(keep_last_units, len(old_units), len(kept))
            if kept[-k:] != old_units[-k:]:
                reasons.append(f"最近 {keep_last_units} 个旧单元必须原样保留")
                continue
        if not added:
            return True, "prune"
        if kept == old_units:
            return True, "append"
        return True, "prune+append"

    uniq = list(dict.fromkeys(reasons))
    return False, "；".join(uniq) or "既不是删除整单元，也不是合法的末尾追加"


# ---------------------------------------------------------------- 内核
class Kernel:
    DEFAULT_SYSTEM = (
        "你是 Zc，一个 pwn（二进制漏洞利用）解题 agent，在本地工作区里干活。"
        "先看清楚，再动手：静态侦察（保护/符号/反汇编）→ 确定漏洞点与偏移 → 写 exploit 脚本 → "
        "本地实跑验证 → 需要时打远程。"
        "复杂问题可以一次调用多个独立工具批量收集证据，并在思考里写下「当前假设 → 已排除 → 下一步」。"
        "同一方法连续两次没有进展，就换工具或换思路——不要在原地调参数。"
    )

    def __init__(
        self,
        llm: LLM,
        dispatch: Callable[[str, dict], str],
        tools: list[dict] | None = None,
        system: str | None = None,
        recorder: Recorder | None = None,
        on_event: Callable[[Event], None] | None = None,
        max_retries: int = 4,
        retry_base: float = 1.0,
        before_call: Callable[[list[dict]], list[dict]] | None = None,
        microcompact: Callable[[list[dict]], list[dict]] | None = None,
        force_compact: Callable[[list[dict]], list[dict]] | None = None,
        before_dispatch: Callable[[str, dict], str | None] | None = None,
        max_calls_per_step: int | None = None,
        parallel_tools: set[str] | None = None,
        parallel_check: Callable[[dict], bool] | None = None,
        stagnation_window: int = 0,   # <=1 等价关闭（repeat_count 恒 0），建议 >=3
        stagnation_threshold: int = 0,  # 命令特征连续相似的步数阈值，0 = 关闭
        escape_after: Callable[[dict], str | None] | None = None,
        after_dispatch: Callable[[str, dict, str], str] | None = None,
        replay_reasoning: bool = False,
        strict_resume: bool = False,
        keep_last_units: int = 0,
        inbox: "queue.Queue[str | None] | None" = None,
        interactive: bool = False,
        await_timeout: float = 0.5,
        repeat_block_after: int = 3,
        review_every: int = 8,
        state_facts: Callable[..., dict] | None = None,
        stall_after: int = 3,
        budget_wrapup: bool = True,
    ) -> None:
        self.llm = llm
        self.dispatch = dispatch
        self.tools = tools or []
        self.system = system or self.DEFAULT_SYSTEM
        self.recorder = recorder
        self.on_event = on_event
        self.max_retries = max_retries
        self.retry_base = retry_base
        self.before_call = before_call
        #: 微压缩钩子（先于 before_call 跑）：返回新 list 且通过 check_microcompact_rewrite
        #: 校验才生效——只允许把旧 tool 结果内容清成 CLEARED_TOOL_RESULT（保前缀结构）。
        self.microcompact = microcompact
        #: 反应式压缩钩子：LLM 报上下文超长时调用它把历史压短，然后自动重试本次请求。
        self.force_compact = force_compact
        #: 工具执行前钩子（Pi beforeToolCall）：返回非空字符串 = 拦下并把它当作结果。
        self.before_dispatch = before_dispatch
        self.max_calls_per_step = max_calls_per_step
        #: 并发安全工具白名单（来自工具注册表的 concurrency_safe 元数据）。
        #: None = 走旧黑名单兼容逻辑；整批调用都在白名单里才并行。
        self.parallel_tools = parallel_tools
        #: 参数级并发安全谓词（call dict -> bool）：exec 只读命令也能和 disasm/read_file 并行。
        #: 传了它就优先于 parallel_tools / 旧黑名单。
        self.parallel_check = parallel_check
        self.stagnation_window = stagnation_window
        #: 连续多少步「命令特征高度相似」判定为原地打转；0 = 关闭。
        #: 与 stagnation_window（同命令同结果）不同：这里抓的是「同一思路、不同写法」。
        self.stagnation_threshold = stagnation_threshold
        #: 窗口内相邻命令相似度的**中位数**阈值（0~1）。
        #: 用中位数而不是「每一对都超标」——misc9 的实测中位数 0.36，
        #: 而「连续 5 对都 > 0.5」几乎不可能成立。
        self.stagnation_similarity = 0.3
        #: 脱困钩子：每步开始时调用，返回文本就注入一条 user 消息。
        #: 入参 {"step", "cost", "stuck", "prompt_tokens", "last_tool"}；只观测+提示，内核不做判断。
        self.escape_after = escape_after
        #: 工具调用后的观察/注记钩子：(name, args, 结果文本) -> 新结果文本。
        #: 只拿来追加注记，异常会被吞掉，绝不能弄丢工具结果。
        self.after_dispatch = after_dispatch
        #: True 时把 assistant 的 reasoning_content 回放进历史（DeepSeek 多轮思考链）；
        #: 需显式开启，默认保持旧行为（reasoning 只记 event）。
        self.replay_reasoning = replay_reasoning
        self._stuck_streak = 0
        self._escape_texts: set[str] = set()
        self.strict_resume = strict_resume
        self.keep_last_units = keep_last_units
        #: 交互式对话的输入队列。别的线程往里放用户消息，内核每步开始消费。
        #: 放 None 表示「用户结束会话」。
        self.inbox = inbox
        #: 交互模式：模型不再调工具时不结束，而是等用户下一条输入。
        self.interactive = interactive
        #: 等待用户输入时的轮询粒度（秒）——只用来周期性检查 stop 与墙钟预算。
        self.await_timeout = await_timeout
        #: L1：相同工具+参数连续失败 N 次后硬拦截（0 = 关闭）
        self.repeat_block_after = max(0, int(repeat_block_after or 0))
        self._fail_counts: dict[tuple[str, str], int] = {}
        #: L2：每 N 次工具结果做一次阶段复核（0 = 关闭）
        self.review_every = max(0, int(review_every or 0))
        self._review_window: deque[tuple[tuple[str, str], bool]] = deque(
            maxlen=self.review_every or 1)
        self._tool_results = 0
        self._last_review_at = 0
        #: C：压缩成功后注入宿主状态（返回 dict；0 参或接收 step 的 callable 均可）
        self.state_facts = state_facts
        #: L3：非交互下连续 N 次答完但无新成功证据 → stalled（0 = 关闭）
        self.stall_after = max(0, int(stall_after or 0))
        self._answer_streak = 0
        #: 预算耗尽收尾：给模型一次不带工具的纯文本收尾机会（默认开）
        self.budget_wrapup = budget_wrapup
        self._wrapped: bool = False
        # 只用于校验文本伪调用，不用于分派（分派仍然盲调）
        self.tool_names = {
            (t.get("function") or {}).get("name")
            for t in self.tools
            if isinstance(t, dict) and (t.get("function") or {}).get("name")
        }
        self._stop = False
        self._solved: bool = False
        self._solved_answer: str | None = None
        #: 重复调用窗口：stagnation_window<=1 时也用 6 的默认窗口（重复提示默认生效）
        self._recent: deque[str] = deque(maxlen=max(2, stagnation_window or 6))
        self._recent_counts: Counter[str] = Counter()      # 与 _recent 同步的计数器（O(1) 取重数）
        self._recent_sigs: list[set[str]] = []
        self._last_tool: str = ""
        self._meter_blind = 0
        self._pending_usage: deque[tuple[str, dict]] = deque()
        #: per-tool 耗时聚合：name -> {"calls","total_ms","max_ms"}
        self._tool_stats: dict[str, dict] = {}
        #: 最慢的若干次工具调用（带参数摘要）：聚合数字看不出「49s 那次 exec 跑了什么」
        self._slow_calls: list[dict] = []
        #: 合成 id 的进程内唯一 salt（run() 里会重新生成）+ 每步递增序号
        self._synth_salt = uuid.uuid4().hex[:8]
        self._call_uid = itertools.count(1)
        #: 当前正在跑的消息列表引用，供 update_system() 原地刷新 system 段
        self._live_msgs: list[dict] | None = None

    def update_system(self, system: str) -> None:
        """运行中刷新 system prompt（如 chat 的 /model 切换后更新 <model> 段）。

        只替换内存里当前历史的 system 消息（一次前缀 cache miss，可接受）；
        self.system 也同步更新，后续新 run 使用新模板。
        """
        self.system = system
        msgs = self._live_msgs
        if msgs and isinstance(msgs[0], dict) and msgs[0].get("role") == "system":
            msgs[0] = {"role": "system", "content": system}

    def request_stop(self) -> None:
        """软停：当前步收尾，历史已落盘，可 resume（多 solver 先出 flag 时用）。"""
        self._stop = True

    def close(self) -> None:
        """关闭内核持有的 Recorder（resume 自动建的那个）。"""
        if self.recorder is not None:
            try:
                self.recorder.close()
            except Exception:
                pass

    def report_external_usage(self, source: str, usage: dict) -> None:
        """策略内部自己调 LLM（如 before_call 的压缩器）时，必须把用量回报进来。

        否则内核报告的 cost 是错的，`--budget 2` 变成假预算。
        """
        if usage:
            self._pending_usage.append((source, extract_usage(usage)))

    # ---------- 观测 / 记录
    def _emit(self, kind: str, step: int, **data: Any) -> None:
        if self.on_event:
            try:
                self.on_event(Event(kind, step, data))
            except Exception:
                pass  # 观测端出错不能影响内核

    def _record(self, kind: str, step: int, data: Any) -> None:
        if self.recorder:
            self.recorder.append(kind, step, data)

    # ---------- 主循环
    def run(self, task: Task) -> Result:
        budget = task.budget
        self._solved = False
        self._solved_answer = None
        self._wrapped = False
        self._fail_counts = {}
        self._tool_stats = {}
        self._slow_calls = []
        self._review_window.clear()
        self._tool_results = 0
        self._last_review_at = 0
        self._answer_streak = 0
        self._output_recovery_count = 0
        # 同一 Kernel 二次 run() 不能带上次的重复窗口 / 脱困文本 / 停滞计数
        self._recent.clear()
        self._recent_counts.clear()
        self._recent_sigs.clear()
        self._escape_texts.clear()
        self._stuck_streak = 0
        self._last_tool = ""
        try:
            msgs = self._initial_messages(task)
        except FormatError as e:
            self._emit("fatal", 0, error=str(e))
            return Result(reason="fatal", answer=None, messages=[], error=str(e))

        run_tail: list[dict] = []      # 判据视图：本次 run 新增，压缩无权动
        self._live_msgs = msgs
        healed = heal_orphan_tool_calls(msgs)
        for m in healed:
            self._record("message", 0, m)
            run_tail.append(m)
        if healed:
            self._emit("healed", 0, count=len(healed))
            self._record("healed", 0, {"count": len(healed)})

        self._synth_salt = uuid.uuid4().hex[:8]   # 合成 id 跨进程唯一（F1）；8 hex = 4.3B 空间
        self._call_uid = itertools.count(1)       # 每步递增：provider 不给 id 时合成 id 跨步唯一
        self._budget = budget                      # _finish 算缓存省了多少钱
        start = time.monotonic()
        self._run_start = start
        self._step_starts: list[float] = []
        usage_total = {
            "prompt_tokens": 0, "completion_tokens": 0, "cache_hit_tokens": 0,
            "cache_miss_tokens": 0, "reasoning_tokens": 0, "total_tokens": 0,
        }
        cost = 0.0
        est_cost = 0.0
        step = 0
        self._meter_blind = 0
        self._pending_usage = deque()

        while True:
            if budget.steps is not None and step >= budget.steps:
                return self._budget_stop("steps", task, msgs, run_tail, step,
                                         usage_total, cost)
            step += 1
            if self._stop:
                return self._finish("interrupted", None, msgs, step - 1, usage_total, cost)

            # 压缩钩子：策略外挂，内核用快照比对内容身份
            if self.before_call or self.microcompact:
                msgs = self._apply_before_call(msgs, step)
            msgs = self._maybe_stage_review(msgs, step)

            # 策略内部自己调的模型，用量在这里并入
            while self._pending_usage:
                src, u = self._pending_usage.popleft()
                for k in usage_total:
                    usage_total[k] += u.get(k, 0) or 0
                charged = budget.charge(u)
                cost += charged
                self._emit("external_usage", step, source=src, cost=round(charged, 6),
                           cache_hit_tokens=u.get("cache_hit_tokens", 0),
                           reasoning_tokens=u.get("reasoning_tokens", 0))
                self._record("external_usage", step,
                             {"source": src, "usage": u, "cost": round(charged, 6)})

            # 压缩自己花的钱也要当场拦住：不然下一步模型调用已经按了，等于多付一步
            if budget.cost and cost > budget.cost:
                self._emit("budget", step, limit="cost", used=round(cost, 4), source="compaction")
                return self._budget_stop("budget", task, msgs, run_tail, step - 1,
                                         usage_total, cost,
                                         error="cost exceeded after compaction")

            if budget.seconds and time.monotonic() - start > budget.seconds:
                self._emit("budget", step, limit="seconds")
                return self._budget_stop("budget", task, msgs, run_tail, step - 1,
                                         usage_total, cost)

            # 交互式：先把用户在这期间打的字收进来（下一步就能看到）
            if self.interactive and self.inbox is not None:
                before = len(msgs)
                msgs = self._drain_inbox(msgs, run_tail, step)
                # 只收到「结束」没有新消息 → 立刻收工；
                # 收到了消息又跟着结束 → 先把这一轮答完，_await_user 会接住 stop
                if self._stop and len(msgs) == before:
                    return self._finish("interrupted", None, msgs, step - 1, usage_total, cost)

            self._step_starts.append(time.monotonic())
            if self.escape_after and step > 1:
                msgs = self._maybe_escape(task, msgs, step, cost, usage_total)
            self._live_msgs = msgs
            self._emit("step_start", step)
            try:
                msg = self._chat_with_retry(msgs, step)
            except LLMError as e:
                self._emit("fatal", step, error=str(e))
                self._record("fatal", step, {"error": str(e)})
                return self._finish("fatal", None, msgs, step - 1, usage_total, cost, error=str(e))

            cost, est_cost, blind_exceeded = self._charge_step(
                msg, budget, usage_total, step, msgs, cost, est_cost)

            # 思考过程：单独记一条事件；默认不进历史（不进 msgs / run_tail），
            # replay_reasoning=True 时由 sanitize 回放进 reasoning_content。
            reasoning = msg.get("reasoning_content") or msg.get("reasoning")
            if isinstance(reasoning, str) and reasoning.strip():
                self._record("reasoning", step, {"text": reasoning})
                self._emit("reasoning", step, text=reasoning[:200], chars=len(reasoning))

            synth_salt = f"{self._synth_salt}_{next(self._call_uid)}_"
            clean = sanitize(msg, keep_reasoning=self.replay_reasoning, salt=synth_salt)
            calls = tool_calls_of(clean, valid_names=self.tool_names, salt=synth_salt)
            # 文本伪调用：把合成出来的 calls 回填到 assistant 上，
            # 否则历史里会出现「tool 消息引用了一个不存在的 tool_call_id」
            # —— 下一轮真 provider 直接 400，压缩也会永久拒收这段历史。
            if calls and not clean.get("tool_calls"):
                for c in calls:
                    if c.get("synthetic"):
                        c["id"] = f"{c['id']}-{self._synth_salt}"
                clean["tool_calls"] = [self._as_tool_call(c) for c in calls]

            self._record("message", step, clean)
            msgs.append(clean)
            run_tail.append(clean)

            self._emit("assistant", step, content=clean.get("content"),
                       tool_calls=[c["name"] for c in calls],
                       synthetic=any(c["synthetic"] for c in calls))

            # 计费盲区止损（放在落盘之后，本步模型输出不丢，孤儿由 _finish 自愈）
            if blind_exceeded:
                return self._finish(
                    "budget", None, msgs, step, usage_total, cost,
                    error=f"metering blind: 连续 {self._meter_blind} 步没有 usage，停止以免超支",
                )
            # 闪断绕过连续阈值：看累计估算占比（纯盲区交给上面的连续阈值）
            if usage_total["prompt_tokens"] and cost > 0 and est_cost > budget.meter_blind_ratio * cost:
                return self._finish(
                    "budget", None, msgs, step, usage_total, cost,
                    error=f"metering unreliable: 估算成本占比 {est_cost / cost:.0%} 过高",
                )

            # 模型不再要工具：先判成功判据，再判 answer
            if not calls:
                res = self._handle_no_calls(task, clean, msg, msgs, run_tail, step,
                                            usage_total, cost)
                if res is not None:
                    return res
                continue

            self._answer_streak = 0
            # 执行工具；软停 / 单步上限时，剩余调用补哨兵
            if msg.get("_finish_reason") == "length":
                # 输出撞 token 上限：参数可能被截断，整批都不执行，让模型重发
                for c in calls:
                    self._append_tool_result(
                        c,
                        (f"工具调用未执行：响应撞到输出 token 上限，参数可能被截断。"
                         f"请重新调用 {c['name']}，给出完整参数。"),
                        step, msgs, run_tail)
            elif (len(calls) > 1 and not self.max_calls_per_step and not self._stop
                  and self._batch_parallel_safe(calls)):
                self._exec_parallel(calls, step, msgs, run_tail)
            else:
                self._exec_serial(calls, step, msgs, run_tail)

            # 用户在工具执行期间 /exit：本步工具已落盘，直接收工
            if self._stop:
                return self._finish("interrupted", None, msgs, step, usage_total, cost)

            # 判据先于预算早退：避免「赢在超支那一步」被记成 budget
            if self._mark_solved(task, run_tail, step, None) and not (
                    self.interactive and self.inbox is not None):
                return self._finish("success", None, msgs, step, usage_total, cost)

            total_tokens = usage_total["prompt_tokens"] + usage_total["completion_tokens"]
            if budget.tokens and total_tokens > budget.tokens:
                self._emit("budget", step, limit="tokens", used=total_tokens)
                return self._budget_stop("budget", task, msgs, run_tail, step,
                                         usage_total, cost)
            if budget.cost and cost > budget.cost:
                self._emit("budget", step, limit="cost", used=round(cost, 4))
                return self._budget_stop("budget", task, msgs, run_tail, step,
                                         usage_total, cost)
            # 长工具跑完后再查一次秒，避免「早已超时还再付一次模型调用」
            if budget.seconds and time.monotonic() - start > budget.seconds:
                self._emit("budget", step, limit="seconds", used=round(time.monotonic() - start, 1))
                return self._budget_stop("budget", task, msgs, run_tail, step,
                                         usage_total, cost)

    # ---------- 步内子过程（从 run 拆出来的，行为与拆分前一致）
    def _charge_step(self, msg: dict, budget: Budget, usage_total: dict, step: int,
                     msgs: list[dict], cost: float, est_cost: float
                     ) -> tuple[float, float, bool]:
        """本步模型用量记账：缺 usage 时保守估算，返回 (cost, est_cost, blind_exceeded)。"""
        raw_usage = msg.pop("_usage", {}) or {}
        blind_exceeded = False
        if not raw_usage:
            # 没有 usage 时不能记 0：记 0 = 低估 = 预算静默击穿
            self._meter_blind += 1
            est = self._estimate_step_cost(budget, cost, step, msgs)
            cost += est
            est_cost += est
            self._emit("metering_gap", step, model=getattr(self.llm, "model", None),
                       streak=self._meter_blind, estimated_cost=round(est, 6))
            self._record("metering_gap", step, {
                "model": getattr(self.llm, "model", None),
                "streak": self._meter_blind,
                "estimated_cost": round(est, 6),
            })
            blind_exceeded = bool(
                budget.meter_blind_limit and self._meter_blind >= budget.meter_blind_limit)
        else:
            self._meter_blind = 0
            usage = extract_usage(raw_usage)
            if usage.get("anomalies"):
                detail = "; ".join(usage["anomalies"])
                self._emit("metering_gap", step, reason=detail)
                self._record("metering_gap", step, {"anomalies": usage["anomalies"]})
            for k in usage_total:
                usage_total[k] += usage.get(k, 0) or 0
            cost += budget.charge(usage)
        return cost, est_cost, blind_exceeded

    def _handle_no_calls(self, task: Task, clean: dict, msg: dict, msgs: list[dict],
                         run_tail: list[dict], step: int, usage_total: dict,
                         cost: float) -> Result | None:
        """模型没有 tool_calls 时的全部出口；返回 None 表示继续循环。"""
        text = clean.get("content") or ""
        # 输出撞 token 上限（纯文本被截断）：让模型接着写（最多 3 次，对齐 Claude Code）
        if (msg.get("_finish_reason") == "length"
                and self._output_recovery_count < MAX_OUTPUT_RECOVERY):
            self._output_recovery_count += 1
            nudge = {"role": "user", "content": OUTPUT_LIMIT_NUDGE}
            self._record("message", step, nudge)
            self._emit("output_limit_recovery", step,
                       attempt=self._output_recovery_count)
            self._record("output_limit_recovery", step,
                         {"attempt": self._output_recovery_count})
            msgs.append(nudge)
            return None
        if not text.strip():
            # 既没内容也没调用——多半是 API 空响应，不能当"答完了"
            self._emit("fatal", step, error="empty answer")
            self._record("fatal", step, {"error": "empty answer"})
            return self._finish("fatal", None, msgs, step, usage_total, cost,
                                error="模型返回空答复（无 content、无 tool_calls）")
        solved_now = self._mark_solved(task, run_tail, step, text)
        if solved_now and not (self.interactive and self.inbox is not None):
            return self._finish("success", text, msgs, step, usage_total, cost)
        if self.interactive and self.inbox is not None:
            # 交互式：这一轮说完了，等用户下一句（或 /exit）
            nxt = self._await_user(step, text, cost, usage_total)
            if nxt is None:
                return self._finish("success" if self._solved else "answer",
                                    self._solved_answer or text,
                                    msgs, step, usage_total, cost)
            self._record("message", step, nxt)
            msgs.append(nxt)
            run_tail.append(nxt)
            return None
        # L3：非交互且有判据时，答完但没有新成功证据不算结束；
        # 连续失败 N 次才判 stalled（interactive 不 stalled，防踹掉 TUI 会话）
        if not self.interactive and task.success is not None and self.stall_after:
            self._answer_streak += 1
            if self._answer_streak >= self.stall_after:
                return self._finish(
                    "stalled", text, msgs, step, usage_total, cost,
                    error=f"连续 {self._answer_streak} 次答完但没有新的成功证据")
            nudge = {
                "role": "user",
                "content": "还没有满足成功判据的新证据。请继续验证；"
                           "若确认无法继续，请说明具体阻塞点。",
            }
            self._record("message", step, nudge)
            msgs.append(nudge)
            return None
        return self._finish("answer", text, msgs, step, usage_total, cost)

    def _append_tool_result(self, c: dict, result: str, step: int,
                            msgs: list[dict], run_tail: list[dict]) -> None:
        tmsg = {"role": "tool", "tool_call_id": c["id"], "name": c["name"],
                "content": result}
        self._record("message", step, tmsg)
        msgs.append(tmsg)
        run_tail.append(tmsg)

    def _finalize_tool_result(self, c: dict, result: str, step: int,
                              msgs: list[dict], run_tail: list[dict], *,
                              blocked: bool = False,
                              ms: float | None = None) -> tuple[str, int, int]:
        """单次工具结果的统一收尾：记失败/阶段复核/重复计数/停滞 → (串行) tool_end
        → 重复提示 → 写回消息。并行路径的 tool_end 在完成时已 emit，这里传 ms=None。"""
        if not blocked:
            self._note_result(c, result)
        self._note_stage_tool(c, result)
        repeat = self._track_repeat(c, result)
        stuck = self._track_stagnation(c, step)
        if ms is not None:
            self._emit("tool_end", step, name=c["name"], chars=len(result),
                       error=c.get("parse_error"), repeat_count=repeat,
                       stagnation_streak=stuck, elapsed_ms=round(ms, 1))
            self._record("tool_end", step, {
                "name": c["name"], "elapsed_ms": round(ms, 1), "chars": len(result),
                "failed": self._looks_failed(c, result), "repeat_count": repeat,
            })
        if repeat >= 2 and result:
            result += REPEAT_NUDGE.format(n=repeat, name=c["name"])
        self._append_tool_result(c, result, step, msgs, run_tail)
        return result, repeat, stuck

    def _exec_parallel(self, calls: list[dict], step: int,
                       msgs: list[dict], run_tail: list[dict]) -> None:
        """并行执行整批调用（结果按 calls 原顺序写回；tool_end 按完成顺序 emit）。"""
        from concurrent.futures import ThreadPoolExecutor, as_completed

        results: list[str] = [""] * len(calls)
        blocked_idx: set[int] = set()
        started_at: dict[int, float] = {}
        with ThreadPoolExecutor(max_workers=min(8, len(calls))) as pool:
            futs = {}
            for i, c in enumerate(calls):
                blocked = self._repeat_blocked(c)
                if blocked:
                    results[i] = blocked
                    blocked_idx.add(i)
                    self._emit("tool_blocked", step, name=c["name"],
                               args=str(c.get("arguments"))[:120])
                    self._record("tool_blocked", step, {"name": c["name"]})
                    continue
                self._emit("tool_start", step, name=c["name"], arguments=c["arguments"])
                started_at[i] = time.monotonic()
                futs[pool.submit(self._safe_dispatch, c)] = i
            for fut in as_completed(futs):
                i = futs[fut]
                c = calls[i]
                ms = (time.monotonic() - started_at.get(i, time.monotonic())) * 1000.0
                try:
                    result = fut.result()
                except Exception as e:
                    result = f"工具执行失败: {type(e).__name__}: {e}"
                results[i] = result
                self._note_tool_ms(c.get("name"), ms, c.get("arguments"))
                self._emit("tool_end", step, name=c["name"], chars=len(result),
                           error=c.get("parse_error"), elapsed_ms=round(ms, 1))
                self._record("tool_end", step, {
                    "name": c["name"], "elapsed_ms": round(ms, 1),
                    "chars": len(result), "failed": self._looks_failed(c, result),
                })
        for i, c in enumerate(calls):
            self._finalize_tool_result(
                c, results[i], step, msgs, run_tail,
                blocked=(i in blocked_idx), ms=None)

    def _exec_serial(self, calls: list[dict], step: int,
                     msgs: list[dict], run_tail: list[dict]) -> None:
        """串行执行调用；软停 / 单步上限时给剩余调用补哨兵。"""
        for i, c in enumerate(calls):
            if self._stop or (self.max_calls_per_step and i >= self.max_calls_per_step):
                for rest in calls[i:]:
                    tmsg = self._sentinel(rest)
                    self._record("message", step, tmsg)
                    msgs.append(tmsg)
                    run_tail.append(tmsg)
                break
            blocked = self._repeat_blocked(c)
            ms = 0.0
            if blocked:
                result = blocked
                self._emit("tool_blocked", step, name=c["name"],
                           args=str(c.get("arguments"))[:120])
                self._record("tool_blocked", step, {"name": c["name"]})
            else:
                self._emit("tool_start", step, name=c["name"], arguments=c["arguments"])
                t0 = time.monotonic()
                result = self._safe_dispatch(c)
                ms = (time.monotonic() - t0) * 1000.0
                self._note_tool_ms(c.get("name"), ms, c.get("arguments"))
            self._finalize_tool_result(
                c, result, step, msgs, run_tail,
                blocked=bool(blocked), ms=ms)

    # ---------- 交互式对话

    def _drain_inbox(self, msgs: list[dict], run_tail: list[dict], step: int) -> list[dict]:
        """把队列里积压的用户消息全部并入历史（非阻塞）。

        用户在 agent 干活期间打的字，会在下一步开始时生效；
        用户插话意味着「换个方向」，因此重置停滞计数。
        """
        assert self.inbox is not None
        got = False
        while True:
            try:
                item = self.inbox.get_nowait()
            except queue.Empty:
                break
            if item is None:
                self._stop = True
                break
            text = str(item)
            if not text.strip():
                continue
            m = {"role": "user", "content": text}
            self._record("message", step, m)
            self._emit("user_input", step, text=text[:200])
            msgs.append(m)
            run_tail.append(m)
            got = True
        if got:
            self._recent_sigs.clear()
            self._stuck_streak = 0
        return msgs

    def _await_user(self, step: int, last_text: str, cost: float,
                    usage: dict) -> dict | None:
        """模型这一轮说完了：阻塞等用户下一句。

        返回要并入历史的 user 消息；返回 None 表示会话结束（用户 /exit、
        收到哨兵、被 stop，或墙钟预算耗尽）。
        """
        assert self.inbox is not None
        self._emit("awaiting_input", step, text=str(last_text)[:200])
        while True:
            if self._stop:
                return None
            try:
                item = self.inbox.get(timeout=self.await_timeout)
            except queue.Empty:
                # 预算到点就收工，不然交互式会一直挂着
                b = self._budget
                if b and b.seconds and time.monotonic() - self._run_start > b.seconds:
                    self._emit("budget", step, limit="seconds")
                    return None
                continue
            if item is None:
                self._stop = True
                return None
            text = str(item)
            if not text.strip():
                continue
            self._emit("user_input", step, text=text[:200])
            self._recent_sigs.clear()
            self._stuck_streak = 0
            return {"role": "user", "content": text}

    # ---------- 续跑
    def resume(
        self,
        path: str | Path,
        task: Task | None = None,
        instruction: str | None = None,
        strict: bool | None = None,
    ) -> Result:
        try:
            state = load_state(path)
        except FormatError as e:
            self._emit("fatal", 0, error=str(e))
            return Result(reason="fatal", answer=None, messages=[], error=str(e))

        msgs = state["messages"]
        if not msgs:
            raise ValueError(f"没有可续跑的历史: {path}")

        # 没给 Recorder 就自动建一个：打开已有文件会自动播种 run_id / seq / epoch
        if self.recorder is None:
            try:
                self.recorder = Recorder(path, model=getattr(self.llm, "model", None))
            except Exception as e:
                err = f"续跑的记录不可写: {type(e).__name__}: {e}"
                self._emit("fatal", 0, error=err)
                self._record("fatal", 0, {"error": err})
                return Result(reason="fatal", answer=None, messages=msgs, error=err)

        strict = self.strict_resume if strict is None else strict
        problems: list[str] = []
        meta = state["meta"]
        llm_model = getattr(self.llm, "model", None)
        if meta.get("model") and llm_model and meta["model"] != llm_model:
            problems.append(f"model {meta['model']} -> {llm_model}")
        hist_instr = next((m.get("content") for m in msgs if m.get("role") == "user"), None)
        new_instr = (task.instruction if task else instruction) or ""
        if new_instr and hist_instr and str(new_instr).strip() != str(hist_instr).strip():
            problems.append("instruction 与历史不一致（可能接错了题）")
        if problems:
            self._emit("resume_mismatch", 0, problems=problems, strict=strict)
            self._record("resume_mismatch", 0, {"problems": problems, "strict": strict})
            if strict:
                return Result(reason="fatal", answer=None, messages=msgs,
                              error="续跑校验失败: " + "; ".join(problems))

        t = task or Task(instruction="", resume_from=Path(path))
        t.resume_from = Path(path)
        self._emit("step_start", 0, resumed_from=str(path), messages=len(msgs))
        return self.run(t)

    # ---------- 内部
    def _initial_messages(self, task: Task) -> list[dict]:
        if task.resume_from:
            msgs = load_state(task.resume_from)["messages"]
            if msgs:
                # JSONL 即真相：不再重复插 system；只在老格式缺 system 时补一条
                if msgs[0].get("role") != "system":
                    msgs.insert(0, {"role": "system", "content": self.system})
                    self._record("message", 0, msgs[0])
                return msgs
        msgs = [{"role": "system", "content": self.system}]
        if task.instruction:
            msgs.append({"role": "user", "content": task.instruction})
        if self.recorder:
            for m in msgs:
                self._record("message", 0, m)
        return msgs

    def _as_tool_call(self, c: dict) -> dict:
        """把合成调用规范成 assistant.tool_calls 的形状。

        arguments 用**已经解析过的对象**，不用 raw：
        `<tool_call>` 的 raw 是外层 envelope、`Action:` 的 raw 带前导换行，
        直接抄会把 envelope 当成工具参数（R1 的 400 故障换个入口复发）。
        """
        args = c.get("arguments")
        raw = args if isinstance(args, str) else json.dumps(args or {}, ensure_ascii=False)
        return {"id": c["id"], "type": "function",
                "function": {"name": c["name"], "arguments": raw}}

    def _apply_microcompact(self, msgs: list[dict], step: int) -> list[dict]:
        """微压缩：只清旧 tool 结果内容。没改动返回原对象（noop 快路径）。"""
        before = list(msgs)
        try:
            new_msgs = self.microcompact(msgs)
        except Exception as e:
            self._emit("microcompacted", step, ok=False, error=f"{type(e).__name__}: {e}")
            return before
        if (new_msgs is msgs and len(before) == len(msgs)
                and all(a is b for a, b in zip(before, msgs))):
            return msgs
        if not isinstance(new_msgs, list) or not new_msgs:
            self._emit("microcompacted", step, ok=False, error="microcompact 必须返回非空 list")
            return before
        ok, why = check_microcompact_rewrite(before, new_msgs)
        if not ok:
            self._emit("microcompacted", step, ok=False, error=why)
            self._record("microcompacted", step, {"ok": False, "error": why})
            return before
        problem = verify_pairing(new_msgs)
        if problem:
            self._emit("microcompacted", step, ok=False, error=problem)
            self._record("microcompacted", step, {"ok": False, "error": problem})
            return before
        epoch = None
        if self.recorder:
            epoch = self.recorder.checkpoint(new_msgs, step)
        self._emit("microcompacted", step, ok=True, before=len(before),
                   after=len(new_msgs), epoch=epoch)
        self._record("microcompacted", step, {"ok": True, "before": len(before),
                                              "after": len(new_msgs), "epoch": epoch})
        return new_msgs

    def _force_compact_msgs(self, msgs: list[dict], step: int) -> list[dict] | None:
        """反应式压缩：调用 force_compact 并走与 before_call 相同的校验；不合法返回 None。"""
        before = list(msgs)
        try:
            new_msgs = self.force_compact(msgs)
        except Exception as e:
            self._emit("reactive_compact", step, ok=False, error=f"{type(e).__name__}: {e}")
            return None
        if not isinstance(new_msgs, list) or not new_msgs or new_msgs is msgs:
            return None
        if len(new_msgs) == len(before) and all(a is b for a, b in zip(before, new_msgs)):
            return None
        snapshot = copy.deepcopy(before)
        ok, how = check_rewrite(snapshot, new_msgs, self.keep_last_units)
        if not ok or how == "noop":
            self._emit("reactive_compact", step, ok=False, error=how)
            self._record("reactive_compact", step, {"ok": False, "error": how})
            return None
        problem = verify_pairing(new_msgs)
        if problem:
            self._emit("reactive_compact", step, ok=False, error=problem)
            self._record("reactive_compact", step, {"ok": False, "error": problem})
            return None
        epoch = None
        if self.recorder:
            epoch = self.recorder.checkpoint(new_msgs, step)
        self._emit("reactive_compact", step, ok=True, how=how, before=len(snapshot),
                   after=len(new_msgs), epoch=epoch)
        self._record("reactive_compact", step, {"ok": True, "how": how,
                                                "before": len(snapshot),
                                                "after": len(new_msgs), "epoch": epoch})
        return new_msgs

    def _apply_before_call(self, msgs: list[dict], step: int) -> list[dict]:
        """压缩钩子（契约）。

        - 钩子不改历史就 ``return msgs``（同一个对象）→ noop 快路径：不 deepcopy、
          不 check_rewrite / verify_pairing、不 emit/record compacted。
        - 钩子返回新 list **或**原地改过（结构变了）→ 才拿调用前的浅拷贝做快照深拷、
          走原有校验，通过后 recorder.checkpoint 开新 epoch。
        - 先跑 microcompact（只清旧 tool 结果内容，单独校验），再跑 before_call 整段压缩。
        """
        if self.microcompact is not None:
            msgs = self._apply_microcompact(msgs, step)
        if self.before_call is None:
            return msgs
        before = list(msgs)              # 浅拷贝：只复制引用，O(N) 不复制内容
        try:
            new_msgs = self.before_call(msgs)
        except Exception as e:
            err = f"{type(e).__name__}: {e}"
            self._emit("compacted", step, ok=False, error=err)
            self._record("compacted", step, {"ok": False, "error": err})
            return before
        if (new_msgs is msgs and len(before) == len(msgs)
                and all(a is b for a, b in zip(before, msgs))):
            return msgs                                  # 快路径：钩子没动历史（noop）
        if not isinstance(new_msgs, list) or not new_msgs:
            err = "before_call 必须返回非空 list"
            self._emit("compacted", step, ok=False, error=err)
            self._record("compacted", step, {"ok": False, "error": err})
            return before
        snapshot = copy.deepcopy(before)                 # 只有真要压缩才深拷贝
        ok, how = check_rewrite(snapshot, new_msgs, self.keep_last_units)
        if not ok:
            self._emit("compacted", step, ok=False, error=how)
            self._record("compacted", step, {"ok": False, "error": how})
            return before

        problem = verify_pairing(new_msgs)
        if problem:
            # 不接受破坏配对的历史：让模型 400 比拒绝更糟
            self._emit("compacted", step, ok=False, error=problem)
            self._record("compacted", step, {"ok": False, "error": problem})
            return before

        if how == "noop":
            self._emit("compacted", step, ok=True, how="noop", before=len(snapshot), after=len(snapshot))
            return before

        # C：压缩成功后注入宿主状态；旧宿主状态只留最新一条
        if self.state_facts is not None:
            try:
                try:
                    facts = self.state_facts()
                except TypeError:
                    facts = self.state_facts(step)
            except Exception:
                facts = {}
            if facts:
                try:
                    body = json.dumps(facts, ensure_ascii=False)
                except Exception:
                    body = str(facts)
                tail_msg = {"role": "user", "content": "【宿主状态】" + body}
                new_msgs = [
                    m for m in new_msgs
                    if not (isinstance(m, dict) and m.get("role") == "user"
                            and str(m.get("content") or "").startswith("【宿主状态】"))
                ] + [tail_msg]

        epoch = None
        if self.recorder:
            epoch = self.recorder.checkpoint(new_msgs, step)   # 快照 + 开新 epoch
        self._emit("compacted", step, ok=True, how=how, before=len(snapshot),
                   after=len(new_msgs), epoch=epoch)
        self._record("compacted", step, {"ok": True, "how": how, "before": len(snapshot),
                                         "after": len(new_msgs), "epoch": epoch})
        return new_msgs

    def _chat_with_retry(self, msgs: list[dict], step: int,
                         tools: list[dict] | None = None) -> dict:
        last: LLMError | None = None
        attempts = max(1, self.max_retries)   # 0 表示「不重试」，但仍要试一次
        attempt = 0
        compacted_once = False
        while attempt < attempts:
            try:
                return self.llm.chat(msgs, self.tools if tools is None else tools)
            except LLMError as e:
                last = e
                err = str(e)
                # 兼容端点不接受输入里的 reasoning_content（400）→ 关掉回放并立刻重试
                if self.replay_reasoning and "reasoning_content" in err and "400" in err:
                    self.replay_reasoning = False
                    for m in msgs:
                        if isinstance(m, dict):
                            m.pop("reasoning_content", None)
                    self._emit("reasoning_replay_disabled", step, error=err[:200])
                    self._record("reasoning_replay_disabled", step, {"error": err[:200]})
                    continue
                # 上下文超长：反应式压缩一次再重试（不消耗重试次数）
                if (is_prompt_too_long_error(err) and not compacted_once
                        and self.force_compact is not None):
                    compacted_once = True
                    new_msgs = self._force_compact_msgs(msgs, step)
                    if new_msgs is not None:
                        msgs[:] = new_msgs
                        continue
                # 401/403/400 等确定性错误不重试：重试只会浪费时间与调用
                if not is_retryable_llm_error(err):
                    raise
                if attempt == attempts - 1:
                    raise
                delay = self.retry_base * (2 ** attempt)
                self._emit("retry", step, attempt=attempt + 1, delay=delay, error=err[:200])
                self._record("retry", step, {"attempt": attempt + 1, "error": err[:200]})
                if delay:
                    time.sleep(delay)
                attempt += 1
        raise last or LLMError("no llm attempt configured")

    def _batch_parallel_safe(self, calls: list[dict]) -> bool:
        """整批调用能否并发。

        优先级：参数级谓词 parallel_check（exec 只读命令也能并行）→ 工具级 parallel_tools
        → 旧黑名单（保持旧调用方/测试兼容）。
        """
        if self.parallel_check is not None:
            try:
                return all(bool(self.parallel_check(c)) for c in calls)
            except Exception:
                return False
        if self.parallel_tools is None:
            return not any(c["name"] in SEQUENTIAL_TOOLS for c in calls)
        return all(c["name"] in self.parallel_tools for c in calls)

    def _safe_dispatch(self, c: dict) -> str:
        """工具异常一律变成字符串回填；参数解析失败则不执行，让模型重来。"""
        if c.get("parse_error"):
            return (
                f"工具未执行：参数不是合法 JSON（{c['parse_error']}）。"
                f"请重新调用 {c['name']}，arguments 必须是单个 JSON 对象。原始参数：{str(c.get('raw'))[:400]}"
            )
        # Pi beforeToolCall：钩子返回非空字符串 = 拦下本次调用，字符串直接作为结果
        if self.before_dispatch is not None:
            try:
                blocked = self.before_dispatch(c["name"], c.get("arguments") or {})
            except Exception:
                blocked = None
            if isinstance(blocked, str) and blocked:
                return blocked
        try:
            out = self.dispatch(c["name"], c.get("arguments") or {})
        except Exception as e:
            out_s = f"工具执行失败: {type(e).__name__}: {e}"
        else:
            if isinstance(out, str):
                out_s = out
            else:
                try:
                    out_s = json.dumps(out, ensure_ascii=False)
                except (TypeError, ValueError):
                    out_s = str(out)
        if self.after_dispatch is not None:
            try:
                out_s = self.after_dispatch(c["name"], c.get("arguments") or {}, out_s) or out_s
            except Exception:
                pass          # 观察钩子绝不能弄掉工具结果
        return out_s

    @staticmethod
    def _call_sig(c: dict) -> tuple[str, str]:
        args = c.get("arguments")
        try:
            a = json.dumps(args or {}, sort_keys=True, ensure_ascii=False, default=str)
        except Exception:
            a = str(args)
        return (str(c.get("name") or ""), a)

    @staticmethod
    def _looks_failed(c: dict, result: str) -> bool:
        """失败判定：参数错 / 工具抛异常 / 结果头 400 字内有 exit=N 且 N != 0。"""
        if c.get("parse_error"):
            return True
        if not isinstance(result, str):
            return False
        if result.startswith("工具执行失败:"):
            return True
        # 工具超时（render 的 note 行：`超时 30s，进程已被杀`）也算失败：
        # 相同参数反复超时（典型是猜错的 recvuntil 分隔符）要被 repeat_block 拦住
        if re.search(r"超时\s*\d+(?:\.\d+)?s，进程已被杀", result[:600]):
            return True
        m = re.search(r"\bexit=(-?\d+)", result[:400])
        return bool(m and int(m.group(1)) != 0)

    def _repeat_blocked(self, c: dict) -> str | None:
        if not self.repeat_block_after:
            return None
        n = self._fail_counts.get(self._call_sig(c), 0)
        if n >= self.repeat_block_after:
            return (f"工具未执行：相同工具参数（{c.get('name')}）已连续失败 {n} 次。"
                    "不要原样重复；先检查环境/参数/前置条件，或改变假设后再试。")
        return None

    def _note_result(self, c: dict, result: str) -> None:
        if not self.repeat_block_after:
            return
        k = self._call_sig(c)
        if self._looks_failed(c, result):
            self._fail_counts[k] = self._fail_counts.get(k, 0) + 1
        else:
            self._fail_counts.pop(k, None)      # 成功一次就清零

    def _note_tool_ms(self, name: Any, ms: float, args: Any = None) -> None:
        """累计 per-tool 耗时（进 metrics.tool_ms / slowest_calls，不改变任何行为）。"""
        key = str(name or "?")
        ms = max(0.0, float(ms))
        st = self._tool_stats.get(key)
        if st is None:
            st = {"calls": 0, "total_ms": 0.0, "max_ms": 0.0}
            self._tool_stats[key] = st
        st["calls"] += 1
        st["total_ms"] += ms
        st["max_ms"] = max(st["max_ms"], ms)
        if ms >= 50.0:                      # 只记值得看的（50ms 以下没有排查价值）
            try:
                digest = json.dumps(args or {}, sort_keys=True, ensure_ascii=False, default=str)
            except Exception:
                digest = str(args)
            self._slow_calls.append({"name": key, "ms": round(ms, 1), "args": digest[:160]})
            self._slow_calls.sort(key=lambda x: -x["ms"])
            del self._slow_calls[5:]        # 只留最慢的 5 次

    def _note_stage_tool(self, c: dict, result: str) -> None:
        if not self.review_every:
            return
        self._tool_results += 1
        self._review_window.append((self._call_sig(c), self._looks_failed(c, result)))

    def _maybe_stage_review(self, msgs: list[dict], step: int) -> list[dict]:
        """每 N 次工具结果触发一次阶段复核。

        `_review_window` 是 maxlen=review_every 的滑动窗口（只看最近 N 次调用，不区分
        是否已被上次复核看过）；`_last_review_at` 以 `_tool_results` 计间隔，保证
        最多每 N 次新结果复核一次。两者上限相同（都是 N），正常情况下每次复核恰好
        覆盖上次复核之后的新 N 条；若外部把 N 调得比窗口大才会出现「窗口含旧结果」。
        """
        if not self.review_every or len(self._review_window) < self.review_every:
            return msgs
        if self._tool_results - self._last_review_at < self.review_every:
            return msgs
        self._last_review_at = self._tool_results
        keys = [k for k, _ in self._review_window]
        dup = max(Counter(keys).values(), default=0)
        fails = sum(1 for _, failed in self._review_window if failed)
        if dup < 3 and fails < 4:
            return msgs
        msg = {
            "role": "user",
            "content": (
                f"【阶段复核】最近 {len(self._review_window)} 次工具调用："
                f"重复 {dup}、失败 {fails}。先用一句话写清「当前假设 / 已排除 / "
                "下一步最小验证动作」，再继续。"
            ),
        }
        self._record("message", step, msg)
        return msgs + [msg]

    def _sentinel(self, c: dict) -> dict:
        return {"role": "tool", "tool_call_id": c["id"], "name": c["name"], "content": ORPHAN_TEXT}

    def _track_repeat(self, c: dict, result: str) -> int:
        """原地打转的观测：最近 N 次里，同工具+同参数+同结果出现几次（N≥2，默认 6）。

        返回值 >=2 时调用方会往 tool 结果尾部追加 REPEAT_NUDGE（软提示，不拦截）。
        """
        key = f"{c['name']}:{hash(json.dumps(c.get('arguments'), sort_keys=True, ensure_ascii=False))}:{hash(result)}"
        if self._recent.maxlen and len(self._recent) == self._recent.maxlen:
            old = self._recent[0]                 # 即将被 deque 挤出去的那条
            self._recent_counts[old] -= 1
            if self._recent_counts[old] <= 0:
                self._recent_counts.pop(old, None)
        self._recent.append(key)
        self._recent_counts[key] += 1
        n = self._recent_counts.get(key, 0)
        return n if n >= 2 else 0

    @staticmethod
    def _cmd_signature(c: dict) -> set[str]:
        """命令的「特征词」集合：去掉数字、路径、变量名，只留关键词。

        misc9 的 20 步都是「python3 -c 里 from Crypto.Cipher import AES」的变体——
        参数 hash 全不同（脚本名 t.py → t19.py），但关键词高度重合。
        """
        args = c.get("arguments") or {}
        # 只认命令类参数；read_file 的 {"path": ...} 不算命令（否则会把文件读取当成"尝试"）
        cmd = args.get("command") or args.get("cmd") or args.get("script")
        if not isinstance(cmd, str) or not cmd.strip():
            return set()
        words = re.findall(r"[A-Za-z_][A-Za-z_0-9]{2,}", cmd)
        return {w.lower() for w in words if w.lower() not in _SIG_STOP}

    def _track_stagnation(self, c: dict, step: int) -> int:
        """维护「命令特征连续相似」的步数，必要时 emit stagnation 事件。

        `_stuck_streak` 无论开关都会更新（escape 钩子要用），
        `stagnation_threshold` 只控制是否 emit 事件。
        """
        if not self.stagnation_threshold and not self.escape_after:
            return 0
        self._last_tool = str(c.get("name") or "")
        sig = self._cmd_signature(c)
        if not sig:
            self._recent_sigs.clear()
            self._stuck_streak = 0
            return 0
        self._recent_sigs.append(sig)
        keep = max(self.stagnation_threshold or 0, 6)
        self._recent_sigs = self._recent_sigs[-keep:]
        if len(self._recent_sigs) < 2:
            self._stuck_streak = 1
            return 0
        sims = []
        for a, b in zip(self._recent_sigs, self._recent_sigs[1:]):
            union = len(a | b) or 1
            sims.append(len(a & b) / union)
        if statistics.median(sims) >= self.stagnation_similarity:
            self._stuck_streak += 1
        else:
            self._stuck_streak = 1
        if self.stagnation_threshold and self._stuck_streak >= self.stagnation_threshold:
            self._emit("stagnation", step, streak=self._stuck_streak)
            self._record("stagnation", step, {"streak": self._stuck_streak})
            return self._stuck_streak
        return 0

    def _maybe_escape(self, task: Task, msgs: list[dict], step: int,
                      cost: float, usage: dict) -> list[dict]:
        """脱困钩子：命中就追加一条 user 提示。返回（可能变长的）msgs。"""
        state = {
            "step": step,
            "cost": cost,
            "stuck": self._stuck_streak,
            "prompt_tokens": usage.get("prompt_tokens", 0),
            "budget_cost": task.budget.cost,
            "last_tool": self._last_tool,
        }
        try:
            text = self.escape_after(state)
        except Exception:
            return msgs
        if not text:
            return msgs
        text = str(text)
        # 同一条提示只注入一次（策略层可以返回不同文本做分阶段提示）
        if text in self._escape_texts:
            return msgs
        self._escape_texts.add(text)
        m = {"role": "user", "content": text}
        self._record("message", step, m)
        self._record("escape", step, {"text": str(text)[:200]})
        self._emit("escape", step, text=str(text)[:120])
        # 只进模型视图，不进判据视图（判据只看模型与工具的产出）
        return msgs + [m]

    def _estimate_step_cost(self, budget: Budget, cost_so_far: float, step: int,
                            msgs: list[dict] | None = None) -> float:
        """缺 usage 时的保守估算：历史均值 → 预算均分 → 字符数粗估。"""
        if step > 1 and cost_so_far > 0:
            return cost_so_far / (step - 1)
        if budget.cost and budget.steps:
            return budget.cost / max(budget.steps, 1)
        if msgs and (budget.price_in or budget.price_out):
            chars = sum(len(str(m.get("content") or "")) for m in msgs)
            return (chars / 4) * (budget.price_in + budget.price_out) / 1_000_000
        return 0.0

    def _mark_solved(self, task: Task, run_tail: list[dict], step: int,
                     text: str | None) -> bool:
        """success 命中：只标记 + 广播（交互式由调用方决定不退出；非交互仍由调用方 _finish）。"""
        if not self._check_success(task, run_tail, step):
            return False
        first = not self._solved
        self._solved = True
        if text and (first or not self._solved_answer):
            self._solved_answer = text
        if first:
            self._emit("solved", step, answer=(text or "")[:200])
            self._record("solved", step, {"answer": (text or "")[:200]})
        return True

    def _check_success(self, task: Task, run_tail: list[dict], step: int) -> bool:
        if not task.success:
            return False
        try:
            return bool(task.success(run_tail))
        except Exception as e:
            err = f"{type(e).__name__}: {e}"
            self._emit("success_error", step, error=err)
            self._record("success_error", step, {"error": err})
            return False

    def _budget_stop(self, reason: str, task: Task, msgs: list[dict], run_tail: list[dict],
                     step: int, usage_total: dict, cost: float,
                     error: str | None = None) -> Result:
        """预算/步数到点：先给模型一次纯文本收尾（不带工具），再 _finish。

        对齐 prtseek worker.go:156：撞线前把已确认结论写出来。交互式不做（预算到点
        等用户，别抢话）；只做一次（self._wrapped 防递归）。
        """
        if (not self.budget_wrapup or self._wrapped
                or (self.interactive and self.inbox is not None)):
            return self._finish(reason, None, msgs, step, usage_total, cost, error=error)
        self._wrapped = True
        nudge = {"role": "user", "content": (
            "【宿主】预算即将耗尽。不要再调用任何工具；直接用纯文本收拾已确认的结论："
            "已拿到的 flag/候选、已验证与已排除的路线、卡在哪、下一步建议。")}
        self._record("message", step, nudge)
        msgs = msgs + [nudge]
        try:
            msg = self._chat_with_retry(msgs, step, tools=[])
        except LLMError as e:
            self._emit("budget", step, limit="wrapup_failed", error=str(e)[:120])
            return self._finish(reason, None, msgs, step, usage_total, cost,
                                error=str(e)[:200])
        # 记账（复用主循环的 _charge_step）
        budget = task.budget
        cost, _est, _blind = self._charge_step(
            msg, budget, usage_total, step, msgs, cost, 0.0)
        clean = sanitize(msg, keep_reasoning=self.replay_reasoning,
                         salt=f"{self._synth_salt}_{next(self._call_uid)}_")
        text = str(clean.get("content") or "").strip()
        self._record("message", step, clean)
        msgs.append(clean)
        run_tail.append(clean)
        if text and self._mark_solved(task, run_tail, step, text):
            return self._finish("success", text, msgs, step, usage_total, cost)
        return self._finish(reason, text or None, msgs, step, usage_total, cost,
                            error=error)

    def _finish(self, reason: str, answer: str | None, msgs: list[dict], step: int,
                usage: dict, cost: float, error: str | None = None) -> Result:
        # 所有退出路径统一自愈：孤儿 tool_call 补哨兵并落盘
        added = heal_orphan_tool_calls(msgs)
        for m in added:
            self._record("message", step, m)
        if added:
            self._emit("healed", step, count=len(added))
            self._record("healed", step, {"count": len(added)})

        # 步间隔：前缀缓存靠"每步间隔 < TTL"积累，这条指标是唯一能验证它的数据
        starts = getattr(self, "_step_starts", [])
        # 最后一步的耗时发生在它内部（模型调用），必须用 now 封口才看得到
        times = list(starts) + ([time.monotonic()] if starts else [])
        intervals = [round((b - a) * 1000, 1) for a, b in zip(times, times[1:])]
        b = getattr(self, "_budget", None)
        saved = 0.0
        if b is not None:
            # 「全 miss 的假想成本」减「实际成本」= 前缀缓存省下的钱（比 hit 率更直观）
            all_miss = ((usage.get("prompt_tokens", 0) or 0) * b.price_in
                        + (usage.get("completion_tokens", 0) or 0) * b.price_out) / 1_000_000
            saved = max(all_miss - cost, 0.0)
        metrics = {
            "elapsed_s": round(time.monotonic() - getattr(self, "_run_start", time.monotonic()), 1),
            "steps_timed": len(starts),
            "avg_step_interval_ms": round(sum(intervals) / len(intervals), 1) if intervals else 0.0,
            "max_step_interval_ms": max(intervals) if intervals else 0.0,
            "cost_saved_by_cache": round(saved, 6),
        }
        if self._tool_stats:
            metrics["tool_ms"] = {
                k: {
                    "calls": v["calls"],
                    "total_ms": round(v["total_ms"], 1),
                    "avg_ms": round(v["total_ms"] / max(1, v["calls"]), 1),
                    "max_ms": round(v["max_ms"], 1),
                }
                for k, v in sorted(self._tool_stats.items(),
                                   key=lambda kv: kv[1]["total_ms"], reverse=True)
            }
        if self._slow_calls:
            metrics["slowest_calls"] = list(self._slow_calls)

        # done 只在这里写一次，caller 不预记（否则 success 会出现两条）
        self._record("done", step, {"reason": reason, "answer": answer, "error": error})
        self._emit("done", step, reason=reason, answer=answer, cost=round(cost, 6))
        return Result(reason=reason, answer=answer, messages=msgs, steps=step,
                      usage=dict(usage), cost=round(cost, 6), error=error, metrics=metrics)
