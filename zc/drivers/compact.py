"""上下文管理：微压缩（microcompact）+ 整段压缩（compaction）。

对齐 Claude Code / Pi 的做法：

- **微压缩**（microcompact）先跑：上下文过半时，把较早的 tool 结果内容清成固定占位符，
  保留最近 K 条结果。结构/配对/顺序都不变（kernel.check_microcompact_rewrite 校验）。
- **整段压缩**（compaction）后跑：把较早的整单元压成结构化摘要追加到尾部。
  * 头两个单元（system + 首条 user 题面）原样保留；
  * 只删完整的 assistant+tool 单元，保留的尾部单元逐字节不变；
  * 摘要追加在最后一条 user 消息里（不能插在中间，也不能复用旧 tool_call id）；
  * 摘要器先写 <analysis> 草稿再写 <summary>，草稿会被剥掉只留摘要；
  * 连续失败 N 次（默认 3）后熔断，不再每步都白白调用摘要模型。

约束（对齐 kernel.check_rewrite / check_microcompact_rewrite）。
"""
from __future__ import annotations

import json
import re

from ..core.kernel import CLEARED_TOOL_RESULT, units_of
from ..core.llm import LLMError

SUMMARY_MARKER = "【更早对话的摘要】"
CONTINUE_NOTE = (
    "（会话已从更早的对话接续。直接继续当前任务，不要复述摘要、不要寒暄或说“我将继续”。）"
)

#: 单条消息压进摘要请求的最大字符数 / 整段 transcript 的总字符上限。
#: 避免「压缩本身又把上下文撑爆一次」：超限时保留头尾，中间省略。
MAX_UNIT_CHARS = 2000
MAX_INPUT_CHARS = 24000


def state_facts_of(kernel, step: int, cwd: str, todos=None) -> dict:
    """压缩后注入给模型的宿主状态（runner / chat / resume 共用）。"""
    k = kernel
    failed = getattr(k, "_fail_counts", {}) if k is not None else {}
    return {
        "step": step,
        "cwd": cwd,
        "solved": bool(getattr(k, "_solved", False)) if k is not None else False,
        "failed_routes": [
            {"tool": n, "args": a[:80], "fails": cnt}
            for (n, a), cnt in list(failed.items())[:5]
        ],
        "todos": [f"{t.get('status')}: {t.get('content')}"
                  for t in (todos or [])][:10],
    }

_SECTIONS = (
    "## 目标与用户意图\n"
    "- 题目/任务是什么、远程地址、flag 判据/格式、预算限制\n"
    "## 关键事实（地址/偏移/保护）\n"
    "- 保护机制（PIE/NX/canary/RELRO）、泄露到的地址与 libc 基址、缓冲区/偏移、"
    "函数与 gadget 地址、payload 结构、seccomp 限制\n"
    "## 文件与代码\n"
    "- 读过/改过的文件路径；exploit 脚本的关键代码片段（完整、可复用）\n"
    "## 已尝试与结果（含失败路线）\n"
    "- 工具+参数摘要、得到了什么、报错信息与如何修复、哪些路线已排除\n"
    "## 进展\n### 已完成\n### 进行中\n### 受阻\n"
    "## 下一步\n"
    "- 最直接的一个下一步动作（带具体命令/参数/地址）\n"
    "## 关键上下文\n"
    "- 其他不能丢的信息（环境特点、工具输出里的关键行）"
)

_SYSTEM = "你是对话压缩器。只输出 <analysis> 与 <summary> 两块，不要调用工具。"

_INITIAL_PROMPT = (
    "请把下面「更早的对话」压缩成结构化摘要，供另一个 LLM 接着干活。"
    "保留精确的文件路径、函数名、地址/偏移、libc 基址、命令、报错信息和 flag 线索；"
    "不要编造对话里没有的事实。\n\n"
    "先在 <analysis> 里按时间顺序梳理（草稿，会被丢弃），再在 <summary> 里给出最终摘要。\n"
    f"<summary> 必须使用以下固定段落：\n{_SECTIONS}\n"
)

_UPDATE_PROMPT = (
    "请把「新消息」并入「上一份摘要」：保留旧摘要里的有效信息（地址/偏移/代码片段/已排除路线），"
    "更新进展、已尝试与结果、下一步；不要编造新事实。\n\n"
    "先在 <analysis> 里梳理新消息（草稿，会被丢弃），再在 <summary> 里给出合并后的摘要。\n"
    f"<summary> 必须使用以下固定段落：\n{_SECTIONS}\n"
)

_ANALYSIS_RE = re.compile(r"<analysis>.*?</analysis>", re.S | re.I)
_SUMMARY_RE = re.compile(r"<summary>(.*?)</summary>", re.S | re.I)

#: 文件操作提取：这些工具的参数里带 path，用来在摘要尾部列出读过/改过的文件（Pi 做法）
_READ_TOOLS = {"read_file"}
_WRITE_TOOLS = {"write_file", "edit", "edit_file", "multi_edit"}


def _json_chars(msgs: list[dict]) -> int:
    return sum(len(json.dumps(m, ensure_ascii=False)) for m in msgs)


def estimate_tokens(msgs: list[dict]) -> float:
    """粗略 token 估算：JSON 字符数 / 3.2。够用来决定是否压缩。"""
    return _json_chars(msgs) / 3.2


def _flatten(msgs: list[dict], max_chars: int = MAX_INPUT_CHARS) -> str:
    parts: list[str] = []
    for m in msgs:
        role = str(m.get("role") or "?")
        content = m.get("content")
        if not isinstance(content, str):
            content = "" if content is None else json.dumps(content, ensure_ascii=False)
        calls = m.get("tool_calls")
        if isinstance(calls, list) and calls:
            brief = []
            for c in calls:
                if not isinstance(c, dict):
                    continue
                fn = c.get("function") if isinstance(c.get("function"), dict) else {}
                name = fn.get("name") or "?"
                args = str(fn.get("arguments") or "")[:300]
                brief.append(f"{name}({args})")
            if brief:
                content = (content + " " if content else "") + "[tool_calls: " + "; ".join(brief) + "]"
        limit = 800 if role == "tool" else MAX_UNIT_CHARS
        if len(content) > limit:
            content = content[:limit]
        parts.append(f"{role}: {content}")
    text = "\n".join(parts)
    if max_chars and len(text) > max_chars:
        # 保留头尾：早期消息给出背景，尾部是最新进展与错误；总长严格 <= max_chars
        reserve = 48
        budget = max(0, max_chars - reserve)
        head_n = budget * 2 // 3
        tail_n = budget - head_n
        omitted = len(text) - head_n - tail_n
        marker = f"\n…（中间省略 {omitted} 字）…\n"
        out = text[:head_n] + marker + (text[-tail_n:] if tail_n else "")
        if len(out) > max_chars:
            excess = len(out) - max_chars
            head_n = max(0, head_n - excess)
            out = text[:head_n] + marker + (text[-tail_n:] if tail_n else "")
        text = out
    return text


def _file_ops(msgs: list[dict]) -> tuple[list[str], list[str]]:
    """从 tool_calls 里提取 (读过未改的文件, 改过/写过的文件)。"""
    read: set[str] = set()
    modified: set[str] = set()
    for m in msgs:
        if not isinstance(m, dict) or m.get("role") != "assistant":
            continue
        for c in m.get("tool_calls") or []:
            if not isinstance(c, dict):
                continue
            fn = c.get("function") if isinstance(c.get("function"), dict) else {}
            name = str(fn.get("name") or "")
            raw = fn.get("arguments")
            args: dict = {}
            if isinstance(raw, dict):
                args = raw
            elif isinstance(raw, str):
                try:
                    parsed = json.loads(raw)
                    if isinstance(parsed, dict):
                        args = parsed
                except (ValueError, TypeError):
                    args = {}
            path = str(args.get("path") or "").strip()
            if not path:
                continue
            if name in _READ_TOOLS:
                read.add(path)
            elif name in _WRITE_TOOLS:
                modified.add(path)
    return sorted(read - modified), sorted(modified)


def format_compact_summary(raw: str) -> str:
    """剥掉 <analysis> 草稿；有 <summary> 就只留里面；没有就原样返回。"""
    text = _ANALYSIS_RE.sub("", raw or "")
    m = _SUMMARY_RE.search(text)
    if m:
        text = m.group(1)
    text = re.sub(r"\n{3,}", "\n\n", text)
    return text.strip()


class Compactor:
    """before_call 钩子 + microcompact / compact_now。

    - ``__call__(msgs)``：整段压缩（超阈值才动作，否则原样返回同一个 list）。
    - ``microcompact(msgs)``：旧 tool 结果清空（过半才动作，否则原样返回同一个 list）。
    - ``compact_now(msgs)``：强制整段压缩（反应式压缩用，忽略阈值）。
    """

    def __init__(self, llm, *, context_tokens: int = 128_000,
                 reserve: int = 16_384, keep_recent: int = 20_000,
                 micro_trigger: float = 0.35, micro_keep_results: int = 4,
                 micro_min_chars: int = 400,
                 max_consecutive_failures: int = 3) -> None:
        self.llm = llm
        self.context_tokens = context_tokens
        self.reserve = reserve
        self.keep_recent = keep_recent
        #: 估算 token 超过 context_tokens * micro_trigger 时触发微压缩
        self.micro_trigger = micro_trigger
        #: 保留最近 K 条 tool 结果不清
        self.micro_keep_results = max(1, int(micro_keep_results))
        #: 内容短于这么多字符的 tool 结果不值得清（占位符本身也要 token）
        self.micro_min_chars = max(0, int(micro_min_chars))
        #: 连续失败熔断（Claude Code 的 circuit breaker）
        self.max_consecutive_failures = max(1, int(max_consecutive_failures))
        self.consecutive_failures = 0
        #: runner 建完 kernel 后赋 kernel.report_external_usage
        self.on_usage = None
        #: 估算缓存：(条数, JSON 字符数)。只有「尾部追加」才能增量算；
        #: 用首/末条对象的身份当锚点——原地改内容（update_system、宿主状态替换）
        #: 会换掉对象、锚点对不上就整份重算。旧实现只看条数，原地改写后会沿用旧字符数
        #: （低估 token ⇒ 微压缩/整段压缩被延迟触发）。
        self._chars = (0, 0)
        self._head_ref: dict | None = None
        self._tail_ref: dict | None = None

    # ---------- 估算 ----------
    def _remember(self, msgs: list[dict], chars: int) -> None:
        """记住「这份历史的字符数」及其首/末对象身份。"""
        self._chars = (len(msgs), chars)
        self._head_ref = msgs[0] if msgs else None
        self._tail_ref = msgs[-1] if msgs else None

    def _estimate(self, msgs: list[dict]) -> float:
        if not msgs:
            return 0.0
        cached_n, cached_chars = self._chars
        if (cached_n and len(msgs) >= cached_n
                and msgs[0] is self._head_ref
                and msgs[cached_n - 1] is self._tail_ref):
            chars = cached_chars + _json_chars(msgs[cached_n:])   # 只算新追加的尾巴
        else:
            chars = _json_chars(msgs)                            # 首次 / 被改写 / 被压缩 → 重算
        self._remember(msgs, chars)
        return chars / 3.2

    # ---------- 微压缩 ----------
    def microcompact(self, msgs: list[dict]) -> list[dict]:
        """估算 token 超过 context_tokens * micro_trigger 时，把较早的 tool 结果清成
        CLEARED_TOOL_RESULT（保结构；最近 micro_keep_results 条保留）。

        默认 0.35（约 45k tokens）而不是 0.5：pwn 长对话里早期 pwn_info/disasm 大块
        JSON 很快失去价值，而关键地址/偏移已固化在系统提示 <recon> 与 recon.txt 里。"""
        if not msgs:
            return msgs
        est = self._estimate(msgs)
        if est <= self.context_tokens * self.micro_trigger:
            return msgs
        tool_idx = [i for i, m in enumerate(msgs)
                    if isinstance(m, dict) and m.get("role") == "tool"]
        if len(tool_idx) <= self.micro_keep_results:
            return msgs
        old_idx = tool_idx[:-self.micro_keep_results]
        changed = False
        out: list[dict] = list(msgs)
        for i in old_idx:
            m = msgs[i]
            content = m.get("content")
            if not isinstance(content, str) or content == CLEARED_TOOL_RESULT:
                continue
            if len(content) < self.micro_min_chars:
                continue
            nm = dict(m)
            nm["content"] = CLEARED_TOOL_RESULT
            out[i] = nm
            changed = True
        if not changed:
            return msgs
        self._remember(out, _json_chars(out))
        return out

    # ---------- 整段压缩 ----------
    def __call__(self, msgs: list[dict]) -> list[dict]:
        if not msgs:
            return msgs
        est = self._estimate(msgs)
        if est <= self.context_tokens - self.reserve:
            return msgs
        return self._compact(msgs, force=False)

    def compact_now(self, msgs: list[dict]) -> list[dict]:
        """强制压缩（反应式压缩：API 已经报上下文超长了，不再看阈值）。"""
        if not msgs:
            return msgs
        return self._compact(msgs, force=True)

    def _compact(self, msgs: list[dict], *, force: bool) -> list[dict]:
        # 熔断：连续失败 N 次后不再白调摘要模型（force 也遵守，避免死循环重试）
        if self.consecutive_failures >= self.max_consecutive_failures:
            return msgs
        units = units_of(msgs)
        if len(units) <= 2:
            return msgs

        # 从尾部往前累加，保留至少 keep_recent 的最近单元
        total = 0.0
        k = len(units)
        for i in range(len(units) - 1, -1, -1):
            total += estimate_tokens(units[i])
            k = i
            if total >= self.keep_recent:
                break

        protected = min(2, len(units))
        head_count = sum(len(u) for u in units[:protected])
        k = max(k, protected)
        cut = sum(len(u) for u in units[:k])
        if cut <= head_count or cut >= len(msgs):
            return msgs

        old_msgs = msgs[head_count:cut]
        if not old_msgs:
            return msgs

        prev_summary = ""
        for m in msgs:
            if (isinstance(m, dict) and m.get("role") == "user"
                    and isinstance(m.get("content"), str)
                    and SUMMARY_MARKER in m["content"]):
                prev_summary = m["content"]

        transcript = _flatten(old_msgs)
        prompt = (_UPDATE_PROMPT if prev_summary else _INITIAL_PROMPT)
        if prev_summary:
            prompt += f"\n【上一份摘要】\n{prev_summary}\n"
        prompt += f"\n【{'新消息' if prev_summary else '更早的对话'}】\n{transcript}\n"

        try:
            resp = self.llm.chat(
                [
                    {"role": "system", "content": _SYSTEM},
                    {"role": "user", "content": prompt},
                ],
                tools=[],
            )
        except LLMError:
            self.consecutive_failures += 1
            return msgs
        except Exception:
            self.consecutive_failures += 1
            return msgs

        if not isinstance(resp, dict):
            self.consecutive_failures += 1
            return msgs
        usage = resp.get("_usage")
        if usage and self.on_usage is not None:
            try:
                self.on_usage("compact", usage)
            except Exception:
                pass
        if resp.get("_finish_reason") == "length" or resp.get("finish_reason") == "length":
            self.consecutive_failures += 1
            return msgs
        content = resp.get("content")
        if not isinstance(content, str) or not content.strip():
            self.consecutive_failures += 1
            return msgs

        summary = format_compact_summary(content.strip()) or content.strip()
        self.consecutive_failures = 0

        # 文件操作清单（Pi）：注明读过/改过哪些文件，方便模型接着干活
        read_files, modified_files = _file_ops(old_msgs)
        ops = ""
        if read_files:
            ops += "\n<read-files>\n" + "\n".join(read_files) + "\n</read-files>"
        if modified_files:
            ops += "\n<modified-files>\n" + "\n".join(modified_files) + "\n</modified-files>"

        new_msgs = list(msgs[:head_count] + msgs[cut:])
        new_msgs.append({"role": "user",
                         "content": f"{SUMMARY_MARKER}\n{summary}{ops}\n\n{CONTINUE_NOTE}"})
        self._remember(new_msgs, _json_chars(new_msgs))
        return new_msgs
