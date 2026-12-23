"""Zc 内核（core）：循环、模型客户端、记录、事件。

内核只做四件事：维护历史、调模型、分派、判断停。
它不知道任何具体工具，不知道 pwn，也不知道 flag —— 那些在 zc/tools 与 zc/drivers。
"""
from .events import Event
from .kernel import (
    Budget,
    Kernel,
    Result,
    Task,
    check_rewrite,
    heal_orphan_tool_calls,
    units_of,
    verify_pairing,
)
from .llm import (
    USAGE_FIELD_HINTS,
    LLMError,
    MockLLM,
    OpenAILLM,
    answer,
    call,
    extract_usage,
    loose_json,
    parse_text_calls,
    sanitize,
    tool_calls_of,
)
from .providers import (
    BASES,
    CONTEXT_TOKENS,
    FALLBACK_PRICE,
    MODEL_PRICES,
    NEEDED_VARS,
    base_url_for,
    context_tokens_of,
    prices_of,
    provider_of,
    thinking_supported,
)
from .record import (
    FORMAT_VERSION,
    FormatError,
    Recorder,
    load_messages,
    load_meta,
    load_state,
    read_events,
)

__all__ = [
    "Kernel", "Task", "Budget", "Result", "Event",
    "OpenAILLM", "MockLLM", "LLMError", "call", "answer",
    "Recorder", "load_messages", "load_meta", "load_state", "read_events",
    "FORMAT_VERSION", "FormatError",
    "tool_calls_of", "extract_usage", "USAGE_FIELD_HINTS",
    "loose_json", "parse_text_calls", "sanitize",
    "heal_orphan_tool_calls", "verify_pairing", "units_of", "check_rewrite",
    "MODEL_PRICES", "FALLBACK_PRICE", "CONTEXT_TOKENS", "NEEDED_VARS", "BASES",
    "prices_of", "context_tokens_of", "provider_of", "base_url_for", "thinking_supported",
]
