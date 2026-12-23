"""Zc：本地运行的 pwn（二进制漏洞利用）解题 agent。

模块划分：
    zc.core     内核（循环 / 模型客户端 / 记录 / 事件）
    zc.tools    工具层（exec / files / py / pwn_info / disasm / gadgets / session / exploit / skill）
    zc.drivers  pwn 驱动（flag 判据 / system prompt / writeup / 脱困）
    zc.cli      命令行入口（run / chat / resume / report / batch / compare / bench / probe / doctor）

顶层只做便利导出：`from zc import Kernel, Task, Budget` 照常可用。
"""
from .core import (
    FORMAT_VERSION,
    USAGE_FIELD_HINTS,
    Budget,
    Event,
    FormatError,
    Kernel,
    LLMError,
    MockLLM,
    OpenAILLM,
    Recorder,
    Result,
    Task,
    answer,
    call,
    check_rewrite,
    extract_usage,
    heal_orphan_tool_calls,
    load_messages,
    load_state,
    read_events,
    tool_calls_of,
    units_of,
    verify_pairing,
)

__all__ = [
    "Kernel", "Task", "Budget", "Result", "Event",
    "OpenAILLM", "MockLLM", "LLMError", "call", "answer",
    "Recorder", "load_messages", "load_state", "read_events",
    "FORMAT_VERSION", "FormatError",
    "tool_calls_of", "extract_usage", "USAGE_FIELD_HINTS",
    "heal_orphan_tool_calls", "verify_pairing", "units_of", "check_rewrite",
]
__version__ = "0.2.14"
