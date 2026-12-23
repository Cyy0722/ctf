"""场景驱动：pwn 的判据、prompt、writeup、脱困钩子。"""
from .pwn import (
    FLAG_RE,
    GENERIC_ESCAPE_HINT,
    SYSTEM_PROMPT,
    annotate_tool_result,
    find_flag,
    make_annotator,
    make_check,
    make_escape,
    make_guard,
    system_prompt,
    write_writeup,
)

__all__ = ["make_check", "make_escape", "make_guard", "system_prompt", "write_writeup",
           "find_flag", "FLAG_RE", "SYSTEM_PROMPT", "GENERIC_ESCAPE_HINT",
           "annotate_tool_result", "make_annotator"]
