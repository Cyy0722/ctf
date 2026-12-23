"""工具层：注册表 + 各工具模块。

用法（不与 core 耦合）：

    from zc.tools import build
    specs, dispatch = build(workspace=Path("challenge"),
                            artifacts_dir=Path("runs/r1/artifacts"))
    dispatch("exec", {"command": "ls -la"})     # -> 模型可读的字符串

分层：
    基础（永远挂）      exec
    按需启用（tools=）  files（read_file/write_file/list_dir）/ py（常驻解释器）/
                        pwn_info（ELF 静态证据：保护、PLT/GOT、libc、漏洞假设）/
                        disasm（自动降级反汇编）/ gadgets（ROP gadget 查找）/
                        session（本地进程/远程 TCP 交互会话）/
                        exploit（跑 exploit 脚本，WSL/Linux 的 python3）/
                        skills（skill）/ hint（get_hint）

默认（tools=None）挂上 pwn 全套；要更少工具就在 challenge.yaml 的 `tools:` 里显式写。

加一个工具 = 写一个 `register(reg, ctx)` 的模块 + 在 build() 里加一行。

威胁模型（重要）：
    `exec` 以工作区为 cwd、**宿主进程权限**执行——不是沙箱。它能读整个文件系统、能联网。
    假定你信任这台机器、并且只跑自己选的题目；不要把它当多租户服务。
"""
from __future__ import annotations

import re
import threading
from pathlib import Path
from typing import Callable, Iterable

from . import (disasm, edit_tool, files, gadgets, pwnkit_bridge, py_session,
               search_tools, shell, todo_tool, wsl)
from .registry import BuildContext, Registry

#: 基础：永远挂
BASE_TOOL_NAMES = ("exec",)

#: 可选的工具开关
OPTIONAL_TOOLS = ("files", "py", "pwn_info", "pwnkit", "disasm", "gadgets", "session",
                  "exploit", "grep", "glob", "todo", "skills", "hint")

#: tools=None 时的默认组合（pwn 解题全套）
DEFAULT_TOOLS = ("files", "py", "pwn_info", "pwnkit", "disasm", "gadgets", "session",
                 "exploit", "grep", "glob", "todo", "skills")


def _next_seq(artifacts_dir: Path) -> int:
    """从已有 artifact 续号：同一个 workspace 第二次 build 不覆盖旧文件。"""
    best = 0
    if artifacts_dir.exists():
        for f in artifacts_dir.iterdir():
            m = re.match(r"^(\d+)-", f.name)
            if m:
                best = max(best, int(m.group(1)))
    return best + 1


def build(
    workspace: str | Path,
    artifacts_dir: str | Path | None = None,
    *,
    deny: tuple[str, ...] = files.DEFAULT_DENY,
    tools: Iterable[str] | None = None,
    session_env: dict[str, str] | None = None,
    local_env: dict[str, str] | None = None,
    skills: object | None = None,
    hints: dict[str, str] | None = None,
    hint_budget: int = 2,
    remote: dict | None = None,
) -> tuple[list[dict], Callable[[str, dict], str]]:
    """绑定工作区，返回 (specs, dispatch)。dispatch 永远返回字符串，不抛异常。"""
    ws = Path(workspace).resolve()
    art = Path(artifacts_dir).resolve() if artifacts_dir else ws / ".zc-artifacts"
    art.mkdir(parents=True, exist_ok=True)
    state = {"seq": _next_seq(art)}
    dump_lock = threading.Lock()   # 并行工具会同时落盘：seq 读改写要上锁

    if tools is None:
        enabled = set(DEFAULT_TOOLS)
    else:
        enabled = {str(t).strip() for t in tools if str(t).strip()}

    def _dump(label: str, body: bytes) -> str:
        """落盘并返回**相对 workspace 的显示路径**（绝对路径会泄漏主机目录结构）。"""
        with dump_lock:
            n = state["seq"]
            state["seq"] += 1
            p = art / f"{n:04d}-{label}.txt"
            p.write_bytes(body)
        try:
            return str(p.relative_to(ws))
        except ValueError:
            return f"{p}（工作区外，用 exec: cat 读取）"

    ctx = BuildContext(
        workspace=ws,
        artifacts_dir=art,
        deny=deny,
        dump=_dump,
        extras={
            "skills": skills if getattr(skills, "skills", None) else None,
            "session_env": session_env,
            "local_env": dict(local_env or {}),
            "remote": remote or {},
        },
    )

    reg = Registry(ctx)

    # ---- 基础：exec 永远挂 ----
    shell.register(reg, ctx)

    if "files" in enabled:
        files.register(reg, ctx)
        edit_tool.register(reg, ctx)
    if "grep" in enabled or "glob" in enabled:
        search_tools.register(reg, ctx, grep="grep" in enabled, glob="glob" in enabled)
    if "todo" in enabled:
        todo_tool.register(reg, ctx)
    if "py" in enabled:
        py_session.register(reg, ctx)

    # ---- pwn 专属工具 ----
    if "pwn_info" in enabled:
        from . import pwn_info
        pwn_info.register(reg, ctx)
    if "disasm" in enabled:
        disasm.register(reg, ctx)
    if "pwnkit" in enabled:
        pwnkit_bridge.register(reg, ctx)
    if "gadgets" in enabled:
        gadgets.register(reg, ctx)
    if "session" in enabled:
        from . import session as session_mod
        session_mod.register(reg, ctx)
    if "exploit" in enabled:
        from . import exploit as exploit_mod
        ctx.extras["pwn_env"] = exploit_mod.detect_env(ws)
        exploit_mod.register(reg, ctx)

    # ---- 传了对象才挂 ----
    if ctx.extras.get("skills"):
        from . import skills_tool
        skills_tool.register(reg, ctx)

    if hints:
        from . import hint_tool
        hint_tool.register(reg, ctx, hints={str(k): str(v) for k, v in hints.items()},
                           budget=hint_budget)

    # ---- 收尾钩子 ----
    def cleanup() -> None:
        sess = ctx.extras.get("session_tool")
        if sess is not None:
            try:
                sess.shutdown()
            except Exception:
                pass
        py = ctx.extras.get("py_session")
        if py is not None:
            try:
                py.close()
            except Exception:
                pass

    def dispatch(name: str, args: dict | None = None) -> str:
        return reg.dispatch(name, args)

    dispatch.cleanup = cleanup       # type: ignore[attr-defined]
    dispatch.registry = reg          # type: ignore[attr-defined]
    dispatch.parallel_tools = reg.parallel_tools()   # type: ignore[attr-defined]
    #: 参数级并发安全判定（内核 parallel_check）：exec 只读命令也能并行
    dispatch.is_concurrent_safe = reg.is_concurrent_safe   # type: ignore[attr-defined]
    return reg.specs(), dispatch


TOOL_NAMES = BASE_TOOL_NAMES


def tool_meta(names: Iterable[str] | None = None) -> list[dict]:
    """按工具名返回 [{name, snippet, guidelines}]（读各工具模块的 SNIPPET/GUIDELINES）。"""
    if names is None:
        names = ["exec", "read_file", "write_file", "list_dir", "edit", "grep", "glob",
                 "py", "pwn_info", "pwnkit", "disasm", "gadgets", "session", "exploit",
                 "todo_write", "skill", "get_hint"]
    elif isinstance(names, str):
        names = [names]
    out: list[dict] = []
    for raw in names:
        name = str(raw)
        snippet = ""
        guidelines: list[str] = []
        if name in files.TOOL_META:
            entry = files.TOOL_META[name]
            snippet = str(entry.get("snippet") or "")
            guidelines = list(entry.get("guidelines") or [])
        else:
            mod = None
            if name == "exec":
                mod = shell
            elif name == "py":
                mod = py_session
            elif name == "pwn_info":
                from . import pwn_info as mod
            elif name == "pwnkit":
                mod = pwnkit_bridge
            elif name == "disasm":
                mod = disasm
            elif name == "gadgets":
                mod = gadgets
            elif name in ("grep", "glob"):
                mod = search_tools
            elif name in ("todo_write", "todo"):
                mod = todo_tool
            elif name in ("session", "pty", "pty_session"):
                from . import session as mod       # type: ignore[no-redef]
            elif name == "exploit":
                from . import exploit as mod       # type: ignore[no-redef]
            elif name in ("skill", "skills"):
                from . import skills_tool as mod   # type: ignore[no-redef]
            elif name == "get_hint":
                from . import hint_tool as mod     # type: ignore[no-redef]
            if mod is not None:
                snippet = str(getattr(mod, "SNIPPET", "") or "")
                guidelines = list(getattr(mod, "GUIDELINES", []) or [])
        out.append({"name": name, "snippet": snippet, "guidelines": guidelines})
    return out


__all__ = ["build", "TOOL_NAMES", "BASE_TOOL_NAMES", "OPTIONAL_TOOLS", "DEFAULT_TOOLS",
           "tool_meta", "files", "shell", "wsl"]
