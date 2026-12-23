"""pwnkit 桥：直接调用 D:\\pwnkit 的证据层与执行层（不走 UI / HTTP API）。

设计：
  - 不引入 pwnkit 的 HTTP/UI；只通过它的 CLI 入口 `python -m pwnkit` 调用，
    每次都是独立子进程（崩溃/超时不会拖垮 agent 进程）。
  - brief：pwnkit 的证据层（纯 Python，不需要 WSL），输出 prompt 版证据（约 5KB，
    比 pwn_info 的 JSON 短且带未知项/假设/约束）。
  - run：按白名单开放只读/常用 pwn 动作：pwntools(checksec/elf/cyclic/offset/asm/disasm/
    shellcraft/which-libc)、libcdb(find/resolve/resolve-auto/tcache/identify/dump/list)、
    ropgadget、one_gadget、gdb:batch、seccomp:static、ida:analyze/decompile。
    任意代码执行/交互/写库动作（pwntools:exec/script/repl、gdb:debug/attach、ida:gui、
    libcdb:add/get、seccomp:dump）不开放——需要写脚本时用 zc 自己的 exploit 工具。
  - 路径：binary / libc / params 里的路径先按工作区解析（越界由 files.resolve 拦）。
  - 输出统一走 output.render（截断 + artifact）。
"""
from __future__ import annotations

import os
import re
import shutil
import sys
import time
from pathlib import Path

from . import files
from .output import MAX_MEM_BYTES, clean_env, render, run_capped

SNIPPET = "调用 pwnkit（证据 brief / pwntools / libcdb / ropgadget / one_gadget / gdb / seccomp / IDA）"
GUIDELINES = [
    "起跑前 runner 已自动把 pwnkit brief（无 pwnkit 时退回 pwn_info）注入系统 <recon> 段，通常无需再调 brief。",
    "简单计算（cyclic / cyclic_find / p64 / u64 / 偏移 / hex）优先用 py 工具（毫秒级）；"
    "pwnkit run 每次要起子进程（约 0.4~2s），只在需要 pwntools/libcdb/ROPgadget/one_gadget/gdb/IDA 时用，"
    "且一步能合并的参数尽量一次 extra 传完。",
    "pwnkit 常用动作：`pwnkit(action='run', module='pwntools', op='checksec', binary='chal')`、"
    "`... op='cyclic', params={'length':'200'}`、`... op='offset', params={'pattern':'0x6161...'}`；"
    "libc：`libcdb:dump` / `identify` / `resolve-auto`（params={'leak':'puts=0x7f...'}）/ "
    "`tcache`（params={'size':'0x40'}，额外参数传 `extra` 如 ['--symbol','__free_hook','--libc','./libc.so.6']）；"
    "gadget：`ropgadget:gadgets` / `search`（params={'only':'pop|ret'}）、`one_gadget:list`；"
    "动态：`gdb:batch`（params 里传 binary 即可，`extra=['-ex','b main','-ex','run']`；"
    "extra 只允许 `-ex <常见调试命令>`，shell/python/source 等命令被拒）；"
    "逆向：`ida:analyze` / `ida:decompile`（params={'func':'main'}，Windows 原生 IDA 可用时）。",
    "不要把 pwnkit 的交互/任意代码执行动作当通用壳：`pwntools:exec/script`、`gdb:debug`、`ida:gui` 等已禁用；"
    "写 exploit 用 zc 的 `exploit` 工具。",
]

#: 允许的动作白名单（只读/常用；危险与写库动作不开放）
_ALLOW: dict[str, set[str]] = {
    "pwntools": {"checksec", "elf", "cyclic", "offset", "asm", "disasm", "shellcraft",
                 "which-libc", "version"},
    "libcdb": {"find", "resolve", "resolve-auto", "tcache", "identify", "dump", "list"},
    "ropgadget": {"gadgets", "search", "find", "ropchain", "version"},
    "one_gadget": {"list", "raw", "version"},
    "gdb": {"batch", "version"},
    "seccomp": {"static"},
    "ida": {"analyze", "decompile", "version"},
}
_NEEDS_LIBC = {
    ("libcdb", "resolve"), ("libcdb", "identify"), ("libcdb", "dump"),
    ("one_gadget", "list"), ("one_gadget", "raw"),
}

#: gdb:batch 的 -ex 白名单（首词）。拒绝 shell / python / py / eval / source / define /
#: commands / pipe / file / attach / call 等可逃逸或交互的命令；文档说不开放交互调试，
#: 白名单让这条约束和实际入口一致（非权限边界）。
_GDB_EX_FLAGS = ("-ex", "--eval-command", "-iex", "--init-eval-command")
_GDB_CMD_WORDS = frozenset({
    "b", "break", "tbreak", "rbreak", "r", "run", "start", "starti", "c", "continue",
    "until", "n", "next", "ni", "nexti", "s", "step", "si", "stepi", "finish", "fin",
    "info", "i", "print", "p", "display", "disassemble", "disas", "x", "set", "show",
    "bt", "backtrace", "frame", "f", "up", "down", "list", "l", "watch", "clear",
    "delete", "ignore", "condition", "thread", "vmmap", "heap", "bins", "vis",
    "vis_heap_chunks", "telescope", "context", "checksec", "got", "elf", "registers",
    "regs", "aslr", "canary", "cyclic", "pattern", "stack", "main_arena", "unsortedbin",
    "tcachebins", "fastbins", "smallbins", "largebins", "arena", "tcache", "parseheap",
    "heapinfo", "heapinfoall", "nearpc", "u",
})


def _validate_gdb_batch_extra(extra: list[str]) -> str | None:
    """校验 gdb:batch 的 extra：只允许 -ex/--eval-command + 白名单命令。返回错误文本或 None。"""
    i = 0
    while i < len(extra):
        arg = extra[i]
        if arg not in _GDB_EX_FLAGS:
            return (f"gdb:batch 的 extra 只允许 {_GDB_EX_FLAGS[0]} <gdb命令> 形式，"
                    f"不接受 {arg!r}（-x/-p/-args 等已禁用）")
        if i + 1 >= len(extra):
            return f"gdb:batch 的 {arg} 后面缺少 gdb 命令"
        cmd = str(extra[i + 1])
        if any(ch in cmd for ch in ("\n", "\r", ";", "\x00")):
            return f"gdb:batch 的 -ex 命令不允许换行 / 分号：{cmd!r}"
        first = cmd.strip().split(None, 1)[0] if cmd.strip() else ""
        m = re.match(r"[A-Za-z_]+", first)     # p/x、x/10gx、b*main 这类修饰取前缀词
        word = m.group(0).lower() if m else ""
        if not word or word not in _GDB_CMD_WORDS:
            return (f"gdb:batch 不允许的 gdb 命令：{first or cmd!r}"
                    f"（白名单见常见 b/run/bt/info/x/p/set/disas/vmmap/heap 等；"
                    f"shell/python/eval/source/call 不可用；写脚本请用 exploit 工具）")
        i += 2
    return None

SPEC = {
    "type": "function",
    "function": {
        "name": "pwnkit",
        "description": (
            "直接调用本地 D:\\pwnkit 的能力（不走 UI）：evidence brief、pwntools checksec/cyclic/offset/asm、"
            "libcdb identify/dump/resolve/tcache、ropgadget、one_gadget、gdb batch、seccomp static、IDA analyze/decompile。"
            "brief 输出 prompt 版证据（精简、带未知项与假设）；run 执行一个白名单动作。"
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["brief", "run", "list", "info"],
                           "description": "brief=静态证据；run=执行动作；list=模块清单；info=模块详情"},
                "binary": {"type": "string",
                           "description": "工作区内的目标 ELF（brief/run 用）"},
                "libc": {"type": "string",
                         "description": "配套 libc（工作区内；brief 会自动带上，libcdb/one_gadget 自动填 libc 参数）"},
                "module": {"type": "string", "enum": sorted(_ALLOW),
                           "description": "run 的模块"},
                "op": {"type": "string",
                       "description": "run 的动作，如 checksec / cyclic / offset / dump / resolve-auto / tcache / batch"},
                "params": {"type": "object",
                           "description": "动作参数键值，如 {\"length\":\"200\"} 或 {\"leak\":\"puts=0x7f...\"}；"
                                          "疑似工作区路径的值会自动解析为绝对路径"},
                "extra": {"type": "array", "items": {"type": "string"},
                          "description": "追加到 pwnkit 命令 `--` 后的原始参数，如 [\"--symbol\",\"__free_hook\"]；"
                                         "gdb:batch 仅允许 [\"-ex\",\"<gdb命令>\"] 形式（常见调试命令白名单）"},
                "format": {"type": "string", "enum": ["prompt", "md", "json"],
                           "description": "brief 输出格式，默认 prompt"},
                "timeout": {"type": "integer", "description": "超时秒数（默认 90，上限 300）"},
            },
            "required": ["action"],
        },
    },
}


# ---------------------------------------------------------------- 环境探测
def _candidate_homes() -> list[Path]:
    out: list[Path] = []
    env = (os.environ.get("ZC_PWNKIT_HOME") or os.environ.get("PWNKIT_HOME") or "").strip()
    if env:
        out.append(Path(env))
    if os.name == "nt":
        out += [Path(r"D:\pwnkit"), Path("D:/pwnkit")]
    else:
        out += [Path("/mnt/d/pwnkit"), Path("/d/pwnkit")]
    out.append(Path(__file__).resolve().parents[3] / "pwnkit")
    return out


def find_home() -> Path | None:
    """找 pwnkit 仓库根（含 pwnkit/__main__.py 与 config/pwnkit.toml）。"""
    for p in _candidate_homes():
        try:
            if (p / "pwnkit" / "__main__.py").is_file() and (p / "config" / "pwnkit.toml").is_file():
                return p.resolve()
        except OSError:
            continue
    return None


def _python_exe(home: Path) -> str:
    # Windows 优先包内嵌入式 Python（3.13，自带 tomllib；zc 允许 3.10）
    if os.name == "nt":
        bundled = home / "python" / "python.exe"
        if bundled.is_file():
            return str(bundled)
        return sys.executable
    if sys.version_info >= (3, 11):
        return sys.executable
    for cand in ("python3.14", "python3.13", "python3.12", "python3.11", "python3"):
        found = shutil.which(cand)
        if found:
            return found
    return sys.executable


def _decode(raw: bytes | None) -> str:
    data = raw or b""
    for enc in ("utf-8", "gbk"):
        try:
            return data.decode(enc)
        except UnicodeDecodeError:
            continue
    return data.decode("utf-8", "replace")


def _child_env(home: Path) -> dict[str, str]:
    env = clean_env(dict(os.environ))
    pp = env.get("PYTHONPATH") or ""
    env["PYTHONPATH"] = str(home) + (os.pathsep + pp if pp else "")
    if os.name != "nt":
        env["PWNKIT_BACKEND"] = "local"
    return env


def _run_cli(home: Path, args: list[str], timeout: float) -> tuple[int, str, str, int]:
    started = time.monotonic()
    argv = [_python_exe(home), "-m", "pwnkit", *args]
    try:
        r = run_capped(argv, cwd=str(home), env=_child_env(home), timeout=timeout)
    except FileNotFoundError as exc:
        return 127, "", f"[pwnkit] 找不到 Python 可执行文件：{exc}", 0
    except OSError as exc:
        return 1, "", f"[pwnkit] 启动失败：{type(exc).__name__}: {exc}", 0
    elapsed = int((time.monotonic() - started) * 1000)
    if r.timed_out:
        return 124, "", f"[pwnkit] 超时 {timeout:g}s，已终止", elapsed
    rc = r.returncode if r.returncode is not None else 1
    err = _decode(r.stderr)
    if r.overflow:
        note = f"[pwnkit] 输出超过 {MAX_MEM_BYTES // (1024 * 1024)} MB 上限，已终止"
        err = (err + "\n" + note) if err else note
    return rc, _decode(r.stdout), err, elapsed


# ---------------------------------------------------------------- 参数/路径
def _ws_file(ctx, value: object, *, label: str) -> tuple[Path | None, str | None]:
    raw = str(value or "").strip()
    if not raw:
        return None, None
    try:
        p = files.resolve(ctx.workspace, raw)
    except files.PathError as exc:
        return None, f"{label}：{exc}"
    if not p.is_file():
        return None, f"{label} 不存在：{raw}"
    return p.resolve(), None


_PATH_KEYS = {"libc", "binary", "ld", "file", "script", "target", "config"}


def _resolve_param(ctx, key: str, val: object) -> str:
    s = str(val)
    # 已知路径参数（libc/ld/file/...）总是尝试按工作区解析；其余只在看起来像路径时试
    if key in _PATH_KEYS or "/" in s or "\\" in s or s.startswith("."):
        try:
            p = files.resolve(ctx.workspace, s)
            if p.exists():
                return str(p.resolve())
        except files.PathError:
            pass
    return s


def _mask_paths(text: str, pairs) -> str:
    """把输出里的主机绝对路径换回相对名（brief 会把 binary/libc 的绝对路径打出来）。"""
    if not text:
        return text
    for p, shown in pairs or ():
        if not p or not shown:
            continue
        raw = str(p)
        variants = {raw, raw.replace("\\", "/")}
        if len(raw) >= 2 and raw[1] == ":" and raw[0].isalpha():
            variants.add("/mnt/" + raw[0].lower() + raw[2:].replace("\\", "/"))
        for v in sorted(variants, key=len, reverse=True):
            if v and v not in ("/", "."):
                text = text.replace(v, shown)
    return text


def register(reg, ctx) -> None:
    home = find_home()
    if home is None:
        return

    def handler(args: dict) -> str:
        action = str(args.get("action") or "").strip().lower()
        timeout = args.get("timeout")
        try:
            timeout_f = max(5.0, min(float(timeout or 90), 300.0))
        except (TypeError, ValueError):
            timeout_f = 90.0

        if action == "list":
            rc, out, err, ms = _run_cli(home, ["list"], min(timeout_f, 60))
            body = out + (f"\n--- stderr ---\n{err}" if err.strip() else "")
            return render(tool="pwnkit", call="list", data=body.encode("utf-8"),
                          exit_code=rc, elapsed_ms=ms, art_sink=ctx.dump)

        if action == "info":
            mod = str(args.get("module") or "").strip()
            if not mod:
                return render(tool="pwnkit", call="info", exit_code=1,
                              data="info 需要 module 参数".encode())
            rc, out, err, ms = _run_cli(home, ["info", mod], min(timeout_f, 60))
            body = out + (f"\n--- stderr ---\n{err}" if err.strip() else "")
            return render(tool="pwnkit", call=f"info {mod}", data=body.encode("utf-8"),
                          exit_code=rc, elapsed_ms=ms, art_sink=ctx.dump)

        if action == "brief":
            binary, why = _ws_file(ctx, args.get("binary"), label="binary")
            if why:
                return render(tool="pwnkit", call="brief", exit_code=1, data=why.encode())
            if binary is None:
                return render(tool="pwnkit", call="brief", exit_code=1,
                              data="brief 需要 binary 参数".encode())
            libc, why_l = _ws_file(ctx, args.get("libc"), label="libc")
            if why_l:
                return render(tool="pwnkit", call="brief", exit_code=1, data=why_l.encode())
            fmt = str(args.get("format") or "prompt").strip().lower()
            if fmt not in ("prompt", "md", "json"):
                fmt = "prompt"
            cmd = ["brief", "-b", str(binary), "--format", fmt]
            if libc is not None:
                cmd += ["--libc", str(libc)]
            rc, out, err, ms = _run_cli(home, cmd, timeout_f)
            pairs = [(binary, str(args.get("binary") or binary.name).replace("\\", "/"))]
            if libc is not None:
                pairs.append((libc, str(args.get("libc") or libc.name).replace("\\", "/")))
            out = _mask_paths(out, pairs)
            err = _mask_paths(err, pairs)
            body = out + (f"\n--- stderr ---\n{err}" if err.strip() else "")
            return render(tool="pwnkit", call=f"brief {binary.name}", data=body.encode("utf-8"),
                          exit_code=rc, elapsed_ms=ms, art_sink=ctx.dump)

        if action == "run":
            mod = str(args.get("module") or "").strip().lower()
            op = str(args.get("op") or "").strip().lower()
            if mod not in _ALLOW:
                return render(tool="pwnkit", call="run", exit_code=1,
                              data=f"不支持的模块 {mod!r}；可选：{', '.join(sorted(_ALLOW))}".encode())
            if op not in _ALLOW[mod]:
                return render(tool="pwnkit", call="run", exit_code=1,
                              data=f"{mod} 不支持动作 {op!r}（仅开放只读/常用动作：{', '.join(sorted(_ALLOW[mod]))}）；"
                                   f"写 exploit 请用 exploit 工具".encode())

            params_in = args.get("params")
            params = {str(k): v for k, v in params_in.items()} if isinstance(params_in, dict) else {}
            binary, why = _ws_file(ctx, args.get("binary") or params.get("binary"),
                                   label="binary")
            if why:
                return render(tool="pwnkit", call=f"{mod}:{op}", exit_code=1, data=why.encode())
            libc, why_l = _ws_file(ctx, args.get("libc"), label="libc")
            if why_l:
                return render(tool="pwnkit", call=f"{mod}:{op}", exit_code=1, data=why_l.encode())
            if libc is not None and (mod, op) in _NEEDS_LIBC:
                params.setdefault("libc", str(libc))
            params.pop("binary", None)

            cmd = ["run", f"{mod}:{op}"]
            if binary is not None:
                cmd += ["-b", str(binary)]
            for k, v in params.items():
                if isinstance(v, bool):
                    v = "true" if v else "false"
                cmd += ["-p", f"{k}={_resolve_param(ctx, k, v)}"]
            if args.get("timeout") is not None:
                cmd += ["--timeout", str(int(timeout_f))]
            extra = args.get("extra")
            if isinstance(extra, list) and extra:
                extra_s = [str(x) for x in extra]
                if mod == "gdb" and op == "batch":
                    why = _validate_gdb_batch_extra(extra_s)
                    if why:
                        return render(tool="pwnkit", call=f"{mod}:{op}", exit_code=1,
                                      data=why.encode())
                cmd += ["--"] + extra_s

            rc, out, err, ms = _run_cli(home, cmd, timeout_f + 5)
            body = out + (f"\n--- stderr ---\n{err}" if err.strip() else "")
            call = f"run {mod}:{op}" + (f" {binary.name}" if binary else "")
            return render(tool="pwnkit", call=call, data=body.encode("utf-8"),
                          exit_code=rc, elapsed_ms=ms, art_sink=ctx.dump)

        return render(tool="pwnkit", call=action, exit_code=1,
                      data=f"未知 action：{action!r}（可用：brief / run / list / info）".encode())

    reg.add("pwnkit", SPEC, handler)


__all__ = ["register", "SPEC", "SNIPPET", "GUIDELINES", "find_home"]
