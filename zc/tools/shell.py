"""exec：执行 shell 命令。

逐块读 + 超限立即 kill：不能先 communicate() 再切，`yes` / `cat /dev/urandom`
会把内存打爆；而"只 set 标志不 kill"会让主线程等满 timeout——管道写满后子进程阻塞，
既不退出也不报错，一次空转就能把 kernel 的 budget.seconds 吃光。
"""
from __future__ import annotations

import os
import re
import subprocess
import threading
import time
from pathlib import Path
from typing import Callable

from . import wsl
from .output import MAX_MEM_BYTES, clean_env, kill_process_tree, render
from .registry import BuildContext, Registry

DEFAULT_TIMEOUT = 30
MAX_TIMEOUT = 600

_IS_WIN = os.name == "nt"

#: 平台自适应的系统提示片段：非 Windows 上不要再提 wsl=true，
#: 否则模型会照抄一个在本机必然报错的参数（实测白丢一步）。
SNIPPET = ("在工作区执行命令（cwd 就是工作区，可带 wsl=true 走 WSL）" if _IS_WIN
           else "在工作区执行命令（cwd 就是工作区；本机就是 Linux，直接跑 Linux 命令，不用 wsl 参数）")
GUIDELINES = [
    "输出被截断时会给出 artifacts 路径，需要细节再读那个文件。",
    "命令输出很大时先用 `| head -40` / `grep` 收窄（strings / objdump 整屏输出会挤占上下文、多花钱）。",
]

#: 「看起来只读」的命令白名单（第一个词）。只用于判断能否同批并发执行，不是安全边界。
_READONLY_CMDS = frozenset({
    "ls", "ll", "pwd", "cat", "head", "tail", "grep", "egrep", "fgrep", "rg", "wc",
    "file", "strings", "stat", "md5sum", "sha256sum", "xxd", "hexdump", "od",
    "objdump", "readelf", "nm", "ldd", "checksec", "which", "echo", "true", "date",
    "sort", "uniq", "cut", "tr", "sed", "du", "df", "id", "uname",
})
#: 写文件/改权限/起子进程/读 stdin 的特征 → 直接判非只读（保守，宁可不并行）
_WRITE_OP_RE = re.compile(
    r"(?<![<>&])>(?![>&])|>>|\btee\b|\bsed\s+-i\b|<<|\$\(|`"
    r"|\b(?:rm|mv|cp|chmod|chown|mkdir|rmdir|touch|ln|dd|truncate|kill|pkill|exec|su|sudo)\b"
    r"|(?:^|\s)-o\s*[\w./-]"
)
_SAFE_REDIR_RE = re.compile(r"\d?>\s*/dev/null|2>&1")


def _split_shell_segments(cmd: str) -> list[str]:
    """按未加引号的 ; | && || 换行 切段（引号里的 | 不算管道，如 grep -E 'a|b'）。"""
    segs: list[str] = []
    buf: list[str] = []
    quote = ""
    i = 0
    while i < len(cmd):
        ch = cmd[i]
        if quote:
            buf.append(ch)
            if ch == quote:
                quote = ""
            i += 1
            continue
        if ch in "'\"":
            quote = ch
            buf.append(ch)
            i += 1
            continue
        if ch in ";\n":
            segs.append("".join(buf))
            buf = []
            i += 1
            continue
        if ch == "|":
            segs.append("".join(buf))
            buf = []
            i += 2 if cmd[i:i + 2] == "||" else 1
            continue
        if ch == "&" and cmd[i:i + 2] == "&&":
            segs.append("".join(buf))
            buf = []
            i += 2
            continue
        buf.append(ch)
        i += 1
    segs.append("".join(buf))
    return segs


def _mask_quoted(cmd: str) -> str:
    """把引号里的内容换成 q（引号本身保留）：引号内是字面量，不该触发写操作判定。"""
    out: list[str] = []
    quote = ""
    for ch in cmd:
        if quote:
            if ch == quote:
                quote = ""
                out.append(ch)
            else:
                out.append("q")
            continue
        if ch in "'\"":
            quote = ch
        out.append(ch)
    return "".join(out)


def looks_readonly(command: str) -> bool:
    """命令是否「看起来只读」——只用于决定能否和同批其他只读调用并发执行。

    保守：任一段（引号外的 ; | && || 换行 切分）不在白名单、或引号外出现写重定向 /
    写命令 / heredoc / 子 shell 就 False（退回串行）。宁可少并行，不能并发写坏工作区。
    """
    cmd = str(command or "").strip()
    if not cmd:
        return False
    probe = _SAFE_REDIR_RE.sub(" ", cmd)
    if _WRITE_OP_RE.search(_mask_quoted(probe)):
        return False
    for seg in _split_shell_segments(probe):
        seg = seg.strip()
        if not seg:
            continue
        seg = re.sub(r"^(?:[A-Za-z_][A-Za-z0-9_]*=\S*\s+)+", "", seg)   # 跳过 FOO=bar 前缀
        word = seg.split(None, 1)[0].rsplit("/", 1)[-1]                  # /usr/bin/objdump → objdump
        if word not in _READONLY_CMDS:
            return False
    return True


def _shell_prefix(command: str) -> list[str] | str:
    if os.name == "nt":
        # Windows 必须整条返回字符串：Popen 拿到 str 就原样交给 CreateProcess；
        # 拿 list 会走 list2cmdline，把命令里的 `"` 逐个转义成 `\"`，
        # 而 cmd 不认 `\"` 转义——引号会原样漏进子进程参数里。
        # /s：不做 cmd 的引号剥除启发式，只剥最外层一对引号，中间原样透传——
        # 命令以引号开头（"C:\带空格\prog.exe" ...）或含嵌套引号时都不会散架。
        return f'cmd /s /c "{command}"'
    return ["/bin/sh", "-c", command]


def run_command(
    command: str,
    *,
    workspace: Path,
    timeout: float = DEFAULT_TIMEOUT,
    art_sink: Callable[[str, bytes], str] | None = None,
    wsl: bool = False,
    extra_env: dict[str, str] | None = None,
) -> str:
    """执行命令并渲染结果。art_sink 由 build() 注入，负责落盘并返回显示路径。

    wsl=True（仅 Windows）：直接走 `wsl.exe --cd <映射路径> -e [env K=V ...] sh -lc <command>`，
    不套 _shell_prefix——绕开 cmd /s /c 把引号毁掉的问题。
    extra_env（如本地夹具的 LD_PRELOAD / ZC_FAKE_FLAG）注入到被执行的命令环境里。
    """
    timeout = max(1.0, min(float(timeout or DEFAULT_TIMEOUT), float(MAX_TIMEOUT)))
    started = time.monotonic()
    call = command if len(command) <= 200 else command[:200] + "…"
    extra_env = {str(k): str(v) for k, v in (extra_env or {}).items() if str(k)}

    # 只有 Windows 才真的走 wsl.exe；POSIX 上即使模型带了 wsl=true 也直接本地跑，
    # 不报错浪费一步（本机本来就是 Linux）。
    use_wsl = bool(wsl and os.name == "nt")
    if use_wsl:
        inner: list[str] = (["env"] + [f"{k}={v}" for k, v in extra_env.items()]) if extra_env else []
        inner += ["sh", "-lc", command]
        argv: list[str] | str = wsl.wsl_argv(inner, cwd=workspace)
    else:
        argv = _shell_prefix(command)

    env = clean_env(dict(os.environ))
    if use_wsl and "SYSTEMROOT" in os.environ:
        # wsl.exe 依赖 SYSTEMROOT 才能连上 WSL 服务；clean_env 白名单里没有它，
        # 缺了会报「RPC 服务器不可用」（exit=-1，UTF-16 错误页）。
        env["SYSTEMROOT"] = os.environ["SYSTEMROOT"]
    if extra_env and not use_wsl:
        env.update(extra_env)
    popen_kwargs: dict = dict(
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        stdin=subprocess.DEVNULL,
        bufsize=0,
        start_new_session=True,
    )
    if not use_wsl:
        popen_kwargs["cwd"] = str(workspace)
    try:
        proc = subprocess.Popen(argv, **popen_kwargs)
    except FileNotFoundError:
        if use_wsl:
            return render(
                tool="exec", call=call, exit_code=1,
                data="[wsl] 找不到 wsl.exe —— 这台机器没装 WSL".encode(),
            )
        raise

    buf = bytearray()
    overflow = threading.Event()

    def _reader() -> None:
        try:
            while True:
                chunk = proc.stdout.read(65536)
                if not chunk:
                    return
                room = MAX_MEM_BYTES - len(buf)
                if room > 0:
                    buf.extend(chunk[:room])
                if len(chunk) > room:
                    # 立即杀：只 set 标志的话，子进程会阻塞在写管道上直到 timeout
                    overflow.set()
                    kill_process_tree(proc)
                    return
        except Exception:
            return

    t = threading.Thread(target=_reader, daemon=True)
    t.start()

    timed_out = False
    try:
        proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        kill_process_tree(proc)
        try:
            proc.wait(timeout=5)
        except Exception:
            pass
    deadline = time.monotonic() + 2.0
    t.join(timeout=max(0.0, deadline - time.monotonic()))
    try:
        if proc.stdout:
            proc.stdout.close()
    except Exception:
        pass

    elapsed_ms = int((time.monotonic() - started) * 1000)
    data = bytes(buf)

    note = None
    exit_code = proc.returncode
    if overflow.is_set():
        note = f"输出超过 {MAX_MEM_BYTES // (1024 * 1024)} MB，进程已被杀"
        exit_code = None
    elif timed_out:
        note = f"超时 {timeout:g}s，进程已被杀"
        exit_code = None

    return render(
        tool="exec",
        call=call,
        data=data,
        exit_code=exit_code,
        elapsed_ms=elapsed_ms,
        note=note,
        art_sink=art_sink,
    )


EXEC_SPEC = {
    "type": "function",
    "function": {
        "name": "exec",
        "description": (
            "在工作区为 cwd 执行 shell 命令（宿主权限，不是沙箱）。"
            "适合跑 nmap/sqlmap/binwalk/strings/grep/python 等。"
            + ("Windows 上需要 Linux 工具链 → wsl: true。" if _IS_WIN
               else "本机已是 Linux，直接执行 Linux 命令，不需要也不要传 wsl。")
            + "读大文件原文请用 read_file，不要用 cat。"
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "command": {"type": "string", "description": "要执行的命令"},
                "timeout": {"type": "integer",
                            "description": f"超时秒数，默认 {DEFAULT_TIMEOUT}，上限 {MAX_TIMEOUT}"},
                "wsl": {"type": "boolean",
                        "description": "Windows 上：在 WSL(Ubuntu) 的 sh -lc 里跑这条命令（自动把工作区映射成 /mnt/...，"
                                       "可用 objdump / gdb / llvm-objdump / 7z 等 Linux 工具）。非 Windows 无效。"},
            },
            "required": ["command"],
        },
    },
}


def register(reg: Registry, ctx: BuildContext) -> None:
    reg.add(
        "exec", EXEC_SPEC,
        lambda args: run_command(
            str(args.get("command") or ""),
            workspace=ctx.workspace,
            timeout=args.get("timeout") or DEFAULT_TIMEOUT,
            art_sink=ctx.dump,
            wsl=bool(args.get("wsl")),
            extra_env=ctx.extras.get("local_env"),
        ),
        # 只读命令（objdump/readelf/strings/ls/cat/grep…）可以和同批的其他只读调用并发；
        # 写文件/起子进程的命令仍是串行。
        safe_pred=lambda args: looks_readonly(str(args.get("command") or "")),
    )
