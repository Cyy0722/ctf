"""输出处理：截断、落盘、二进制检测、环境脱敏。

所有工具共用这套规则——输出直接进模型上下文，格式比实现更重要。
"""
from __future__ import annotations

import codecs
import os
import re
import signal
import subprocess
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

#: 单次命令留在内存里的上限，超过就 kill（防 yes / cat /dev/urandom 打爆内存）
MAX_MEM_BYTES = 2 * 1024 * 1024
#: 返回给模型的头 / 尾**字符数**。尾很重要：traceback、编译错误、最终结果都在尾部
#: 对齐 Pi：头 50KB（一次读入大段反汇编，免 sed 分页），尾 10KB。
#: 环境变量 ZC_TOOL_HEAD_CHARS / ZC_TOOL_TAIL_CHARS 可覆盖。
HEAD_CHARS = 50 * 1024
TAIL_CHARS = 10 * 1024
#: 返回给模型的**行数**上限（与字符上限先到先截）：50KB 短行也能到 6k+ 行，
#: 只按字节截会把上下文撑爆。环境变量 ZC_TOOL_MAX_LINES 可覆盖。
MAX_LINES = 2000
#: 二进制输出转 hexdump 的长度
HEXDUMP_BYTES = 2048
#: ANSI CSI/OSC 转义（颜色、光标移动）：gdb / objdump / clang 常带，进上下文纯属噪声
_ANSI_RE = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)?)")


def strip_ansi(text: str) -> str:
    """剥掉 ANSI 转义序列（对齐 Pi bash-executor 的 stripAnsi）。"""
    return _ANSI_RE.sub("", text)


def _env_chars(name: str, default: int) -> int:
    """读正整数环境变量覆盖值；没设 / 非法 / <=0 都用默认值。"""
    raw = os.environ.get(name)
    if not raw:
        return default
    try:
        val = int(str(raw).strip())
    except (TypeError, ValueError):
        return default
    return val if val > 0 else default


#: 分隔线。刻意不用 `----`（diff / grep / man 输出里到处都是，
#: 模型做正则或分段时容易误判工具输出结束）
_SEPARATOR = "═══ end ═══"

#: 白名单：只有这些前缀的环境变量会传给子进程。
#: 反过来做（黑名单）永远追不上新出现的密钥变量名（AWS_ACCESS_KEY_ID / DATABASE_URL / ...）。
ENV_ALLOW_PREFIX = (
    "PATH", "HOME", "LANG", "LC_ALL", "LC_CTYPE", "TERM", "USER", "USERNAME",
    "SHELL", "TMP", "TMPDIR", "TEMP", "XDG_", "PYTHON", "EDITOR", "PAGER",
    "NODE_", "GOPATH", "GOROOT", "VIRTUAL_ENV", "CONDA",
    "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY",
    # Windows 上 Python 启动需要这些定位配置文件/用户目录（不是密钥）
    "USERPROFILE", "APPDATA", "LOCALAPPDATA", "PROGRAMFILES", "SYSTEMROOT", "COMSPEC",
)
#: 白名单里若出现这些片段，仍然剔除（防 MYTOKEN_PATH 这类命名）
_SECRET_MARKERS = ("API_KEY", "APIKEY", "TOKEN", "SECRET", "PASSWORD", "PASSWD",
                   "CREDENTIAL", "PRIVATE")


def clean_env(env: dict[str, str], *, passthrough: bool | None = None) -> dict[str, str]:
    """只保留白名单变量的值，其余一律不传给子进程。

    不做这一步，模型一句 `exec: env` 就能把 API key / 数据库连接串 / SSH 私钥
    打进 JSONL 和上下文。黑名单不可靠：新供应商的变量名永远在你的名单之外。
    需要调试时设 `ZC_ENV_PASSTHROUGH=1`。
    """
    if passthrough is None:
        passthrough = env.get("ZC_ENV_PASSTHROUGH") == "1"
    if passthrough:
        return {k: v for k, v in env.items() if not k.upper().startswith("ZC_")}

    out: dict[str, str] = {}
    for k, v in env.items():
        ku = k.upper()
        if ku.startswith("ZC_"):
            continue
        if any(m in ku for m in _SECRET_MARKERS):
            continue
        if any(ku.startswith(p) for p in ENV_ALLOW_PREFIX):
            out[k] = v
    return out


def kill_process_tree(proc: subprocess.Popen | None) -> None:
    """杀掉子进程及其整个进程组/进程树（超时后防止 ./chal 之类孙进程成孤儿）。

    POSIX：子进程用 start_new_session=True 起（pgid=pid），直接 killpg。
    Windows：taskkill /T /F 杀进程树，再兜底 proc.kill()。
    """
    if proc is None:
        return
    if os.name == "nt":
        try:
            subprocess.run(
                ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                stdin=subprocess.DEVNULL, timeout=5,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
        except Exception:
            pass
        try:
            proc.kill()
        except Exception:
            pass
        return
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass


@dataclass
class CappedResult:
    """run_capped 的返回值（字段与 CompletedProcess 对齐，多了超限/超时标记）。"""
    returncode: int | None
    stdout: bytes = b""
    stderr: bytes = b""
    overflow: bool = False
    timed_out: bool = False


def run_capped(
    argv,
    *,
    timeout: float | None = None,
    cwd: str | None = None,
    env: dict[str, str] | None = None,
    stdin_bytes: bytes | None = None,
    max_bytes: int = MAX_MEM_BYTES,
) -> CappedResult:
    """跑子进程并分别捕获 stdout/stderr，单流超过 max_bytes 立即 kill。

    和 exec 的 shell 实现同一条思路：不能先 communicate() 再截断——
    `while True: print()` 会在 render() 之前就把内存打满。这里逐块读，
    超限立刻 kill 进程（只 set 标志不够：子进程会阻塞在管道写满上直到 timeout）。
    """
    kwargs: dict = dict(
        cwd=cwd,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        bufsize=0,
        start_new_session=True,
    )
    if stdin_bytes is None:
        kwargs["stdin"] = subprocess.DEVNULL
    else:
        kwargs["stdin"] = subprocess.PIPE
    proc = subprocess.Popen(argv, **kwargs)
    bufs = [bytearray(), bytearray()]
    overflow = threading.Event()
    limit = max(1, int(max_bytes))

    def _kill() -> None:
        kill_process_tree(proc)

    def _reader(stream, buf: bytearray) -> None:
        try:
            while True:
                chunk = stream.read(65536)
                if not chunk:
                    return
                room = limit - len(buf)
                if room > 0:
                    buf.extend(chunk[:room])
                if len(chunk) > max(room, 0):
                    overflow.set()
                    _kill()
                    return
        except Exception:
            return

    def _writer() -> None:
        try:
            if stdin_bytes:
                proc.stdin.write(stdin_bytes)   # type: ignore[union-attr]
                proc.stdin.flush()              # type: ignore[union-attr]
        except Exception:
            pass
        finally:
            try:
                proc.stdin.close()              # type: ignore[union-attr]
            except Exception:
                pass

    threads = [
        threading.Thread(target=_reader, args=(proc.stdout, bufs[0]), daemon=True),
        threading.Thread(target=_reader, args=(proc.stderr, bufs[1]), daemon=True),
    ]
    if stdin_bytes is not None:
        threads.append(threading.Thread(target=_writer, daemon=True))
    for t in threads:
        t.start()

    timed_out = False
    try:
        proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        _kill()
        try:
            proc.wait(timeout=5)
        except Exception:
            pass
    # 多个 reader 共享同一个 join deadline（不要每个 join(2) 串行累加）
    deadline = time.monotonic() + 2.0 if threads else 0.0
    for t in threads:
        t.join(timeout=max(0.0, deadline - time.monotonic()))
    for fh in (proc.stdout, proc.stderr, proc.stdin):
        try:
            if fh is not None:
                fh.close()
        except Exception:
            pass
    return CappedResult(
        returncode=proc.returncode,
        stdout=bytes(bufs[0]),
        stderr=bytes(bufs[1]),
        overflow=overflow.is_set(),
        timed_out=timed_out,
    )


def is_binary(data: bytes) -> bool:
    if not data:
        return False
    sample = data[:4096]
    if b"\x00" in sample:
        return True
    # 增量解码：尾部若正好截断一个多字节 UTF-8 字符，缓冲它而不是抛错。
    # 直接 sample.decode() 会把「合法文本恰好在采样边界被切断」误判成二进制，
    # 导致纯 JSON/中文输出整个变 hexdump（elf_evidence 的 payload 就踩过这个坑）。
    dec = codecs.getincrementaldecoder("utf-8")()
    try:
        dec.decode(sample)  # final=False：不完整尾序列只缓冲、不报错
    except UnicodeDecodeError:
        return True
    return False


def hexdump(data: bytes, limit: int = HEXDUMP_BYTES) -> str:
    chunk = data[:limit]
    lines = []
    for off in range(0, len(chunk), 16):
        row = chunk[off : off + 16]
        left = " ".join(f"{b:02x}" for b in row[:8])
        right = " ".join(f"{b:02x}" for b in row[8:])
        asc = "".join(chr(b) if 32 <= b < 127 else "." for b in row)
        lines.append(f"{off:08x}  {left:<23}  {right:<23}  |{asc}|")
    return "\n".join(lines)


def render(
    *,
    tool: str,
    call: str,
    data: bytes,
    exit_code: int | None = None,
    elapsed_ms: int | None = None,
    artifact: Path | str | None = None,
    note: str | None = None,
    art_sink: Callable[[str, bytes], str] | None = None,
) -> str:
    """把原始输出渲染成模型可读的字符串。

    形状：
        $ exec: ls -la
        exit=0 | 12 ms | 共 482 字节
        ═══ end ═══
        <内容>
        ═══ end ═══

    `art_sink(label, data) -> str`：输出超限且没有现成 artifact 时，由它落盘并返回
    显示路径。这样 list_dir / read_file 这类不经 shell 的工具也能给模型一个回溯路径。
    """
    total = len(data)
    binary = is_binary(data)

    parts = [f"$ {tool}: {call}"]

    status = []
    if exit_code is not None:
        status.append(f"exit={exit_code}")
    if elapsed_ms is not None:
        status.append(f"{elapsed_ms} ms")
    status.append(f"共 {total:,} 字节" + ("（二进制）" if binary else ""))
    if note:
        status.append(note)
    parts.append(" | ".join(status))
    parts.append(_SEPARATOR)

    head_chars = _env_chars("ZC_TOOL_HEAD_CHARS", HEAD_CHARS)
    tail_chars = _env_chars("ZC_TOOL_TAIL_CHARS", TAIL_CHARS)
    max_lines = _env_chars("ZC_TOOL_MAX_LINES", MAX_LINES)
    text = None
    if not binary:
        text = data.decode("utf-8", "replace")
        if "\x1b" in text:                 # 没 ESC 就不用跑整份正则（大输出常见）
            text = strip_ansi(text)
    too_many_lines = False
    if binary:
        truncated = total > HEXDUMP_BYTES
    else:
        src = text or ""
        # 先数 \n 短路：明显超行就不必为「数行数」建一份几十万行的 list
        too_many_lines = src.count("\n") > max_lines or len(src.splitlines()) > max_lines
        too_many_chars = len(src) > head_chars + tail_chars
        truncated = too_many_chars or too_many_lines

    # 没有现成 artifact 时，超限就自动落一份，保证模型总有路可回溯
    if truncated and artifact is None and art_sink is not None:
        try:
            artifact = art_sink(tool, data)
        except Exception:
            artifact = None

    if total == 0:
        parts.append("无输出")
    elif binary:
        body = hexdump(data)
        if truncated:
            tip = f"...[二进制只显示前 {HEXDUMP_BYTES} 字节"
            if artifact:
                tip += f"，全量见 {artifact}"
            tip += "]..."
            body += "\n" + tip
        parts.append(body)
    elif not truncated:
        parts.append(text or "")
    else:
        src = text or ""
        if too_many_lines:
            lines = src.splitlines(keepends=True)
            head_n = max(1, max_lines * 3 // 4)
            tail_n = max(0, max_lines - head_n)
            head = "".join(lines[:head_n])[:head_chars]
            tail = ("".join(lines[-tail_n:]) if tail_n else "")[-tail_chars:]
        else:
            head = src[:head_chars]
            tail = src[-tail_chars:]
        omitted = max(total - len(head.encode("utf-8")) - len(tail.encode("utf-8")), 0)
        tip = f"...[已截断 {omitted:,} 字节"
        if too_many_lines:
            tip += f"（超过 {max_lines} 行上限）"
        if artifact:
            tip += f"，全量见 {artifact}"
        tip += "]..."
        if artifact:
            tip += " 读该文件时用 grep -n 关键词 精准取行，别 sed 分页通读。"
        parts.append(head)
        parts.append(tip)
        parts.append(tail)

    parts.append(_SEPARATOR)
    return "\n".join(parts)
