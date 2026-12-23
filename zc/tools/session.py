"""session：pwn 交互会话（本地进程 / 远程 TCP）。

一个工具，action 选动作：

    session(action="start", command="./vuln" 或 argv=[...])  -> sid
    session(action="connect", host="1.2.3.4", port=1337)      -> sid
    session(action="send",  sid=..., text=... | hex=... | b64=..., newline=true)
    session(action="recv",  sid=..., timeout=1.0, wait="...")
    session(action="close", sid=...)
    session(action="list")

为什么要会话而不是 exec：
    `printf ... | ./vuln` 是一次性的，读不到「程序在等输入」这件事，也没法分阶段交互
    （先泄露 libc → 再发第二阶段 ROP）。session 能发送任意二进制载荷（含 \\x00），
    并读回程序输出。

执行位置：
    - Linux/macOS：本机直接起进程 / 连 TCP。
    - Windows：自动经 WSL(Ubuntu) 里的小桥（bridge.py）起进程 / 连 TCP —— 因为题目
      二进制是 Linux ELF，Windows 上跑不了。路径自动映射为 /mnt/<盘符>/...。

安全：和 exec 同一威胁模型（宿主权限、不是沙箱）。
"""
from __future__ import annotations

import base64
import json
import os
import shlex
import subprocess
import sys
import threading
from pathlib import Path

from . import files, wsl
from .output import render
from .registry import BuildContext, Registry, render_text

SNIPPET = "pwn 交互会话（本地进程 start / 远程 connect / send / recv / close）"
GUIDELINES = [
    "交互式程序（pwn 题）用 session：start 启动 ./vuln 或 connect 远程；二进制载荷用 hex 发。"
    "text 不会自动加换行——要发一行就带 \\n 或 newline=true。",
    "本地 start 默认用 PTY 伪终端（tty=true）：提示按行刷新、行为接近真终端；"
    "若程序需要纯管道行为可传 tty=false（大多数题不需要）。",
    "session 是串行有状态的：先 start/connect 拿 sid，再 send/recv；换题或重跑前 close 旧会话。",
]

SPEC = {
    "type": "function",
    "function": {
        "name": "session",
        "description": (
            "pwn 交互会话（本地 ELF 进程 / 远程 TCP 服务）。action: "
            "start（启动本地程序，给 command 或 argv；可带 env、cwd）｜ "
            "connect（连远程，给 host、port；可选 timeout）｜ "
            "send（发数据，给 sid + text 或 hex 或 b64；newline=true 追加 \\n）｜ "
            "recv（读输出，给 sid；可选 timeout 默认 1 秒、wait 子串出现即返回）｜ "
            "close（结束会话，给 sid）｜ list（列出会话）。"
            "二进制载荷（含 \\x00）用 hex/b64；text 按 UTF-8 编码。"
            "Windows 上自动经 WSL 执行。"
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "action": {"type": "string",
                           "enum": ["start", "connect", "send", "recv", "close", "list"],
                           "description": "要做什么"},
                "command": {"type": "string",
                            "description": "start: 如 ./vuln 或 \"python3 exp.py\"（按 shell 规则分词）"},
                "argv": {"type": "array", "items": {"type": "string"},
                         "description": "start: 显式 argv 列表（优先于 command，不经分词）"},
                "env": {"type": "object", "description": "start: 额外环境变量（字符串键值）"},
                "cwd": {"type": "string", "description": "start: 工作目录（相对工作区，默认工作区根）"},
                "tty": {"type": "boolean",
                        "description": "start: 是否用 PTY 伪终端（默认 true，提示按行刷新/像真终端）；false=普通管道"},
                "host": {"type": "string", "description": "connect: 远程主机"},
                "port": {"type": "integer", "description": "connect: 远程端口"},
                "timeout": {"type": "number",
                            "description": "recv: 读窗口秒数（默认 1，上限 30）；connect: 连接超时秒数"},
                "sid": {"type": "string", "description": "会话 id（start/connect 返回，如 s1）"},
                "text": {"type": "string", "description": "send: 按 UTF-8 发送的文本"},
                "hex": {"type": "string", "description": "send: 十六进制串，如 41414141"},
                "b64": {"type": "string", "description": "send: base64 编码的字节"},
                "newline": {"type": "boolean", "description": "send: 发送后是否补一个 \\n，默认 false"},
                "wait": {"type": "string", "description": "recv: 等到这个子串出现就提前返回"},
            },
            "required": ["action"],
        },
    },
}


class SessionError(RuntimeError):
    pass


class Bridge:
    """宿主侧的桥客户端：拉起 bridge.py（WSL 或本机 python3），行 JSON 往返。"""

    #: 单次请求等响应的时间上限（秒）。桥卡死（wsl.exe 起了但 python 不响应）时
    #: readline() 会永久阻塞，budget.seconds 也救不了（预算只在步间检查）——
    #: 必须自己设超时并 kill 重来。ZC_SESSION_TIMEOUT 可覆盖。
    DEFAULT_TIMEOUT = 30.0

    def __init__(self, workspace: Path, python_cmd: str | None = None):
        self.ws = Path(workspace).resolve()
        self.python_cmd = python_cmd
        self.proc: subprocess.Popen | None = None
        self._lock = threading.Lock()
        self._closed = False
        try:
            t = float(os.environ.get("ZC_SESSION_TIMEOUT") or self.DEFAULT_TIMEOUT)
        except (TypeError, ValueError):
            t = self.DEFAULT_TIMEOUT
        self.timeout = t if t > 0 else self.DEFAULT_TIMEOUT

    @staticmethod
    def _readline(stream, timeout: float) -> bytes | None:
        """带超时读一行：超时返回 None，管道异常/EOF 返回 b""。

        读操作在 daemon 线程里做，主线程只等 Event——超时后由调用方 _kill() 关掉管道，
        读线程会随之醒来退出，不会泄漏。
        """
        box: dict = {}
        done = threading.Event()

        def _reader() -> None:
            try:
                box["line"] = stream.readline()
            except Exception as exc:          # 管道被关 / 句柄已失效
                box["err"] = exc
            finally:
                done.set()

        threading.Thread(target=_reader, daemon=True).start()
        if not done.wait(timeout):
            return None
        if "err" in box:
            return b""
        return box.get("line", b"")

    def _argv(self, cwd: Path) -> list[str]:
        bridge = Path(__file__).resolve().parent / "pwn" / "bridge.py"
        if wsl.is_windows():
            return wsl.wsl_argv(["python3", wsl.to_wsl_path(bridge)], cwd=cwd)
        return [self.python_cmd or sys.executable, str(bridge)]

    def _start(self, cwd: Path) -> None:
        bridge = Path(__file__).resolve().parent / "pwn" / "bridge.py"
        if not bridge.is_file():
            raise SessionError(f"找不到会话桥脚本：{bridge}")
        env = wsl.build_env()
        kwargs: dict = dict(stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, env=env, bufsize=0)
        if not wsl.is_windows():
            kwargs["cwd"] = str(cwd)
        self.proc = subprocess.Popen(self._argv(cwd), **kwargs)

    def _ensure(self, cwd: Path) -> None:
        if self.proc is not None and self.proc.poll() is None:
            return
        self._start(cwd)

    def request(self, req: dict, *, cwd: Path | None = None) -> dict:
        if self._closed:
            return {"ok": False, "error": "会话桥已关闭"}
        with self._lock:
            target = Path(cwd) if cwd else self.ws
            try:
                self._ensure(target)
            except Exception as exc:
                return {"ok": False, "error": f"无法启动会话桥：{type(exc).__name__}: {exc}"}
            assert self.proc and self.proc.stdin and self.proc.stdout
            try:
                self.proc.stdin.write(json.dumps(req, ensure_ascii=True).encode("ascii") + b"\n")
                self.proc.stdin.flush()
            except (OSError, ValueError) as exc:
                self._kill()
                return {"ok": False, "error": f"会话桥写入失败：{exc}"}
            line = self._readline(self.proc.stdout, self.timeout)
            if line is None:
                self._kill()
                return {"ok": False,
                        "error": f"会话桥响应超时（{self.timeout:g}s 内没有返回），已重启桥"}
            if not line:
                self._kill()
                return {"ok": False, "error": "会话桥意外退出（无响应）"}
            try:
                resp = json.loads(line.decode("utf-8", "replace"))
            except json.JSONDecodeError as exc:
                return {"ok": False, "error": f"会话桥响应不是 JSON：{exc}"}
            return resp if isinstance(resp, dict) else {"ok": False, "error": "会话桥响应异常"}

    def _kill(self) -> None:
        proc, self.proc = self.proc, None
        if proc is None:
            return
        try:
            if proc.stdin:
                proc.stdin.close()
        except Exception:
            pass
        try:
            if proc.poll() is None:
                proc.kill()
            proc.wait(timeout=3)
        except Exception:
            pass
        try:
            if proc.stdout:
                proc.stdout.close()
        except Exception:
            pass

    def close(self) -> None:
        try:
            if self.proc is not None and self.proc.poll() is None:
                self.request({"op": "close_all"})
        except Exception:
            pass
        self._closed = True
        self._kill()


class SessionTool:
    def __init__(self, workspace: Path, session_env: dict[str, str] | None = None,
                 art_sink=None):
        self.ws = Path(workspace).resolve()
        self.session_env = {str(k): str(v) for k, v in (session_env or {}).items()}
        self.art_sink = art_sink
        self.bridge = Bridge(self.ws)

    def shutdown(self) -> None:
        self.bridge.close()

    # -- 小工具 ---------------------------------------------------------
    def _wsl_cwd(self, cwd: Path) -> str:
        return wsl.to_wsl_path(cwd) if wsl.is_windows() else str(cwd)

    # -- 各 action -------------------------------------------------------
    def start(self, args: dict) -> str:
        argv = args.get("argv")
        if argv is None:
            command = str(args.get("command") or "").strip()
            if not command:
                return render_text("session", "start 需要 command 或 argv", exit_code=1)
            try:
                argv = shlex.split(command)
            except ValueError as exc:
                return render_text("session", f"命令解析失败：{exc}", exit_code=1)
        if not isinstance(argv, list) or not argv:
            return render_text("session", "argv 必须是非空字符串列表", exit_code=1)
        argv = [str(a) for a in argv]

        cwd_rel = str(args.get("cwd") or "").strip()
        try:
            cwd = files.resolve(self.ws, cwd_rel or ".", deny=())
        except files.PathError as exc:
            return render_text("session", str(exc), exit_code=1)
        if not cwd.is_dir():
            return render_text("session", f"cwd 不存在：{cwd_rel}", exit_code=1)

        env: dict[str, str] = {}
        extra_env = args.get("env")
        if isinstance(extra_env, dict):
            env.update({str(k): str(v) for k, v in extra_env.items()})
        # runner 注入的（如 ZC_FLAG）优先级最高，模型传的 env 不能覆盖它
        env.update(self.session_env)

        resp = self.bridge.request({
            "op": "spawn",
            "argv": argv,
            "cwd": self._wsl_cwd(cwd),
            "env": env,
            "pty": bool(args.get("tty", True)),
        })
        if not resp.get("ok"):
            return render_text("session", f"启动失败：{resp.get('error')}",
                               call=" ".join(argv)[:70], exit_code=1)
        sid = str(resp.get("sid"))
        mode = "PTY" if resp.get("pty") else "管道"
        body = (f"已启动 {sid}（{mode}）：{' '.join(argv)}\n"
                f"用 session(action=\"recv\", sid={sid}) 读输出，"
                f"session(action=\"send\", sid={sid}, ...) 发输入。")
        return render_text("session", body, call=f"start {sid}", exit_code=0)

    def connect(self, args: dict) -> str:
        host = str(args.get("host") or "").strip()
        try:
            port = int(args.get("port") or 0)
        except (TypeError, ValueError):
            port = 0
        if not host or not (0 < port < 65536):
            return render_text("session", "connect 需要 host 和合法 port（1-65535）", exit_code=1)
        req = {"op": "connect", "host": host, "port": port}
        if args.get("timeout"):
            req["timeout"] = float(args.get("timeout"))
        resp = self.bridge.request(req)
        if not resp.get("ok"):
            return render_text("session", f"连接失败：{resp.get('error')}",
                               call=f"{host}:{port}", exit_code=1)
        sid = str(resp.get("sid"))
        body = (f"已连接 {sid}：{host}:{port}\n"
                f"用 session(action=\"recv\", sid={sid}) 读 banner，send 发数据。")
        return render_text("session", body, call=f"connect {sid}", exit_code=0)

    def send(self, args: dict) -> str:
        sid = str(args.get("sid") or "")
        if not sid:
            return render_text("session", "send 需要 sid", exit_code=1)
        if args.get("hex") is not None:
            try:
                data = bytes.fromhex("".join(str(args["hex"]).split()))
            except ValueError as exc:
                return render_text("session", f"hex 解析失败：{exc}", call=sid, exit_code=1)
        elif args.get("b64") is not None:
            try:
                data = base64.b64decode(str(args["b64"]))
            except Exception as exc:
                return render_text("session", f"b64 解析失败：{exc}", call=sid, exit_code=1)
        else:
            data = str(args.get("text") or "").encode("utf-8")
        if args.get("newline"):
            data += b"\n"
        if not data:
            return render_text("session", "没有要发送的内容（text/hex/b64 都为空）",
                               call=sid, exit_code=1)
        resp = self.bridge.request({
            "op": "send", "sid": sid,
            "data_b64": base64.b64encode(data).decode("ascii"),
        })
        if not resp.get("ok"):
            return render_text("session", f"发送失败：{resp.get('error')}", call=sid, exit_code=1)
        sent, total = int(resp.get("sent") or 0), int(resp.get("total") or len(data))
        note = None if sent == total else f"只写入了 {sent}/{total} 字节（管道缓冲已满或对端不读）"
        return render_text("session", f"已发送 {sent} 字节到 {sid}",
                           call=f"send {sid}", exit_code=0, note=note)

    def recv(self, args: dict) -> str:
        sid = str(args.get("sid") or "")
        if not sid:
            return render_text("session", "recv 需要 sid", exit_code=1)
        raw_timeout = args.get("timeout")
        try:
            timeout = 1.0 if raw_timeout in (None, "") else float(raw_timeout)
        except (TypeError, ValueError):
            timeout = 1.0
        if not (timeout >= 0):            # NaN / 负数 → 默认窗口
            timeout = 1.0
        timeout = min(timeout, 30.0)
        req = {"op": "recv", "sid": sid, "timeout": timeout}
        if args.get("wait"):
            req["wait"] = str(args["wait"])
        resp = self.bridge.request(req)
        if not resp.get("ok"):
            return render_text("session", f"读取失败：{resp.get('error')}", call=sid, exit_code=1)
        data = base64.b64decode(resp.get("data_b64") or "")
        bits = []
        if resp.get("eof"):
            bits.append("EOF")
        if resp.get("alive"):
            bits.append("运行中")
        else:
            ec = resp.get("exit_code")
            bits.append("已退出" + (f"（退出码 {ec}）" if ec is not None else ""))
        note = " | ".join(bits)
        if not data:
            return render_text(
                "session",
                "（这个时间窗口内没有读到输出：程序可能在等输入、已阻塞，或需要更长 timeout）",
                call=f"recv {sid}", exit_code=0, note=note,
            )
        return render(tool="session", call=f"recv {sid}", data=data,
                      exit_code=0, note=note, art_sink=self.art_sink)

    def close(self, args: dict) -> str:
        sid = str(args.get("sid") or "")
        if not sid:
            return render_text("session", "close 需要 sid", exit_code=1)
        resp = self.bridge.request({"op": "close", "sid": sid})
        if not resp.get("ok"):
            return render_text("session", str(resp.get("error") or "关闭失败"), call=sid, exit_code=1)
        return render_text("session", f"{sid} 已结束", call=f"close {sid}", exit_code=0)

    def list(self) -> str:
        resp = self.bridge.request({"op": "list"})
        if not resp.get("ok"):
            return render_text("session", str(resp.get("error") or "列会话失败"), exit_code=1)
        rows = resp.get("sessions") or []
        if not rows:
            return render_text("session", "（没有活动会话）", call="list", exit_code=0)
        lines = [f"{r.get('sid')}: kind={r.get('kind')} "
                 f"{'运行中' if r.get('alive') else '已结束'}"
                 f"{' EOF' if r.get('eof') else ''}" for r in rows]
        return render_text("session", "\n".join(lines), call="list", exit_code=0)

    def dispatch(self, args: dict) -> str:
        args = args if isinstance(args, dict) else {}
        action = str(args.get("action") or "").strip().lower()
        if action == "start":
            return self.start(args)
        if action == "connect":
            return self.connect(args)
        if action == "send":
            return self.send(args)
        if action == "recv":
            return self.recv(args)
        if action == "close":
            return self.close(args)
        if action == "list":
            return self.list()
        return render_text("session",
                           f"未知 action：{action}（可选 start / connect / send / recv / close / list）",
                           exit_code=1)


def register(reg: Registry, ctx: BuildContext) -> None:
    if wsl.is_windows() and not wsl.wsl_available():
        # 不注册：让 driver 的 system prompt 说明原因（模型不会瞎调一个必失败的工具）
        ctx.extras["session_unavailable"] = f"WSL 不可用（{wsl.wsl_why() or '未安装 WSL'}）"
        return
    tool = SessionTool(ctx.workspace, ctx.extras.get("session_env"), art_sink=ctx.dump)
    ctx.extras["session_tool"] = tool
    reg.add("session", SPEC, tool.dispatch)


__all__ = ["register", "SessionTool", "Bridge", "SPEC"]
