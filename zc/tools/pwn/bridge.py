"""pwn 会话桥：在 Linux 环境（POSIX 或 Windows 的 WSL）里管理进程/TCP 会话。

协议：stdin/stdout 上行 JSON（每行一个请求/响应），二进制数据 base64。
由 session.py 在宿主侧拉起；也可以单独调试：

    echo '{"op":"spawn","argv":["/bin/echo","hi"]}' | python3 bridge.py
    ...

请求：
  {"op":"ping"}
  {"op":"spawn","argv":[...],"cwd":"...","env":{...}}
  {"op":"connect","host":"...","port":1234,"timeout":5}
  {"op":"send","sid":"p1","data_b64":"..."}
  {"op":"recv","sid":"p1","timeout":1.0,"wait":"...","max_bytes":262144}
  {"op":"close","sid":"p1"}
  {"op":"list"}
  {"op":"close_all"}

纯标准库，Python 3.8+。
"""
from __future__ import annotations

import base64
import json
import os
import select
import signal
import socket
import subprocess
import sys
import time

try:                       # Linux/WSL：PTY 伪终端可用（Windows 本机不上桥，不影响）
    import pty as _pty
    import tty as _tty
    HAS_PTY = True
except Exception:          # pragma: no cover
    _pty = None
    _tty = None
    HAS_PTY = False

MAX_RECV = 256 * 1024
MAX_SEND_WAIT = 30.0


def _send_all(data: bytes, wait_writable, write, timeout: float = 5.0) -> int:
    """通用非阻塞发送循环：wait_writable(left)->bool 等可写，write(chunk)->int 真写。

    三种会话（管道 / PTY / socket）只差「等谁可写、往哪写」，循环本身共用这一份。
    """
    sent = 0
    end = time.monotonic() + max(0.1, min(float(timeout or 5.0), MAX_SEND_WAIT))
    while sent < len(data):
        left = end - time.monotonic()
        if left <= 0:
            break
        try:
            if not wait_writable(left):
                break
        except (OSError, ValueError):
            break
        try:
            n = write(data[sent:sent + 65536])
        except (BlockingIOError, InterruptedError):
            continue
        except OSError as exc:
            raise BrokenPipeError(str(exc)) from exc
        if n <= 0:
            break
        sent += n
    return sent


def _read_once(fd, timeout: float) -> tuple[bytes, bool]:
    """select + os.read 读一次：返回 (chunk, eof)。fd 可以是整数 fd 或带 fileno() 的对象。"""
    try:
        r, _, _ = select.select([fd], [], [], max(0.0, timeout))
    except (OSError, ValueError):
        return b"", True
    if not r:
        return b"", False
    try:
        chunk = os.read(fd.fileno() if hasattr(fd, "fileno") else fd, 65536)
    except (BlockingIOError, InterruptedError):
        return b"", False
    except OSError:
        return b"", True          # EIO：对端已退出 / 无 slave
    if not chunk:
        return b"", True
    return chunk, False


class ProcSession:
    kind = "proc"

    def __init__(self, argv: list[str], cwd: str | None = None,
                 env: dict | None = None):
        child_env = dict(os.environ)
        if env:
            child_env.update({str(k): str(v) for k, v in env.items()})
        self.proc = subprocess.Popen(
            [str(a) for a in argv],
            cwd=cwd or None,
            env=child_env,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            start_new_session=True,
            bufsize=0,
        )
        self.rfd = self.proc.stdout.fileno()
        self.wfd = self.proc.stdin.fileno()
        os.set_blocking(self.rfd, False)
        os.set_blocking(self.wfd, False)
        self.eof = False
        self.argv = [str(a) for a in argv]

    def send(self, data: bytes, timeout: float = 5.0) -> int:
        if self.eof:
            raise BrokenPipeError("进程已结束（EOF），无法继续写入")
        return _send_all(
            data,
            lambda left: bool(select.select([], [self.wfd], [], left)[1]),
            lambda chunk: os.write(self.wfd, chunk),
            timeout,
        )

    def read_once(self, timeout: float) -> tuple[bytes, bool]:
        return _read_once(self.rfd, timeout)

    def alive(self) -> bool:
        if self.eof:
            return False
        return self.proc.poll() is None

    def exit_code(self):
        return self.proc.poll()

    def close(self) -> None:
        self.eof = True
        for fh in (self.proc.stdin, self.proc.stdout):
            try:
                if fh is not None:
                    fh.close()
            except Exception:
                pass
        if self.proc.poll() is None:
            try:
                os.killpg(self.proc.pid, signal.SIGKILL)
            except Exception:
                try:
                    self.proc.kill()
                except Exception:
                    pass
        try:
            self.proc.wait(timeout=2)
        except Exception:
            pass


class PtyProcSession:
    """PTY 版本地进程会话（对齐 cici pty_session）：stdout 是 tty → 提示按行刷新；
    raw 模式关掉回显/行缓冲，二进制载荷（含 \\x00）原样送达。"""

    kind = "pty"

    def __init__(self, argv: list[str], cwd: str | None = None,
                 env: dict | None = None):
        if not HAS_PTY:
            raise RuntimeError("PTY 不可用（需要 POSIX）")
        child_env = dict(os.environ)
        if env:
            child_env.update({str(k): str(v) for k, v in env.items()})
        master, slave = _pty.openpty()
        try:
            _tty.setraw(slave)
            _tty.setraw(master)
        except Exception:
            pass
        try:
            self.proc = subprocess.Popen(
                [str(a) for a in argv],
                cwd=cwd or None,
                env=child_env,
                stdin=slave,
                stdout=slave,
                stderr=slave,
                start_new_session=True,
                close_fds=True,
                bufsize=0,
            )
        finally:
            try:
                os.close(slave)
            except OSError:
                pass
        self.master = master
        self.rfd = master
        self.wfd = master
        os.set_blocking(master, False)
        self.eof = False
        self.argv = [str(a) for a in argv]

    def send(self, data: bytes, timeout: float = 5.0) -> int:
        if self.eof:
            raise BrokenPipeError("进程已结束（EOF），无法继续写入")
        return _send_all(
            data,
            lambda left: bool(select.select([], [self.wfd], [], left)[1]),
            lambda chunk: os.write(self.wfd, chunk),
            timeout,
        )

    def read_once(self, timeout: float) -> tuple[bytes, bool]:
        return _read_once(self.rfd, timeout)

    def alive(self) -> bool:
        if self.eof:
            return False
        return self.proc.poll() is None

    def exit_code(self):
        return self.proc.poll()

    def close(self) -> None:
        self.eof = True
        try:
            os.close(self.master)
        except OSError:
            pass
        if self.proc.poll() is None:
            try:
                os.killpg(self.proc.pid, signal.SIGKILL)
            except Exception:
                try:
                    self.proc.kill()
                except Exception:
                    pass
        try:
            self.proc.wait(timeout=2)
        except Exception:
            pass


class SocketSession:
    kind = "socket"

    def __init__(self, host: str, port: int, timeout: float = 5.0):
        self.host, self.port = str(host), int(port)
        self.sock = socket.create_connection((self.host, self.port), timeout=timeout)
        self.sock.setblocking(False)
        self.eof = False
        self._alive = True

    def send(self, data: bytes, timeout: float = 5.0) -> int:
        if self.eof:
            raise BrokenPipeError("连接已关闭，无法继续写入")
        return _send_all(
            data,
            lambda left: bool(select.select([], [self.sock], [], left)[1]),
            self.sock.send,
            timeout,
        )

    def read_once(self, timeout: float) -> tuple[bytes, bool]:
        return _read_once(self.sock, timeout)

    def alive(self) -> bool:
        return self._alive and not self.eof

    def exit_code(self):
        return None

    def close(self) -> None:
        self.eof = True
        self._alive = False
        try:
            self.sock.close()
        except Exception:
            pass


def recv_loop(sess, timeout: float = 1.0, wait: str | None = None,
              max_bytes: int = MAX_RECV) -> tuple[bytes, bool]:
    """在 timeout 秒窗口内尽量读；wait 出现提前返回；EOF 立即返回。"""
    try:
        win = float(timeout if timeout is not None else 1.0)
    except (TypeError, ValueError):
        win = 1.0
    win = max(0.0, min(win, 30.0))
    end = time.monotonic() + win
    out = bytearray()
    needle = wait.encode("utf-8", "replace") if wait else None
    eof = False
    if sess.eof:
        return b"", True
    if win <= 0:
        # timeout=0：只做一次零等待的非阻塞读，有多少拿多少，不等
        chunk, is_eof = sess.read_once(0.0)
        if chunk:
            out += chunk
        if is_eof:
            eof = True
            sess.eof = True
        return bytes(out[:max_bytes]), eof
    while len(out) < max_bytes:
        if needle and needle in out:
            break
        left = end - time.monotonic()
        if left <= 0:
            break
        chunk, is_eof = sess.read_once(left)
        if chunk:
            out += chunk
            continue
        if is_eof:
            eof = True
            break
        break                       # select 超时：窗口内没有更多数据
    if eof:
        sess.eof = True
    return bytes(out[:max_bytes]), eof


class Hub:
    def __init__(self) -> None:
        self.sessions: dict[str, object] = {}
        self._seq = 0

    def _new_sid(self) -> str:
        self._seq += 1
        return f"s{self._seq}"

    def handle(self, req: dict) -> dict:
        op = str(req.get("op") or "").strip().lower()
        try:
            if op == "ping":
                return {"ok": True, "python": sys.version.split()[0],
                        "cwd": os.getcwd()}
            if op == "spawn":
                return self._spawn(req)
            if op == "connect":
                return self._connect(req)
            if op == "send":
                return self._send(req)
            if op == "recv":
                return self._recv(req)
            if op == "close":
                return self._close(req)
            if op == "list":
                return self._list()
            if op == "close_all":
                for sid in list(self.sessions):
                    self._close({"sid": sid})
                return {"ok": True}
            return {"ok": False, "error": f"未知 op：{op}"}
        except Exception as exc:          # 任何异常都转成错误响应，桥本身不崩
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def _spawn(self, req: dict) -> dict:
        argv = req.get("argv") or []
        if isinstance(argv, str):
            argv = [argv]
        if not argv:
            return {"ok": False, "error": "argv 为空"}
        use_pty = bool(req.get("pty"))
        sess = None
        pty_used = False
        if use_pty:
            try:
                sess = PtyProcSession(argv, req.get("cwd") or None, req.get("env") or None)
                pty_used = True
            except Exception:
                sess = None
        if sess is None:
            sess = ProcSession(argv, req.get("cwd") or None, req.get("env") or None)
        sid = self._new_sid()
        self.sessions[sid] = sess
        return {"ok": True, "sid": sid, "pid": sess.proc.pid, "argv": sess.argv,
                "pty": pty_used}

    def _connect(self, req: dict) -> dict:
        host = str(req.get("host") or "").strip()
        if not host:
            return {"ok": False, "error": "缺少 host"}
        port = int(req.get("port") or 0)
        if not (0 < port < 65536):
            return {"ok": False, "error": f"非法端口：{port}"}
        sess = SocketSession(host, port, timeout=float(req.get("timeout") or 5.0))
        sid = self._new_sid()
        self.sessions[sid] = sess
        return {"ok": True, "sid": sid, "host": host, "port": port}

    def _get(self, req: dict):
        sid = str(req.get("sid") or "")
        sess = self.sessions.get(sid)
        if sess is None:
            avail = ", ".join(self.sessions) or "无"
            return sid, None, {"ok": False, "error": f"没有会话 {sid}（可用的：{avail}）"}
        return sid, sess, None

    def _send(self, req: dict) -> dict:
        sid, sess, err = self._get(req)
        if err:
            return err
        raw = req.get("data_b64") or ""
        data = base64.b64decode(raw) if raw else b""
        if not data:
            return {"ok": False, "error": "没有要发送的内容"}
        try:
            n = sess.send(data)
        except BrokenPipeError as exc:
            return {"ok": False, "error": f"写入失败：{exc}"}
        return {"ok": True, "sid": sid, "sent": n, "total": len(data)}

    def _recv(self, req: dict) -> dict:
        sid, sess, err = self._get(req)
        if err:
            return err
        try:
            timeout = float(req.get("timeout", 1.0))
        except (TypeError, ValueError):
            timeout = 1.0
        try:
            max_bytes = int(req.get("max_bytes") or MAX_RECV)
        except (TypeError, ValueError):
            max_bytes = MAX_RECV
        max_bytes = max(1, min(max_bytes, MAX_RECV))
        data, eof = recv_loop(sess, timeout, req.get("wait") or None, max_bytes)
        return {
            "ok": True,
            "sid": sid,
            "data_b64": base64.b64encode(data).decode("ascii"),
            "bytes": len(data),
            "eof": bool(eof),
            "alive": bool(sess.alive()),
            "exit_code": sess.exit_code(),
        }

    def _close(self, req: dict) -> dict:
        sid = str(req.get("sid") or "")
        sess = self.sessions.pop(sid, None)
        if sess is None:
            return {"ok": False, "error": f"没有会话 {sid}"}
        try:
            sess.close()
        except Exception:
            pass
        return {"ok": True, "sid": sid}

    def _list(self) -> dict:
        rows = []
        for sid, sess in self.sessions.items():
            rows.append({"sid": sid, "kind": getattr(sess, "kind", "?"),
                         "alive": bool(sess.alive()), "eof": bool(sess.eof)})
        return {"ok": True, "sessions": rows}


def main() -> int:
    hub = Hub()
    out = sys.stdout.buffer
    for raw_line in sys.stdin.buffer:
        line = raw_line.strip()
        if not line:
            continue
        try:
            req = json.loads(line.decode("utf-8"))
        except Exception as exc:
            resp = {"ok": False, "error": f"请求不是合法 JSON：{exc}"}
        else:
            if not isinstance(req, dict):
                resp = {"ok": False, "error": "请求必须是 JSON 对象"}
            else:
                resp = hub.handle(req)
        try:
            out.write(json.dumps(resp, ensure_ascii=True).encode("ascii") + b"\n")
            out.flush()
        except (BrokenPipeError, OSError):
            break
    try:
        hub.handle({"op": "close_all"})
    except Exception:
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
