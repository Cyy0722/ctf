"""本地 JSON API + 前端工作台（ui/ 目录）。

  GET  /                      前端工作台 index.html（注入 token / root 等启动配置）
  GET  /ui/<file>             前端静态资源（app.js / style.css）
  GET  /health                健康检查（匿名，但只回最小信息）
  GET  /modules               模块与动作清单（需令牌）
  GET  /modules/<id>          单个模块（需令牌）
  GET  /openapi.json          机器可读描述（需令牌）
  POST /brief                 证据层：只读解析 -> 事实/未知/假设（需令牌）
  POST /run                   执行动作（需令牌）

安全边界（默认值都是最严的）：

  * 默认只监听 127.0.0.1；Host 头必须是本机名，挡 DNS rebinding
  * 所有 POST 必须带 `X-PwnKit-Token`，令牌在启动时生成并打印
    （或 --token 指定、PWNKIT_API_TOKEN 提供）
  * POST 必须是 `Content-Type: application/json`，并且不允许跨站 Origin
    —— 这两条一起挡掉"恶意网页用 text/plain 简单请求打本机"
  * `pwntools:exec/script`、`gdb:debug/attach/server`、`ida:gui` 属"任意代码执行"，
    默认禁止，必须显式 --allow-dangerous
  * `allow_write` 只对本次请求生效，不再改动进程级配置
  * 连接有读写超时、请求体有上限、并发有上限（半截 body 打不死服务）
"""
from __future__ import annotations

import hmac
import json
import os
import secrets
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from .config import ConfigError, GlobalConfig, Module
from .runner import (DANGEROUS_ACTIONS, GuardError, RunError, action_is_dangerous,
                     build_plan, execute, merge_binary, resolve_params)

MAX_BODY = 256 * 1024          # JSON 请求体上限
MAX_UPLOAD = 64 * 1024 * 1024  # 附件上传上限（binary / libc）
UPLOAD_DIR_NAME = "uploads"    # 上传的附件落到 <project_root>/uploads/
DRAFT_DIR_NAME = "work/drafts" # exp 草稿落到 <project_root>/work/drafts/
REQUEST_TIMEOUT = 15           # 连接读写超时（秒），挡半截 body
MAX_CONCURRENCY = 4            # 同时执行的动作数
MAX_JOB_TIMEOUT = 600          # 客户端可指定的最大执行时长
LOCAL_HOSTS = {"127.0.0.1", "localhost", "::1", "[::1]"}

# 这些动作等价于"任意代码执行 / 任意 GUI 操作"，API 默认不给（名单在 runner 里统一维护）
DANGEROUS = DANGEROUS_ACTIONS


def _redact(text: str, cfg: GlobalConfig) -> str:
    """把本机绝对路径换成占位符，避免 /run 响应泄露目录结构。"""
    out = str(text)
    for needle, repl in ((str(cfg.root), "<root>"), (str(Path.home()), "<home>")):
        if needle and needle in out:
            out = out.replace(needle, repl)
    return out


def _redact_obj(obj: Any, cfg: GlobalConfig) -> Any:
    """递归脱敏：dict/list/str 都要走到。

    以前只对顶层做 payload.pop("env")，但 Result.as_dict() 把东西都放在 "plan" 里，
    于是 env 和绝对路径一直在响应里——这是"脱敏层级写错"。
    """
    if isinstance(obj, dict):
        return {k: _redact_obj(v, cfg) for k, v in obj.items()
                if k not in {"env"}}          # 环境变量整个不出响应
    if isinstance(obj, list):
        return [_redact_obj(v, cfg) for v in obj]
    if isinstance(obj, str):
        return _redact(obj, cfg)
    return obj


def _module_payload(mod: Module, cfg: GlobalConfig) -> dict[str, Any]:
    return {
        "id": mod.id,
        "name": mod.name,
        "version": mod.version,
        "backend": mod.backend,
        "desc": mod.desc,
        "tags": mod.tags,
        "actions": [
            {
                "id": a.id,
                "desc": a.desc,
                "usage": a.usage,
                "interactive": a.interactive,
                "mutating": a.mutating,
                "dangerous": action_is_dangerous(mod.id, a),
                "timeout": a.timeout,
                "cwd": a.cwd,
                "isolate": a.isolate,
                "params": [
                    {
                        "name": p.name,
                        "type": p.type,
                        "required": p.required,
                        "default": p.default,
                        "desc": p.desc,
                        "choices": p.choices,
                    }
                    for p in a.params
                ],
            }
            for a in mod.actions.values()
        ],
    }


class Handler(BaseHTTPRequestHandler):
    server_version = "pwnkit/1.0"
    cfg: GlobalConfig
    mods: dict[str, Module]
    token: str = ""
    allow_remote: bool = False
    allow_dangerous: bool = False
    ui_dir: str = ""
    boot: dict[str, Any] = {}
    sem: threading.Semaphore = threading.Semaphore(MAX_CONCURRENCY)

    # ---- 基础设施 ----
    def setup(self) -> None:
        super().setup()
        # 没有超时的话，一个只发半个 body 的连接就能永久占住一个线程
        self.connection.settimeout(REQUEST_TIMEOUT)

    def log_message(self, fmt: str, *args: Any) -> None:
        print(f"[api] {self.address_string()} {fmt % args}")

    def _send(self, code: int, payload: dict[str, Any]) -> None:
        body = json.dumps(payload, ensure_ascii=False, indent=2).encode("utf-8")
        try:
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass          # 客户端先断开不算错误，别把 traceback 打到日志

    def _error(self, code: int, msg: str, **extra: Any) -> None:
        self._send(code, {"ok": False, "error": msg, **extra})

    def _send_raw(self, code: int, body: bytes, ctype: str) -> None:
        try:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-cache")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    # ---- 前端（ui/ 目录，纯静态；index.html 注入一次性启动配置）----
    _STATIC = {
        ".js": "application/javascript; charset=utf-8",
        ".css": "text/css; charset=utf-8",
        ".html": "text/html; charset=utf-8",
        ".svg": "image/svg+xml",
        ".png": "image/png",
        ".ico": "image/x-icon",
        ".json": "application/json; charset=utf-8",
        ".map": "application/json; charset=utf-8",
        ".woff2": "font/woff2",
    }

    def _serve_ui(self, name: str) -> None:
        """从 ui_dir 里读文件；index.html 把 boot 配置（token/root 等）注入进去。"""
        from pathlib import Path as _P
        base = _P(self.ui_dir).resolve()
        rel = (name or "index.html").lstrip("/")
        target = (base / rel).resolve()
        if base != target and base not in target.parents:
            self._error(404, "文件不存在")
            return
        if not target.is_file():
            self._error(404, f"前端文件不存在：{rel}")
            return
        data = target.read_bytes()
        if target.name == "index.html" and b"<!--PWNKIT_BOOT-->" in data:
            boot = ("<script>window.__PWNKIT_BOOT__ = "
                    + json.dumps(self.boot, ensure_ascii=False) + ";</script>")
            data = data.replace(b"<!--PWNKIT_BOOT-->", boot.encode("utf-8"))
        ctype = self._STATIC.get(target.suffix.lower(), "application/octet-stream")
        self._send_raw(200, data, ctype)

    # ---- 访问控制 ----
    def _allowed_origins(self) -> set[str]:
        """本服务自己的 origin 集合（scheme://host:port），端口必须是本服务端口。

        只比主机名是错的：本机 3000 端口上的恶意页面同样是 localhost，
        但它是**另一个 origin**，必须拒。
        """
        port = self.server.server_address[1]
        names = {"127.0.0.1", "localhost", "[::1]"}
        return {f"http://{n}:{port}" for n in names} | {f"http://{n}" for n in names if port == 80}

    @staticmethod
    def _host_name(raw: str) -> str:
        """从 Host 头取主机名：支持 [::1]:8765 / 127.0.0.1:8765 / localhost"""
        h = (raw or "").strip().lower()
        if h.startswith("["):                      # IPv6 字面量
            return h.split("]", 1)[0] + "]"
        return h.rsplit(":", 1)[0] if h.count(":") == 1 else h

    def _deny_reason(self, need_token: bool) -> str | None:
        raw_host = self.headers.get("Host")
        if not raw_host:
            if not self.allow_remote:
                return "缺少 Host 头（HTTP/1.1 必填）"
            host = ""
        else:
            host = self._host_name(raw_host)
        if not self.allow_remote and host not in LOCAL_HOSTS:
            return f"Host 不在白名单：{host!r}（挡 DNS rebinding；要放开用 --allow-remote）"

        origin = self.headers.get("Origin")
        if origin and not self.allow_remote:
            normalized = origin.rstrip("/").lower()
            if normalized not in self._allowed_origins():
                return (f"拒绝跨站请求：Origin={origin}"
                        f"（本服务只接受 {sorted(self._allowed_origins())}）")

        if need_token:
            got = self.headers.get("X-PwnKit-Token") or ""
            if not got or not hmac.compare_digest(got, self.token):
                return "缺少或错误的 X-PwnKit-Token（启动时会打印，或见 ~/.pwnkit/api-token）"
        return None

    def _read_json(self) -> dict[str, Any]:
        ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
        if ctype != "application/json":
            raise ValueError(f"Content-Type 必须是 application/json（收到 {ctype or '空'}）")
        length = int(self.headers.get("Content-Length") or 0)
        if length <= 0:
            return {}
        if length > MAX_BODY:
            raise ValueError(f"请求体过大（上限 {MAX_BODY} 字节）")
        data = json.loads(self.rfile.read(length).decode("utf-8") or "{}")
        if not isinstance(data, dict):
            raise ValueError("请求体需要 JSON 对象")
        return data

    # ---- 路由 ----
    def do_GET(self) -> None:  # noqa: N802
        path = urlparse(self.path).path.rstrip("/") or "/"
        if path == "/health":
            # 匿名可读，但只回最小信息（原来会把 root 绝对路径吐出去）
            self._send(200, {"ok": True, "modules": len(self.mods), "time": time.time()})
            return

        # 前端页面 / 静态资源：不要 token（同一浏览器本机访问），但 Host/Origin 照查
        if path in {"/", "/ui"} or path.startswith("/ui/"):
            reason = self._deny_reason(need_token=False)
            if reason:
                self._error(403, reason)
                return
            if not self.ui_dir:
                self._error(404, "没有配置前端目录（ui/）")
                return
            self._serve_ui("index.html" if path in {"/", "/ui"} else path[4:])
            return

        reason = self._deny_reason(need_token=True)
        if reason:
            self._error(403, reason)
            return

        if path in {"/modules"}:
            self._send(200, {"ok": True, "modules": [
                _module_payload(m, self.cfg) for m in self.mods.values()]})
            return
        if path.startswith("/modules/"):
            mid = path.split("/", 2)[2]
            mod = self.mods.get(mid)
            if not mod:
                self._error(404, f"没有模块 {mid}", available=list(self.mods))
                return
            self._send(200, {"ok": True, "module": _module_payload(mod, self.cfg)})
            return
        if path == "/openapi.json":
            self._send(200, _openapi(self.mods))
            return
        self._error(404, "未知路径", paths=["/", "/ui/<file>", "/health", "/modules",
                                            "/modules/<id>", "/openapi.json",
                                            "POST /run", "POST /brief"])

    # ---- 附件上传 / 远程探测 / exp 草稿 ----
    @staticmethod
    def _safe_name(raw: str, default: str = "upload.bin", max_len: int = 80) -> str:
        import re as _re
        name = (raw or "").replace("\\", "/").rsplit("/", 1)[-1].strip()
        name = _re.sub(r"[^A-Za-z0-9._+-]", "_", name).strip("._") or default
        return name[:max_len]

    def _do_upload(self) -> None:
        """POST /upload（原始字节体）: 把浏览器里选的附件存到 <project_root>/uploads/。
        头：X-PwnKit-Filename: 文件名（可 URL 编码）
        """
        from pathlib import Path as _P
        from urllib.parse import unquote as _unq
        name = self._safe_name(_unq(self.headers.get("X-PwnKit-Filename") or "upload.bin"))
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            self._error(400, "Content-Length 非法")
            return
        if length <= 0:
            self._error(400, "空文件")
            return
        if length > MAX_UPLOAD:
            self._error(413, f"文件过大（{length} 字节，上限 {MAX_UPLOAD // (1024 * 1024)} MB）")
            return
        data = self.rfile.read(length)
        if len(data) != length:
            self._error(400, "上传中断")
            return
        import hashlib as _h
        digest = _h.sha256(data).hexdigest()
        up_dir = _P(self.cfg.project_root) / UPLOAD_DIR_NAME
        up_dir.mkdir(parents=True, exist_ok=True)

        # 平台附件常常是 zip（里面是 chal / libc.so.6 / ld-linux）：安全解压并挑候选
        if name.lower().endswith(".zip") or data[:4] == b"PK\x03\x04":
            res = self._extract_zip_upload(data, digest[:8], name, up_dir)
            if res is None:
                self._error(400, "zip 解析失败或不安全（路径穿越 / 过大）")
                return
            self._send(200, {"ok": True, "kind": "zip", "name": name, "size": len(data),
                             "sha256": digest, **res})
            return

        dest = up_dir / f"{digest[:8]}_{name}"
        try:
            dest.write_bytes(data)
            try:
                dest.chmod(dest.stat().st_mode | 0o111)
            except OSError:
                pass
        except OSError as exc:
            self._error(500, f"写入失败：{exc}")
            return
        self._send(200, {"ok": True, "path": str(dest), "name": name,
                         "size": len(data), "sha256": digest})

    @staticmethod
    def _classify_upload_file(path) -> str:
        """粗分类：binary（可执行 PIE/EXEC）/ libc（SONAME 或名字带 libc）/ ld / elf / other"""
        try:
            from .evidence import elfread
            e = elfread.load(path)
        except Exception:  # noqa: BLE001
            return "other"
        base = path.name.lower()
        if e.soname.startswith("libc") or (base.startswith("libc") and e.etype == 3):
            return "libc"
        if base.startswith("ld-") or base.startswith("ld-linux") or base.startswith("ld.so"):
            return "ld"
        if e.etype in (2, 3) and e.has_interp and not e.soname:
            return "binary"
        if e.etype == 2:
            return "binary"
        return "elf"

    def _extract_zip_upload(self, data: bytes, tag: str, zip_name: str, up_dir) -> dict | None:
        import io as _io
        import zipfile as _zip
        from pathlib import Path as _P
        MAX_TOTAL = 256 * 1024 * 1024
        MAX_ENTRIES = 400
        stem = _P(zip_name).stem or "attach"
        stem = self._safe_name(stem, "attach", 48)
        out_dir = up_dir / f"{tag}_{stem}"
        files: list[dict] = []
        total = 0
        try:
            zf = _zip.ZipFile(_io.BytesIO(data))
        except Exception:  # noqa: BLE001
            return None
        base = out_dir.resolve()
        with zf:
            infos = [i for i in zf.infolist() if not i.is_dir()]
            if len(infos) > MAX_ENTRIES:
                return None
            for info in infos:
                nm = info.filename.replace("\\", "/")
                if nm.startswith("/") or ".." in nm.split("/") or nm.startswith("__MACOSX/"):
                    continue
                target = (out_dir / nm).resolve()
                if base != target and base not in target.parents:
                    return None
                if info.file_size > 64 * 1024 * 1024:
                    continue
                total += info.file_size
                if total > MAX_TOTAL:
                    return None
                try:
                    blob = zf.read(info)
                except Exception:  # noqa: BLE001
                    continue
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(blob)
                try:
                    target.chmod(target.stat().st_mode | 0o111)
                except OSError:
                    pass
                kind = self._classify_upload_file(target)
                files.append({"name": nm, "path": str(target), "size": len(blob), "kind": kind})
        if not files:
            return None
        binary = next((f["path"] for f in files if f["kind"] == "binary"), None)
        libc = next((f["path"] for f in files if f["kind"] == "libc"), None)
        ld = next((f["path"] for f in files if f["kind"] == "ld"), None)
        return {"dir": str(out_dir), "files": files, "binary": binary, "libc": libc, "ld": ld}

    def _do_probe(self, body: dict[str, Any]) -> None:
        """POST /probe {address} -> 解析 host:port（也接受 "nc host port" / "host port"），
        TCP 连一下，返回耗时与 banner（前 1KB 可打印字符）。"""
        import re as _re
        import socket as _sock
        import time as _time
        raw = body.get("address")
        if not isinstance(raw, str) or not raw.strip():
            self._error(400, "address 必须是非空字符串，例如 1.2.3.4:9999 或 nc host port")
            return
        timeout = body.get("timeout", 3.0)
        try:
            timeout = float(timeout)
        except (TypeError, ValueError):
            timeout = 3.0
        timeout = max(0.3, min(timeout, 15.0))
        text = raw.strip()
        if text.lower().startswith("nc "):
            text = text[3:].strip()
        text = text.replace(",", " ")
        host = port = ""
        m = _re.match(r"^\[?([^\]\s]+)\]?:(\d{1,5})$", text)
        if m:
            host, port = m.group(1), m.group(2)
        else:
            parts = text.split()
            if len(parts) >= 2:
                host, port = parts[0], parts[1]
        try:
            pnum = int(port)
            if not (1 <= pnum <= 65535):
                raise ValueError
        except ValueError:
            self._error(400, f"解析不出 host:port（收到 {raw!r}）")
            return
        t0 = _time.time()
        try:
            info = _sock.getaddrinfo(host, pnum, type=_sock.SOCK_STREAM)[0]
            ip = info[4][0]
            sk = _sock.socket(info[0], _sock.SOCK_STREAM)
            sk.settimeout(timeout)
            try:
                sk.connect(info[4])
                ms = int((_time.time() - t0) * 1000)
                banner = b""
                sk.settimeout(min(0.6, timeout))
                try:
                    banner = sk.recv(1024)
                except (TimeoutError, OSError):
                    banner = b""
            finally:
                sk.close()
            printable = "".join(chr(c) if 32 <= c < 127 else ("\n" if c == 10 else ".") for c in banner)
            self._send(200, {"ok": True, "host": host, "port": pnum, "ip": ip,
                             "connect_ms": ms, "banner": printable[:1024], "reachable": True})
        except _sock.gaierror as exc:
            self._send(200, {"ok": True, "host": host, "port": pnum, "reachable": False,
                             "error": f"域名解析失败：{exc}"})
        except (OSError, TimeoutError) as exc:
            self._send(200, {"ok": True, "host": host, "port": pnum, "reachable": False,
                             "error": f"连接失败：{type(exc).__name__}: {exc}"})

    def _do_exp(self, body: dict[str, Any]) -> None:
        """POST /exp {name, content} -> 把 exp.py 草稿写到 <project_root>/work/drafts/。"""
        from pathlib import Path as _P
        content = body.get("content")
        if not isinstance(content, str):
            self._error(400, "content 必须是字符串")
            return
        if len(content) > 2 * 1024 * 1024:
            self._error(413, "exp 内容过大")
            return
        name = self._safe_name(body.get("name") or "exp.py", default="exp.py")
        if not name.endswith(".py"):
            name += ".py"
        drafts = _P(self.cfg.project_root) / DRAFT_DIR_NAME
        drafts.mkdir(parents=True, exist_ok=True)
        dest = drafts / name
        try:
            dest.write_text(content, encoding="utf-8")
        except OSError as exc:
            self._error(500, f"写入失败：{exc}")
            return
        self._send(200, {"ok": True, "path": str(dest), "name": name, "size": len(content)})

    def _do_brief(self, body: dict[str, Any]) -> None:
        """证据层：只读解析二进制/libc -> 事实 / 未知 / 假设（纯 Python，不跑外部工具）。"""
        binary = body.get("binary")
        libc = body.get("libc") or None
        if not isinstance(binary, str) or not binary.strip():
            self._error(400, "binary 必须是非空字符串（目标 ELF 路径）")
            return
        if libc is not None and not isinstance(libc, str):
            self._error(400, "libc 必须是字符串（省略或 null 表示不指定）")
            return
        auto_libc = body.get("auto_libc", True)
        if not isinstance(auto_libc, bool):
            self._error(400, "auto_libc 必须是布尔值")
            return
        try:
            from .evidence import brief as brief_mod
            b = brief_mod.build(binary, libc or None, auto_libc=auto_libc)
        except Exception as exc:  # noqa: BLE001
            self._error(500, f"证据采集失败：{type(exc).__name__}: {exc}")
            return
        payload = _redact_obj(b.to_dict(), self.cfg)
        payload["ok"] = not b.binary.errors
        payload["errors"] = list(b.binary.errors)
        if b.libc is not None and b.libc.errors:
            payload["libc_errors"] = list(b.libc.errors)
        self._send(200, payload)

    def do_POST(self) -> None:  # noqa: N802
        path = urlparse(self.path).path.rstrip("/")
        if path not in {"/run", "/brief", "/upload", "/probe", "/exp"}:
            self._error(404, "未知路径，支持 POST /run /brief /upload /probe /exp")
            return

        reason = self._deny_reason(need_token=True)
        if reason:
            self._error(403, reason)
            return

        if path == "/upload":
            self._do_upload()
            return

        try:
            body = self._read_json()
        except (ValueError, json.JSONDecodeError) as exc:
            self._error(400, f"请求体解析失败: {exc}")
            return

        if path == "/brief":
            self._do_brief(body)
            return
        if path == "/probe":
            self._do_probe(body)
            return
        if path == "/exp":
            self._do_exp(body)
            return

        mid, aid = body.get("module"), body.get("action")
        if not isinstance(mid, str) or not isinstance(aid, str):
            self._error(400, "module / action 必须是字符串")
            return
        mod = self.mods.get(mid)
        if not mod:
            self._error(404, f"没有模块 {mid}", available=list(self.mods))
            return
        action = mod.actions.get(aid)
        if not action:
            self._error(404, f"模块 {mid} 没有动作 {aid}", available=list(mod.actions))
            return
        if action.interactive:
            self._error(400, "交互式动作不能走 API，请用 CLI 在终端里跑",
                        hint=f"pwnkit run {mid}:{aid} -b <file>")
            return
        if action_is_dangerous(mid, action) and not self.allow_dangerous:
            self._error(403, f"{mid}:{aid} 等价于任意代码执行，API 默认禁止",
                        hint="确认风险后，用 --allow-dangerous 启动 API")
            return

        allow_write = body.get("allow_write", False)
        if not isinstance(allow_write, bool):
            self._error(400, "allow_write 必须是布尔值（true/false），不接受字符串")
            return

        raw_params = body.get("params") or {}
        if not isinstance(raw_params, dict):
            self._error(400, "params 必须是对象")
            return
        params: dict[str, str] = {}
        for k, v in raw_params.items():
            if isinstance(v, (dict, list)):
                self._error(400, f"params.{k} 只能是标量")
                return
            params[str(k)] = str(v)

        raw_args = body.get("args") or []
        if not isinstance(raw_args, list) or any(isinstance(a, (dict, list)) for a in raw_args):
            self._error(400, "args 必须是字符串数组")
            return
        args = [str(a) for a in raw_args]

        binary = body.get("binary")
        if binary is not None and not isinstance(binary, str):
            self._error(400, "binary 必须是字符串")
            return

        timeout: int | None = None
        if body.get("timeout") is not None:
            try:
                timeout = int(body["timeout"])
            except (TypeError, ValueError):
                self._error(400, "timeout 必须是整数秒")
                return
            if timeout == 0:
                timeout = 0               # 0 = 不覆盖，沿用动作/全局默认值
            elif timeout < 0 or timeout > MAX_JOB_TIMEOUT:
                self._error(400, f"timeout 需为 0（默认）或 1..{MAX_JOB_TIMEOUT} 秒")
                return

        if not self.sem.acquire(timeout=5):
            self._error(503, f"并发已满（上限 {MAX_CONCURRENCY}），稍后再试")
            return
        try:
            try:
                values = resolve_params(action, merge_binary(action, params, binary))
                plan = build_plan(self.cfg, mod, action, values, binary, args,
                                  allow_mutating=True if allow_write else None)
                plan.interactive = False
                if timeout:                   # 0 不覆盖，避免变成"永不超时"
                    plan.timeout = timeout
                result = execute(plan)
            except GuardError as exc:
                self._error(403, str(exc))
                return
            except (ConfigError, RunError, ValueError) as exc:
                self._error(400, str(exc))
                return
            except Exception as exc:  # noqa: BLE001
                self._error(500, f"{type(exc).__name__}: {exc}")
                return
        finally:
            self.sem.release()

        payload = _redact_obj(result.as_dict(), self.cfg)
        payload["module"] = mid
        payload["action"] = aid
        self._send(200 if result.ok else 502, payload)


def _openapi(mods: dict[str, Module]) -> dict[str, Any]:
    return {
        "name": "pwnkit",
        "version": "1.0",
        "auth": "API 请求（除 /health、/、/ui/* 外）需带 X-PwnKit-Token 头；前端页面自带 token",
        "endpoints": {
            "GET /": "前端工作台（index.html，注入 token）",
            "GET /ui/{file}": "前端静态资源（app.js / style.css）",
            "GET /health": "健康检查（匿名）",
            "GET /modules": "所有模块与动作",
            "GET /modules/{id}": "单个模块",
            "POST /brief": {"body": {"binary": "目标 ELF 路径", "libc": "可选 libc 路径",
                                     "auto_libc": "是否自动找同目录 libc（默认 true）"},
                            "desc": "证据层：只读解析出 事实 / 未知 / 假设"},
            "POST /upload": {"headers": {"X-PwnKit-Filename": "附件文件名"},
                             "body": "原始字节（上限 64MB）",
                             "desc": "上传题目附件（binary / libc），存到 uploads/，返回 path"},
            "POST /probe": {"body": {"address": "host:port 或 nc host port"},
                            "desc": "TCP 连通性探测 + 读 banner"},
            "POST /exp": {"body": {"name": "exp.py", "content": "python 源码"},
                          "desc": "保存 exp 草稿到 work/drafts/，可用 pwntools:script 运行"},
            "POST /run": {
                "headers": {"X-PwnKit-Token": "启动时打印的令牌",
                            "Content-Type": "application/json"},
                "body": {
                    "module": "模块 id",
                    "action": "动作 id",
                    "binary": "目标文件（可选，等价于 params.binary）",
                    "params": {"key": "value"},
                    "args": ["原样透传的额外参数"],
                    "timeout": f"秒（1..{MAX_JOB_TIMEOUT}）",
                    "allow_write": "是否允许本次写入工具目录（默认 false，仅本次生效）",
                },
            },
        },
        "dangerous_disabled": sorted(
            f"{m.id}:{a.id}"
            for m in mods.values()
            for a in m.actions.values()
            if action_is_dangerous(m.id, a)
        ),
        "modules": {m.id: sorted(m.actions) for m in mods.values()},
    }


MAX_CONNECTIONS = int(os.environ.get("PWNKIT_API_MAX_CONN", "16"))
BACKLOG = 32


class BoundedServer(ThreadingHTTPServer):
    """给"半截连接"设上限。

    ThreadingHTTPServer 是"来一条连接开一个线程"，只限执行并发是没用的：
    慢慢发 body 的连接照样能把线程和内存吃光。这里在 accept 之后就卡一道总量闸门，
    超了直接回 503 并关掉，连线程都不开。
    """

    daemon_threads = True
    request_queue_size = BACKLOG          # listen() 的 backlog，默认只有 5

    def __init__(self, *args: Any, max_conn: int = MAX_CONNECTIONS, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._conn_sem = threading.BoundedSemaphore(max(1, max_conn))

    def process_request(self, request: Any, client_address: Any) -> None:
        if not self._conn_sem.acquire(blocking=False):
            body = b'{"ok": false, "error": "too many connections, retry later"}'
            try:
                request.sendall(
                    b"HTTP/1.1 503 Service Unavailable\r\n"
                    b"Content-Type: application/json; charset=utf-8\r\n"
                    b"Connection: close\r\n"
                    b"Content-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body)
            except OSError:
                pass
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._conn_sem.release()
            raise

    def process_request_thread(self, request: Any, client_address: Any) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._conn_sem.release()


def _load_or_create_token(explicit: str | None) -> str:
    if explicit:
        return explicit
    from os import environ
    env = environ.get("PWNKIT_API_TOKEN")
    if env:
        return env
    token_file = Path.home() / ".pwnkit" / "api-token"
    if token_file.is_file():
        saved = token_file.read_text(encoding="utf-8").strip()
        if saved:
            return saved
    token = secrets.token_urlsafe(24)
    try:
        token_file.parent.mkdir(parents=True, exist_ok=True)
        token_file.write_text(token, encoding="utf-8")
        token_file.chmod(0o600)
    except OSError:
        pass
    return token


def serve(cfg: GlobalConfig, mods: dict[str, Module], host: str, port: int,
          token: str | None = None, allow_remote: bool = False,
          allow_dangerous: bool = False) -> None:
    token = _load_or_create_token(token)
    from . import __version__
    ui_dir = str(Path(cfg.project_root) / "ui")
    boot = {
        "version": __version__,
        "root": cfg.root,
        "project_root": str(cfg.project_root),
        "token": token,
        "host": host, "port": port,
        "allow_dangerous": allow_dangerous,
        "allow_remote": allow_remote,
        "default_binary": "samples/vn2022/vn_pwn",
    }
    handler = type("BoundHandler", (Handler,), {
        "cfg": cfg, "mods": mods, "token": token,
        "allow_remote": allow_remote, "allow_dangerous": allow_dangerous,
        "ui_dir": ui_dir, "boot": boot,
        "sem": threading.Semaphore(MAX_CONCURRENCY),
    })
    httpd = BoundedServer((host, port), handler)
    print(f"pwnkit api 已启动  http://{host}:{port}")
    print(f"  前端工作台  http://{host}:{port}/   （{'ui/ 已找到' if Path(ui_dir).is_dir() else 'ui/ 目录缺失！'}）")
    print(f"  工具根目录 {cfg.root}，模块 {', '.join(mods)}")
    print(f"  并发上限 {MAX_CONNECTIONS} 条连接 / {MAX_CONCURRENCY} 个执行中动作，backlog {BACKLOG}")
    print(f"  令牌  X-PwnKit-Token: {token}")
    print("        （也存在 ~/.pwnkit/api-token，或设 PWNKIT_API_TOKEN）")
    if host not in {"127.0.0.1", "localhost", "::1"}:
        print(f"  ⚠ 监听在 {host}：非本机地址，任何能连上的人都能用（仍需令牌）")
    if allow_dangerous:
        print("  ⚠ --allow-dangerous 已开启：exec/script/gdb/ida 等任意代码执行动作可通过 API 触发")
    print("  Ctrl-C 停止")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\n已停止")
    finally:
        httpd.server_close()
