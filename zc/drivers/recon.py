"""起跑前自动侦察 + 本地验证夹具（runner 前置）。

两件事都在模型开始前完成，省掉模型开局固定要花的 3~5 步：

1. **静态侦察**：对题目二进制跑 pwnkit brief（有 libc 就一起带上，含保护/PLT-GOT/
   符号/字符串/libc 关键偏移），没有 pwnkit 则退回 pwn_info；libc 再用 pwn_info 的
   精简偏移块补齐 puts/printf/setcontext 等。结果写进系统提示 <recon> 段（稳过上下文
   压缩）并落一份 workspace/recon.txt。

2. **本地验证夹具**：
   - 在 workspace 放一个 `./flag` 占位文件（内容故意不是 flag{...}，不会命中判据/正则）；
   - 用 `zc/runtime/fakeflag.c` 在 WSL/本机编译一个 LD_PRELOAD stub，把绝对路径
     `/flag`、`/flag.txt`（包括 open/fopen/stat/access 族）重定向到占位文件。
   这样挑战读 `./flag` 或 `/flag` 都能在本地完整验证，模型不必补文件、改二进制、
   或 strace 反复确认；真实 flag 只来自远程。
"""
from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
from pathlib import Path

#: 本地占位内容：刻意不写成 flag{...}，避免宽松判据/正则把本地占位当真 flag
FAKE_FLAG_TEXT = "ZC_LOCAL_DUMMY_FLAG_NOT_REAL\n"
_FRAME = "═══ end ═══"
STUB_SOURCE = Path(__file__).resolve().parent.parent / "runtime" / "fakeflag.c"

#: 启用本地夹具/侦察的工具开关（tools=[] 这种最小化测试配置不会触发）
_PWN_TOOLS = ("pwn_info", "pwnkit", "exploit", "session")


# ---------------------------------------------------------------- 缓存
def cache_dir() -> Path:
    """本地缓存目录：ZC_CACHE_DIR → 同款 ROOT 判定（ZC_ROOT / cwd 强标记 / 包祖父）/.cache。

    ZC_*_CACHE=0 仍可单独关掉 recon/fakeflag 缓存。
    """
    env = (os.environ.get("ZC_CACHE_DIR") or "").strip()
    if env:
        return Path(env)
    from .. import paths
    return paths.state_root() / ".cache"


def _cache_enabled(var: str) -> bool:
    raw = str(os.environ.get(var) or "").strip().lower()
    return raw not in ("0", "false", "no", "off")


def _file_sha(path: Path) -> str:
    """文件内容 sha256（二进制/大文件按块读）。失败返回空串。"""
    h = hashlib.sha256()
    try:
        with Path(path).open("rb") as fh:
            for chunk in iter(lambda: fh.read(1 << 16), b""):
                h.update(chunk)
    except OSError:
        return ""
    return h.hexdigest()


def preload_so_path(run_dir: Path) -> Path:
    """LD_PRELOAD stub 的产物路径：按源码内容哈希缓存，跨 run 复用。

    以前产物落在 runs/<tag>/fakeflag.so —— 每跑一次就重新编译一次，
    Windows 上等于每次多起一次 wsl.exe + gcc（1~3s）。写缓存目录后只有源码变了才重编。
    缓存目录不可写时退回 per-run 路径（保持旧行为）。
    """
    src_hash = _file_sha(STUB_SOURCE)[:12] if STUB_SOURCE.is_file() else ""
    if not src_hash:
        return Path(run_dir) / "fakeflag.so"
    try:
        d = cache_dir()
        d.mkdir(parents=True, exist_ok=True)
        return d / f"fakeflag-{src_hash}.so"
    except OSError:
        return Path(run_dir) / "fakeflag.so"


def _strip_render(text: str) -> str:
    """去掉 render() 的 `$ tool: call` / 状态行 / ═══ end ═══ 分隔线。"""
    lines = (text or "").splitlines()
    if lines and lines[0].startswith("$ "):
        lines = lines[2:]
    while lines and lines[-1].strip() == _FRAME:
        lines.pop()
    while lines and lines[0].strip() == _FRAME:
        lines.pop(0)
    return "\n".join(lines).strip()


def _ok(out: str) -> bool:
    head = (out or "")[:300]
    return "exit=0" in head and "exit=1" not in head


def _is_elf(p: Path) -> bool:
    try:
        with p.open("rb") as fh:
            return fh.read(4) == b"\x7fELF"
    except OSError:
        return False


def detect_binary(ws: Path, exclude: tuple[str, ...] = ()) -> str:
    """工作区里找第一个题目 ELF（跳过 libc/ld 与 exclude 里的名字）。"""
    skip = {str(x).lower() for x in exclude}
    try:
        for f in sorted(ws.iterdir()):
            n = f.name.lower()
            if not f.is_file() or f.name.startswith(".") or n in skip:
                continue
            if n.startswith(("libc", "ld-", "ld.", "ld-linux")) or "libc.so" in n:
                continue
            if f.suffix.lower() in (".md", ".txt", ".c", ".h", ".py", ".yaml", ".yml", ".json", ".so"):
                continue
            if _is_elf(f):
                return f.name
    except OSError:
        pass
    return ""


def detect_libc(ws: Path) -> str:
    """工作区里找配套 libc 文件（libc.so.6 / libc-2.31.so / libc.so）。"""
    try:
        for f in sorted(ws.iterdir()):
            n = f.name.lower()
            if f.is_file() and (n.startswith("libc-") or n.startswith("libc.so") or "libc.so" in n):
                if _is_elf(f):
                    return f.name
    except OSError:
        pass
    return ""


# ---------------------------------------------------------------- 本地 flag 夹具
def is_remote_only(expect: str = "", flag: str = "", expect_sha256: str = "",
                   remote: dict | None = None) -> bool:
    """题目只有 expect_sha256 且配置了远程服务 → true flag 只来自远程。

    这类题本地放 ./flag 占位只会误导模型去 ls/cat flag 或改 flag 文件；
    本地验证只用于确认控制流（崩溃/打 marker/拿到 shell）。
    """
    r = remote or {}
    return bool(r.get("host") and r.get("port") and str(expect_sha256 or "").strip()
                and not str(expect or "").strip() and not str(flag or "").strip())


def ensure_fake_flag(ws: Path) -> tuple[str, bool]:
    """在工作区放 ./flag 占位（已存在就不动）。返回 (相对路径, 是否新建)。"""
    p = ws / "flag"
    if p.exists():
        return "flag", False
    try:
        p.write_text(FAKE_FLAG_TEXT, encoding="utf-8")
        return "flag", True
    except OSError:
        return "flag", False


def compile_preload(so_path: Path, *, wsl_on: bool, timeout: float = 45.0) -> tuple[bool, str]:
    """编译 LD_PRELOAD stub（已存在就直接复用）。返回 (ok, why)。"""
    so_path = Path(so_path)
    if so_path.is_file() and so_path.stat().st_size > 0:
        return True, "cached"
    if not STUB_SOURCE.is_file():
        return False, f"缺少 stub 源码：{STUB_SOURCE}"
    flags = ["-shared", "-fPIC", "-O2", "-fno-builtin", "-fno-stack-protector"]
    try:
        if os.name == "nt":
            if not wsl_on:
                return False, "WSL 不可用"
            from ..tools import wsl as wsl_mod
            so_path.parent.mkdir(parents=True, exist_ok=True)
            r = wsl_mod.run_wsl(
                ["gcc", *flags, "-o", wsl_mod.to_wsl_path(so_path),
                 wsl_mod.to_wsl_path(STUB_SOURCE)],
                timeout=timeout,
            )
            if r.returncode == 0 and so_path.is_file():
                return True, ""
            why = (r.stderr or r.stdout or b"").decode("utf-8", "replace").strip()
            return False, (why or f"gcc exit={r.returncode}")[:200]
        cc = shutil.which("gcc") or shutil.which("cc")
        if not cc:
            return False, "找不到 gcc/cc"
        so_path.parent.mkdir(parents=True, exist_ok=True)
        proc = subprocess.run(
            [cc, *flags, "-o", str(so_path), str(STUB_SOURCE)],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            stdin=subprocess.DEVNULL, timeout=timeout,
        )
        if proc.returncode == 0 and so_path.is_file():
            return True, ""
        why = (proc.stderr or proc.stdout or b"").decode("utf-8", "replace").strip()
        return False, (why or f"cc exit={proc.returncode}")[:200]
    except subprocess.TimeoutExpired:
        return False, f"编译超时 {timeout:g}s"
    except Exception as exc:
        return False, f"{type(exc).__name__}: {exc}"


def prepare_fixture(ws: Path, run_dir: Path, *, wsl_on: bool,
                    enabled_tools: set[str] | None,
                    remote_only: bool = False) -> dict:
    """准备本地验证夹具：./flag 占位 + /flag 重定向 stub。返回描述 dict。

    remote_only=True（只存 expect_sha256 + 有远程地址）：不放 ./flag 占位、
    不编译 stub，fixture_note 改为「本地只验控制流，真 flag 必须远程」。
    """
    tools = set(enabled_tools) if enabled_tools is not None else set(_PWN_TOOLS)
    if not (tools & set(_PWN_TOOLS)):
        return {"enabled": False}
    if remote_only:
        return {
            "enabled": False, "remote_only": True,
            "flag_file": "", "flag_created": False, "flag_text": "",
            "preload": False, "preload_so": "", "why": "", "env": {},
        }
    rel, created = ensure_fake_flag(ws)
    so = preload_so_path(Path(run_dir))
    ok, why = compile_preload(so, wsl_on=wsl_on)
    flag_abs = (ws / rel).resolve()
    env: dict[str, str] = {}
    if ok:
        if os.name == "nt":
            from ..tools import wsl as wsl_mod
            so_linux = wsl_mod.to_wsl_path(so)
            flag_linux = wsl_mod.to_wsl_path(flag_abs)
        else:
            so_linux = str(so)
            flag_linux = str(flag_abs)
        env = {"LD_PRELOAD": so_linux, "ZC_FAKE_FLAG": flag_linux}
    return {
        "enabled": True,
        "flag_file": rel,
        "flag_created": created,
        "flag_text": FAKE_FLAG_TEXT.strip(),
        "preload": bool(ok),
        "preload_so": str(so) if ok else "",
        "why": why if not ok else "",
        "env": env,
    }


def fixture_note(fixture: dict | None, tools: set[str] | None = None) -> str:
    """给系统提示/题面用的夹具说明（一行）。"""
    fx = fixture or {}
    has_exploit = tools is None or "exploit" in tools
    if fx.get("remote_only"):
        tail = "直接 exploit(remote=true) 取真 flag。" if has_exploit else "用脚本/命令连接远程取真 flag。"
        return ("本题为 remote-only（判据是 sha256 且配置了远程服务）：本地**不**预置 ./flag 占位，"
                "也不要 ls/cat ./flag、修改二进制或补 flag 文件。本地运行只用于验证控制流"
                "（到达 win/打印 marker/拿到 shell 或按预期崩溃）；真实 flag 只来自远程——"
                "控制流验证通过后" + tail)
    if not fx.get("enabled"):
        return ""
    base = (f"本地占位 flag 已就绪：工作区 ./flag（内容 `{fx.get('flag_text')}`，不是真 flag，"
            "不会命中判据）。")
    if fx.get("preload"):
        base += ("程序读绝对路径 /flag（或 /flag.txt）时会经 LD_PRELOAD stub 重定向到该占位文件，"
                 "exploit/session/exec 启动的本地进程都生效。")
    else:
        base += "（/flag 重定向 stub 未编译成功，只有 ./flag 可用。）"
    tail = ("直接 exploit(remote=true) 打远程。" if has_exploit
            else "直接连接远程服务拿真 flag。")
    base += ("本地输出占位串即说明利用链已通：不要改二进制、不要补/删/覆盖 flag 文件、不要 strace "
             "反复确认；真实 flag 只来自远程，" + tail)
    return base


def slim_recon(text: str, limit: int = 4096) -> str:
    """<recon> 只注入前 limit 字节摘要（约 4KB），完整内容留在工作区 recon.txt。

    截断按行边界，避免切在 JSON/数值中间；末尾明确指向 recon.txt。
    上限 4KB 是为了让 libc 关键偏移块 + brief 开头都进摘要（libc 块排在最前）。
    """
    s = (text or "").strip()
    if not s:
        return ""
    raw = s.encode("utf-8")
    if len(raw) <= limit:
        return s
    head = raw[:limit].decode("utf-8", "ignore")
    nl = head.rfind("\n")
    if nl >= max(limit // 3, 256):
        head = head[:nl]
    return (head.rstrip()
            + "\n…（<recon> 已截断为摘要；完整侦察见工作区 recon.txt，用 read_file 查看剩余部分）")


# ---------------------------------------------------------------- 静态侦察
def _recon_cache_key(ws: Path, binary: str, libc: str, names: set[str]) -> str:
    """按「工具集 + 二进制内容 + libc 内容 + pwnkit 版本」算缓存 key。"""
    h = hashlib.sha256()
    h.update(b"recon-v1|")
    h.update(("|".join(sorted(n for n in ("pwnkit", "pwn_info") if n in names)) + "|").encode())
    for label, rel in (("bin", binary), ("libc", libc)):
        h.update(label.encode() + b":")
        if rel:
            h.update((_file_sha(ws / rel) or rel).encode())
        h.update(b"|")
    try:                     # pwnkit 自身升级后缓存要失效
        from ..tools import pwnkit_bridge
        home = pwnkit_bridge.find_home()
        if home is not None:
            h.update(str(home).encode())
            main = home / "pwnkit" / "__main__.py"
            h.update(str(main.stat().st_mtime_ns if main.is_file() else "").encode())
    except Exception:
        pass
    return h.hexdigest()[:16]


def collect_recon(ws: Path, dispatch, tool_names: set[str],
                  binary: str = "", libc: str = "") -> str:
    """跑前置静态侦察，返回要注入 <recon> / recon.txt 的文本（可能为空）。

    结果按内容哈希缓存到 cache_dir()（同题重复跑 / bench --repeats / multi 直接命中）。
    """
    names = set(tool_names or ())
    if not (names & {"pwnkit", "pwn_info"}):
        return ""
    ws = Path(ws)
    binary = str(binary or "").strip() or detect_binary(ws)
    libc = str(libc or "").strip() or detect_libc(ws)
    if libc and libc == binary:
        libc = ""

    cache_file: Path | None = None
    if _cache_enabled("ZC_RECON_CACHE"):
        try:
            cache_file = cache_dir() / f"recon-{_recon_cache_key(ws, binary, libc, names)}.txt"
            if cache_file.is_file():
                cached = cache_file.read_text(encoding="utf-8")
                if cached.strip():
                    return cached
        except OSError:
            cache_file = None

    parts: list[str] = []
    # libc 关键偏移块排在最前：slim_recon 从头截断时不能被 brief 挤掉
    # （历史实测：3 道带 libc 的题 slim 里只有 brief 开头，system/puts/binsh 全丢）
    if "pwn_info" in names and libc:
        try:
            out = dispatch("pwn_info", {"path": libc, "libc": True})
        except Exception:
            out = ""
        if _ok(out):
            body = _strip_render(out)
            if body:
                parts.append("## libc 精简偏移（pwn_info）\n" + body)
    brief_ok = False
    if "pwnkit" in names and binary:
        args = {"action": "brief", "binary": binary}
        if libc:
            args["libc"] = libc
        try:
            out = dispatch("pwnkit", args)
        except Exception:
            out = ""
        if _ok(out):
            body = _strip_render(out)
            if body:
                parts.append("## pwnkit brief（已实测的保护/PLT-GOT/符号/字符串/假设）\n" + body)
                brief_ok = True
    if not brief_ok and "pwn_info" in names and binary:
        try:
            out = dispatch("pwn_info", {"path": binary})
        except Exception:
            out = ""
        if _ok(out):
            body = _strip_render(out)
            if body:
                parts.append("## pwn_info（静态证据）\n" + body)
    if not parts:
        return ""
    head = (f"# 起跑前自动侦察（binary={binary or '?'}，libc={libc or '无'}）\n"
            "以下由 runner 在模型开始前生成；已实测数值可直接用，假设项仍需实跑验证。")
    text = head + "\n\n" + "\n\n".join(parts) + "\n"
    if cache_file is not None:
        try:
            cache_file.parent.mkdir(parents=True, exist_ok=True)
            cache_file.write_text(text, encoding="utf-8")
        except OSError:
            pass
    return text
