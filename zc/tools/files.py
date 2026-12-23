"""文件工具：read_file / write_file / list_dir。

两条边界：
1. 路径 resolve 后必须落在 workspace 内（`.env` 这类密钥文件名额外拒绝）。
2. 大文件不整读进内存，二进制不给 U+FFFD。
"""
from __future__ import annotations

import fnmatch
import itertools
from pathlib import Path
from typing import Callable

from .output import is_binary, render

DEFAULT_READ_LINES = 2000
MAX_READ_LINES = 2000

SNIPPET = "读写工作区文件（read_file / write_file / edit / list_dir）"
GUIDELINES = [
    "读文件用 read_file，不要用 exec 跑 cat/head/sed。",
    "改文件用 edit（精确替换，改前先 read_file）；新建文件才用 write_file。",
]
TOOL_META = {
    "read_file": {
        "snippet": "带行号读文本（默认最多 2000 行）",
        "guidelines": ["读文件用 read_file，不要用 exec 跑 cat/head/sed。"],
    },
    "write_file": {
        "snippet": "写文件（覆盖/追加，新建用）",
        "guidelines": ["改已有文件用 edit；write_file 只用于新建或整文件重写。"],
    },
    "edit": {
        "snippet": "精确文本替换（单处/多处，唯一匹配）",
        "guidelines": ["改文件用 edit（改前先 read_file）；old_text 要精确且唯一，多处修改放进同一次 edits。"],
    },
    "list_dir": {
        "snippet": "列出目录",
        "guidelines": [],
    },
}
#: 超过这个尺寸不整读，让模型改用 exec 的 sed / awk 分段
MAX_READ_FILE_BYTES = 20 * 1024 * 1024
#: 单次写入上限，防模型一条命令写满磁盘
MAX_WRITE_FILE_BYTES = 20 * 1024 * 1024

#: 默认拒绝读取的文件名。workspace 就是题目目录，但现实里 .env 常被一起打包，
#: 而 clean_env 只管子进程环境、管不到磁盘文件。
DEFAULT_DENY = (
    # 文件
    ".env", ".env.*", "*.pem", "*.key", "*.token",
    "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519",
    ".netrc", ".git-credentials", ".aws-credentials",
    "credentials", "credentials.json", "secrets.json",
    # 目录型密钥包（按路径段匹配，任何一段命中即拒）
    ".ssh", ".aws", ".docker", ".kube", ".gnupg",
)
#: 想额外挡某些泛词（如题目里就叫 secrets/），用 build(deny=DEFAULT_DENY + ("secrets",))
#: 显式加——默认不拦，否则「找出藏在 secrets 里的密码」这类题直接做不了。


class PathError(ValueError):
    pass


def resolve(workspace: Path, rel: str, *, deny: tuple[str, ...] = DEFAULT_DENY) -> Path:
    """把相对路径解析到工作区内；越界或命中拒绝名单即报错。

    拒绝名单按**路径段**匹配，不只是 basename：`.env/creds.txt`、`.aws/credentials`
    这类目录型密钥包必须整段拦下——只判文件名会让它们整个绕过。
    """
    workspace = workspace.resolve()
    raw = (rel or ".").strip()
    p = (workspace / raw).resolve()
    if p != workspace and workspace not in p.parents:
        raise PathError(f"路径越界：{rel}（只允许工作区内）")
    if deny:
        parts = p.relative_to(workspace).parts if p != workspace else ()
        for name in parts:
            low = name.lower()
            for pat in deny:
                # fnmatch 在 Linux 大小写敏感：.ENV / Secrets 会绕过，统一转小写再比
                if fnmatch.fnmatch(low, pat.lower()):
                    raise PathError(f"路径段命中拒绝清单：{rel}（{name}，可改 build(deny=...) 放开）")
    return p


def _iter_lines(p: Path, start: int, limit: int) -> list[str]:
    """只读需要的行，不把整文件塞进内存（islice 直接跳过前面的行，不逐行空转）。"""
    with p.open("r", encoding="utf-8", errors="replace") as fh:
        return [line.rstrip("\n") for line in itertools.islice(fh, start, start + limit)]


def read_file(
    path: str,
    start_line: int = 1,
    limit: int = DEFAULT_READ_LINES,
    *,
    workspace: Path,
    art_sink: Callable[[str, bytes], str] | None = None,
    deny: tuple[str, ...] = DEFAULT_DENY,
) -> str:
    p = resolve(workspace, path, deny=deny)
    if not p.exists():
        return render(tool="read_file", call=path, data=f"文件不存在：{path}".encode(), exit_code=1)
    if p.is_dir():
        return render(tool="read_file", call=path,
                      data=f"{path} 是目录，请用 list_dir".encode(), exit_code=1)

    size = p.stat().st_size
    start = max(0, int(start_line or 1) - 1)
    limit = max(1, min(int(limit or DEFAULT_READ_LINES), MAX_READ_LINES))

    # 先看尺寸（大文件不管二进制还是文本都不整读），再看是不是二进制
    if size > MAX_READ_FILE_BYTES:
        return render(
            tool="read_file", call=path, exit_code=1,
            data=(f"文件太大（{size / 1024 / 1024:.1f} MB > {MAX_READ_FILE_BYTES // 1024 // 1024} MB）。"
                  f"改用 exec: sed -n '{start + 1},{start + limit}p' {path}").encode(),
        )

    # 二进制：走 hexdump，不要 decode 成满屏 U+FFFD
    with p.open("rb") as fh:
        head = fh.read(4096)
    if head and is_binary(head):
        raw = p.read_bytes() if size <= MAX_READ_FILE_BYTES else head
        # 不传 art_sink：原文件本来就在工作区，没必要把整份二进制再复制进 artifacts
        return render(tool="read_file", call=path, data=raw, exit_code=0,
                      note=f"二进制文件（原文件在工作区：{path}），"
                           "建议用 exec 跑 file / binwalk / strings")

    chunk = _iter_lines(p, start, limit)
    if not chunk:
        with p.open("r", encoding="utf-8", errors="replace") as fh:
            total = sum(1 for _ in fh)
        body = f"（没有内容：文件共 {total} 行，start_line={start + 1}）"
        return render(tool="read_file", call=f"{path}:{start_line}+{limit}",
                      data=body.encode(), exit_code=0)

    width = len(str(start + len(chunk)))
    body = "\n".join(f"{start + i + 1:>{width}} | {ln}" for i, ln in enumerate(chunk))
    if len(chunk) >= limit:
        body += f"\n...[可能还有更多行，用 start_line={start + limit + 1} 继续]..."

    return render(tool="read_file", call=f"{path}:{start_line}+{limit}",
                  data=body.encode(), exit_code=0, art_sink=art_sink)


def write_file(
    path: str,
    content: str,
    mode: str = "w",
    *,
    workspace: Path,
    deny: tuple[str, ...] = DEFAULT_DENY,
) -> str:
    p = resolve(workspace, path, deny=deny)
    if p == workspace.resolve():
        return render(tool="write_file", call=path, data="不能写入工作区根目录".encode(), exit_code=1)
    m = str(mode or "w").lower()
    if m not in ("w", "a"):
        return render(tool="write_file", call=path,
                      data=f"非法 mode={mode!r}，只允许 w 或 a".encode(), exit_code=1)
    data = (content or "").encode("utf-8")
    if len(data) > MAX_WRITE_FILE_BYTES:
        return render(tool="write_file", call=path, exit_code=1,
                      data=(f"内容太大（{len(data) / 1024 / 1024:.1f} MB > "
                            f"{MAX_WRITE_FILE_BYTES // 1024 // 1024} MB），请分段写").encode())
    p.parent.mkdir(parents=True, exist_ok=True)
    with p.open("ab" if m == "a" else "wb") as fh:
        fh.write(data)
    body = f"已{'追加' if m == 'a' else '写入'} {p.relative_to(workspace.resolve())}（{len(data)} 字节）"
    return render(tool="write_file", call=path, data=body.encode(), exit_code=0)


def list_dir(
    path: str = ".",
    *,
    workspace: Path,
    art_sink: Callable[[str, bytes], str] | None = None,
    deny: tuple[str, ...] = DEFAULT_DENY,
) -> str:
    p = resolve(workspace, path, deny=deny)
    if not p.exists():
        return render(tool="list_dir", call=path, data=f"目录不存在：{path}".encode(), exit_code=1)
    if not p.is_dir():
        return render(tool="list_dir", call=path, data=f"{path} 不是目录".encode(), exit_code=1)

    rows = []
    for e in sorted(p.iterdir(), key=lambda x: (not x.is_dir(), x.name)):
        try:
            size = e.stat().st_size
        except OSError:
            size = 0
        if e.is_dir():
            rows.append(f"DIR   {e.name}/")
        else:
            rows.append(f"FILE  {e.name}  ({size:,} 字节)")
    body = "\n".join(rows) if rows else "（空目录）"
    return render(tool="list_dir", call=path, data=body.encode(), exit_code=0, art_sink=art_sink)


READ_SPEC = {
    "type": "function",
    "function": {
        "name": "read_file",
        "description": (
            "带行号读取工作区内的文本文件（cat -n 格式）。默认从第 1 行起最多读 2000 行；"
            "大文件用 start_line/limit 分段读。二进制文件给 hexdump + 工具建议。"
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "相对工作区根目录的路径"},
                "start_line": {"type": "integer", "description": "起始行，1 起，默认 1"},
                "limit": {"type": "integer",
                          "description": "最多读多少行，默认 2000，上限 2000"},
            },
            "required": ["path"],
        },
    },
}

WRITE_SPEC = {
    "type": "function",
    "function": {
        "name": "write_file",
        "description": "写入工作区内的文件，自动创建父目录。mode=w 覆盖，mode=a 追加。",
        "parameters": {
            "type": "object",
            "properties": {
                "path": {"type": "string"},
                "content": {"type": "string"},
                "mode": {"type": "string", "enum": ["w", "a"], "description": "默认 w"},
            },
            "required": ["path", "content"],
        },
    },
}

LIST_SPEC = {
    "type": "function",
    "function": {
        "name": "list_dir",
        "description": "列出目录内容，标记文件/目录与大小。",
        "parameters": {
            "type": "object",
            "properties": {"path": {"type": "string", "description": "默认 ."}},
            "required": [],
        },
    },
}


def _track_read(state: set | None, workspace: Path, rel: str,
                deny: tuple[str, ...]) -> None:
    """记录本次会话读/写过的文件（edit 的 pre-read 检查用，对齐 Claude Code）。"""
    if state is None:
        return
    try:
        state.add(str(resolve(workspace, rel, deny=deny)))
    except PathError:
        pass


def register(reg: Registry, ctx: BuildContext) -> None:
    state = ctx.extras.setdefault("file_state", set())

    def _read(args: dict) -> str:
        rel = str(args.get("path") or "")
        out = read_file(
            rel,
            start_line=args.get("start_line") or 1,
            limit=args.get("limit") or DEFAULT_READ_LINES,
            workspace=ctx.workspace, art_sink=ctx.dump, deny=ctx.deny)
        if "exit=0" in out[:200]:
            _track_read(state, ctx.workspace, rel, ctx.deny)
        return out

    def _write(args: dict) -> str:
        rel = str(args.get("path") or "")
        out = write_file(
            rel,
            str(args.get("content") or ""),
            mode=str(args.get("mode") or "w"),
            workspace=ctx.workspace, deny=ctx.deny)
        if "exit=0" in out[:200]:
            _track_read(state, ctx.workspace, rel, ctx.deny)
        return out

    reg.add("read_file", READ_SPEC, _read, concurrency_safe=True)
    reg.add("write_file", WRITE_SPEC, _write)
    reg.add("list_dir", LIST_SPEC,
            lambda args: list_dir(
                str(args.get("path") or "."),
                workspace=ctx.workspace, art_sink=ctx.dump, deny=ctx.deny),
            concurrency_safe=True)
