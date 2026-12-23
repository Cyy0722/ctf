"""grep / glob：工作区内容搜索与文件名匹配（对齐 Claude Code 的 Grep/Glob 工具）。

- grep：按正则搜索工作区文本文件（纯 Python，无 ripgrep 依赖）。
  output_mode: files_with_matches（默认）| content | count；可带 glob 文件名过滤。
  自动跳过二进制、密钥类文件（deny 名单）、重型目录（.git / __pycache__ / artifacts）。
- glob：按 glob 模式匹配文件（如 "**/*.py"、"src/**/*.map"），按修改时间倒序返回。
"""
from __future__ import annotations

import fnmatch
import os
import re
from pathlib import Path

from . import files
from .registry import BuildContext, Registry, render_text

DEFAULT_HEAD_LIMIT = 200
MAX_HEAD_LIMIT = 2000
MAX_LINE_CHARS = 500
MAX_SCAN_FILE_BYTES = 8 * 1024 * 1024
SKIP_DIRS = {".git", "__pycache__", ".venv", "venv", "node_modules", ".artifacts",
             ".zc-artifacts", ".cici-artifacts", "dist", "build"}

SNIPPET = "工作区搜索（grep 内容 / glob 文件名）"
GUIDELINES = [
    "找文件用 glob（如 \"**/*.py\"），搜内容用 grep；不要用 exec 跑 ls/find/grep/rg（除非搜二进制/大文件）。",
]

GREP_SPEC = {
    "type": "function",
    "function": {
        "name": "grep",
        "description": (
            "在工作区文本文件里按正则搜索（单行匹配，类似 ripgrep）。"
            "pattern 是 Python/PCRE 正则；glob 过滤文件名（如 \"*.py\"）；"
            "output_mode: files_with_matches（默认，只给文件路径）| content（匹配行 file:line:text）| count（每文件计数）。"
            "跳过二进制文件与 .env 等敏感文件；默认最多 200 条结果（head_limit 可调）。"
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "pattern": {"type": "string", "description": "正则表达式"},
                "path": {"type": "string", "description": "搜索目录或文件（相对工作区），默认 ."},
                "glob": {"type": "string", "description": "文件名过滤，如 \"*.py\" 或 \"**/*.c\""},
                "output_mode": {"type": "string",
                                "enum": ["files_with_matches", "content", "count"],
                                "description": "输出模式，默认 files_with_matches"},
                "case_insensitive": {"type": "boolean", "description": "忽略大小写，默认 false"},
                "head_limit": {"type": "integer",
                               "description": f"最多返回条数，默认 {DEFAULT_HEAD_LIMIT}，上限 {MAX_HEAD_LIMIT}"},
            },
            "required": ["pattern"],
        },
    },
}

GLOB_SPEC = {
    "type": "function",
    "function": {
        "name": "glob",
        "description": (
            "按 glob 模式查找文件名（如 \"**/*.py\"、\"*.md\"、\"libc*\"），返回相对工作区的路径，"
            "按修改时间倒序（最新的在前），默认最多 200 条。找二进制附件时常用（如 \"**/libc*\"）。"
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "pattern": {"type": "string", "description": "glob 模式，如 \"**/*.py\""},
                "path": {"type": "string", "description": "起始目录（相对工作区），默认 ."},
                "limit": {"type": "integer", "description": "最多返回条数，默认 200，上限 1000"},
            },
            "required": ["pattern"],
        },
    },
}


def _is_denied(rel_parts: tuple[str, ...], deny: tuple[str, ...]) -> bool:
    for name in rel_parts:
        low = name.lower()
        for pat in deny:
            if fnmatch.fnmatch(low, pat.lower()):
                return True
    return False


def _iter_files(root: Path, ws: Path, deny: tuple[str, ...], skip_dirs: set[str]):
    """遍历 root 下的普通文件（跳过重型目录与 deny 名单）。产出 (file_path, rel_to_workspace)。"""
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in skip_dirs]
        dp = Path(dirpath)
        for name in filenames:
            f = dp / name
            try:
                rel = f.relative_to(ws)
            except ValueError:
                continue
            if _is_denied(rel.parts, deny):
                continue
            yield f, rel


def _looks_text(p: Path) -> bool:
    try:
        if p.stat().st_size > MAX_SCAN_FILE_BYTES:
            return False
        with p.open("rb") as fh:
            head = fh.read(4096)
    except OSError:
        return False
    if not head:
        return True
    if b"\x00" in head:
        return False
    try:
        head.decode("utf-8")
    except UnicodeDecodeError:
        # 采样边界可能切断多字节字符：截掉最后 3 字节再试
        try:
            head[:-3].decode("utf-8")
        except UnicodeDecodeError:
            return False
    return True


def _glob_ok(rel: str, pattern: str) -> bool:
    if not pattern:
        return True
    p = pattern.replace("\\", "/")
    rel = rel.replace("\\", "/")
    if fnmatch.fnmatch(rel, p) or fnmatch.fnmatch(os.path.basename(rel), p):
        return True
    if p.startswith("**/"):
        return fnmatch.fnmatch(rel, p[3:]) or fnmatch.fnmatch(os.path.basename(rel), p[3:])
    return False


def grep_workspace(pattern: str, *, workspace: Path, path: str = ".",
                   glob: str | None = None, output_mode: str = "files_with_matches",
                   case_insensitive: bool = False, head_limit: int = DEFAULT_HEAD_LIMIT,
                   deny: tuple[str, ...] = files.DEFAULT_DENY) -> str:
    mode = str(output_mode or "files_with_matches").strip().lower()
    if mode not in ("files_with_matches", "content", "count"):
        return render_text("grep", f"未知 output_mode：{output_mode}", exit_code=1)
    try:
        rx = re.compile(pattern, re.I if case_insensitive else 0)
    except re.error as exc:
        return render_text("grep", f"正则非法：{exc}", call=pattern[:60], exit_code=1)
    try:
        target = files.resolve(workspace, path or ".", deny=())
    except files.PathError as exc:
        return render_text("grep", str(exc), exit_code=1)
    if not target.exists():
        return render_text("grep", f"路径不存在：{path}", exit_code=1)

    ws = workspace.resolve()
    limit = max(1, min(int(head_limit or DEFAULT_HEAD_LIMIT), MAX_HEAD_LIMIT))
    files_list: list[tuple[Path, Path]] = []
    if target.is_file():
        try:
            rel = target.relative_to(ws)
        except ValueError:
            return render_text("grep", "路径越界", exit_code=1)
        if _is_denied(rel.parts, deny):
            return render_text(
                "grep", f"路径段命中拒绝清单：{path}（敏感文件不可搜索）", exit_code=1)
        files_list.append((target, rel))
    else:
        files_list = list(_iter_files(target, ws, deny, SKIP_DIRS))

    hits: list[str] = []
    total_matches = 0
    matched_files = 0
    truncated = False
    for f, rel in files_list:
        rel_s = rel.as_posix()
        if glob and not _glob_ok(rel_s, glob):
            continue
        if not _looks_text(f):
            continue
        try:
            text = f.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if mode == "content":
            file_hit = False
            for lineno, line in enumerate(text.splitlines(), 1):
                if rx.search(line):
                    file_hit = True
                    total_matches += 1
                    if len(hits) < limit:
                        line_s = line if len(line) <= MAX_LINE_CHARS else line[:MAX_LINE_CHARS] + "…"
                        hits.append(f"{rel_s}:{lineno}:{line_s}")
                    else:
                        truncated = True
                        break
            if file_hit:
                matched_files += 1
        else:
            n = sum(1 for line in text.splitlines() if rx.search(line))
            if n:
                matched_files += 1
                total_matches += n
                if mode == "files_with_matches":
                    if len(hits) < limit:
                        hits.append(rel_s)
                    else:
                        truncated = True
                else:  # count
                    if len(hits) < limit:
                        hits.append(f"{rel_s}:{n}")
                    else:
                        truncated = True
        # 条数够了立刻停：继续扫完整个工作区纯属浪费（结果也不会再进 hits）
        if len(hits) >= limit:
            truncated = True
            break

    partial = truncated or len(hits) >= limit
    ge = "≥ " if partial else ""
    head = (f"[grep] pattern={pattern!r} mode={mode}"
            + (f" glob={glob!r}" if glob else "")
            + f" 匹配 {ge}{total_matches} 处 / {ge}{matched_files or '?'} 文件"
            + ("（已达 head_limit，统计为部分结果）" if partial else ""))
    body_lines = [head]
    if not hits:
        body_lines.append("（没有匹配）")
    else:
        body_lines.extend(hits)
        if truncated or len(hits) >= limit:
            body_lines.append(f"...[已达 head_limit={limit}；用更精确的 pattern/glob 或调大 head_limit]...")
    ok = True
    return render_text("grep", "\n".join(body_lines), call=f"{pattern[:60]} in {path}",
                       exit_code=0 if ok else 1)


def glob_workspace(pattern: str, *, workspace: Path, path: str = ".",
                   limit: int = DEFAULT_HEAD_LIMIT,
                   deny: tuple[str, ...] = files.DEFAULT_DENY) -> str:
    ws = workspace.resolve()
    try:
        base = files.resolve(ws, path or ".", deny=())
    except files.PathError as exc:
        return render_text("glob", str(exc), exit_code=1)
    if not base.exists() or not base.is_dir():
        return render_text("glob", f"目录不存在：{path}", exit_code=1)
    limit = max(1, min(int(limit or DEFAULT_HEAD_LIMIT), 1000))
    pat = str(pattern or "").strip()
    if not pat:
        return render_text("glob", "缺少 pattern", exit_code=1)
    results: list[tuple[Path, float]] = []
    try:
        for f in base.glob(pat):
            try:
                if not f.is_file():
                    continue
                rf = f.resolve()
                if ws != rf and ws not in rf.parents:
                    continue
                rel = f.relative_to(base) if base != ws else f.relative_to(ws)
            except (OSError, ValueError):
                continue
            parts = f.relative_to(ws).parts if ws in f.resolve().parents else rel.parts
            if any(p in SKIP_DIRS for p in parts):
                continue
            if _is_denied(parts, deny):
                continue
            try:
                mtime = f.stat().st_mtime
            except OSError:
                mtime = 0.0
            results.append((f.relative_to(ws), mtime))
    except (ValueError, OSError) as exc:
        return render_text("glob", f"glob 模式非法或读取失败：{exc}", call=pat, exit_code=1)

    results.sort(key=lambda x: (-x[1], str(x[0])))
    total = len(results)
    shown = results[:limit]
    lines = [f"[glob] pattern={pat!r} in {path} 共 {total} 个文件，显示 {len(shown)} 个（按修改时间倒序）"]
    lines += [p.as_posix() for p, _ in shown]
    if total > len(shown):
        lines.append(f"...[还有 {total - len(shown)} 个，用更精确的 pattern 或调大 limit]...")
    return render_text("glob", "\n".join(lines), call=pat, exit_code=0)


def register(reg: Registry, ctx: BuildContext, *, grep: bool = True,
             glob: bool = True) -> None:
    def _grep(args: dict) -> str:
        return grep_workspace(
            str((args or {}).get("pattern") or ""),
            workspace=ctx.workspace,
            path=str(args.get("path") or "."),
            glob=(str(args.get("glob")) if args.get("glob") else None),
            output_mode=str(args.get("output_mode") or "files_with_matches"),
            case_insensitive=bool(args.get("case_insensitive") or args.get("-i") or args.get("i")),
            head_limit=args.get("head_limit") or DEFAULT_HEAD_LIMIT,
            deny=ctx.deny,
        )

    def _glob(args: dict) -> str:
        return glob_workspace(
            str(args.get("pattern") or ""),
            workspace=ctx.workspace,
            path=str(args.get("path") or "."),
            limit=args.get("limit") or DEFAULT_HEAD_LIMIT,
            deny=ctx.deny,
        )

    if grep:
        reg.add("grep", GREP_SPEC, _grep, concurrency_safe=True)
    if glob:
        reg.add("glob", GLOB_SPEC, _glob, concurrency_safe=True)


__all__ = ["register", "grep_workspace", "glob_workspace", "SNIPPET", "GUIDELINES"]
