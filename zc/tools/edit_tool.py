"""edit：精确文本替换工具（对齐 Claude Code FileEditTool + Pi edit 工具）。

- 单处或一次多处替换：edits=[{old_text, new_text}, ...]（也接受 old_string/new_string 别名）；
- 每处 old_text 必须在原文件里**唯一**匹配（否则报错，让模型给更多上下文或 replace_all）；
- 多处编辑互不重叠（基于原始文件匹配，类似 Pi：不按顺序级联）；
- 编辑前必须先用 read_file 读过该文件（本会话内，read_file/write_file 会登记），
  防止盲改（Claude Code 的 pre-read 检查）；
- 返回统一 diff 片段，方便模型确认改对了。
"""
from __future__ import annotations

import difflib
from pathlib import Path

from . import files
from .registry import BuildContext, Registry, render_text

MAX_FILE_BYTES = 20 * 1024 * 1024
MAX_DIFF_CHARS = 4000

SNIPPET = "精确文本替换（edit）"
GUIDELINES = files.GUIDELINES

SPEC = {
    "type": "function",
    "function": {
        "name": "edit",
        "description": (
            "对工作区内的文本文件做精确文本替换。改前必须先用 read_file 读过它。"
            "每处 old_text 必须在原文件中唯一匹配；多处修改放进同一次 edits（互不重叠，"
            "都按原始文件匹配）。replace_all=true 时替换全部匹配（仅单处编辑时可用）。"
            "返回成功提示 + 统一 diff。"
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "工作区内的文件路径（相对路径）"},
                "edits": {
                    "type": "array",
                    "description": "一处或多处替换：每个元素 {old_text, new_text}，按原始文件匹配且互不重叠",
                    "items": {
                        "type": "object",
                        "properties": {
                            "old_text": {"type": "string", "description": "要替换的原文（精确匹配）"},
                            "new_text": {"type": "string", "description": "替换成的内容"},
                        },
                        "required": ["old_text", "new_text"],
                    },
                },
                "old_text": {"type": "string", "description": "单处替换的旧文本（用 edits 时可省略）"},
                "new_text": {"type": "string", "description": "单处替换的新文本"},
                "replace_all": {"type": "boolean",
                                "description": "true = 替换该 old_text 的全部出现（默认 false，要求唯一）"},
            },
            "required": ["path"],
        },
    },
}


def _get(d: dict, *names):
    for n in names:
        if n in d and d[n] is not None:
            return d[n]
    return None


def _normalize_edits(args: dict) -> tuple[list[tuple[str, str]] | None, str]:
    """从参数里抽出 [(old, new), ...]；畸形返回 (None, 错误说明)。"""
    raw_edits = args.get("edits")
    edits: list[tuple[str, str]] = []
    if isinstance(raw_edits, str):
        # 有些模型把 edits 当 JSON 字符串发（Pi prepareArguments 同样容错）
        import json
        try:
            raw_edits = json.loads(raw_edits)
        except (ValueError, TypeError):
            raw_edits = None
    if isinstance(raw_edits, dict):
        raw_edits = [raw_edits]
    if isinstance(raw_edits, list):
        for i, e in enumerate(raw_edits):
            if not isinstance(e, dict):
                return None, f"edits[{i}] 必须是对象 {{old_text, new_text}}"
            old = _get(e, "old_text", "old_string", "oldText", "old")
            new = _get(e, "new_text", "new_string", "newText", "new")
            if new is None:
                new = ""
            if not isinstance(old, str) or not old:
                return None, f"edits[{i}].old_text 不能为空（注意 old_text 替换旧文本，new_text 是新内容）"
            if not isinstance(new, str):
                return None, f"edits[{i}].new_text 必须是字符串"
            edits.append((old, new))
    old_single = _get(args, "old_text", "old_string", "oldText")
    new_single = _get(args, "new_text", "new_string", "newText")
    if old_single is not None:
        if not isinstance(old_single, str) or not old_single:
            return None, "old_text 不能为空字符串"
        if new_single is None:
            new_single = ""
        if not isinstance(new_single, str):
            return None, "new_text 必须是字符串"
        edits.append((old_single, new_single))
    if not edits:
        return None, "没有要做的替换：请给 edits=[{old_text, new_text}] 或 old_text+new_text"
    return edits, ""


def _clip_diff(diff_text: str, limit: int = MAX_DIFF_CHARS) -> str:
    if len(diff_text) <= limit:
        return diff_text
    return diff_text[:limit] + f"\n...[diff 过长，已截断 {len(diff_text) - limit} 字符]"


def edit_file(path: str, args: dict, *, workspace: Path, deny: tuple[str, ...] = files.DEFAULT_DENY,
              state: set | None = None) -> str:
    """核心实现（测试可直接调用）。"""
    try:
        p = files.resolve(workspace, path, deny=deny)
    except files.PathError as exc:
        return render_text("edit", str(exc), call=path, exit_code=1)
    if not p.exists():
        return render_text("edit", f"文件不存在：{path}（新建文件用 write_file）", call=path, exit_code=1)
    if p.is_dir():
        return render_text("edit", f"{path} 是目录，不能 edit", call=path, exit_code=1)
    if state is not None and str(p) not in state:
        return render_text(
            "edit",
            f"编辑前请先用 read_file 读取 {path}（确认上下文再改；整文件重写可用 write_file）。",
            call=path, exit_code=1,
        )
    size = p.stat().st_size
    if size > MAX_FILE_BYTES:
        return render_text("edit", f"文件太大（{size} 字节），不适合 edit", call=path, exit_code=1)

    edits, err = _normalize_edits(args if isinstance(args, dict) else {})
    if err:
        return render_text("edit", err, call=path, exit_code=1)
    assert edits is not None
    replace_all = bool((args or {}).get("replace_all"))
    if replace_all and len(edits) > 1:
        return render_text("edit", "replace_all=true 只能用于单处编辑（多处编辑请分别给出唯一的 old_text）",
                           call=path, exit_code=1)

    raw = p.read_bytes()
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return render_text("edit", f"{path} 不是 UTF-8 文本文件，不能 edit（可用 write_file 整文件重写）",
                           call=path, exit_code=1)
    bom = ""
    if text.startswith("\ufeff"):
        bom, text = "\ufeff", text[1:]
    newline = "\r\n" if "\r\n" in text else "\n"
    content = text.replace("\r\n", "\n")

    spans: list[tuple[int, int, str]] = []
    for idx, (old, new) in enumerate(edits):
        old_n = old.replace("\r\n", "\n")
        if old_n == new.replace("\r\n", "\n"):
            continue
        positions: list[int] = []
        start = 0
        while True:
            pos = content.find(old_n, start)
            if pos < 0:
                break
            positions.append(pos)
            start = pos + len(old_n)
        if not positions:
            head = old_n.strip().splitlines()[0][:120] if old_n.strip() else ""
            return render_text(
                "edit",
                f"edits[{idx}] 没匹配到要替换的文本（可能已改过/缩进不一致/没读最新内容）。"
                f"请先 read_file 看当前内容再重试。old_text 开头：{head!r}",
                call=path, exit_code=1,
            )
        if len(positions) > 1 and not replace_all:
            return render_text(
                "edit",
                f"edits[{idx}] 的 old_text 不唯一（出现 {len(positions)} 次）。"
                "请多带几行上下文让它唯一，或（单处替换时）用 replace_all=true。",
                call=path, exit_code=1,
            )
        for pos in positions:
            spans.append((pos, pos + len(old_n), new.replace("\r\n", "\n")))

    # 重叠检查（按原始文件位置；嵌套/重叠一律拒绝）
    spans.sort(key=lambda s: (s[0], s[1]))
    for a, b in zip(spans, spans[1:]):
        if b[0] < a[1]:
            return render_text("edit", "edits 之间有重叠/嵌套，请合并成一处编辑", call=path, exit_code=1)

    out = []
    cur = 0
    for s, e, rep in spans:
        out.append(content[cur:s])
        out.append(rep)
        cur = e
    out.append(content[cur:])
    new_content = "".join(out)

    if not spans:
        return render_text("edit", "old_text 与 new_text 完全相同，文件未改动", call=path, exit_code=0)

    diff = "\n".join(difflib.unified_diff(
        content.splitlines(), new_content.splitlines(),
        fromfile=f"a/{path}", tofile=f"b/{path}", n=2, lineterm="",
    ))
    final = bom + (new_content.replace("\n", newline) if newline != "\n" else new_content)
    p.write_bytes(final.encode("utf-8"))
    if state is not None:
        state.add(str(p))

    body = f"Successfully replaced {len(spans)} block(s) in {path}.\n"
    if diff:
        body += _clip_diff(diff)
    return render_text("edit", body, call=path, exit_code=0)


def register(reg: Registry, ctx: BuildContext) -> None:
    state = ctx.extras.setdefault("file_state", set())

    def handler(args: dict) -> str:
        rel = str((args or {}).get("path") or "")
        if not rel.strip():
            return render_text("edit", "缺少 path 参数", exit_code=1)
        return edit_file(rel, args or {}, workspace=ctx.workspace, deny=ctx.deny, state=state)

    reg.add("edit", SPEC, handler)


__all__ = ["register", "edit_file", "SPEC", "SNIPPET", "GUIDELINES"]
