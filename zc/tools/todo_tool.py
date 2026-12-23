"""todo_write：结构化任务清单（对齐 Claude Code 的 TodoWrite 工具）。

多步任务（比如 pwn：侦察 → 找偏移 → 写 exploit → 本地验证 → 打远程）用它跟踪进度：
模型每次传入完整列表，状态只能是 pending / in_progress / completed。状态存在
BuildContext.extras["todos"]，压缩后的【宿主状态】也会带上它。
"""
from __future__ import annotations

from .registry import BuildContext, Registry, render_text

VALID_STATUS = ("pending", "in_progress", "completed")

SNIPPET = "任务清单（todo_write，多步任务跟踪进度）"
GUIDELINES = [
    "多步任务（3 步以上）先用 todo_write 列清单；开始做某项前标 in_progress，完成立刻标 completed，"
    "同一时间只留一个 in_progress。简单一步能做完的事不用它。",
]

SPEC = {
    "type": "function",
    "function": {
        "name": "todo_write",
        "description": (
            "创建/更新当前任务的待办清单（每次传完整列表，会整体替换旧列表）。"
            "每项 {content, status}，status ∈ pending | in_progress | completed；"
            "适合同一道题的多阶段工作（侦察/分析/写 exploit/本地验证/打远程）。"
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "todos": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "content": {"type": "string", "description": "任务内容"},
                            "status": {"type": "string", "enum": list(VALID_STATUS),
                                       "description": "状态：pending | in_progress | completed"},
                        },
                        "required": ["content", "status"],
                    },
                    "description": "完整任务列表（整体替换）",
                },
            },
            "required": ["todos"],
        },
    },
}


def render_todos(todos: list[dict]) -> str:
    if not todos:
        return "（待办清单为空）"
    icons = {"pending": "[ ]", "in_progress": "[~]", "completed": "[x]"}
    lines = []
    for t in todos:
        lines.append(f"{icons.get(t.get('status'), '[?]')} {t.get('content', '')}")
    done = sum(1 for t in todos if t.get("status") == "completed")
    lines.append(f"进度：{done}/{len(todos)} 完成")
    return "\n".join(lines)


def register(reg: Registry, ctx: BuildContext) -> None:
    def handler(args: dict) -> str:
        raw = (args or {}).get("todos")
        if not isinstance(raw, list):
            return render_text("todo_write", "todos 必须是数组： [{content, status}, ...]", exit_code=1)
        todos: list[dict] = []
        for i, item in enumerate(raw):
            if not isinstance(item, dict):
                return render_text("todo_write", f"todos[{i}] 必须是对象", exit_code=1)
            content = str(item.get("content") or "").strip()
            if not content:
                return render_text("todo_write", f"todos[{i}].content 不能为空", exit_code=1)
            status = str(item.get("status") or "pending").strip().lower()
            if status not in VALID_STATUS:
                return render_text("todo_write",
                                   f"todos[{i}].status 非法：{status}（可选 {'/'.join(VALID_STATUS)}）",
                                   exit_code=1)
            todos.append({"content": content[:300], "status": status})
        ctx.extras["todos"] = todos
        body = render_todos(todos)
        in_prog = sum(1 for t in todos if t["status"] == "in_progress")
        note = f"注意：有 {in_prog} 项同时 in_progress，理想情况只保留 1 项。" if in_prog > 1 else None
        return render_text("todo_write", "已更新待办清单：\n" + body,
                           call=f"{len(todos)} 项", exit_code=0, note=note)

    reg.add("todo_write", SPEC, handler)


__all__ = ["register", "render_todos", "SPEC", "SNIPPET", "GUIDELINES"]
