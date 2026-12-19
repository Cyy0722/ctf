"""把证据装配成 brief，并渲染成 json / md / prompt。

设计原则：
  * facts 与 hypotheses 分节，中间用 confidence 明确隔开——看起来一样权威最危险
  * unknowns 必须给出"用什么命令补"，否则只是一句抱怨
  * prompt 格式是给 AI 的：先验证假设、再动手，缺证据时不许假设
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .probe import Evidence, Fact, Hypothesis, Unknown, probe_binary, probe_libc  # noqa: F401

LABEL = {"verified": "实测", "derived": "推导", "hypothesis": "假设"}


@dataclass
class Brief:
    target: Path
    binary: Evidence
    libc: Evidence | None = None
    notes: list[str] = field(default_factory=list)

    # ---- 汇总 ----
    def all_unknowns(self) -> list[Unknown]:
        out = list(self.binary.unknowns)
        if self.libc:
            out += self.libc.unknowns
        return out

    def next_actions(self, limit: int = 6) -> list[str]:
        raw: list[str] = []
        for h in self.binary.hypotheses:
            if h.next_probe:
                raw.append(h.next_probe)
        for u in self.all_unknowns():
            if u.resolve_with:
                raw.append(u.resolve_with)
        out: list[str] = []
        for cmd in raw:
            key = cmd.strip()
            if any(key in o or o in key for o in out):
                continue
            out.append(key)
        return out[:limit]

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "brief_version": 1,
            "target": str(self.target),
            "facts": [f.as_dict() for f in self.binary.facts],
            "unknowns": [u.as_dict() for u in self.all_unknowns()],
            "hypotheses": [h.as_dict() for h in self.binary.hypotheses],
            "next_actions": self.next_actions(),
        }
        if self.libc:
            d["libc"] = {
                "target": str(self.libc.target),
                "facts": [f.as_dict() for f in self.libc.facts],
            }
        if self.notes:
            d["notes"] = self.notes
        return d


# --------------------------------------------------------------------------- #
# 组装
# --------------------------------------------------------------------------- #
def build(path: str | Path, libc: str | Path | None = None,
          auto_libc: bool = True) -> Brief:
    p = Path(path)
    brief = Brief(target=p, binary=probe_binary(p))

    if libc:
        brief.libc = probe_libc(libc)
    elif auto_libc:
        candidates = [p.parent / "libc.so.6", p.parent / "libc.so"]
        candidates += sorted(p.parent.glob("libc-*.so*")) + sorted(p.parent.glob("libc.so.*"))
        for cand in candidates:
            if cand.is_file():
                brief.libc = probe_libc(cand)
                brief.notes.append(f"自动采用同目录 libc: {cand.name}")
                break
        if brief.libc is None:
            brief.notes.append("未提供 libc：libc 相关偏移全部缺失，见 unknowns（可加 --libc 指定）")
            brief.binary.unknowns.append(Unknown(
                key="libc.offsets",
                why="未提供 libc：system / /bin/sh / __free_hook 等 libc 偏移无法计算",
                blocks=["target:system_direct", "target:libc_leak", "heap"],
                resolve_with="pwnkit brief -b <binary> --libc <libc.so.6> "
                             "（或用 pwnkit run libcdb:identify / libcdb:resolve-auto 先认版本）"))
    return brief


# --------------------------------------------------------------------------- #
# 渲染
# --------------------------------------------------------------------------- #
def _fmt_value(v: Any) -> str:
    if isinstance(v, list):
        return ", ".join(str(x) for x in v) if v else "（空）"
    if isinstance(v, bool):
        return "是" if v else "否"
    if v is None:
        return "—"
    return str(v)


def render_md(b: Brief) -> str:
    L: list[str] = []
    L.append(f"# brief · {b.target.name}")
    L.append("")
    L.append(f"`{b.target}`")
    if b.libc:
        L.append(f"libc: `{b.libc.target}`")
    L.append("")
    for n in b.notes:
        L.append(f"> {n}")
    if b.notes:
        L.append("")

    # 事实
    L.append("## 事实（可复核）")
    L.append("")
    L.append("| 项 | 值 | 置信 | 来源 |")
    L.append("|---|---|---|---|")
    for f in b.binary.facts:
        if f.key.startswith("file.sha256"):
            continue
        src = f.source + (f" · {f.detail}" if f.detail else "")
        L.append(f"| `{f.key}` | {_fmt_value(f.value)} | {LABEL.get(f.confidence, f.confidence)} | {src} |")
    L.append("")

    if b.libc:
        L.append("## libc 偏移（实测）")
        L.append("")
        L.append("| 符号 | 偏移 | 置信 |")
        L.append("|---|---|---|")
        for f in b.libc.facts:
            if f.key.startswith("libc.") and f.key not in ("libc.version", "libc.class", "libc.build_id"):
                L.append(f"| `{f.key[5:]}` | {_fmt_value(f.value)} | {LABEL.get(f.confidence, f.confidence)} |")
        L.append("")

    # 未知
    L.append("## 未知（这些没测到，别当成没问题）")
    L.append("")
    if not b.all_unknowns():
        L.append("_无_")
    for u in b.all_unknowns():
        blocks = f"  阻断: {', '.join(u.blocks)}" if u.blocks else ""
        L.append(f"- **`{u.key}`** — {u.why}{blocks}")
        if u.resolve_with:
            L.append(f"  - 补法: `{u.resolve_with}`")
    L.append("")

    # 假设：按轴分开，入口决定打法，目标决定收益
    titles = {"entry": "入口（怎么进）", "target": "目标（打到哪）", "risk": "风险"}
    for axis in ("entry", "target", "risk"):
        group = [h for h in b.binary.hypotheses if h.axis == axis]
        if not group:
            continue
        L.append(f"## {titles[axis]}")
        L.append("")
        for h in group:
            L.append(f"**{h.kind.split(':', 1)[1]}** — 置信 `{h.confidence}`")
            for sig in h.signals:
                L.append(f"- 依据: {sig}")
            for m in h.missing:
                L.append(f"- 缺: {m}")
            if h.next_probe:
                L.append(f"- 验证: `{h.next_probe}`")
            L.append("")
    if not b.binary.hypotheses:
        L.append("## 假设")
        L.append("")
        L.append("_静态信号未命中任何模式_")
        L.append("")

    # 下一步
    L.append("## 下一步")
    L.append("")
    for a in b.next_actions():
        L.append(f"- `{a}`")
    L.append("")
    if b.binary.errors:
        L.append("## 采集告警")
        for e in b.binary.errors:
            L.append(f"- {e}")
    return "\n".join(L)


def render_prompt(b: Brief) -> str:
    """给 AI 的整段材料：事实 / 未知 / 假设，并附行为约束。"""
    L: list[str] = []
    L.append("你在帮我做一道 pwn 题。下面是从二进制里实测得到的证据，以及明确标注的未知项。")
    L.append("")
    L.append(f"文件: {b.target}")
    if b.libc:
        L.append(f"libc: {b.libc.target}")
    L.append("")

    L.append("[已实测 · 可信]")
    for f in b.binary.facts:
        if f.key in ("file.sha256", "elf.imports"):
            continue
        L.append(f"- {f.key} = {_fmt_value(f.value)}   ({f.source})")
    if b.libc:
        for f in b.libc.facts:
            if f.key in ("libc.version", "libc.system", "libc.binsh", "libc.__free_hook",
                         "libc.__malloc_hook", "libc._IO_2_1_stdout_"):
                L.append(f"- {f.key} = {_fmt_value(f.value)}   ({f.source})")
    L.append("")

    L.append("[未验证 · 需要你或工具补齐]")
    for u in b.all_unknowns():
        L.append(f"- {u.key}: {u.why}")
    L.append("")

    L.append("[静态假设 · 仅供排序，未验证]")
    for h in b.binary.hypotheses:
        axis = {"entry": "入口", "target": "目标", "risk": "风险"}.get(h.axis, h.axis)
        L.append(f"- [{axis}] {h.kind.split(':', 1)[1]} ({h.confidence})："
                 f"依据 {'; '.join(h.signals)}；缺 {', '.join(h.missing) or '—'}")
    L.append("")

    L.append("[约束]")
    L.append("1. 只能使用上面\"已实测\"的数值作为地址/偏移；需要其它数值时先说明用什么命令获取，不要臆造。")
    L.append("2. 动手前先给出验证第一个假设的最短路径（一条命令或一小段脚本）。")
    L.append("3. 每条结论标明它依赖哪个已实测事实；依赖假设时必须说明该假设尚未验证。")
    L.append("4. 如果信息不足，直接说缺什么，不要给出看起来完整的 payload。")
    return "\n".join(L)


def render_json(b: Brief) -> str:
    return json.dumps(b.to_dict(), ensure_ascii=False, indent=2)
