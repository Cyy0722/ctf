"""pwn_info：二进制静态证据采集（pwn 题的第一步侦察）。

拿到题目二进制先跑这个：
  - 保护检测（PIE / NX / canary / RELRO / CET）
  - 机器码 / 可疑字符串 / seccomp-BPF 静态解码
  - PLT / GOT 全表、导入函数、libc 版本与堆特性推断
  - ret2win 类「送分函数」分类
  - 按 entry / target / risk 三轴给出带权重的下一步假设（hypotheses）

全部带 verified / derived / hypothesis 三档置信度。只读文件、不执行被分析代码，
纯标准库实现（Windows 上不需要 WSL 也能跑）。
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from . import files
from .pwnkit_ev import probe
from .registry import BuildContext, Registry, render_text

SNIPPET = "ELF 静态证据采集（checksec / PLT-GOT / 导入 / libc 推断 / 漏洞假设）"
GUIDELINES = [
    "拿到题目二进制先跑 pwn_info（不用自己拼 readelf/checksec）。",
    "工作区有 libc.so.6 / libc-*.so 时直接 `pwn_info(path='<libc 文件>')`："
    "返回精简块里的 system / puts / __free_hook / __malloc_hook / binsh 偏移，不要再用 readelf/nm 手查。",
    "pwn_info 的 hypotheses 只是假设，要用 disasm / 实跑升级或否掉。",
]

SPEC = {
    "type": "function",
    "function": {
        "name": "pwn_info",
        "description": (
            "对 ELF 二进制做静态证据采集（不运行它）：保护检测（PIE/NX/canary/RELRO/CET）、"
            "syscall/seccomp-BPF/可疑字符串扫描、PLT/GOT 全表、libc 版本与堆特性推断、"
            "ret2win 类函数分类，并按 entry/target/risk 三轴给出带权重的下一步假设。"
            "facts 是已证实/可推导的事实，unknowns 是当前测不出来的点及补测方法，"
            "hypotheses 按权重排序、next_probe 给建议动作。拿到题目文件后应先调这个。"
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "工作区内的 ELF 文件路径（相对路径）"},
                "libc": {
                    "type": "boolean",
                    "description": "true 时按 libc/so 探测（版本/build-id/符号/binsh 偏移）；默认自动识别",
                },
            },
            "required": ["path"],
        },
    },
}

#: JSON 超过这个大小就落盘 artifact、只回摘要，避免撑爆上下文
DUMP_THRESHOLD = 48 * 1024

#: 摘要里固定展示的保护项 fact key
_PROT_KEYS = ("prot.pie", "prot.nx", "prot.canary", "prot.relro", "prot.cet")


def _evidence_to_dict(ev: probe.Evidence) -> dict[str, Any]:
    """可执行文件的精简证据块：facts 压成 {key: value}，去掉 confidence/source/detail 噪声。

    旧格式把 53 条 fact 逐条展开成 5 字段对象（约 12KB），模型真正用的只有
    key→value（prot/plt/got/imports/func）。hypotheses/unknowns 保留结构。
    """
    facts: dict[str, Any] = {}
    for f in ev.facts:
        facts[f.key] = f.value
    unknowns = [{"key": u.key, "why": u.why, "resolve_with": u.resolve_with}
                for u in ev.unknowns]
    hypotheses = [h.as_dict() for h in ev.hypotheses]
    return {
        "target": ev.target,
        "facts": facts,
        "unknowns": unknowns,
        "hypotheses": hypotheses,
        "errors": list(ev.errors),
    }


def _is_glibc_file(p: Path) -> bool:
    """只按 libc 名字判断（ld-linux 仍走可执行/共享库的通用探测）。"""
    name = p.name.lower()
    return "libc.so" in name or name.startswith("libc-")


def _probe(p: Path, display: str, *, force_libc: bool) -> probe.Evidence:
    # libc 只跑 libc 探测：probe_binary 给可执行文件设计，对 libc 会产生大量
    # 无关事实（PT_INTERP/RELRO/syscall 表…）。实测这些噪声 16KB+ 会把
    # libc.system / __free_hook / binsh 这些关键偏移埋到模型看不见。
    if force_libc or _is_glibc_file(p):
        ev = probe.probe_libc(p)
        ev.target = display
        return ev
    ev = probe.probe_binary(p)
    if ev.value("elf.kind") == "shared_library":
        # 其他 so 再补一轮 libc 专属事实（版本、build-id、关键符号、/bin/sh）
        extra = probe.probe_libc(p)
        ev.facts += extra.facts
        ev.unknowns += extra.unknowns
        ev.hypotheses += extra.hypotheses
        ev.errors += extra.errors
    # probe 把传入路径原样当 target；resolve 后的绝对路径会泄漏主机目录结构，
    # 统一覆写成用户给的相对名（与 artifact 提示的相对路径约定一致）。
    ev.target = display
    return ev


def _libc_payload(ev: probe.Evidence) -> str:
    """libc 的精简输出：关键偏移放最前面，别让模型在几十条无关事实里翻。"""
    offsets: dict[str, Any] = {}
    extra: list[dict] = []
    for f in ev.facts:
        if f.key.startswith("libc."):
            offsets[f.key.split(".", 1)[1]] = f.value
        else:
            extra.append(f.as_dict())
    obj = {
        "target": ev.target,
        "kind": "libc",
        "offset_basis": "相对 libc 基址的偏移（libc_base + 该值）",
        "libc": offsets,
        "meta": extra,
        "unknowns": [u.as_dict() for u in ev.unknowns],
        "errors": list(ev.errors),
    }
    return json.dumps(obj, ensure_ascii=False, indent=1)


def _summary(ev: probe.Evidence) -> str:
    lines = [f"target={ev.target}"]
    for k in _PROT_KEYS:
        f = ev.fact(k)
        if f is not None:
            lines.append(f"{k}={f.value}")
    lines.append(f"facts={len(ev.facts)} unknowns={len(ev.unknowns)} "
                 f"hypotheses={len(ev.hypotheses)}")
    for h in ev.hypotheses[:6]:
        lines.append(f"[{h.axis}/{h.confidence}] {h.kind}: {h.next_probe}")
    if ev.errors:
        lines.append("errors: " + "; ".join(ev.errors))
    return "\n".join(lines)


def register(reg: Registry, ctx: BuildContext) -> None:
    def handler(args: dict) -> str:
        rel = str(args.get("path") or "").strip()
        if not rel:
            return render_text("pwn_info", "缺少 path 参数", exit_code=1)
        try:
            p = files.resolve(ctx.workspace, rel)
        except files.PathError as exc:
            return render_text("pwn_info", str(exc), exit_code=1)
        if not p.is_file():
            return render_text("pwn_info", f"文件不存在：{rel}", exit_code=1)

        ev = _probe(p, rel, force_libc=bool(args.get("libc")) or _is_glibc_file(p))
        is_libc = any(f.key.startswith("libc.") for f in ev.facts)
        if is_libc:
            payload = _libc_payload(ev)
        else:
            payload = json.dumps(_evidence_to_dict(ev), ensure_ascii=False, indent=1)
        body = payload.encode("utf-8")
        if len(body) > DUMP_THRESHOLD:
            ref = ctx.dump("pwn-info", body)
            return render_text(
                "pwn_info",
                f"{_summary(ev)}\n完整 JSON 过大已落盘：{ref}（用 read_file 读取）",
                call=rel,
            )
        return render_text("pwn_info", payload, call=rel, art_sink=ctx.dump)

    reg.add("pwn_info", SPEC, handler, concurrency_safe=True)


__all__ = ["register", "SPEC", "SNIPPET", "GUIDELINES"]
