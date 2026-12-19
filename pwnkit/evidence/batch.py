"""批量模式：对整个目录跑证据采集，做回归测试与规则校准。

题名里常带技术关键词（ret2libc / canary / uaf / fmt …），当弱标签用：
  * 覆盖率   = 期望类型的假设是否出现在假设列表里（漏报情况）
  * 首选命中 = 入口轴第一条是否就是期望类型（排序是否合理）
两者分开看，因为"提到了但排错"和"完全没想到"是两种不同的错误。
"""
from __future__ import annotations

import json
import re
from collections import Counter
from pathlib import Path
from typing import Any

from .probe import probe_binary

WEAK_LABEL = {
    "ret2libc": r"ret2libc|level[23]|libc",
    "ret2text": r"ret2text|level0|rip$|babystack|getshell",
    "shellcode": r"shellcode|shell_asm",
    "heap": r"heap|uaf|unlink|tcache|hacknote",
    "fmtstr": r"fmt|format|_fm$",
    "canary": r"canary",
    "rop": r"_rop|rop$|rop_chain|csu",
}

LABEL_TO_KINDS = {
    "ret2libc": ["target:libc_leak"],
    "ret2text": ["target:system_direct"],
    "shellcode": ["target:shellcode"],
    "heap": ["entry:heap"],
    "fmtstr": ["entry:fmtstr"],
    "canary": ["entry:stack_overflow"],
    "rop": ["entry:stack_overflow", "target:syscall"],
}


RUNTIME_LIB_RE = re.compile(
    r"(?i)^(?:libc|libpthread|libm|libdl|libstdc\+\+|libgcc_s|ld[-.].*)"
    r"(?:[-._].*)?\.so(?:\..*)?$"
)


def _is_runtime_lib(name: str) -> bool:
    """libc*.so* / ld-*.so* 这类运行库，不当作题目二进制。"""
    return bool(RUNTIME_LIB_RE.match((name or "").strip()))


def _label_of(dirname: str) -> str | None:
    if _is_runtime_lib(dirname):
        return None
    low = dirname.lower()
    for label, pat in WEAK_LABEL.items():
        if re.search(pat, low):
            return label
    return None


def scan_dir(root: Path, limit: int | None = None) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    files = [p for p in sorted(root.rglob("*")) if p.is_file()]
    for p in files[:limit] if limit else files:
        ev = probe_binary(p)
        if not ev.facts:
            rows.append({"file": str(p), "rel": str(p.relative_to(root)),
                         "status": "skip", "reason": ev.errors[0] if ev.errors else "无法解析"})
            continue
        kinds = [h.kind for h in ev.hypotheses]
        entry = next((h.kind for h in ev.hypotheses if h.axis == "entry"), None)
        rows.append({
            "file": str(p),
            "rel": str(p.relative_to(root)),
            "status": "ok" if ev.value("elf.kind") == "executable" else "library",
            "arch": ev.value("elf.machine"),
            "bits": 64 if ev.value("elf.class") == "ELF64" else 32,
            "pie": ev.value("prot.pie"),
            "nx": ev.value("prot.nx"),
            "canary": ev.value("prot.canary"),
            "relro": ev.value("prot.relro"),
            "entry": entry,
            "kinds": kinds,
            "unknowns": [u.key for u in ev.unknowns],
            "verified_facts": sum(1 for f in ev.facts if f.confidence == "verified"),
        })
    return rows


def _representatives(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """一个题目目录通常含 1 个可执行 + 若干 libc/ld。按目录取代表性样本。"""
    by_dir: dict[str, list[dict[str, Any]]] = {}
    for r in rows:
        if r["status"] != "ok" or _is_runtime_lib(Path(r["rel"]).name):
            continue
        by_dir.setdefault(str(Path(r["rel"]).parent), []).append(r)
    picks: list[dict[str, Any]] = []
    for d, group in by_dir.items():
        group.sort(key=lambda r: (r["entry"] is None, -r["verified_facts"]))
        picks.append(group[0])
    return picks


def summarize(rows: list[dict[str, Any]]) -> dict[str, Any]:
    ok = [r for r in rows if r["status"] == "ok"]
    libs = [r for r in rows if r["status"] == "library"]
    skips = [r for r in rows if r["status"] == "skip"]
    reps = _representatives(rows)
    print(f"扫描 {len(rows)} 个文件 | 可执行 {len(ok)} | 共享库 {len(libs)} | 跳过 {len(skips)}")
    print(f"去重后题目 {len(reps)} 道（每目录取一个可执行样本）")

    print("\n架构:", dict(Counter(f"{r['arch']}/{r['bits']}" for r in reps).most_common(6)))
    combos = Counter(f"PIE={int(bool(r['pie']))} NX={int(bool(r['nx']))} "
                     f"Canary={int(bool(r['canary']))} RELRO={r['relro']}" for r in reps)
    print("\n保护组合 TOP6")
    for k, v in combos.most_common(6):
        print(f"  {v:4d}  {k}")

    print("\n入口轴首选（静态，未动态验证）")
    for k, v in Counter(r["entry"] for r in reps).most_common():
        print(f"  {v:4d}  {k}")
    print("\n目标轴出现次数")
    for k, v in Counter(x for r in reps for x in r["kinds"] if x.startswith("target")).most_common():
        print(f"  {v:4d}  {k}")

    named: list[tuple[dict[str, Any], str]] = []
    for r in reps:
        if _is_runtime_lib(Path(r["rel"]).name):
            continue
        label = _label_of(Path(r["rel"]).parent.name) or _label_of(Path(r["rel"]).stem)
        if label:
            named.append((r, label))

    if named:
        covered = sum(1 for r, l in named
                      if any(k in r["kinds"] for k in LABEL_TO_KINDS[l]))
        def first_of(r: dict[str, Any], label: str) -> str | None:
            want = LABEL_TO_KINDS[label]
            for k in r["kinds"]:
                if k in want:
                    return k
            return None

        first = sum(1 for r, l in named if first_of(r, l) == (r["kinds"][0] if r["kinds"] else None))
        first = sum(1 for r, l in named
                    if (first_of(r, l) is not None
                        and r["kinds"].index(first_of(r, l)) == 0))
        print(f"\n弱标签 {len(named)} 道")
        print(f"  覆盖率   {covered:3d} ({covered / len(named):.0%})  ← 想到没有")
        print(f"  首选命中 {first:3d} ({first / len(named):.0%})  ← 排对没有")
        miss = [(r, l) for r, l in named if not any(k in r["kinds"] for k in LABEL_TO_KINDS[l])]
        for r, l in miss[:6]:
            print(f"    漏: 标签={l:9s} 实测={r['kinds'] or '[]'} {Path(r['rel']).name[:28]}")
        wrong = [(r, l) for r, l in named
                 if first_of(r, l) is not None
                 and r["kinds"].index(first_of(r, l)) != 0]
        for r, l in wrong[:6]:
            print(f"    序: 标签={l:9s} 实测序={r['kinds'][:2]} {Path(r['rel']).name[:28]}")
    else:
        print("\n弱标签 0 道")

    print("\n平均实测事实数 %.1f | 含未知项 %.0f%%" % (
        sum(r["verified_facts"] for r in reps) / max(1, len(reps)),
        100 * sum(1 for r in reps if r["unknowns"]) / max(1, len(reps))))

    return {"rows": rows, "summary": {
        "scanned": len(rows), "executables": len(ok), "libraries": len(libs),
        "skipped": len(skips), "challenges": len(reps), "labeled": len(named),
    }}


def run(root: str | Path, limit: int | None = None, out: str | Path | None = None) -> int:
    root = Path(root)
    if not root.is_dir():
        print(f"目录不存在: {root}")
        return 2
    data = summarize(scan_dir(root, limit))
    if out:
        Path(out).parent.mkdir(parents=True, exist_ok=True)
        Path(out).write_text(json.dumps(data, ensure_ascii=False, indent=1), encoding="utf-8")
        print(f"\n明细已写入 {out}")
    return 0
