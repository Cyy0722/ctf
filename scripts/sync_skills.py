#!/usr/bin/env python3
"""同步内置技能：skills/*.md → zc/skills_data/*.md。

用法：
    python scripts/sync_skills.py          # 复制/更新
    python scripts/sync_skills.py --check  # 只校验是否一致（不一致返回 1）
"""
from __future__ import annotations

import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "skills"
DST = ROOT / "zc" / "skills_data"


def diff() -> tuple[list[str], list[str]]:
    """返回 (只在一边的文件, 内容不一致的文件)。"""
    src = {p.name: p.read_bytes() for p in SRC.glob("*.md")} if SRC.is_dir() else {}
    dst = {p.name: p.read_bytes() for p in DST.glob("*.md")} if DST.is_dir() else {}
    only = sorted(set(src) ^ set(dst))
    changed = sorted(n for n in set(src) & set(dst) if src[n] != dst[n])
    return only, changed


def sync() -> list[str]:
    DST.mkdir(parents=True, exist_ok=True)
    src_names = {p.name for p in SRC.glob("*.md")}
    for f in sorted(SRC.glob("*.md")):
        shutil.copy2(f, DST / f.name)
    for f in sorted(DST.glob("*.md")):
        if f.name not in src_names:
            f.unlink()
    only, changed = diff()
    return only + changed


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if "--check" in args:
        only, changed = diff()
        if only or changed:
            print(f"技能不一致：only_one_side={only} changed={changed}")
            return 1
        print("技能已同步")
        return 0
    touched = sync()
    print(f"已同步 {touched or '（无变化）'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
