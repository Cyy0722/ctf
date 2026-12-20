#!/usr/bin/env python3
"""泄漏 -> libc 基址 -> 偏移链，一次算清。

两种模式：
  1. 有 libc 文件：直接把泄漏值换算成基址，再给出 system / /bin/sh / hook 等绝对地址
  2. 没有 libc：用 libc-database 按「符号 + 低 12 位」反查候选，逐个算基址并校验一致性

用法:
  python3 libc_resolve.py --libc ./libc-2.27.so --leak puts=0x7f2a3c4d5970
  python3 libc_resolve.py --leak puts=0x7f2a3c4d5970 --identify
  python3 libc_resolve.py --libc ./libc.so.6 --leak puts=0x7f.. --leak read=0x7f.. --json

为什么要多个泄漏：两个以上能互相校验基址，避免"符号认错但数值凑巧"。
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from pwnkit.evidence import elfread  # noqa: E402

KEY_SYMBOLS = ("system", "puts", "printf", "read", "write", "execve",
               "__free_hook", "__malloc_hook", "__realloc_hook",
               "_IO_2_1_stdout_", "_IO_list_all", "setcontext")
def _default_db() -> Path:
    """默认 libc 库根目录：优先包内 vendor/pwn/libc search（自带），找不到才退回旧路径。"""
    here = Path(__file__).resolve().parent.parent
    for cand in (here / "vendor" / "pwn" / "libc search",
                 Path(r"D:\pwn\libc search") if os.name == "nt" else Path("/mnt/d/pwn/libc search")):
        if cand.is_dir():
            return cand
    return here / "vendor" / "pwn" / "libc search"


# 在 WSL 里跑时要用挂载路径；模块配置通常还会用 --db 显式传入库根目录
DB_DEFAULT = _default_db()


def norm_path(p: str) -> str:
    """在 WSL 里把 Windows 路径翻成 /mnt/...（`--` 之后的参数不经过 runner 转换）。"""
    if os.name == "nt":          # 在 Windows 本机跑时原样保留
        return p
    if re.match(r"^[A-Za-z]:[\\/]", p):
        return f"/mnt/{p[0].lower()}{p[2:].replace(chr(92), '/')}"
    return p


def parse_leaks(items: list[str]) -> list[tuple[str, int]]:
    out = []
    for item in items:
        if "=" not in item:
            raise SystemExit(f"--leak 需要 符号=地址 的形式，收到 {item!r}")
        sym, val = item.split("=", 1)
        try:
            addr = int(val.strip(), 16)
        except ValueError:
            raise SystemExit(f"--leak 的地址不是十六进制: {val!r}（示例 puts=0x7f2a3c480970）") from None
        out.append((sym.strip(), addr))
    return out


def sym_offsets(libc: Path) -> dict[str, int]:
    """符号名 -> 偏移。跳过 IFUNC（st_type=10）：memcpy/strcpy/strlen 这类在 glibc 里是
    IFUNC，运行时解析到的是被选中的实现地址，和 st_value 对不上，拿它算基址必错。"""
    e = elfread.load(libc)
    offs: dict[str, int] = {}
    ifunc: set[str] = set()
    for s in list(e.dynsym) + list(e.symtab):
        if not s.name or not s.value:
            continue
        if s.type == 10:                    # STT_GNU_IFUNC
            ifunc.add(s.name)
            continue
        offs.setdefault(s.name, s.value)
    for name in ifunc:
        offs.pop(name, None)
    return offs


def ifunc_symbols(libc: Path) -> set[str]:
    e = elfread.load(libc)
    return {s.name for s in list(e.dynsym) + list(e.symtab) if s.name and s.type == 10}


def binsh_offset(libc: Path) -> int | None:
    """/bin/sh 的虚拟地址（不是文件偏移：映射后地址可能不同）。"""
    i = libc.read_bytes().find(b"/bin/sh\x00")
    if i < 0:
        return None
    try:
        e = elfread.load(libc)
        for seg in e.segments:
            if seg.type == 1 and seg.offset <= i < seg.offset + seg.filesz:
                return seg.vaddr + (i - seg.offset)
    except Exception:  # noqa: BLE001
        pass
    return i


def libc_version(libc: Path) -> str:
    """只取数字版本，如 2.27。"""
    m = re.search(rb"release version (\d+\.\d+)", libc.read_bytes())
    return m.group(1).decode() if m else "?"


def libc_release(libc: Path) -> str:
    """完整 release 串，如 "Ubuntu GLIBC 2.27-3ubuntu1.6"。"""
    blob = libc.read_bytes()
    # 只认 "发行版 GLIBC 版本号" 这种形态，避免在二进制里撞到别的括号内容
    m = re.search(rb"\(([A-Za-z ]{0,16}GLIBC \d[^)\x00]{0,32})\)", blob)
    if m:
        return m.group(1).decode("latin1", "replace")
    m = re.search(rb"([A-Za-z]+ GLIBC \d[\w.~+-]{0,24})", blob)
    if m:
        return m.group(1).decode("latin1", "replace")
    m = re.search(rb"release version \d+\.\d+", blob)
    return m.group().decode("latin1", "replace") if m else "?"


def resolve(libc: Path, leaks: list[tuple[str, int]]) -> dict:
    offs = sym_offsets(libc)
    ifunc = ifunc_symbols(libc)
    bad_ifunc = [sym for sym, _ in leaks if sym in ifunc]
    if bad_ifunc:
        return {"ok": False, "libc": str(libc), "error":
                f"这些符号是 IFUNC，运行时地址不是 st_value，不能用来算基址: {bad_ifunc}；"
                "换 puts/printf/read 之类普通函数"}

    bases, missing = {}, []
    for sym, addr in leaks:
        off = offs.get(sym)
        if off is None:
            missing.append(sym)
            continue
        bases[sym] = addr - off
    if not bases:
        return {"ok": False, "error": f"符号不存在: {missing}"}

    uniq = set(bases.values())
    consistent = len(uniq) == 1
    base = min(uniq) if consistent else None
    aligned = all(v % 0x1000 == 0 for v in uniq)

    info = {"ok": consistent and aligned, "libc": str(libc), "version": libc_version(libc),
            "bases": {k: hex(v) for k, v in bases.items()}, "aligned": aligned}
    if not consistent:
        info["error"] = "多次泄漏算出的基址不一致（符号或数值有误）"
        return info
    if not aligned:
        info["error"] = (f"基址 0x{base:x} 未页对齐（真实映射一定 4K 对齐）——"
                         "泄漏值或符号不对，拒绝给地址")
        return info

    info["base"] = hex(base)
    table = {}
    for name in KEY_SYMBOLS:
        if name in offs:
            table[name] = {"offset": hex(offs[name]), "addr": hex(base + offs[name])}
        else:
            table[name] = None
    bs = binsh_offset(libc)
    if bs is not None:
        table["/bin/sh"] = {"offset": hex(bs), "addr": hex(base + bs)}
    info["symbols"] = table
    info["missing_symbols"] = missing
    return info


def db_find(db_root: Path, sym: str, low12: int) -> list[tuple[str, Path]]:
    """libc-database find 的输出形如: /path/libc-2.27.so (local-afdca9...)"""
    finder = db_root / "find"
    if not finder.is_file():
        return []
    try:
        # libc-database 的 find 期望不带 0x 的十六进制（如 970），传 0x970 会匹配不到
        # libc-database 的脚本按相对路径读 db/，必须在库根目录执行
        r = subprocess.run(["bash", str(finder), sym, f"{low12 & 0xFFF:03x}"],
                           capture_output=True, text=True, timeout=120, errors="replace",
                           cwd=str(db_root))
    except (OSError, subprocess.TimeoutExpired):
        return []
    out: list[tuple[str, Path]] = []
    for line in r.stdout.splitlines():
        line = line.strip()
        if not line.endswith(")") or "(" not in line:
            continue
        path_part, _, id_part = line.rpartition("(")      # 路径可能含空格，不能用 \S+
        so = Path(path_part.strip())
        if not so.is_absolute():                          # .info 里存的是相对库根目录的路径
            so = db_root / so
        db_id = id_part.rstrip(")").strip()
        if so.suffix == ".so" and db_id:
            out.append((db_id, so))
    return out


def identify(db_root: Path, leaks: list[tuple[str, int]], limit: int = 3) -> list[dict]:
    sym, addr = leaks[0]
    seen, out = set(), []
    for db_id, so in db_find(db_root, sym, addr):
        if db_id in seen:
            continue
        seen.add(db_id)
        if not so.is_file():
            so = db_root / "db" / f"{db_id}.so"
        if not so.is_file():
            continue
        r = resolve(so, leaks)
        if r.get("ok"):
            out.append(r)
    # 基址页对齐的优先（真实映射一定是页对齐）
    out.sort(key=lambda r: (not r.get("aligned"), r["libc"]))
    return out[:limit]


def render_human(r: dict) -> str:
    if not r.get("ok"):
        return f"[libc] 失败: {r.get('error')}\n  基址候选: {r.get('bases')}"
    lines = [f"[libc] {Path(r['libc']).name}  glibc {r['version']}",
             f"[libc] 基址 {r['base']}  ({'页对齐' if r['aligned'] else '未对齐，可疑'})"]
    for sym, base in r["bases"].items():
        lines.append(f"[libc]   {sym} 泄漏反推 -> {base}")
    lines.append("[libc] 绝对地址:")
    for name, item in r["symbols"].items():
        if item:
            lines.append(f"    {name:18s} {item['addr']}   (+{item['offset']})")
        else:
            lines.append(f"    {name:18s} —（该版本没有）")
    if r.get("missing_symbols"):
        lines.append(f"[libc] 注意：这些符号不在符号表里，已跳过 {r['missing_symbols']}")
    return "\n".join(lines)


def pwntools_snippet(r: dict) -> str:
    return (f"libc = ELF('{Path(r['libc']).name}')\n"
            f"libc.address = {r['base']}\n"
            f"system = libc.sym.system        # {r['symbols'].get('system', {}).get('addr') if r['symbols'].get('system') else '?'}\n"
            f"binsh  = next(libc.search(b'/bin/sh'))  # "
            f"{r['symbols'].get('/bin/sh', {}).get('addr') if r['symbols'].get('/bin/sh') else '?'}")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--leak", action="append", required=True, metavar="SYM=0xADDR")
    ap.add_argument("--libc")
    ap.add_argument("--identify", action="store_true", help="没有 libc 时用 libc-database 反查")
    ap.add_argument("--db", default=str(DB_DEFAULT))
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()

    leaks = parse_leaks(args.leak)

    if args.libc:
        r = resolve(Path(args.libc).resolve(), leaks)
        if args.json:
            print(json.dumps(r, ensure_ascii=False, indent=2))
        else:
            print(render_human(r))
            if r.get("ok"):
                print("\n[libc] 可直接用于 exp:")
                print(pwntools_snippet(r))
        return 0 if r.get("ok") else 1

    if args.identify:
        db = Path(args.db)
        cands = identify(db, leaks)
        if args.json:
            print(json.dumps(cands, ensure_ascii=False, indent=2))
            return 0 if cands else 1
        if not cands:
            print("[libc] 本地库里没有匹配的版本；考虑更精确的泄漏（多一个符号）或先 libcdb:get")
            return 1
        print(f"[libc] 候选 {len(cands)} 个（按页对齐优先）:")
        for r in cands:
            print(render_human(r))
            print()
        return 0

    print("[libc] 需要 --libc 或 --identify")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
