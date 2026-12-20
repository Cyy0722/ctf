#!/usr/bin/env python3
"""libc 数据库的读写：识别版本、导出偏移。

为什么不用 libc-database 自带的 identify/dump：
  * 它的 dump 只收数据库 id，不收路径（传路径直接 "Invalid ID"）
  * 它的 identify 只回一个 id，不给版本/发行版/偏移，还得再查一次

用法:
  python3 libc_db.py identify <libc.so.6>          # build-id 比对 -> id / 版本 / 发行版
  python3 libc_db.py dump <libc.so.6 或 数据库id> [--symbol system] [--json]
  python3 libc_db.py list                          # 看库里有什么
"""
from __future__ import annotations

import argparse
import json
import os
import re
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from libc_resolve import (KEY_SYMBOLS, binsh_offset, libc_release, libc_version,
                          norm_path)  # noqa: E402
from pwnkit.evidence import elfread  # noqa: E402

def _default_db_root() -> Path:
    here = Path(__file__).resolve().parent.parent
    for cand in (here / "vendor" / "pwn" / "libc search",
                 Path(r"D:\pwn\libc search") if os.name == "nt" else Path("/mnt/d/pwn/libc search")):
        if cand.is_dir():
            return cand
    return here / "vendor" / "pwn" / "libc search"


DB_ROOT = _default_db_root()


def build_id(path: Path) -> str:
    """从 .note.gnu.build-id 取 build-id（十六进制串）。"""
    try:
        e = elfread.load(path)
    except Exception:
        return ""
    blob = b""
    sec = next((s for s in e.sections if s.name == ".note.gnu.build-id"), None)
    if sec is not None and sec.size:
        blob = e.data[sec.offset:sec.offset + sec.size]
    else:
        for seg in e.segments:
            if seg.type == 4 and seg.filesz:          # PT_NOTE
                blob = e.data[seg.offset:seg.offset + seg.filesz]
                break
    off = 0
    while off + 12 <= len(blob):
        namesz, descsz, ntype = struct.unpack_from("<III", blob, off)
        off += 12
        name = blob[off:off + namesz].rstrip(b"\0")
        off += (namesz + 3) & ~3
        desc = blob[off:off + descsz]
        off += (descsz + 3) & ~3
        if ntype == 3 and name == b"GNU":             # NT_GNU_BUILD_ID
            return desc.hex()
    return ""


def distro_of(release: str) -> str:
    """从 "Ubuntu GLIBC 2.27-3ubuntu1.6" 里取发行版。"""
    m = re.match(r"([A-Za-z]+)\s+GLIBC", release or "")
    return m.group(1) if m else "?"


def offsets(path: Path) -> dict[str, str | None]:
    """始终自己解析 ELF；不读 .symbols —— 那是给 db_symbol_table() 做独立对拍用的。"""
    syms: dict[str, int] = {}
    e = elfread.load(path)
    for s in list(e.dynsym) + list(e.symtab):
        if s.name and s.value:
            syms.setdefault(s.name, s.value)
    out = {name: (f"0x{syms[name]:x}" if name in syms else None) for name in KEY_SYMBOLS}
    bs = binsh_offset(path)
    out["/bin/sh"] = f"0x{bs:x}" if bs is not None else None
    return out


def db_entries(root: Path) -> list[dict]:
    out = []
    for so in sorted((root / "db").glob("*.so")):
        info = so.with_suffix(".info")
        src = info.read_text(encoding="utf-8", errors="replace").strip() if info.is_file() else ""
        ver = libc_version(so)
        rel = libc_release(so)
        out.append({"id": so.stem, "path": str(so), "source": src, "version": ver,
                    "release": rel, "distro": distro_of(rel), "build_id": build_id(so)})
    return out


ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,80}")


def resolve_arg(arg: str, root: Path) -> Path:
    text = norm_path(arg)
    if text.startswith("local-") or text.startswith("libc"):
        # 只接受安全 id：挡掉 libc../../../../etc/hostname 这类"库内 id"式的路径穿越
        if not ID_RE.fullmatch(text):
            raise SystemExit(f"[libc-db] 非法库内 id: {text!r}")
        cand = (root / "db" / f"{text}.so").resolve()
        if root.resolve() not in cand.parents:
            raise SystemExit(f"[libc-db] id 解析到库外，拒绝: {cand}")
        if cand.is_file():
            return cand
    p = Path(text).resolve()
    if not p.is_file():
        raise SystemExit(f"[libc-db] 既不是文件也不是库里的 id: {arg}")
    return p


def cmd_identify(args) -> int:
    path = resolve_arg(args.libc, Path(args.db))
    bid = build_id(path)
    ver = libc_version(path)
    entries = db_entries(Path(args.db))
    hit = next((e for e in entries if bid and e["build_id"] == bid), None)
    data = {"path": str(path), "build_id": bid, "version": ver,
            "release": libc_release(path), "distro": distro_of(libc_release(path)),
            "id": hit["id"] if hit else None,
            "source": hit["source"] if hit else None, "in_db": bool(hit)}
    if args.json:
        print(json.dumps(data, ensure_ascii=False, indent=2))
    else:
        print(f"[libc-db] 文件      {path}")
        print(f"[libc-db] 版本      {ver}（{data['distro']}）   {data['release']}")
        print(f"[libc-db] build-id  {bid or '（无）'}")
        if hit:
            print(f"[libc-db] 库内 id   {hit['id']}")
            print(f"[libc-db] 来源      {hit['source']}")
        else:
            print("[libc-db] 不在本地库里；入库：pwnkit run libcdb:add -p libc=... --allow-write")
    return 0 if (hit or ver != "?") else 1


def db_symbol_table(path: Path, root: Path) -> dict[str, int]:
    """如果这个 libc 在库里，把它 .symbols 里的偏移读出来（用于交叉验证）。"""
    bid = build_id(path)
    if not bid:
        return {}
    for e in db_entries(root):
        if e["build_id"] == bid:
            sf = Path(e["path"]).with_suffix(".symbols")
            if sf.is_file():
                out = {}
                for line in sf.read_text(encoding="utf-8", errors="replace").splitlines():
                    parts = line.split()
                    if len(parts) == 2:
                        try:
                            out[parts[0]] = int(parts[1], 16)
                        except ValueError:
                            pass
                return out
    return {}


def cmd_dump(args) -> int:
    path = resolve_arg(args.libc, Path(args.db))
    ver = libc_version(path)
    table = offsets(path)
    pick = args.symbol
    if args.json:
        print(json.dumps({"path": str(path), "version": ver,
                          "release": libc_release(path), "distro": distro_of(libc_release(path)),
                          "symbols": table}, ensure_ascii=False, indent=2))
        return 0
    rel = libc_release(path)
    print(f"[libc-db] {path.name}  glibc {ver}（{distro_of(rel)}）  {rel}")
    print("[libc-db] 偏移:")
    for name, off in table.items():
        mark = " <=" if pick and name == pick else ""
        print(f"    {name:18s} {off or '—'}{mark}")
    if pick and table.get(pick) is None and pick not in table:
        print(f"[libc-db] 该版本没有符号 {pick}")
    if pick:
        # 允许按"符号"或直接给偏移查任意位置
        val = table.get(pick)
        if val is None and re.fullmatch(r"0x[0-9a-fA-F]+", pick):
            val = pick
        if val:
            print(f"\n[libc-db] {pick} = {val}")
    ref = db_symbol_table(path, Path(args.db))
    if ref:
        compared = [n for n in KEY_SYMBOLS if table.get(n) and n in ref]
        bad = [n for n in compared if int(table[n], 16) != ref[n]]
        missing = [n for n in KEY_SYMBOLS if not table.get(n) or n not in ref]
        print(f"\n[libc-db] 与库内 .symbols 交叉验证：{len(compared) - len(bad)}/{len(compared)} 项一致"
              + (f"，{len(bad)} 项不一致 {bad}" if bad else "")
              + (f"（{len(missing)} 项缺符号未比对）" if missing else ""))
        if bad:
            return 1

    print("\n[libc-db] 用于 exp:")
    print("    libc = ELF('libc.so.6')")
    print(f"    libc.address = base")
    for name in ("system", "/bin/sh"):
        if table.get(name):
            print(f"    # {name}: base + {table[name]}")
    return 0


def cmd_list(args) -> int:
    entries = db_entries(Path(args.db))
    if args.json:
        print(json.dumps(entries, ensure_ascii=False, indent=2))
        return 0
    print(f"[libc-db] {len(entries)} 个条目  ({args.db})")
    for e in entries:
        ident = e["id"][:34] + "…" if getattr(args, "short", False) else e["id"]
        print(f"    {ident:<{46 if args.short else len(ident) + 2}s} "
              f"{e['version']:6s} {e['distro']:8s} {e['release']}")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--db", default=str(DB_ROOT))
    sub = ap.add_subparsers(dest="cmd", required=True)

    p1 = sub.add_parser("identify")
    p1.add_argument("libc")
    p1.add_argument("--json", action="store_true")
    p1.set_defaults(func=cmd_identify)

    p2 = sub.add_parser("dump")
    p2.add_argument("libc")
    p2.add_argument("--symbol", default=None)
    p2.add_argument("--json", action="store_true")
    p2.set_defaults(func=cmd_dump)

    p3 = sub.add_parser("list")
    p3.add_argument("--json", action="store_true")
    p3.add_argument("--short", action="store_true", help="id 截到 34 字符（默认完整输出）")
    p3.set_defaults(func=cmd_list)

    args = ap.parse_args()
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
