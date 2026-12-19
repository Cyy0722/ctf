#!/usr/bin/env python3
"""题库静态扫描器（只读）。

用途：用真实题目语料校准 pwnkit 的判定规则，而不是凭经验猜。

扫描 ctf2_dump 的附件目录，对每个文件提取：
  文件类型 / 架构 / PIE / NX / Canary / RELRO / 导入函数 / 关键字符串 / zip 内文件名

输出：
  out/corpus.json   每题一条记录（含证据字段）
  stdout            聚合统计（题型分布、保护组合、带 libc 比例）

只读：不写入、不解压到磁盘（zip 只在内存里读目录）。
"""
from __future__ import annotations

import json
import re
import struct
import sys
import zipfile
from collections import Counter
from pathlib import Path

PT_LOAD, PT_DYNAMIC, PT_INTERP = 1, 2, 3
PT_GNU_STACK, PT_GNU_RELRO = 0x6474E551, 0x6474E552
DANGER = (
    "gets strcpy strcat sprintf vsprintf scanf sscanf read fgets memcpy malloc "
    "free realloc printf puts write system execve open prctl seccomp setvbuf atoi "
    "__stack_chk_fail __libc_start_main"
).split()
MENU_PAT = re.compile(rb"^\s*[1-9]\s*[.)]\s*\S", re.M)


def parse_elf(data: bytes) -> dict | None:
    if len(data) < 52 or data[:4] != b"\x7fELF":
        return None            # 截断/垃圾文件直接跳过，别让一个坏样本终止整次扫描
    is64 = data[4] == 2
    if is64 and len(data) < 64:
        return None
    E = "<" if data[5] == 1 else ">"
    machine = struct.unpack_from(E + "H", data, 18)[0]
    e_type = struct.unpack_from(E + "H", data, 16)[0]
    if is64:
        phoff = struct.unpack_from(E + "Q", data, 32)[0]
        phes = struct.unpack_from(E + "H", data, 54)[0]
        phnum = struct.unpack_from(E + "H", data, 56)[0]
    else:
        phoff = struct.unpack_from(E + "I", data, 28)[0]
        phes = struct.unpack_from(E + "H", data, 42)[0]
        phnum = struct.unpack_from(E + "H", data, 44)[0]

    loads, dyn, stack, relro, has_interp = [], None, None, None, False
    for i in range(phnum):
        o = phoff + i * phes
        if o + (56 if is64 else 32) > len(data):
            break
        if is64:
            p_type, p_flags, p_off, p_va, _pa, p_fs = struct.unpack_from(E + "IIQQQQ", data, o)
        else:
            p_type, p_off, p_va, _pa, p_fs = struct.unpack_from(E + "IIIII", data, o)
            p_flags = struct.unpack_from(E + "I", data, o + 24)[0]
        if p_type == PT_LOAD:
            loads.append((p_va, p_off, p_fs))
        elif p_type == PT_DYNAMIC:
            dyn = (p_off, min(p_fs, max(0, len(data) - p_off)))
        elif p_type == PT_INTERP:
            has_interp = True
        elif p_type == PT_GNU_STACK:
            stack = p_flags
        elif p_type == PT_GNU_RELRO:
            relro = True

    def v2o(v):
        for va, off, sz in loads:
            if va <= v < va + sz:
                return off + (v - va)
        return None

    tags: dict[int, int] = {}
    strtab = b""
    if dyn:
        off, sz = dyn
        ent = 16 if is64 else 8
        fmt = E + ("qQ" if is64 else "iI")
        for i in range(sz // ent):
            t, v = struct.unpack_from(fmt, data, off + i * ent)
            if t == 0:
                break
            if t == 1:
                tags.setdefault(-1, []).append(v)  # DT_NEEDED
            elif t in (5, 6, 10, 24, 30, 0x6FFFFFFB):
                tags[t] = v
        if 5 in tags and 10 in tags:
            o = v2o(tags[5])
            if o is not None:
                strtab = data[o:o + min(tags[10], len(data) - o)]

    syms: dict[str, int] = {}
    if 5 in tags and 6 in tags and strtab:
        symo = v2o(tags[6])
        ent = 24 if is64 else 16
        if symo is not None:
            for i in range(1, 6000):
                o = symo + i * ent
                if o + ent > len(data):
                    break
                if is64:
                    nm, _info, _oth, _shn, val, _sz = struct.unpack_from(E + "IBBHQQ", data, o)
                else:
                    nm, val, _sz, _info, _oth, _shn = struct.unpack_from(E + "IIIBBH", data, o)
                if nm >= len(strtab):
                    continue
                end = strtab.find(b"\0", nm)
                name = strtab[nm:end].decode("latin1")
                if name and name not in syms:
                    syms[name] = val

    needed = []
    for v in tags.get(-1, []):
        if v < len(strtab):
            needed.append(strtab[v:strtab.find(b"\0", v)].decode("latin1"))

    imports = sorted(n for n in syms if n in DANGER)
    prot = {
        "pie": e_type == 3 and has_interp,        # 共享库也是 ET_DYN，不能都算 PIE
        "nx": not (stack is not None and stack & 1),
        "canary": "__stack_chk_fail" in syms,
        "relro": "full" if (relro and (tags.get(30, 0) & 8 or 24 in tags
                                       or tags.get(0x6FFFFFFB, 0) & 1))
        else ("partial" if relro else "none"),
    }
    return {
        "kind": "elf",
        "arch": {0x3E: "x86-64", 0x03: "i386", 0xB7: "aarch64"}.get(machine, hex(machine)),
        "bits": 64 if is64 else 32,
        "etype": {2: "EXEC", 3: "DYN", 1: "REL"}.get(e_type, str(e_type)),
        "dyn": has_interp,
        "protection": prot,
        "imports": imports,
        "needed": needed,
        "bin_sh": b"/bin/sh" in data,
        "menu": bool(MENU_PAT.search(data)),
        "fmt_hint": bool(re.search(rb"%[0-9]*\$?[pns]", data)),
        "system_offset_in_libc": None,
        "size": len(data),
    }


def classify(elf: dict) -> str:
    """粗分类，只用于统计与后续校准，不作为结论输出。"""
    i = set(elf["imports"])
    if not elf["dyn"]:
        return "static?"
    heap = "malloc" in i and "free" in i
    out = bool({"printf", "puts", "write"} & i)
    if heap:
        return "heap" + ("" if out else "_noout")
    if "gets" in i or "strcpy" in i or "read" in i:
        if elf["fmt_hint"] and ("printf" in i):
            return "stack_or_fmt"
        return "stack"
    if "printf" in i and elf["fmt_hint"]:
        return "fmt?"
    if elf["bin_sh"]:
        return "shellcode?"
    return "unknown"


def scan(root: Path) -> list[dict]:
    rows: list[dict] = []
    # 递归扫描：附件可能解包在子目录里，和 pwnkit brief --corpus 的口径保持一致
    for f in sorted(p for p in root.rglob("*") if p.is_file()):
        rel = f.relative_to(root)
        challenge_dir = rel.parts[0] if len(rel.parts) > 1 else "."
        rec = {"challenge_dir": challenge_dir, "file": str(rel),
               "size": f.stat().st_size, "kind": "other"}
        low = f.name.lower()
        if low.endswith((".zip", ".tar", ".gz", ".7z", ".rar")):
            rec["kind"] = "archive"
            try:
                with zipfile.ZipFile(f) as z:
                    names = z.namelist()
                    rec["archive_entries"] = names[:12]
                    rec["has_libc"] = any("libc" in n.lower() for n in names)
                    elf_inside = [n for n in names if n.lower().endswith((".so", ".so.6")) or n == "libc.so.6"]
                    rec["archive_libs"] = elf_inside
            except Exception as exc:  # noqa: BLE001
                rec["archive_error"] = type(exc).__name__
        else:
            try:
                data = f.read_bytes()
            except OSError:
                continue
            elf = parse_elf(data)
            if elf:
                rec.update(elf)
                rec["class"] = classify(elf)
            else:
                rec["kind"] = "data"
                rec["head"] = data[:8].hex()
        rows.append(rec)
    return rows


def summarize(rows: list[dict]) -> None:
    elfs = [r for r in rows if r.get("kind") == "elf"]
    others = [r for r in rows if r.get("kind") != "elf"]
    print(f"文件总数 {len(rows)} | ELF {len(elfs)} | 非 ELF {len(others)}")
    kinds = Counter(r.get("kind") for r in rows)
    print("类型分布:", dict(kinds))
    print("非 ELF 扩展:", dict(Counter(Path(r["file"]).suffix.lower() for r in others).most_common(8)))

    print("\n--- 架构 / 位数")
    print({f"{r['arch']}/{r['bits']}": 0 for r in elfs} and dict(Counter(f"{r['arch']}/{r['bits']}" for r in elfs)))
    print("EXEC(非PIE) vs DYN:", dict(Counter(r["etype"] for r in elfs)))
    print("静态链接:", sum(1 for r in elfs if not r["dyn"]))

    print("\n--- 保护组合 TOP8")
    combos = Counter(
        f"PIE={int(r['protection']['pie'])} NX={int(r['protection']['nx'])} "
        f"Canary={int(r['protection']['canary'])} RELRO={r['protection']['relro']}"
        for r in elfs
    )
    for k, v in combos.most_common(8):
        print(f"  {v:4d}  {k}")

    print("\n--- 导入函数 TOP15")
    imp = Counter(n for r in elfs for n in r["imports"])
    print("  " + ", ".join(f"{k}:{v}" for k, v in imp.most_common(15)))

    print("\n--- 粗分类（仅统计用）")
    for k, v in Counter(r.get("class", "-") for r in elfs).most_common():
        print(f"  {v:4d}  {k}")

    print("\n--- 其它信号")
    print("  含 /bin/sh:", sum(1 for r in elfs if r.get("bin_sh")))
    print("  含菜单样式串:", sum(1 for r in elfs if r.get("menu")))
    print("  含格式化串:", sum(1 for r in elfs if r.get("fmt_hint")))
    print("  带 libc 的压缩包:", sum(1 for r in rows if r.get("has_libc")))


def main() -> int:
    root = Path(sys.argv[1] if len(sys.argv) > 1 else
                r"C:\Users\cyy\ctf2_dump\out_buuctf\files")
    if not root.is_dir():
        print(f"目录不存在: {root}", file=sys.stderr)
        return 2
    rows = scan(root)
    out = Path(__file__).parent / "out"
    out.mkdir(exist_ok=True)
    (out / "corpus.json").write_text(json.dumps(rows, ensure_ascii=False, indent=1), encoding="utf-8")
    summarize(rows)
    print(f"\n明细已写入 {out / 'corpus.json'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
