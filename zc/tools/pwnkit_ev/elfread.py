"""ELF 只读解析（纯标准库，无第三方依赖）。

为什么不直接调 pwntools：Windows 侧没有 WSL 时也要能出证据。
这里只做"读取事实"，不做任何判断。

支持：ELF32/ELF64、LE/BE、段、节、动态表、符号表、重定位。
"""
from __future__ import annotations

import stat
import struct
from dataclasses import dataclass, field
from pathlib import Path

PT_LOAD, PT_DYNAMIC, PT_INTERP = 1, 2, 3
PT_GNU_STACK, PT_GNU_RELRO = 0x6474E551, 0x6474E552
PT_GNU_PROPERTY = 0x6474E553
NT_GNU_PROPERTY_TYPE_0 = 5
GNU_PROPERTY_X86_FEATURE_1_AND = 0xC0000002

SHT_SYMTAB, SHT_STRTAB, SHT_RELA, SHT_REL = 2, 3, 4, 9
SHF_WRITE, SHF_ALLOC, SHF_EXECINSTR = 0x1, 0x2, 0x4

DT_NULL, DT_NEEDED, DT_STRTAB, DT_SYMTAB, DT_STRSZ, DT_SYMENT = 0, 1, 5, 6, 10, 11
DT_BIND_NOW, DT_FLAGS, DT_FLAGS_1, DT_RPATH, DT_RUNPATH, DT_SONAME = 24, 30, 0x6FFFFFFB, 15, 29, 14
DT_HASH = 4
DT_PLTRELSZ = 2
DT_RELA, DT_RELASZ, DT_RELAENT = 7, 8, 9
DT_REL, DT_RELSZ, DT_RELENT = 17, 18, 19
DT_PLTREL, DT_JMPREL = 20, 23
DF_BIND_NOW, DF_1_NOW = 0x8, 0x1

MACHINES = {
    0x03: "i386", 0x3E: "x86-64", 0x28: "arm", 0xB7: "aarch64",
    0x08: "mips", 0x14: "ppc", 0x16: "s390", 0xF3: "riscv",
}
ETYPES = {1: "REL", 2: "EXEC", 3: "DYN", 4: "CORE"}


class ElfError(Exception):
    pass


@dataclass
class Segment:
    type: int
    flags: int
    offset: int
    vaddr: int
    filesz: int
    memsz: int


@dataclass
class Section:
    index: int
    name: str
    type: int
    flags: int
    addr: int
    offset: int
    size: int
    link: int
    info: int
    entsize: int


@dataclass
class Symbol:
    name: str
    value: int
    size: int
    bind: int
    type: int
    shndx: int
    index: int

    @property
    def is_import(self) -> bool:
        return self.shndx == 0 and self.name != ""


@dataclass
class Reloc:
    offset: int
    sym_index: int
    type: int
    addend: int = 0


@dataclass
class ELF:
    path: Path
    data: bytes
    bits: int
    endian: str
    etype: int
    machine: int
    entry: int
    segments: list[Segment] = field(default_factory=list)
    sections: list[Section] = field(default_factory=list)
    dynamic: list[tuple[int, int]] = field(default_factory=list)
    dynsym: list[Symbol] = field(default_factory=list)
    symtab: list[Symbol] = field(default_factory=list)      # .symtab（未 strip 时才有，含局部函数）
    comment: str = ""                                       # .comment：编译器与发行版痕迹
    glibc_needed: list[str] = field(default_factory=list)   # 依赖的 GLIBC_x.y 版本符号
    dynstr: bytes = b""
    relocs: list[Reloc] = field(default_factory=list)      # 全部重定位（GOT 查询用）
    jmprel: list[Reloc] = field(default_factory=list)      # 只含 .rela.plt/.rel.plt（PLT 顺序）
    plt_resolved: bool = False                              # PLT 是否由 stub 指令实测得到

    # ---- 基本属性 ----
    @property
    def arch(self) -> str:
        return MACHINES.get(self.machine, f"machine-{self.machine:#x}")

    @property
    def type_name(self) -> str:
        return ETYPES.get(self.etype, str(self.etype))

    @property
    def is_pie(self) -> bool:
        return self.etype == 3 and self.has_interp

    @property
    def has_interp(self) -> bool:
        return any(s.type == PT_INTERP for s in self.segments)

    @property
    def dynamic_linked(self) -> bool:
        return bool(self.dynamic) and self.has_interp

    # ---- 查询 ----
    def dt(self, tag: int) -> int | None:
        for t, v in self.dynamic:
            if t == tag:
                return v
        return None

    def section(self, name: str) -> Section | None:
        for s in self.sections:
            if s.name == name:
                return s
        return None

    def vaddr_to_offset(self, vaddr: int) -> int | None:
        for s in self.segments:
            if s.type == PT_LOAD and s.vaddr <= vaddr < s.vaddr + s.filesz:
                return s.offset + (vaddr - s.vaddr)
        return None

    def offset_to_vaddr(self, offset: int) -> int | None:
        """文件偏移 -> 虚拟地址（vaddr_to_offset 的逆）；不在任何 PT_LOAD 文件范围内返回 None。"""
        for s in self.segments:
            if s.type == PT_LOAD and s.offset <= offset < s.offset + s.filesz:
                return s.vaddr + (offset - s.offset)
        return None

    def imports(self) -> list[Symbol]:
        return [s for s in self.dynsym if s.is_import]

    @property
    def has_sections(self) -> bool:
        """是否有节头表（去掉节表的 ELF 为 False；此时 .symtab/.rela.* 都不存在）。"""
        return bool(self.sections)

    @property
    def has_symtab(self) -> bool:
        """是否有 SHT_SYMTAB 节（未 strip 的本地符号表）。"""
        return any(s.type == SHT_SYMTAB for s in self.sections)

    @property
    def is_stripped(self) -> bool:
        """有节表但没有 .symtab 才算 stripped；无节表时无法判断，返回 False。"""
        return self.has_sections and not self.has_symtab

    def functions(self) -> list[Symbol]:
        """已定义的函数符号（FUNC 且 value!=0 且有名字），来自 .symtab。"""
        out, seen = [], set()
        for s in self.symtab:
            if s.type == 2 and s.value and s.name and s.shndx != 0 and s.name not in seen:
                seen.add(s.name)
                out.append(s)
        return out

    @property
    def needed(self) -> list[str]:
        out = []
        for t, v in self.dynamic:
            if t == DT_NEEDED and v < len(self.dynstr):
                end = self.dynstr.find(b"\0", v)
                out.append(self.dynstr[v:end].decode("latin1"))
        return out

    # ---- 保护 ----
    def gnu_stack_flags(self) -> int | None:
        for s in self.segments:
            if s.type == PT_GNU_STACK:
                return s.flags
        return None

    def has_relro(self) -> bool:
        return any(s.type == PT_GNU_RELRO for s in self.segments)

    def relro_kind(self) -> str:
        if not self.has_relro():
            return "none"
        now = bool(self.dt(DT_BIND_NOW) is not None
                   or (self.dt(DT_FLAGS) or 0) & DF_BIND_NOW
                   or (self.dt(DT_FLAGS_1) or 0) & DF_1_NOW)
        return "full" if now else "partial"

    # ---- GNU 属性（CET：IBT / SHSTK）----
    def gnu_properties(self) -> dict[int, bytes]:
        seg = next((x for x in self.segments if x.type == PT_GNU_PROPERTY), None)
        if seg is None or not seg.filesz:
            return {}
        blob = self.data[seg.offset:seg.offset + seg.filesz]
        out: dict[int, bytes] = {}
        off = 0
        while off + 12 <= len(blob):
            namesz, descsz, ntype = struct.unpack_from("<III", blob, off)
            off += 12
            name = blob[off:off + namesz].rstrip(b"\0")
            off += (namesz + 3) & ~3
            desc = blob[off:off + descsz]
            off += (descsz + 7) & ~7 if self.bits == 64 else (descsz + 3) & ~3
            if ntype != NT_GNU_PROPERTY_TYPE_0 or name != b"GNU":
                continue
            p = 0
            while p + 8 <= len(desc):
                ptype, psz = struct.unpack_from("<II", desc, p)
                out[ptype] = desc[p + 8:p + 8 + psz]
                p += 8 + (((psz + 7) & ~7) if self.bits == 64 else ((psz + 3) & ~3))
        return out

    def cet_features(self) -> dict[str, bool] | None:
        """CET 标记：None = 未标注；否则 {'ibt':..,'shstk':..}"""
        blob = self.gnu_properties().get(GNU_PROPERTY_X86_FEATURE_1_AND)
        if not blob or len(blob) < 4:
            return None
        val = struct.unpack_from("<I", blob)[0]
        return {"ibt": bool(val & 0x1), "shstk": bool(val & 0x2)}

    # ---- PLT ----
    def plt_map(self) -> dict[str, int]:
        """符号 -> PLT 地址。直接解析 stub 里的 jmp *GOT(%rip)，不依赖重定位顺序。

        比"按重定位顺序推"可靠：链接器不保证 .rela.plt 顺序与 stub 顺序一致，
        走指令里的真实目标才是实测。没有节表时扫描可执行 PT_LOAD 里的
        `ff 25 <rel32>`（jmp *GOT(%rip)），GOT 地址来自 DT_JMPREL 重定位。
        """
        out: dict[str, int] = {}
        got = self.got_map()
        inv = {v: k for k, v in got.items()}
        sec = self.section(".plt.sec") or self.section(".plt")
        if sec is not None and sec.size:
            entsize = sec.entsize or 16
            addr = sec.addr + (0 if sec.name == ".plt.sec" else entsize)
            end = sec.addr + sec.size
            while addr + 6 <= end:
                off = self.vaddr_to_offset(addr)
                if off is None:
                    break
                chunk = self.data[off:off + entsize]
                idx = chunk.find(b"\xff\x25")
                if idx >= 0 and idx + 6 <= len(chunk):
                    if self.bits == 64:
                        rel = struct.unpack_from("<i", chunk, idx + 2)[0]
                        target = addr + idx + 6 + rel
                    else:
                        target = struct.unpack_from("<I", chunk, idx + 2)[0]
                    name = inv.get(target)
                    if name and name not in out:
                        out[name] = addr
                addr += entsize
        if not out and inv and self.bits in (32, 64):
            # 去节表 / 节表没解析出：在可执行段里找 jmp *GOT
            for seg in self.segments:
                if seg.type != PT_LOAD or not (seg.flags & SHF_EXECINSTR) or not seg.filesz:
                    continue
                blob = self.data[seg.offset:seg.offset + seg.filesz]
                pos = 0
                while True:
                    i = blob.find(b"\xff\x25", pos)
                    if i < 0:
                        break
                    pos = i + 2
                    if i + 6 > len(blob):
                        break
                    addr = seg.vaddr + i
                    if self.bits == 64:
                        rel = struct.unpack_from("<i", blob, i + 2)[0]
                        target = addr + 6 + rel
                    else:
                        target = struct.unpack_from("<I", blob, i + 2)[0]
                    name = inv.get(target)
                    if name and name not in out:
                        start = addr
                        if i >= 4 and blob[i - 4:i] == b"\xf3\x0f\x1e\xfa":
                            start = addr - 4          # endbr64 属于同一个 stub
                        out[name] = start
        self.plt_resolved = bool(out)
        return out

    def got_map(self) -> dict[str, int]:
        out: dict[str, int] = {}
        for r in (*self.jmprel, *self.relocs):
            if r.sym_index < len(self.dynsym):
                name = self.dynsym[r.sym_index].name
                if name:
                    out[name] = r.offset
        return out


def _cstr(blob: bytes, off: int) -> str:
    if off >= len(blob):
        return ""
    end = blob.find(b"\0", off)
    return blob[off:end if end >= 0 else len(blob)].decode("latin1")


def _parse_reloc_table(data: bytes, offset: int | None, size: int,
                       entsize: int, rela: bool, bits: int,
                       endian: str) -> list[Reloc]:
    out: list[Reloc] = []
    if offset is None or size <= 0 or entsize <= 0:
        return out
    for i in range(size // entsize):
        o = offset + i * entsize
        if o + entsize > len(data):
            break
        if bits == 64:
            if rela:
                r_off, r_info, r_add = struct.unpack_from(endian + "QQq", data, o)
            else:
                r_off, r_info = struct.unpack_from(endian + "QQ", data, o)
                r_add = 0
            sym, r_type = r_info >> 32, r_info & 0xFFFFFFFF
        else:
            if rela:
                r_off, r_info, r_add = struct.unpack_from(endian + "IIi", data, o)
            else:
                r_off, r_info = struct.unpack_from(endian + "II", data, o)
                r_add = 0
            sym, r_type = r_info >> 8, r_info & 0xFF
        out.append(Reloc(r_off, sym, r_type, r_add))
    return out


MAX_INPUT_BYTES = 256 * 1024 * 1024       # 单个输入文件上限（字符设备/超大附件会被拦）


def load(path: str | Path) -> ELF:
    p = Path(path)
    try:
        st = p.stat()
    except OSError as exc:
        raise ElfError(f"无法访问 {p}: {exc}") from exc
    # 必须先确认是"普通文件"：/dev/zero、/dev/random、FIFO 都 read_bytes() 会挂死
    if not stat.S_ISREG(st.st_mode):
        raise ElfError(f"{p.name} 不是普通文件（字符设备/管道不支持）")
    if st.st_size == 0:
        raise ElfError(f"{p.name} 是空文件")
    if st.st_size > MAX_INPUT_BYTES:
        raise ElfError(f"{p.name} 太大（{st.st_size / 2**20:.0f} MB，上限 {MAX_INPUT_BYTES // 2**20} MB）")
    data = p.read_bytes()
    if data[:4] != b"\x7fELF":
        raise ElfError(f"{p.name} 不是 ELF 文件")
    if len(data) < 64:
        raise ElfError(f"{p.name} 文件过短（{len(data)} 字节），可能被截断")

    bits = 64 if data[4] == 2 else 32
    endian = "<" if data[5] == 1 else ">"
    e = endian

    try:
        if bits == 64:
            (etype, machine, _ver, entry, phoff, shoff, _flags, _ehsize,
             phentsize, phnum, shentsize, shnum, shstrndx) = struct.unpack_from(
                e + "HHIQQQIHHHHHH", data, 16)
        else:
            if len(data) < 52:
                raise ElfError(f"{p.name} 文件过短（{len(data)} 字节），可能被截断")
            (etype, machine, _ver, entry, phoff, shoff, _flags, _ehsize,
             phentsize, phnum, shentsize, shnum, shstrndx) = struct.unpack_from(
                e + "HHIIIIIHHHHHH", data, 16)
    except struct.error as exc:
        raise ElfError(f"{p.name} ELF 头不完整: {exc}") from exc

    elf = ELF(path=p, data=data, bits=bits, endian="LE" if endian == "<" else "BE",
              etype=etype, machine=machine, entry=entry)

    # ---- 段 ----
    for i in range(min(phnum, 128)):
        o = phoff + i * phentsize
        if o + (56 if bits == 64 else 32) > len(data):
            break
        try:
            if bits == 64:
                p_type, p_flags, p_off, p_va, _pa, p_fs, p_ms, _al = struct.unpack_from(
                    e + "IIQQQQQQ", data, o)
            else:
                p_type, p_off, p_va, _pa, p_fs, p_ms, p_flags, _al = struct.unpack_from(
                    e + "IIIIIIII", data, o)
        except struct.error:
            break
        elf.segments.append(Segment(p_type, p_flags, p_off, p_va,
                                    min(p_fs, max(0, len(data) - p_off)), p_ms))

    # ---- 节 ----
    raw_sections = []
    for i in range(min(shnum, 512)):
        o = shoff + i * shentsize
        if o + (64 if bits == 64 else 40) > len(data):
            break
        if bits == 64:
            name, s_type, flags, addr, off, size, link, info, _al, entsize = struct.unpack_from(
                e + "IIQQQQIIQQ", data, o)
        else:
            name, s_type, flags, addr, off, size, link, info, _al, entsize = struct.unpack_from(
                e + "IIIIIIIIII", data, o)
        raw_sections.append((name, s_type, flags, addr, off, size, link, info, entsize))

    shstr = b""
    if raw_sections and shstrndx < len(raw_sections):
        _n, _t, _f, _a, off, size, *_ = raw_sections[shstrndx]
        shstr = data[off:off + size]

    for i, (name, s_type, flags, addr, off, size, link, info, entsize) in enumerate(raw_sections):
        elf.sections.append(Section(i, _cstr(shstr, name), s_type, flags, addr,
                                    off, min(size, max(0, len(data) - off)),
                                    link, info, entsize))

    # ---- 动态表 ----
    dyn_seg = next((s for s in elf.segments if s.type == PT_DYNAMIC), None)
    if dyn_seg:
        ent = 16 if bits == 64 else 8
        fmt = e + ("qQ" if bits == 64 else "iI")
        for i in range(dyn_seg.filesz // ent):
            o = dyn_seg.offset + i * ent
            if o + ent > len(data):
                break
            tag, val = struct.unpack_from(fmt, data, o)
            if tag == DT_NULL:
                break
            elf.dynamic.append((tag, val))

    # ---- 字符串表 ----
    strtab_v = elf.dt(DT_STRTAB)
    strsz = elf.dt(DT_STRSZ) or 0
    if strtab_v is not None:
        off = elf.vaddr_to_offset(strtab_v)
        if off is not None:
            elf.dynstr = data[off:off + min(strsz or (len(data) - off), len(data) - off)]
    if not elf.dynstr:
        sec = elf.section(".dynstr")
        if sec:
            elf.dynstr = data[sec.offset:sec.offset + sec.size]

    # ---- 符号表 ----
    symtab_v = elf.dt(DT_SYMTAB)
    sym_off = elf.vaddr_to_offset(symtab_v) if symtab_v is not None else None
    if sym_off is None:
        sec = elf.section(".dynsym")
        sym_off = sec.offset if sec else None

    # 符号个数必须精确界定，否则会把后续字节误读成符号（产生 'ree'/'xit' 这类鬼名字）。
    # 优先用动态表里的几何关系：(DT_STRTAB - DT_SYMTAB) / DT_SYMENT —— 去节表后唯一精确来源；
    # 其次 DT_HASH 的 nchain；最后才退回 .dynsym 节大小。
    sym_count: int | None = None
    sym_ent = 24 if bits == 64 else 16
    syment = elf.dt(DT_SYMENT) or sym_ent
    strtab_v = elf.dt(DT_STRTAB)
    symtab_v = elf.dt(DT_SYMTAB)
    if (symtab_v is not None and strtab_v is not None
            and strtab_v > symtab_v and syment > 0
            and (strtab_v - symtab_v) % syment == 0):
        sym_count = (strtab_v - symtab_v) // syment
    if sym_count is None or sym_count <= 0:
        sym_count = None
        hash_v = elf.dt(DT_HASH)
        if hash_v is not None:
            h_off = elf.vaddr_to_offset(hash_v)
            if h_off is not None and h_off + 8 <= len(data):
                _nbucket, nchain = struct.unpack_from(e + "II", data, h_off)
                sym_count = nchain if nchain > 0 else None
    if sym_count is None:
        sec_dynsym = elf.section(".dynsym")
        if sec_dynsym and sec_dynsym.entsize:
            sym_count = sec_dynsym.size // sec_dynsym.entsize

    if sym_off is not None:
        ent = sym_ent
        limit = sym_count if sym_count else 2048
        # 占位：让 dynsym[i] 就是符号表第 i 项（重定位的 r_info 是按索引引用的）
        elf.dynsym.append(Symbol("", 0, 0, 0, 0, 0, 0))
        zero_run = 0
        for i in range(1, limit):
            o = sym_off + i * ent
            if o + ent > len(data):
                break
            if bits == 64:
                nm, info, _oth, shndx, val, size = struct.unpack_from(e + "IBBHQQ", data, o)
            else:
                nm, val, size, info, _oth, shndx = struct.unpack_from(e + "IIIBBH", data, o)
            name = _cstr(elf.dynstr, nm) if elf.dynstr else ""
            if not name and val == 0 and shndx == 0:
                zero_run += 1
                if sym_count is None and zero_run >= 8:
                    break
            else:
                zero_run = 0
            elf.dynsym.append(Symbol(name, val, size, info >> 4, info & 0xF, shndx, i))

    # ---- .comment / .gnu.version_r：判断这题属于哪个 libc 时代 ----
    com = next((x for x in elf.sections if x.name == ".comment"), None)
    if com is not None and com.size:
        parts = [t.decode("latin1", "replace")
                 for t in data[com.offset:com.offset + com.size].split(b"\x00") if t]
        elf.comment = " / ".join(parts[:2])
    need: set[str] = set()
    for sec in elf.sections:
        if sec.type != 0x6FFFFFFE or not sec.size:      # SHT_GNU_VERNEED
            continue
        dsec = elf.sections[sec.link] if sec.link < len(elf.sections) else None
        if dsec is None:
            continue
        st = data[dsec.offset:dsec.offset + dsec.size]
        o = sec.offset
        for _ in range(64):
            if o + 16 > len(data):
                break
            _v, cnt, _fi, aux, nxt = struct.unpack_from(e + "HHIII", data, o)
            a = o + aux
            for _ in range(min(cnt, 64)):
                if a + 16 > len(data):
                    break
                _h, _f, _o, name_off, anext = struct.unpack_from(e + "IHHII", data, a)
                nm = _cstr(st, name_off)
                if nm:
                    need.add(nm)
                if not anext:
                    break
                a += anext
            if not nxt:
                break
            o += nxt
    elf.glibc_needed = sorted(need)

    # ---- .symtab（含局部函数：ret2win / pwnme 这类符号只在这里）----
    symtab_sec = next((x for x in elf.sections if x.type == SHT_SYMTAB), None)
    if symtab_sec is not None and symtab_sec.entsize:
        strtab_sec = elf.sections[symtab_sec.link] if symtab_sec.link < len(elf.sections) else None
        strblob = data[strtab_sec.offset:strtab_sec.offset + strtab_sec.size] if strtab_sec else b""
        ent = symtab_sec.entsize
        for i in range(symtab_sec.size // ent):
            o = symtab_sec.offset + i * ent
            if o + ent > len(data):
                break
            if bits == 64:
                nm, info, _oth, shndx, val, size = struct.unpack_from(e + "IBBHQQ", data, o)
            else:
                nm, val, size, info, _oth, shndx = struct.unpack_from(e + "IIIBBH", data, o)
            elf.symtab.append(Symbol(_cstr(strblob, nm), val, size,
                                     info >> 4, info & 0xF, shndx, i))

    # ---- 重定位（优先节表：.rela.plt / .rel.plt / .rela.dyn / .rel.dyn）----
    for sec_name in (".rela.plt", ".rel.plt", ".rela.dyn", ".rel.dyn"):
        sec = elf.section(sec_name)
        if not sec or not sec.size:
            continue
        rela = sec.type == SHT_RELA
        entsize = sec.entsize or ((24 if bits == 64 else 12) if rela
                                 else (16 if bits == 64 else 8))
        recs = _parse_reloc_table(data, sec.offset, sec.size, entsize, rela, bits, e)
        elf.relocs.extend(recs)
        if sec_name in (".rela.plt", ".rel.plt"):
            elf.jmprel.extend(recs)

    # 去节表 / 节表缺失时从 PT_DYNAMIC 取重定位：DT_JMPREL+DT_PLTRELSZ（PLT/GOT 关键）
    if not elf.jmprel:
        jmprel_v = elf.dt(DT_JMPREL)
        jmprel_sz = elf.dt(DT_PLTRELSZ) or 0
        joff = elf.vaddr_to_offset(jmprel_v) if jmprel_v is not None else None
        if joff is not None and jmprel_sz > 0:
            pltrel = elf.dt(DT_PLTREL)
            if pltrel in (DT_RELA, DT_REL):
                rela = pltrel == DT_RELA
            else:
                rela = elf.dt(DT_RELA) is not None or bits == 64
            entsize = ((elf.dt(DT_RELAENT) if rela else elf.dt(DT_RELENT))
                       or ((24 if bits == 64 else 12) if rela
                           else (16 if bits == 64 else 8)))
            elf.jmprel.extend(
                _parse_reloc_table(data, joff, jmprel_sz, entsize, rela, bits, e))
    if not elf.relocs:
        rela_v = elf.dt(DT_RELA)
        rela_off = elf.vaddr_to_offset(rela_v) if rela_v is not None else None
        rela_sz = elf.dt(DT_RELASZ) or 0
        if rela_off is not None and rela_sz > 0:
            entsize = elf.dt(DT_RELAENT) or (24 if bits == 64 else 12)
            elf.relocs.extend(
                _parse_reloc_table(data, rela_off, rela_sz, entsize, True, bits, e))
        rel_v = elf.dt(DT_REL)
        rel_off = elf.vaddr_to_offset(rel_v) if rel_v is not None else None
        rel_sz = elf.dt(DT_RELSZ) or 0
        if rel_off is not None and rel_sz > 0:
            entsize = elf.dt(DT_RELENT) or (16 if bits == 64 else 8)
            elf.relocs.extend(
                _parse_reloc_table(data, rel_off, rel_sz, entsize, False, bits, e))
    return elf


