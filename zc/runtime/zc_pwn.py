"""zc_pwn：给 exploit 脚本用的轻量 pwntools 备用库（纯标准库）。

当 WSL / 本机没有安装 pwntools 时，exploit 工具会把本目录加进 PYTHONPATH，
脚本里写 `from zc_pwn import *` 就能用常见 API：

    p8/p16/p32/p64, u8/u16/u32/u64, flat
    cyclic(n), cyclic_find(sub)
    ELF(path) -> .symbols .plt .got .got_plt .bss() .search() .address .pie
    process(argv, cwd=..., env=...) -> Tube
    remote(host, port) -> Tube
    Tube: send/sendline/sendafter/recv/recvn/recvuntil/recvline/recvall/
          can_recv/clean/interactive/close/wait

和 pwntools 的差异：
  - ELF.plt 用重定位顺序推导（够用；精确 PLT 请用 zc 的 pwn_info 工具）
  - interactive() 不接真实终端：把后续输出读 timeout 秒并打印（适合 `sendline(b'cat flag'); p.interactive()`）
  - 没有 ROP()/asm()/shellcraft()；ROP gadget 用 zc 的 gadgets 工具找
"""
from __future__ import annotations

import os
import select
import socket
import struct
import subprocess
import sys
import time

__all__ = [
    "p8", "p16", "p32", "p64", "u8", "u16", "u32", "u64", "flat",
    "cyclic", "cyclic_find", "ELF", "process", "remote", "context", "log",
    "Tube", "Process", "Remote",
]


# ---------------------------------------------------------------- packing
def p8(x: int) -> bytes:
    return struct.pack("<B", x & 0xFF)


def p16(x: int) -> bytes:
    return struct.pack("<H", x & 0xFFFF)


def p32(x: int) -> bytes:
    return struct.pack("<I", x & 0xFFFFFFFF)


def p64(x: int) -> bytes:
    return struct.pack("<Q", x & 0xFFFFFFFFFFFFFFFF)


def u8(b: bytes) -> int:
    return struct.unpack("<B", b[:1].ljust(1, b"\0"))[0]


def u16(b: bytes) -> int:
    return struct.unpack("<H", b[:2].ljust(2, b"\0"))[0]


def u32(b: bytes) -> int:
    return struct.unpack("<I", b[:4].ljust(4, b"\0"))[0]


def u64(b: bytes) -> int:
    return struct.unpack("<Q", b[:8].ljust(8, b"\0"))[0]


def flat(*args, word_size: int | None = None) -> bytes:
    """把 int/bytes/str 拼成一段字节；int 按 word_size（默认 8）小端打包。"""
    ws = word_size or (context.word_size if context.word_size else 8)
    out = bytearray()
    for a in args:
        if isinstance(a, int):
            out += a.to_bytes(ws, "little")
        elif isinstance(a, str):
            out += a.encode("latin-1")
        else:
            out += bytes(a)
    return bytes(out)


# ---------------------------------------------------------------- cyclic
_CYCLIC_ALPHABET = b"abcdefghijklmnopqrstuvwxyz"
_cyclic_cache: dict[int, bytes] = {}


def _de_bruijn(k: int, n: int) -> bytes:
    a = [0] * (k * n)
    seq: list[int] = []

    def db(t: int, p: int) -> None:
        if t > n:
            if n % p == 0:
                seq.extend(a[1:p + 1])
        else:
            a[t] = a[t - p]
            db(t + 1, p)
            for j in range(a[t - p] + 1, k):
                a[t] = j
                db(t + 1, t)

    db(1, 1)
    return bytes(seq)


def cyclic(length: int = 1024, n: int = 4) -> bytes:
    """de Bruijn 序列（和 pwntools cyclic 同形状）。"""
    if length < 0:
        raise ValueError("length 不能为负")
    key = n
    seq = _cyclic_cache.get(key)
    if seq is None:
        if n <= 0:
            raise ValueError("n 必须 >= 1")
        k = len(_CYCLIC_ALPHABET)
        raw = _de_bruijn(k, n)
        seq = bytes(_CYCLIC_ALPHABET[x] for x in raw)
        _cyclic_cache[key] = seq
    if length <= len(seq):
        return seq[:length]
    reps = length // len(seq) + 1
    return (seq * reps)[:length]


def cyclic_find(sub, n: int = 4) -> int:
    """找 cyclic 子串的偏移；int 按 n 字节小端展开。找不到返回 -1。"""
    if isinstance(sub, int):
        sub = sub.to_bytes(n, "little")
    elif isinstance(sub, str):
        sub = sub.encode("latin-1")
    sub = bytes(sub)
    if not sub:
        return -1
    seq = cyclic(max(len(sub) * 2, 16 * 1024), n)
    idx = seq.find(sub)
    return idx


# ---------------------------------------------------------------- 日志/上下文
class _Log:
    def info(self, *a):
        print("[*]", *(str(x) for x in a), file=sys.stderr)

    def success(self, *a):
        print("[+]", *(str(x) for x in a), file=sys.stderr)

    def warning(self, *a):
        print("[!]", *(str(x) for x in a), file=sys.stderr)

    warn = warning

    def failure(self, *a):
        print("[-]", *(str(x) for x in a), file=sys.stderr)

    def error(self, *a):
        print("[!]", *(str(x) for x in a), file=sys.stderr)


log = _Log()


class _Context:
    arch = "amd64"
    os = "linux"
    endian = "little"
    word_size = 8
    log_level = "info"
    timeout = 1.0


context = _Context()


# ---------------------------------------------------------------- ELF
class Section:
    def __init__(self, name: str, addr: int, offset: int, size: int,
                 flags: int, etype: int, entsize: int, link: int):
        self.name, self.addr, self.offset, self.size = name, addr, offset, size
        self.flags, self.type, self.entsize, self.link = flags, etype, entsize, link

    def __repr__(self):
        return f"<Section {self.name} addr=0x{self.addr:x} size=0x{self.size:x}>"


class ELF:
    """极简 ELF 解析（x86_64/x86，LE/BE 通用；拿符号/PLT/GOT/search 够用）。"""

    def __init__(self, path: str):
        self.path = str(path)
        with open(self.path, "rb") as fh:
            self.data = fh.read()
        d = self.data
        if len(d) < 64 or d[:4] != b"\x7fELF":
            raise ValueError(f"不是 ELF：{path}")
        self.bits = 64 if d[4] == 2 else 32
        self.endian = "<" if d[5] != 2 else ">"
        self.etype, self.machine = struct.unpack_from(self.endian + "HH", d, 16)
        if self.bits == 64:
            e_entry, e_phoff, e_shoff = struct.unpack_from(self.endian + "QQQ", d, 24)
            e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(
                self.endian + "HHHHH", d, 54)
        else:
            e_entry, e_phoff, e_shoff = struct.unpack_from(self.endian + "III", d, 24)
            e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(
                self.endian + "HHHHH", d, 42)
        self.entry = e_entry
        self.segments = []      # (ptype, flags, offset, vaddr, filesz, memsz)
        for i in range(e_phnum):
            off = e_phoff + i * e_phentsize
            if off + e_phentsize > len(d):
                break
            if self.bits == 64:
                p_type, p_flags, p_offset, p_vaddr, _paddr, p_filesz, p_memsz = \
                    struct.unpack_from(self.endian + "IIQQQQQ", d, off)
            else:
                p_type, p_offset, p_vaddr, _paddr, p_filesz, p_memsz, p_flags = \
                    struct.unpack_from(self.endian + "IIIIIII", d, off)
            self.segments.append((p_type, p_flags, p_offset, p_vaddr, p_filesz, p_memsz))

        self.sections: dict[str, Section] = {}
        self._sections: list[Section] = []
        shstr = b""
        if e_shoff and e_shnum:
            raw_secs = []
            for i in range(e_shnum):
                off = e_shoff + i * e_shentsize
                if off + e_shentsize > len(d):
                    break
                if self.bits == 64:
                    name_i, s_type, flags, addr, offset, size, link, info, _al, entsize = \
                        struct.unpack_from(self.endian + "IIQQQQIIQQ", d, off)
                else:
                    name_i, s_type, flags, addr, offset, size, link, info, _al, entsize = \
                        struct.unpack_from(self.endian + "IIIIIIIIII", d, off)
                raw_secs.append((name_i, s_type, flags, addr, offset, size, link, info, entsize))
            if 0 <= e_shstrndx < len(raw_secs):
                so = raw_secs[e_shstrndx][4]
                ssz = raw_secs[e_shstrndx][5]
                shstr = d[so:so + ssz]
            for (name_i, s_type, flags, addr, offset, size, link, info, entsize) in raw_secs:
                end = shstr.find(b"\0", name_i)
                sname = shstr[name_i:end if end >= 0 else None].decode("latin-1", "replace")
                sec = Section(sname, addr, offset, size, flags, s_type, entsize, link)
                self._sections.append(sec)
                if sname:
                    self.sections[sname] = sec

        self.base_vaddr = 0
        loads = [s for s in self.segments if s[0] == 1]
        if loads:
            self.base_vaddr = min(s[3] for s in loads)
        self._delta = 0
        self.arch = {0x3E: "amd64", 0x03: "i386", 0xB7: "aarch64", 0x28: "arm"}.get(
            self.machine, f"machine-{self.machine:#x}")
        self.pie = (self.etype == 3)
        self.symbols: dict[str, int] = {}
        self.plt: dict[str, int] = {}
        self.got: dict[str, int] = {}
        self._load_symbols()

    # -- 地址换算 --
    @property
    def address(self) -> int:
        return self.base_vaddr + self._delta

    @address.setter
    def address(self, base: int) -> None:
        new_delta = int(base) - self.base_vaddr
        diff = new_delta - self._delta
        self._delta = new_delta
        # 已解析的符号/PLT/GOT 表一起平移，保持与 bss()/search() 的地址空间一致
        if diff:
            for table in (self.symbols, self.plt, self.got, self.got_plt):
                for k, v in list(table.items()):
                    if v:
                        table[k] = v + diff

    def _vaddr(self, file_off: int) -> int | None:
        for p_type, _f, p_off, p_vaddr, filesz, _m in self.segments:
            if p_type == 1 and p_off <= file_off < p_off + filesz:
                return p_vaddr + (file_off - p_off) + self._delta
        for s in self._sections:
            if s.offset <= file_off < s.offset + s.size and s.addr:
                return s.addr + (file_off - s.offset) + self._delta
        return None

    def vaddr_to_offset(self, vaddr: int) -> int | None:
        v = vaddr - self._delta
        for p_type, _f, p_off, p_vaddr, filesz, _m in self.segments:
            if p_type == 1 and p_vaddr <= v < p_vaddr + filesz:
                return p_off + (v - p_vaddr)
        return None

    def read(self, addr: int, n: int) -> bytes:
        off = self.vaddr_to_offset(addr)
        if off is None:
            raise ValueError(f"地址 0x{addr:x} 不在任何 LOAD 段内")
        return self.data[off:off + n]

    def bss(self, name: str = ".bss") -> int:
        sec = self.sections.get(name) or self.sections.get(".data")
        if sec is None:
            raise ValueError("没有 .bss/.data 段")
        return sec.addr + self._delta

    def search(self, needle, writable: bool = False) -> list[int]:
        if isinstance(needle, str):
            needle = needle.encode()
        needle = bytes(needle)
        out = []
        start = 0
        while True:
            i = self.data.find(needle, start)
            if i < 0:
                break
            start = i + 1
            v = self._vaddr(i)
            if v is None:
                continue
            if writable:
                ok = False
                for p_type, flags, p_off, p_vaddr, filesz, _m in self.segments:
                    if p_type == 1 and (flags & 2) and p_off <= i < p_off + filesz:
                        ok = True
                        break
                if not ok:
                    continue
            out.append(v)
        return out

    def checksec(self) -> dict:
        flags = 0
        for p_type, f, *_ in self.segments:
            if p_type == 0x6474E551:      # PT_GNU_STACK
                flags = f
        nx = not (flags & 1)
        interp = any(p[0] == 3 for p in self.segments)
        relro = any(p[0] == 0x6474E552 for p in self.segments)
        return {"pie": self.pie, "nx": nx, "canary": any(
            name == "__stack_chk_fail" for name in self._sym_list()),
            "relro": "full" if relro and self._bind_now() else ("partial" if relro else "no"),
            "interp": interp}

    def _bind_now(self) -> bool:
        # 优先读 PT_DYNAMIC 段（去节表的 ELF 没有 .dynamic 节，但段一定在）
        blob = b""
        for p_type, _flags, p_off, _vaddr, filesz, _memsz in self.segments:
            if p_type == 2 and filesz:        # PT_DYNAMIC
                blob = self.data[p_off:p_off + filesz]
                break
        if not blob:
            sec = self.sections.get(".dynamic")
            if sec is not None:
                blob = self.data[sec.offset:sec.offset + sec.size]
        if not blob:
            return False
        esz = 16 if self.bits == 64 else 8
        fmt = self.endian + ("qQ" if self.bits == 64 else "iI")
        for i in range(0, len(blob) - esz + 1, esz):
            tag, val = struct.unpack_from(fmt, blob, i)
            if tag in (24, 0x6FFFFFFB):       # DT_BIND_NOW / DT_FLAGS_1
                if tag == 24 or (val & 0x1):
                    return True
            if tag == 30 and (val & 0x8):     # DT_FLAGS DF_BIND_NOW
                return True
            if tag == 0:
                break
        return False

    def _sym_list(self):
        return [s[0] for s in self._raw_symbols]

    def _load_symbols(self):
        # 解析 .symtab / .dynsym / .rela.plt 等
        self._raw_symbols: list[tuple[str, int, int, int, int]] = []   # (name,value,size,type,bind)
        symtab = self.sections.get(".symtab")
        dynsym = self.sections.get(".dynsym")
        for sec_name in (".dynsym", ".symtab"):
            sec = self.sections.get(sec_name)
            if sec is None or sec.size == 0:
                continue
            strsec = None
            if 0 <= sec.link < len(self._sections):
                strsec = self._sections[sec.link]
            if strsec is None:
                continue
            strblob = self.data[strsec.offset:strsec.offset + strsec.size]
            entsize = sec.entsize or (24 if self.bits == 64 else 16)
            count = sec.size // entsize
            for i in range(count):
                off = sec.offset + i * entsize
                if self.bits == 64:
                    st_name, st_info, st_other, st_shndx, st_value, st_size = \
                        struct.unpack_from(self.endian + "IBBHQQ", self.data, off)
                else:
                    st_name, st_value, st_size, st_info, st_other, st_shndx = \
                        struct.unpack_from(self.endian + "IIIBBH", self.data, off)
                end = strblob.find(b"\0", st_name)
                name = strblob[st_name:end if end >= 0 else None].decode("latin-1", "replace")
                s_type = st_info & 0xF
                s_bind = st_info >> 4
                self._raw_symbols.append((name, st_value, st_size, s_type, s_bind))
                if name and st_value and name not in self.symbols and st_shndx != 0:
                    self.symbols[name] = st_value

        # 导入符号（dynsym 且 value==0）：给 plt/got 用
        imported: list[str] = []
        if dynsym is not None and dynsym.size:
            strsec = self._sections[dynsym.link] if 0 <= dynsym.link < len(self._sections) else None
            if strsec is not None:
                strblob = self.data[strsec.offset:strsec.offset + strsec.size]
                entsize = dynsym.entsize or (24 if self.bits == 64 else 16)
                for i in range(dynsym.size // entsize):
                    off = dynsym.offset + i * entsize
                    if self.bits == 64:
                        st_name, st_info, st_other, st_shndx, st_value, st_size = \
                            struct.unpack_from(self.endian + "IBBHQQ", self.data, off)
                    else:
                        st_name, st_value, st_size, st_info, st_other, st_shndx = \
                            struct.unpack_from(self.endian + "IIIBBH", self.data, off)
                    end = strblob.find(b"\0", st_name)
                    name = strblob[st_name:end if end >= 0 else None].decode("latin-1", "replace")
                    if name and st_value == 0 and st_shndx == 0:
                        imported.append(name)

        # 重定位：.rela.plt/.rel.plt → got / plt
        rel_sec = self.sections.get(".rela.plt") or self.sections.get(".rel.plt") or self.sections.get(".rela.dyn")
        jmprel: list[tuple[str, int]] = []
        if rel_sec is not None and dynsym is not None and 0 <= dynsym.link < len(self._sections):
            strsec = self._sections[dynsym.link]
            strblob = self.data[strsec.offset:strsec.offset + strsec.size]
            rela = rel_sec.name.startswith(".rela")
            esz = 24 if (rela and self.bits == 64) else 16 if rela else (16 if self.bits == 64 else 8)
            for i in range((rel_sec.size or 0) // esz):
                off = rel_sec.offset + i * esz
                if self.bits == 64:
                    if rela:
                        r_offset, r_info, _add = struct.unpack_from(self.endian + "QQq", self.data, off)
                    else:
                        r_offset, r_info = struct.unpack_from(self.endian + "QQ", self.data, off)
                    sym_i = r_info >> 32
                else:
                    if rela:
                        r_offset, r_info, _add = struct.unpack_from(self.endian + "IIi", self.data, off)
                    else:
                        r_offset, r_info = struct.unpack_from(self.endian + "II", self.data, off)
                    sym_i = r_info >> 8
                name = ""
                ent = dynsym.offset + sym_i * (dynsym.entsize or (24 if self.bits == 64 else 16))
                if sym_i and ent + 4 <= len(self.data):
                    st_name = struct.unpack_from(self.endian + "I", self.data, ent)[0]
                    end = strblob.find(b"\0", st_name)
                    name = strblob[st_name:end if end >= 0 else None].decode("latin-1", "replace")
                if name:
                    self.got.setdefault(name, r_offset + self._delta)
                    if rel_sec.name in (".rela.plt", ".rel.plt"):
                        jmprel.append((name, r_offset))
        self.got_plt = dict(self.got)

        sec_plt = self.sections.get(".plt.sec") or self.sections.get(".plt")
        if sec_plt is not None:
            start = sec_plt.addr + (0 if sec_plt.name == ".plt.sec" else (sec_plt.entsize or 16))
            step = sec_plt.entsize or 16
            for i, (name, _got) in enumerate(jmprel):
                self.plt.setdefault(name, start + i * step + self._delta)
        for name in imported:
            if name not in self.plt:
                self.plt[name] = 0


# ---------------------------------------------------------------- tubes
class Tube:
    """统一收发接口（Process / Remote 共用）。"""

    def __init__(self):
        self._buf = b""
        self._eof = False
        self.timeout = 1.0

    # 子类实现 _raw_read(timeout)->bytes（空 bytes 表示超时，可能也有 EOF 由 _is_eof 判断）
    def _raw_read(self, timeout: float) -> bytes:
        raise NotImplementedError

    def _raw_write(self, data: bytes) -> None:
        raise NotImplementedError

    def _is_eof(self) -> bool:
        return self._eof

    def _check_eof(self) -> bool:
        return False

    # -- 读 --
    def recv(self, num: int = 4096, timeout: float | None = None) -> bytes:
        if num is None or num <= 0:
            num = 4096
        if self._buf:
            out, self._buf = self._buf[:num], self._buf[num:]
            return out
        t = self.timeout if timeout is None else timeout
        data = self._raw_read(max(0.0, t))
        if len(data) > num:
            self._buf = data[num:]
            data = data[:num]
        if not data and self._check_eof():
            self._eof = True
        return data

    def recvn(self, num: int, timeout: float | None = None) -> bytes:
        end = time.monotonic() + (self.timeout if timeout is None else timeout)
        out = bytearray()
        while len(out) < num:
            left = end - time.monotonic()
            if left <= 0:
                break
            chunk = self.recv(num - len(out), timeout=left)
            if not chunk:
                if self._eof or self._check_eof():
                    break
                continue
            out += chunk
        return bytes(out)

    def recvuntil(self, delim, timeout: float | None = None, drop: bool = False) -> bytes:
        if isinstance(delim, str):
            delim = delim.encode()
        delim = bytes(delim)
        wait = self.timeout if timeout is None else timeout
        start = time.monotonic()
        end = start + wait
        # 增量查找：只从「上次没匹配上的位置」往后找，大缓冲区/多次 recv 时不再 O(n²)
        scan = 0
        while self._buf.find(delim, scan) < 0:
            left = end - time.monotonic()
            if left <= 0:
                break
            chunk = self._raw_read(min(left, 1.0))
            if chunk:
                prev = len(self._buf)
                self._buf += chunk
                scan = max(0, prev - max(0, len(delim) - 1))   # 跨边界匹配也不漏
                continue
            if self._check_eof():
                self._eof = True
                break
        idx = self._buf.find(delim, scan)
        if idx < 0:
            # 超时/EOF 时把「等的是什么、实际收到了什么」打到 stderr：
            # exploit 工具会把 stderr 带回给模型，分隔符少个空格/换行一眼能看出来，
            # 不用再为每次 recvuntil 白等满 timeout（实测 37s 的脚本能降到几秒）。
            tail = self._buf[-160:].replace(b"\n", b"\\n")
            log.warning(
                "recvuntil(%r) 超时/EOF：等了 %.1fs，已收到 %d 字节；尾部=%r"
                % (delim, time.monotonic() - start, len(self._buf), tail)
            )
            out, self._buf = self._buf, b""
            return out
        cut = idx if drop else idx + len(delim)
        out, self._buf = self._buf[:cut], self._buf[idx + len(delim):]
        return out

    def recvline(self, timeout: float | None = None) -> bytes:
        return self.recvuntil(b"\n", timeout=timeout)

    def recvall(self, timeout: float | None = None) -> bytes:
        end = time.monotonic() + (0.5 if timeout is None else timeout)
        out = bytearray(self._buf)
        self._buf = b""
        while True:
            left = end - time.monotonic()
            if left <= 0:
                break
            chunk = self._raw_read(min(left, 0.2))
            if chunk:
                out += chunk
                continue
            if self._check_eof():
                self._eof = True
                break
        return bytes(out)

    def can_recv(self, timeout: float = 0.0) -> bool:
        if self._buf:
            return True
        if timeout <= 0:
            return bool(self._raw_read(0))
        return bool(self._raw_read(timeout))

    def clean(self, timeout: float = 0.2) -> bytes:
        return self.recvall(timeout=timeout)

    # -- 写 --
    def send(self, data) -> None:
        if isinstance(data, str):
            data = data.encode()
        self._raw_write(bytes(data))

    def sendline(self, data=b"") -> None:
        if isinstance(data, str):
            data = data.encode()
        self.send(bytes(data) + b"\n")

    def sendafter(self, delim, data) -> bytes:
        out = self.recvuntil(delim)
        self.send(data)
        return out

    def sendlineafter(self, delim, data) -> bytes:
        return self.sendafter(delim, (data.encode() if isinstance(data, str) else bytes(data)) + b"\n")

    def interactive(self, timeout: float = 2.0) -> bytes:
        """非终端场景：把后续输出读 timeout 秒并打印出来。"""
        data = self.recvall(timeout=timeout)
        if data:
            try:
                sys.stdout.write(data.decode("utf-8", "replace"))
            except Exception:
                sys.stdout.write(repr(data))
            sys.stdout.flush()
        return data

    def close(self) -> None:
        pass


class Process(Tube):
    def __init__(self, argv, cwd: str | None = None, env: dict | None = None,
                 shell: bool = False):
        super().__init__()
        if isinstance(argv, (str, bytes)):
            if shell:
                argv = argv.decode() if isinstance(argv, bytes) else argv
            else:
                argv = [argv.decode() if isinstance(argv, bytes) else argv]
        child_env = dict(os.environ)
        if env:
            child_env.update({str(k): str(v) for k, v in env.items()})
        self.proc = subprocess.Popen(
            argv, cwd=cwd, env=child_env,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            shell=shell, bufsize=0,
        )
        self.rfd = self.proc.stdout.fileno()
        self.wfd = self.proc.stdin.fileno()
        os.set_blocking(self.rfd, False)
        os.set_blocking(self.wfd, False)

    def _raw_read(self, timeout: float) -> bytes:
        if self._eof:
            return b""
        try:
            r, _, _ = select.select([self.rfd], [], [], max(0.0, timeout))
        except (OSError, ValueError):
            return b""
        if not r:
            return b""
        try:
            chunk = os.read(self.rfd, 65536)
        except (BlockingIOError, InterruptedError):
            return b""
        except OSError:
            self._eof = True
            return b""
        if not chunk:
            self._eof = True
            return b""
        return chunk

    def _raw_write(self, data: bytes) -> None:
        view = memoryview(data)
        sent = 0
        while sent < len(data):
            _, w, _ = select.select([], [self.wfd], [], 5.0)
            if not w:
                raise TimeoutError("写入超时（进程不读输入）")
            try:
                n = os.write(self.wfd, view[sent:sent + 65536])
            except (BlockingIOError, InterruptedError):
                continue
            if n <= 0:
                break
            sent += n

    def _check_eof(self) -> bool:
        return self.proc.poll() is not None

    def poll(self):
        return self.proc.poll()

    def wait(self, timeout: float | None = None):
        try:
            return self.proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            return None

    def close(self) -> None:
        try:
            if self.proc.stdin:
                self.proc.stdin.close()
        except Exception:
            pass
        try:
            if self.proc.poll() is None:
                self.proc.kill()
            self.proc.wait(timeout=2)
        except Exception:
            pass
        try:
            if self.proc.stdout:
                self.proc.stdout.close()
        except Exception:
            pass


class Remote(Tube):
    def __init__(self, host: str, port: int, timeout: float = 3.0):
        super().__init__()
        self.sock = socket.create_connection((str(host), int(port)), timeout=timeout)
        self.host, self.port = host, int(port)

    def _raw_read(self, timeout: float) -> bytes:
        if self._eof:
            return b""
        try:
            r, _, _ = select.select([self.sock], [], [], max(0.0, timeout))
        except (OSError, ValueError):
            return b""
        if not r:
            return b""
        try:
            chunk = self.sock.recv(65536)
        except (BlockingIOError, InterruptedError):
            return b""
        except OSError:
            self._eof = True
            return b""
        if not chunk:
            self._eof = True
            return b""
        return chunk

    def _raw_write(self, data: bytes) -> None:
        self.sock.sendall(data)

    def _check_eof(self) -> bool:
        return False

    def close(self) -> None:
        try:
            self.sock.close()
        except Exception:
            pass
        self._eof = True


def process(argv, cwd: str | None = None, env: dict | None = None, **kwargs) -> Process:
    """起本地进程（argv 列表或字符串；字符串按 shlex 分词；其余 kwargs 透传 Popen 参数）。"""
    if isinstance(argv, str) and not kwargs.get("shell"):
        import shlex
        argv = shlex.split(argv)
    p = Process(argv, cwd=cwd, env=env, **kwargs)
    p.timeout = context.timeout
    return p


def remote(host: str, port: int, timeout: float = 3.0, **kwargs) -> Remote:
    r = Remote(host, port, timeout=timeout)
    r.timeout = timeout
    return r
