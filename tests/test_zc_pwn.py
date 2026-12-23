"""zc_pwn 备用库的进程内单测（cyclic / ELF / Tube.recvuntil 跨 chunk）。"""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RUNTIME = ROOT / "zc" / "runtime"
for p in (str(ROOT), str(RUNTIME)):
    if p not in sys.path:
        sys.path.insert(0, p)

import zc_pwn  # noqa: E402

DEMO = ROOT / "challenges" / "demo-ret2win" / "vuln"


class PackingAndCyclicTests(unittest.TestCase):
    def test_pack_unpack_roundtrip(self):
        for v in (0, 1, 0x41424344, 0x1122334455667788):
            self.assertEqual(zc_pwn.u64(zc_pwn.p64(v)), v)
        self.assertEqual(zc_pwn.u32(zc_pwn.p32(0xDEADBEEF)), 0xDEADBEEF)
        self.assertEqual(zc_pwn.flat(0x41, b"bc", "de", word_size=4), b"A\x00\x00\x00bcde")

    def test_cyclic_find_bytes_and_int(self):
        seq = zc_pwn.cyclic(200)
        self.assertEqual(len(seq), 200)
        for off in (0, 4, 16, 40, 100):
            self.assertEqual(zc_pwn.cyclic_find(seq[off:off + 4]), off)
        self.assertEqual(zc_pwn.cyclic_find(zc_pwn.u32(seq[16:20])), 16)
        self.assertEqual(zc_pwn.cyclic_find(b"zzzz"), -1)
        self.assertEqual(zc_pwn.cyclic_find(b""), -1)
        # 长度更大时循环重复，前 4 字节仍可定位
        self.assertEqual(zc_pwn.cyclic_find(seq[:4]), 0)


class ELFTests(unittest.TestCase):
    def test_elf_symbols_plt_got_search_checksec(self):
        if not DEMO.is_file():
            self.skipTest("demo binary missing")
        elf = zc_pwn.ELF(str(DEMO))
        self.assertFalse(elf.pie)
        self.assertEqual(elf.symbols.get("win"), 0x4011B6)
        self.assertIn("puts", elf.plt)
        self.assertIn("read", elf.got)
        self.assertTrue(elf.search(b"Input:"))
        self.assertEqual(elf.checksec()["pie"], False)
        self.assertEqual(elf.checksec()["canary"], False)
        self.assertEqual(elf.vaddr_to_offset(0x4011B6), 0x11B6)

    def test_elf_rejects_non_elf(self):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "x"
            p.write_bytes(b"not an elf")
            with self.assertRaises(ValueError):
                zc_pwn.ELF(str(p))


class FakeTube(zc_pwn.Tube):
    def __init__(self, chunks):
        super().__init__()
        self.chunks = list(chunks)
        self.i = 0

    def _raw_read(self, timeout):
        if self.i < len(self.chunks):
            c = self.chunks[self.i]
            self.i += 1
            return c
        return b""

    def _check_eof(self):
        return self.i >= len(self.chunks)


class TubeTests(unittest.TestCase):
    def test_recvuntil_across_chunk_boundary(self):
        t = FakeTube([b"abcDE", b"Fghi"])
        out = t.recvuntil(b"DEF", timeout=1.0)
        self.assertEqual(out, b"abcDEF")
        # 剩余字节留在缓冲里给下一次读
        self.assertEqual(t.recv(10), b"ghi")

    def test_recvuntil_drop(self):
        t = FakeTube([b"xxENDyy"])
        out = t.recvuntil(b"END", timeout=1.0, drop=True)
        self.assertEqual(out, b"xx")
        self.assertEqual(t.recv(10), b"yy")

    def test_recvuntil_timeout_returns_partial(self):
        t = FakeTube([b"tail-only"])
        out = t.recvuntil(b"NEVER", timeout=0.1)
        self.assertEqual(out, b"tail-only")

    def test_recvn_and_recv_carry_over(self):
        t = FakeTube([b"ab", b"cd", b"ef"])
        self.assertEqual(t.recvn(4, timeout=1.0), b"abcd")
        self.assertEqual(t.recvn(2, timeout=1.0), b"ef")


if __name__ == "__main__":
    unittest.main()
