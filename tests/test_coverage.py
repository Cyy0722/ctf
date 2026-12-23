"""覆盖缺口补齐：hint_tool / disasm 降级链 / probe 纯函数 / pwnkit_ev/probe 表驱动。"""
from __future__ import annotations

import struct
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from zc.cli import probe as cli_probe
from zc.core.providers import BASES
from zc.tools import build, disasm as disasm_mod
from zc.tools.pwnkit_ev import probe as ev_probe

DEMO = ROOT / "challenges" / "demo-ret2win"


class HintToolTests(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.ws = Path(self.td.name) / "ws"
        self.ws.mkdir()
        self.specs, self.dispatch = build(
            self.ws, self.ws / ".art", tools=["files"],
            hints={"offset": "buf at rbp-0x40", "win": "win is in symbols"},
            hint_budget=1)

    def tearDown(self):
        cleanup = getattr(self.dispatch, "cleanup", None)
        if cleanup:
            cleanup()
        self.td.cleanup()

    def test_unknown_scope_budget_and_normal(self):
        names = {s["function"]["name"] for s in self.specs}
        self.assertIn("get_hint", names)
        out = self.dispatch("get_hint", {"scope": "nope"})
        self.assertIn("exit=1", out)
        self.assertIn("未知 scope", out)
        self.assertIn("offset", out)          # 可用列表
        out = self.dispatch("get_hint", {"scope": "offset"})
        self.assertIn("exit=0", out)
        self.assertIn("buf at rbp-0x40", out)
        # 预算用完
        out = self.dispatch("get_hint", {"scope": "win"})
        self.assertIn("exit=1", out)
        self.assertIn("预算", out)


class DisasmDegradeTests(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.ws = Path(self.td.name) / "ws"
        self.ws.mkdir()
        (self.ws / "vuln").write_bytes((DEMO / "vuln").read_bytes())
        self.specs, self.dispatch = build(self.ws, self.ws / ".art", tools=["disasm"])

    def tearDown(self):
        cleanup = getattr(self.dispatch, "cleanup", None)
        if cleanup:
            cleanup()
        self.td.cleanup()

    def test_backend_fallback_chain_reports_each_reason(self):
        with mock.patch.object(disasm_mod, "_try_capstone", return_value=None), \
             mock.patch.object(disasm_mod, "_try_wsl_capstone",
                               return_value=([], "wsl 不可用")), \
             mock.patch.object(disasm_mod, "_try_llvm_mc",
                               return_value=([], "未安装 llvm-mc")), \
             mock.patch.object(disasm_mod, "_try_llvm_objdump",
                               return_value=([], "exit=1：bad")), \
             mock.patch.object(disasm_mod, "_try_objdump",
                               return_value=([], "未安装 objdump")):
            out = self.dispatch("disasm", {"path": "vuln"})
        self.assertIn("exit=1", out)
        for needle in ("capstone", "wsl-capstone", "llvm-mc", "llvm-objdump",
                       "objdump", "wsl 不可用", "未安装 llvm-mc",
                       "exit=1：bad", "未安装 objdump"):
            self.assertIn(needle, out)

    def test_backend_success_stops_chain(self):
        with mock.patch.object(disasm_mod, "_try_capstone",
                               return_value=["0x0: nop"]), \
             mock.patch.object(disasm_mod, "_try_wsl_capstone") as wsl_try:
            out = self.dispatch("disasm", {"path": "vuln"})
        self.assertIn("backend=capstone", out)
        self.assertIn("0x0: nop", out)
        wsl_try.assert_not_called()

    def test_raw_requires_explicit_arch(self):
        (self.ws / "raw.bin").write_bytes(b"\x90\x90\x90\x90")
        out = self.dispatch("disasm", {"path": "raw.bin"})
        self.assertIn("exit=1", out)
        self.assertIn("arch", out)


class CliProbePureTests(unittest.TestCase):
    def test_usage_paths(self):
        paths = cli_probe.usage_paths({
            "prompt_tokens": 10,
            "prompt_tokens_details": {"cached_tokens": 4},
            "completion_tokens_details": {"reasoning_tokens": 2},
        })
        self.assertIn("prompt_tokens", paths)
        self.assertIn("prompt_tokens_details.cached_tokens", paths)
        self.assertIn("completion_tokens_details.reasoning_tokens", paths)

    def test_profiles_table(self):
        env = {
            "DEEPSEEK_API_KEY": "ds",
            "DEEPSEEK_MODELS": "deepseek-flash, deepseek-v4-pro",
            "QWEN_API_KEY": "qw",
            "GLM_API_KEY": "sk-xxxxxxxx",       # 占位符应跳过
            "ZC_API_KEY": "zck",
            "ZC_BASE_URL": "https://example.test/v1",
            "ZC_MODEL": "custom-m",
        }
        profs = cli_probe.profiles(env)
        by_name = {p["name"]: p for p in profs}
        self.assertIn("deepseek:deepseek-flash", by_name)
        self.assertIn("deepseek:deepseek-v4-pro", by_name)
        self.assertIn("qwen", by_name)
        self.assertNotIn("glm", by_name)
        self.assertIn("custom", by_name)
        self.assertEqual(by_name["custom"]["base_url"], "https://example.test/v1")
        self.assertEqual(by_name["custom"]["model"], "custom-m")
        self.assertEqual(by_name["qwen"]["base_url"], BASES["bailian"])

    def test_profiles_empty_and_placeholder_only(self):
        self.assertEqual(cli_probe.profiles({}), [])
        self.assertEqual(cli_probe.profiles({"DEEPSEEK_API_KEY": "sk-xxxxxxxx"}), [])


class EvidenceProbeTableTests(unittest.TestCase):
    BINARIES = (
        ("demo-ret2win", "vuln", {"prot.pie": False, "prot.nx": True,
                                  "prot.canary": False}),
        ("p013-payload_pls", "chal", {"prot.pie": False, "prot.nx": True,
                                      "prot.canary": False}),
        ("p016-fmt", "chal", {"prot.pie": False, "prot.nx": True,
                              "prot.canary": False}),
        ("p028-tcache", "chal", {"prot.pie": True, "prot.nx": True,
                                 "prot.canary": True}),
    )

    def test_binary_facts_table(self):
        for folder, name, expected in self.BINARIES:
            path = ROOT / "challenges" / folder / name
            if not path.is_file():
                continue
            with self.subTest(folder=folder):
                ev = ev_probe.probe_binary(path)
                self.assertEqual(ev.errors, [])
                self.assertEqual(ev.value("elf.class"), "ELF64")
                self.assertEqual(ev.value("elf.kind"), "executable")
                for key, val in expected.items():
                    self.assertEqual(ev.value(key), val, key)
                self.assertIsInstance(ev.value("imports.syscalls"), list)
                self.assertTrue(ev.value("file.sha256"))

    def test_demo_suspicious_funcs_include_win(self):
        ev = ev_probe.probe_binary(DEMO / "vuln")
        susp = ev.value("func.suspicious") or []
        self.assertTrue(any("win" in x for x in susp), susp)

    def test_libc_facts(self):
        libc = ROOT / "challenges" / "p013-payload_pls" / "libc.so.6"
        if not libc.is_file():
            self.skipTest("no bundled libc")
        ev = ev_probe.probe_libc(libc)
        self.assertEqual(ev.errors, [])
        self.assertIsNotNone(ev.value("libc.system"))
        self.assertIsNotNone(ev.value("libc.binsh"))
        self.assertIn("ELF64", ev.value("libc.class"))

    def test_minimal_stripped_elf(self):
        hdr = b"\x7fELF\x02\x01\x01" + b"\x00" * 9
        hdr += struct.pack("<HHIQQQIHHHHHH", 2, 0x3e, 1, 0x400000, 64, 0, 0,
                           64, 56, 1, 64, 0, 0)
        ph = struct.pack("<IIQQQQQQ", 1, 5, 0, 0x400000, 0x400000, 120, 120, 0x1000)
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "min"
            p.write_bytes(hdr + ph)
            ev = ev_probe.probe_binary(p)
        self.assertEqual(ev.errors, [])
        self.assertEqual(ev.value("elf.class"), "ELF64")
        self.assertEqual(ev.value("elf.type"), "EXEC")
        self.assertFalse(ev.value("prot.pie"))
        self.assertTrue(ev.value("prot.nx"))
        self.assertFalse(ev.value("prot.canary"))
        self.assertFalse(ev.value("elf.has_sections"))
        self.assertFalse(ev.value("elf.has_symtab"))
        self.assertIsNone(ev.value("elf.stripped"))
        self.assertFalse(ev.value("elf.dynamic"))

    def test_scan_code_and_bpf_decode(self):
        asm = ev_probe._scan_code(
            b"\x48\xc7\xc0\x3b\x00\x00\x00\x0f\x05" + b"\xba\x07\x00\x00\x00")
        self.assertEqual(asm["syscall_count"], 1)
        self.assertEqual(asm["syscall_nums"], [59])
        self.assertTrue(asm["prot7"])
        insns = [(0x20, 0, 0, 4), (0x15, 1, 0, 0xC000003E),
                 (0x06, 0, 0, 0), (0x06, 0, 0, 0x7FFF0000)]
        blob = b"".join(struct.pack("<HBBI", *x) for x in insns)
        dec = ev_probe._decode_bpf(blob)
        self.assertEqual(dec["count"], 4)
        self.assertEqual(dec["source"], "rodata")
        self.assertIn(0, dec["allowed"])
        self.assertIn(59, dec["allowed"])


if __name__ == "__main__":
    unittest.main()
