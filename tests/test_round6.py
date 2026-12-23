"""第六轮回归：disasm 虚拟地址 / grep 拒绝清单 / recon 顺序与摘要 /
py·session 大输出 artifact / read_file 二进制不复制 / session timeout=0 /
make_escape 换工具 / pwnkit gdb -ex 白名单 / grep 部分统计。"""
from __future__ import annotations

import base64
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from zc.drivers import pwn as pwn_driver
from zc.drivers import recon
from zc.tools import build, disasm as disasm_mod
from zc.tools import pwnkit_bridge, search_tools
from zc.tools import session as session_mod

DEMO = ROOT / "challenges" / "demo-ret2win"


class DisasmAddressTests(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.ws = Path(self.td.name) / "ws"
        self.ws.mkdir()
        shutil.copy(DEMO / "vuln", self.ws / "vuln")
        self.art = self.ws / ".art"
        self.specs, self.dispatch = build(self.ws, self.art, tools=["disasm"])

    def tearDown(self):
        self.td.cleanup()

    def test_symbol_and_va_show_virtual_address(self):
        out = self.dispatch("disasm", {"path": "vuln", "symbol": "main"})
        self.assertIn("@0x401214", out)
        self.assertIn("0x401214:", out)
        # 传 VA 给 start
        out2 = self.dispatch("disasm", {"path": "vuln", "start": "0x401214", "size": "0x10"})
        self.assertIn("@0x401214", out2)
        self.assertIn("0x401214:", out2)

    def test_backends_receive_virtual_address(self):
        seen = {}

        def fake_objdump(path, arch, vaddr, size, limit):
            seen["vaddr"], seen["size"] = vaddr, size
            return ["0x401214: nop"], ""

        with mock.patch.object(disasm_mod, "_try_capstone", return_value=None), \
             mock.patch.object(disasm_mod, "_try_wsl_capstone", return_value=([], "no")), \
             mock.patch.object(disasm_mod, "_try_llvm_mc", return_value=([], "no")), \
             mock.patch.object(disasm_mod, "_try_llvm_objdump",
                               side_effect=fake_objdump):
            out = self.dispatch("disasm", {"path": "vuln", "symbol": "main"})
        self.assertEqual(seen["vaddr"], 0x401214)
        self.assertEqual(seen["size"], 106)
        self.assertIn("@0x401214", out)

    def test_objdump_passes_address_range(self):
        captured = {}

        def fake_run(argv, **kw):
            captured["argv"] = list(argv)
            return (0, "  401214:\t90\t\tnop\n", "")

        with mock.patch.object(disasm_mod, "_run", side_effect=fake_run):
            lines, why = disasm_mod._try_objdump(
                self.ws / "vuln", "x86_64", 0x401214, 0x10, 10)
        self.assertEqual(why, "")
        self.assertTrue(lines)
        argv = captured["argv"]
        self.assertIn("--start-address=0x401214", argv)
        self.assertIn("--stop-address=0x401224", argv)


class GrepDenyAndStatsTests(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.ws = Path(self.td.name)
        self.ws.joinpath(".env").write_text("DEEPSEEK_API_KEY=sk-super-secret-123\n",
                                            encoding="utf-8")
        self.specs, self.dispatch = build(self.ws, self.ws / ".art",
                                          tools=["files", "grep", "glob"])

    def tearDown(self):
        self.td.cleanup()

    def test_grep_explicit_env_denied(self):
        out = self.dispatch("grep", {"pattern": "API_KEY", "path": ".env",
                                     "output_mode": "content"})
        self.assertIn("exit=1", out)
        self.assertNotIn("sk-super-secret", out)
        out2 = search_tools.grep_workspace("API_KEY", workspace=self.ws, path=".env")
        self.assertIn("exit=1", out2)
        self.assertNotIn("sk-super-secret", out2)

    def test_partial_stats_use_ge(self):
        for i in range(5):
            (self.ws / f"f{i}.txt").write_text(f"needle {i}\n", encoding="utf-8")
        out = self.dispatch("grep", {"pattern": "needle", "head_limit": 2,
                                     "output_mode": "files_with_matches"})
        self.assertIn("≥ 2 处", out)
        self.assertIn("≥ 2 文件", out)
        self.assertIn("已达 head_limit", out)
        out_c = self.dispatch("grep", {"pattern": "needle", "head_limit": 2,
                                       "output_mode": "content"})
        self.assertIn("≥ 2 处", out_c)


class ReconOrderAndSlimTests(unittest.TestCase):
    def test_libc_first_and_within_default_slim(self):
        brief = ("$ pwnkit: brief\nexit=0 | 1 ms\n═══ end ═══\n"
                 "## brief\n" + ("PROT PIE=false\n" * 400) + "═══ end ═══")
        libc = ("$ pwn_info: libc.so.6\nexit=0 | 1 ms\n═══ end ═══\n"
                "libc.system=0x50d60\nlibc.puts=0x80e50\nlibc.binsh=0x1d8698\n"
                "═══ end ═══")

        def fake(name, args):
            if name == "pwnkit":
                return brief
            if name == "pwn_info":
                return libc
            return ""

        with tempfile.TemporaryDirectory() as td, \
             mock.patch.dict(os.environ, {"ZC_RECON_CACHE": "0"}):
            text = recon.collect_recon(Path(td), fake, {"pwnkit", "pwn_info"},
                                       binary="chal", libc="libc.so.6")
            self.assertGreater(len(text.encode("utf-8")), 4096)
            self.assertLess(text.index("libc 精简偏移"), text.index("pwnkit brief"))
            slim = recon.slim_recon(text)
            self.assertIn("libc.system", slim)
            self.assertIn("0x50d60", slim)
            self.assertIn("libc.binsh", slim)


class ArtifactAndTimeoutTests(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.ws = Path(self.td.name) / "ws"
        self.ws.mkdir()
        self.art = self.ws / ".art"
        self.specs, self.dispatch = build(
            self.ws, self.art, tools=["files", "py", "session", "exploit"])

    def tearDown(self):
        cleanup = getattr(self.dispatch, "cleanup", None)
        if cleanup:
            cleanup()
        self.td.cleanup()

    def test_py_big_output_has_artifact(self):
        out = self.dispatch("py", {"code": "print('A' * 80000)"})
        self.assertIn("全量见", out)
        files = sorted(self.art.glob("*-py.txt"))
        self.assertTrue(files, list(self.art.iterdir()))
        self.assertGreaterEqual(files[0].stat().st_size, 80000)

    def test_session_recv_big_output_artifact_and_zero_timeout(self):
        tool = session_mod.SessionTool(
            self.ws, art_sink=lambda label, body: str(
                self._dump(label, body)))
        payload = b"Z" * 80000
        seen = {}
        resp = {
            "ok": True, "data_b64": base64.b64encode(payload).decode("ascii"),
            "eof": False, "alive": True,
        }

        def fake_request(req, **kw):
            seen.update(req)
            return resp

        with mock.patch.object(tool.bridge, "request", side_effect=fake_request):
            out = tool.recv({"sid": "s1", "timeout": 0})
        self.assertEqual(seen["timeout"], 0.0)
        self.assertIn("全量见", out)
        files = sorted(self.art.glob("*-session.txt"))
        self.assertTrue(files)
        self.assertEqual(files[0].stat().st_size, len(payload))

    def _dump(self, label, body):
        self.art.mkdir(parents=True, exist_ok=True)
        p = self.art / f"0001-{label}.txt"
        p.write_bytes(body)
        return p.relative_to(self.ws)

    def test_read_file_binary_does_not_copy_artifact(self):
        (self.ws / "big.bin").write_bytes(b"\x00\x01\x02\x03" * 30000)
        out = self.dispatch("read_file", {"path": "big.bin"})
        self.assertIn("二进制文件", out)
        self.assertNotIn("全量见", out)
        self.assertEqual(list(self.art.glob("*read_file*")), [])


class EscapeHookTests(unittest.TestCase):
    def test_switching_tool_does_not_disable_escape(self):
        hook = pwn_driver.make_escape("脱困", after_steps=3, cooldown=0, max_times=3)
        self.assertIsNotNone(hook({"step": 3, "stuck": 0, "cost": 0, "last_tool": "exec"}))
        self.assertIsNone(hook({"step": 4, "stuck": 0, "cost": 0, "last_tool": "py"}))
        out = hook({"step": 5, "stuck": 0, "cost": 0, "last_tool": "py"})
        self.assertIsNotNone(out)
        self.assertIn("第 2 次", out)
        self.assertIsNone(hook({"step": 6, "stuck": 0, "cost": 0, "last_tool": "gadgets"}))
        self.assertIsNotNone(hook({"step": 7, "stuck": 0, "cost": 0, "last_tool": "gadgets"}))
        self.assertIsNone(hook({"step": 8, "stuck": 0, "cost": 0, "last_tool": "gadgets"}))

    def test_after_steps_zero_only_triggers_on_stuck(self):
        hook = pwn_driver.make_escape("脱困", after_steps=0, cooldown=0, max_times=3)
        self.assertIsNone(hook({"step": 5, "stuck": 0, "cost": 0, "last_tool": "exec"}))
        self.assertIsNotNone(hook({"step": 6, "stuck": 3, "cost": 0, "last_tool": "exec"}))


class GdbExtraWhitelistTests(unittest.TestCase):
    def test_validate_gdb_batch_extra(self):
        v = pwnkit_bridge._validate_gdb_batch_extra
        self.assertIsNone(v(["-ex", "b main", "-ex", "run", "-ex", "bt"]))
        self.assertIsNone(v(["--eval-command", "set pagination off",
                             "-ex", "x/10gx $rsp", "-ex", "p/x $rax"]))
        self.assertIsNone(v(["-ex", "b *main+0x20"]))
        for bad in (
            ["-ex", "shell id"],
            ["-ex", "python import os; os.system('id')"],
            ["-ex", "b main\nshell id"],
            ["-ex", "b main", "-ex", "b main; shell id"],
            ["-x", "/tmp/evil.gdb"],
            ["-ex", "source /tmp/evil.gdb"],
            ["-ex", "call system(\"id\")"],
            ["-ex", "!id"],
            ["-ex"],
            ["--args", "/bin/sh"],
        ):
            self.assertIsNotNone(v(bad), bad)

    def test_handler_rejects_before_running_cli(self):
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td) / "ws"
            ws.mkdir()
            shutil.copy(DEMO / "vuln", ws / "vuln")
            if pwnkit_bridge.find_home() is None:
                self.skipTest("pwnkit not installed")
            specs, dispatch = build(ws, ws / ".art", tools=["pwnkit"])
            with mock.patch.object(pwnkit_bridge, "_run_cli") as run:
                out = dispatch("pwnkit", {
                    "action": "run", "module": "gdb", "op": "batch",
                    "binary": "vuln", "extra": ["-ex", "shell id"]})
            run.assert_not_called()
            self.assertIn("exit=1", out)
            self.assertIn("不允许", out)


if __name__ == "__main__":
    unittest.main()
