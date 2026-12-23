"""第七轮回归：bench/run --hint 校验 / probe 畸形响应 / libc.binsh vaddr /
Ctrl-C 退出码 / 负值配置校验 / Kernel 二次 run 状态重置 / DEFAULT_DENY 全入口。"""
from __future__ import annotations

import contextlib
import io
import json
import os
import struct
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from zc.cli import bench, config, probe as cli_probe
from zc.cli import runner
import importlib
main_mod = importlib.import_module("zc.cli.main")
from zc.core import Kernel, MockLLM, Task
from zc.core.llm import answer
from zc.tools import build
from zc.tools.pwnkit_ev import elfread, probe as ev_probe

DEMO = ROOT / "challenges" / "demo-ret2win"


def _write_challenge(folder: Path, yaml_text: str) -> Path:
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "challenge.yaml").write_text(yaml_text, encoding="utf-8")
    return folder


class HintValidationTests(unittest.TestCase):
    def test_bench_rejects_unknown_hint(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _write_challenge(root / "t1",
                             "expect: 'flag{x}'\nhints:\n  A: null\n  B: 'hint b'\n")
            with self.assertRaises(runner.RunnerError) as cm:
                bench.bench(root, {}, hints=["Z"], models=["m"])
            msg = str(cm.exception)
            self.assertIn("没有 hint 档", msg)
            self.assertIn("A", msg)
            self.assertIn("B", msg)

    def test_run_hint_typo_errors_and_lists_hints(self):
        with tempfile.TemporaryDirectory() as td:
            ch = _write_challenge(Path(td) / "t1",
                                  "expect: 'flag{x}'\nhints:\n  A: null\n  B: 'hint b'\n")
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                rc = main_mod.main(["run", str(ch), "--hint", "Z", "--dry"])
            self.assertEqual(rc, 2)
            low = err.getvalue()
            self.assertIn("没有 hint 档", low)
            self.assertIn("A", low)
            self.assertIn("B", low)
            # 正确档位仍可 dry-run
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc2 = main_mod.main(["run", str(ch), "--hint", "B", "--dry"])
            self.assertEqual(rc2, 0)
            self.assertIn("共 1 组", out.getvalue())


class ProbeRobustnessTests(unittest.TestCase):
    @staticmethod
    def _resp(msg=None, choices=None):
        if choices is not None:
            return {"choices": choices}
        return {"choices": [{"message": msg or {}, "finish_reason": "stop"}]}

    def test_malformed_choices_and_tool_calls_do_not_crash(self):
        script = [
            (self._resp(choices=[None]), None),
            (self._resp({"tool_calls": [None, "x"]}), None),
            (self._resp({"content": "ok"}), None),
            (self._resp({"content": "ok"}), None),
            (self._resp({"content": "ok"}), None),
            (self._resp({"content": "ok"}), None),
            (self._resp({"tool_calls": [None]}), None),
        ]
        with mock.patch.object(cli_probe, "post", side_effect=script):
            res = cli_probe.probe({"name": "p", "base_url": "https://x.test/v1",
                                   "api_key": "k", "model": "m"})
        checks = res["checks"]
        self.assertTrue(checks["plain"]["ok"])
        self.assertIsNone(checks["plain"]["finish_reason"])
        self.assertTrue(checks["tools"]["ok"])
        self.assertEqual(checks["tools"]["tool_calls"], 0)
        self.assertIsNone(checks["tools"]["arguments_is_str"])
        self.assertIsNone(checks["tool_history_content_none"]["ok"])
        self.assertTrue(checks["thinking_enabled"]["ok"])
        self.assertEqual(checks["parallel"]["count"], 0)

    def test_non_dict_response_marks_plain_failed(self):
        with mock.patch.object(cli_probe, "post", return_value=(None, {"error": "timeout"})):
            res = cli_probe.probe({"name": "p", "base_url": "b", "api_key": "k", "model": "m"})
        self.assertFalse(res["checks"]["plain"]["ok"])
        with mock.patch.object(cli_probe, "post", return_value=(["not", "dict"], None)):
            res2 = cli_probe.probe({"name": "p", "base_url": "b", "api_key": "k", "model": "m"})
        self.assertFalse(res2["checks"]["plain"]["ok"])

    def test_probe_run_continues_after_provider_exception(self):
        targets = [
            {"name": "a", "base_url": "https://x.test/v1", "api_key": "k", "model": "m1"},
            {"name": "b", "base_url": "https://x.test/v1", "api_key": "k", "model": "m2"},
        ]
        good = {"provider": "b", "base_url": "https://x.test/v1", "model": "m2",
                "checks": {"plain": {"ok": True}}}
        with tempfile.TemporaryDirectory() as td, \
             mock.patch.object(cli_probe, "env_path", return_value=Path(td) / ".env"), \
             mock.patch.object(cli_probe, "load_env", return_value={}), \
             mock.patch.object(cli_probe, "profiles", return_value=targets), \
             mock.patch.object(cli_probe, "probe", side_effect=[RuntimeError("boom"), good]), \
             mock.patch.object(cli_probe, "probe_cross", return_value=[]):
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = cli_probe.run(out_dir=td)
            self.assertEqual(rc, 0)
            data = json.loads((Path(td) / "usage_matrix.json").read_text(encoding="utf-8"))
            self.assertEqual(len(data), 2)
            self.assertFalse(data[0]["checks"]["probe"]["ok"])
            self.assertIn("boom", data[0]["checks"]["probe"]["error"])
            self.assertEqual(data[1]["provider"], "b")

    def test_probe_cross_tolerates_null_choices(self):
        provs = [
            {"name": "a", "base_url": "https://x.test/v1", "api_key": "k", "model": "m1"},
            {"name": "b", "base_url": "https://x.test/v1", "api_key": "k", "model": "m2"},
        ]
        with mock.patch.object(cli_probe, "post",
                               return_value=({"choices": [None]}, None)):
            rows = cli_probe.probe_cross(provs)
        self.assertEqual(len(rows), 1)
        self.assertIsNone(rows[0]["ok"])


class LibcBinshVaddrTests(unittest.TestCase):
    def test_offset_to_vaddr_and_probe_libc(self):
        # ELF64 LE：PT_LOAD offset=0x100 vaddr=0x400100，里面放 /bin/sh
        hdr = b"\x7fELF\x02\x01\x01" + b"\x00" * 9
        hdr += struct.pack("<HHIQQQIHHHHHH", 3, 0x3e, 1, 0x400100, 64, 0, 0,
                           64, 56, 1, 64, 0, 0)
        ph = struct.pack("<IIQQQQQQ", 1, 4, 0x100, 0x400100, 0x400100, 0x20, 0x20, 0x1000)
        blob = bytearray(0x120)
        blob[:len(hdr)] = hdr
        blob[64:120] = ph
        blob[0x100:0x108] = b"/bin/sh\x00"
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "libc.so.6"
            p.write_bytes(bytes(blob))
            elf = elfread.load(p)
            self.assertEqual(elf.offset_to_vaddr(0x100), 0x400100)
            self.assertIsNone(elf.offset_to_vaddr(0x50))
            ev = ev_probe.probe_libc(p)
            self.assertEqual(ev.value("libc.binsh"), "0x400100")

    def test_real_libc_binsh_matches_va(self):
        p = ROOT / "challenges" / "p028-tcache" / "libc-2.31.so"
        if not p.is_file():
            self.skipTest("libc-2.31.so missing")
        elf = elfread.load(p)
        off = elf.data.find(b"/bin/sh\x00")
        ev = ev_probe.probe_libc(p)
        self.assertEqual(ev.value("libc.binsh"), hex(elf.offset_to_vaddr(off)))


class CtrlCAndConfigTests(unittest.TestCase):
    def test_main_keyboard_interrupt_returns_130(self):
        err = io.StringIO()
        with mock.patch.object(main_mod, "cmd_run", side_effect=KeyboardInterrupt), \
             contextlib.redirect_stderr(err):
            rc = main_mod.main(["run", "whatever"])
        self.assertEqual(rc, 130)
        self.assertIn("已中断", err.getvalue())

    def test_negative_escape_and_stagnation_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            for key, val in (("escape_after", -5), ("stagnation_threshold", -2),
                             ("stagnation_window", -1)):
                ch_dir = _write_challenge(Path(td) / key,
                                          f"expect: 'flag{{x}}'\n{key}: {val}\n")
                ch = config.load(ch_dir)
                with self.assertRaises(config.ConfigError, msg=key) as cm:
                    config.validate(ch)
                self.assertIn("不能为负", str(cm.exception))

    def test_cli_negative_stagnation_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            ch = _write_challenge(Path(td) / "t",
                                  "expect: 'flag{x}'\nhints:\n  A: null\n")
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                rc = main_mod.main(["run", str(ch), "--stagnation", "-1", "--dry"])
            self.assertEqual(rc, 2)
            self.assertIn("不能为负", err.getvalue())


class KernelReuseTests(unittest.TestCase):
    def test_second_run_resets_escape_and_repeat_state(self):
        def tool_call(cid):
            return {"role": "assistant", "content": None, "tool_calls": [
                {"id": cid, "type": "function",
                 "function": {"name": "exec", "arguments": '{"command": "ls"}'}}]}

        llm = MockLLM([tool_call("c1"), answer("done1"),
                       tool_call("c2"), answer("done2")])
        k = Kernel(llm=llm, dispatch=lambda n, a: "same",
                   tools=[{"type": "function", "function": {"name": "exec", "parameters": {}}}],
                   escape_after=lambda state: "ESCAPE_HINT")
        r1 = k.run(Task(instruction="x"))
        self.assertTrue(any("ESCAPE_HINT" in str(m.get("content") or "") for m in r1.messages))
        # 模拟上次留下的状态必须被清掉；否则第二次同样的提示因去重不会再注入
        self.assertEqual(len(k._escape_texts), 1)
        r2 = k.run(Task(instruction="x"))
        self.assertTrue(any("ESCAPE_HINT" in str(m.get("content") or "") for m in r2.messages))
        # 两次 run 各一条 escape，而不是把上次的算进来
        self.assertEqual(len(k._escape_texts), 1)


class DenyAllReadPathsTests(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.ws = Path(self.td.name)
        (self.ws / ".env").write_text("DEEPSEEK_API_KEY=sk-secret\n", encoding="utf-8")
        (self.ws / "ok.txt").write_text("hello\n", encoding="utf-8")
        self.specs, self.dispatch = build(
            self.ws, self.ws / ".art", tools=["files", "grep", "glob"])

    def tearDown(self):
        self.td.cleanup()

    def test_every_entrypoint_denies_env(self):
        cases = [
            ("read_file", {"path": ".env"}),
            ("write_file", {"path": ".env", "content": "x"}),
            ("edit", {"path": ".env", "old_text": "DEEPSEEK", "new_text": "X"}),
            ("list_dir", {"path": ".env"}),
            ("grep", {"pattern": "API_KEY", "path": ".env", "output_mode": "content"}),
        ]
        for name, args in cases:
            with self.subTest(tool=name):
                out = self.dispatch(name, args)
                self.assertIn("exit=1", out)
                self.assertNotIn("sk-secret", out)
        out = self.dispatch("grep", {"pattern": "API_KEY", "output_mode": "content"})
        self.assertNotIn("sk-secret", out)
        out = self.dispatch("glob", {"pattern": "*env*"})
        self.assertIn("共 0 个文件", out)
        self.assertNotIn(".env\n", out)


if __name__ == "__main__":
    unittest.main()
