"""Driver 测试：判据 / 提示词 / 注记 / writeup。"""
from __future__ import annotations

import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from zc.core import answer, call
from zc.core.llm import MockLLM
from zc.core import Kernel, Task
from zc.drivers import (
    annotate_tool_result, find_flag, make_check, make_escape, system_prompt, write_writeup,
)


class CheckTests(unittest.TestCase):
    def test_exact_expect(self):
        check = make_check("flag{abc_123}")
        self.assertTrue(check([{"role": "tool", "content": "output: flag{abc_123}"}]))
        self.assertFalse(check([{"role": "tool", "content": "flag{other}"}]))

    def test_loose_regex(self):
        check = make_check(None)
        self.assertTrue(check([{"role": "tool", "content": "got CTF{hello_world}!"}]))
        # 不匹配占位符写法
        self.assertFalse(check([{"role": "tool", "content": "flag{...}"}]))

    def test_sha256_expect(self):
        flag = "flag{hashed_secret}"
        sha = hashlib.sha256(flag.encode()).hexdigest()
        check = make_check(None, sha)
        self.assertTrue(check([{"role": "tool", "content": f"result: {flag}"}]))
        self.assertFalse(check([{"role": "tool", "content": "flag{wrong_one}"}]))

    def test_find_flag_from_result(self):
        llm = MockLLM([answer("the flag is flag{found_it}")])
        k = Kernel(llm=llm, dispatch=lambda n, a: "")
        res = k.run(Task(instruction="x", success=make_check("flag{found_it}")))
        self.assertEqual(find_flag(res, "flag{found_it}"), "flag{found_it}")
        self.assertEqual(find_flag(res), "flag{found_it}")


class PromptTests(unittest.TestCase):
    def test_system_prompt_sections(self):
        specs = [
            {"type": "function", "function": {"name": "exec", "description": "d"}},
            {"type": "function", "function": {"name": "pwn_info", "description": "d"}},
            {"type": "function", "function": {"name": "exploit", "description": "d"}},
        ]
        p = system_prompt(Path("/tmp/ws"), hint="HINT-B", description="DESC",
                          title="TITLE", tools=specs, model="m", provider="p",
                          wsl=True, remote={"host": "1.2.3.4", "port": 1337},
                          pwn_env={"ok": True, "pwntools": False, "backend": "wsl",
                                   "python": "3.12"})
        for needle in ("<tools>", "<rules>", "<challenge>", "<cwd>", "HINT-B", "DESC",
                       "TITLE", "1.2.3.4:1337", "zc_pwn", "WSL"):
            self.assertIn(needle, p)

    def test_rules_filtered_when_exploit_disabled(self):
        specs = [
            {"type": "function", "function": {"name": "exec", "description": "d"}},
            {"type": "function", "function": {"name": "pwn_info", "description": "d"}},
        ]
        p = system_prompt(Path("/tmp/ws"), tools=specs, model="m", provider="p",
                          wsl=True, remote={"host": "1.2.3.4", "port": 1337},
                          pwn_env={"ok": True, "pwntools": False, "backend": "wsl",
                                   "python": "3.12"})
        for needle in ("exploit 工具", "exploit(remote", "zc_pwn", "ZC_HOST", "gadgets", "session"):
            self.assertNotIn(needle, p)
        self.assertIn("<tools>", p)
        self.assertIn("pwn_info", p)

    def test_annotate_is_idempotent(self):
        r = annotate_tool_result("exec", {}, "Permission denied")
        self.assertIn("chmod", r)
        r2 = annotate_tool_result("exec", {}, r)
        self.assertEqual(r, r2)

    def test_annotate_crash(self):
        r = annotate_tool_result("exploit", {}, "Segmentation fault (core dumped)")
        self.assertIn("cyclic", r)

    def test_escape_hook(self):
        hook = make_escape("试试 gadgets", after_steps=3, cooldown=1)
        self.assertIsNone(hook({"step": 1, "stuck": 0, "cost": 0}))
        self.assertIsNotNone(hook({"step": 3, "stuck": 0, "cost": 0, "last_tool": "exec"}))
        self.assertIsNotNone(hook({"step": 4, "stuck": 0, "cost": 0, "last_tool": "exec"}))


class WriteupTests(unittest.TestCase):
    def test_write_writeup_from_transcript(self):
        with tempfile.TemporaryDirectory() as td:
            run_dir = Path(td)
            llm = MockLLM([
                call("pwn_info", {"path": "vuln"}),
                answer("flag{writeup_ok}"),
            ])

            def dispatch(name, args):
                return "exit=0\nprot.pie=false"

            k = Kernel(llm=llm, dispatch=dispatch)
            res = k.run(Task(instruction="solve", success=make_check("flag{writeup_ok}")))
            self.assertEqual(res.reason, "success")
            # 手工写一个最小 transcript（与 Recorder 行格式一致）+ summary
            rows = []
            seq = 1
            for step, m in enumerate([
                {"role": "system", "content": "sys"},
                {"role": "user", "content": "solve"},
            ], 1):
                rows.append({"v": 1, "run_id": "t", "epoch": 0, "seq": seq, "step": 0,
                             "kind": "message", "data": m})
                seq += 1
            import json as _json
            with (run_dir / "transcript.jsonl").open("w", encoding="utf-8") as fh:
                for r in rows:
                    fh.write(_json.dumps(r, ensure_ascii=False) + "\n")
                fh.write(_json.dumps({
                    "v": 1, "run_id": "t", "epoch": 0, "seq": seq, "step": 1,
                    "kind": "message",
                    "data": {
                        "role": "assistant", "content": None,
                        "tool_calls": [{"id": "c1", "type": "function",
                                        "function": {"name": "pwn_info",
                                                     "arguments": '{"path": "vuln"}'}}],
                    },
                }, ensure_ascii=False) + "\n")
                fh.write(_json.dumps({
                    "v": 1, "run_id": "t", "epoch": 0, "seq": seq + 1, "step": 1,
                    "kind": "message",
                    "data": {"role": "tool", "tool_call_id": "c1", "name": "pwn_info",
                             "content": "exit=0\nprot.pie=false"},
                }, ensure_ascii=False) + "\n")
                fh.write(_json.dumps({
                    "v": 1, "run_id": "t", "epoch": 0, "seq": seq + 2, "step": 2,
                    "kind": "message",
                    "data": {"role": "assistant", "content": "flag{writeup_ok}"},
                }, ensure_ascii=False) + "\n")
            (run_dir / "summary.json").write_text(json.dumps({
                "run": "t", "challenge": "demo", "model": "mock-v1",
                "reason": "success", "steps": 2, "elapsed_s": 1.2, "cost": 0.001,
                "cache_hit_rate": 0.5, "usage": {"reasoning_tokens": 3},
                "flag": "flag{writeup_ok}",
            }), encoding="utf-8")
            p = write_writeup(run_dir, res, challenge="demo", model="mock-v1",
                              expect="flag{writeup_ok}")
            text = p.read_text(encoding="utf-8")
            self.assertIn("flag{writeup_ok}", text)
            self.assertIn("pwn_info", text)
            self.assertIn("success", text)


if __name__ == "__main__":
    unittest.main()
