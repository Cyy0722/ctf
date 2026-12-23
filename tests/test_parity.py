"""对齐 cici 的能力：PTY session / multi solver / compare / bench / 占位 key 检测。"""
from __future__ import annotations

import json
import os
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

_CACHE_TD = None
_OLD_CACHE = None


def setUpModule():
    global _CACHE_TD, _OLD_CACHE
    _CACHE_TD = tempfile.TemporaryDirectory()
    _OLD_CACHE = os.environ.get("ZC_CACHE_DIR")
    os.environ["ZC_CACHE_DIR"] = _CACHE_TD.name


def tearDownModule():
    global _CACHE_TD, _OLD_CACHE
    if _OLD_CACHE is None:
        os.environ.pop("ZC_CACHE_DIR", None)
    else:
        os.environ["ZC_CACHE_DIR"] = _OLD_CACHE
    if _CACHE_TD is not None:
        _CACHE_TD.cleanup()
        _CACHE_TD = None

from zc.cli import bench, multi, runner
from zc.core import Kernel, MockLLM, Task, answer
from zc.tools import build, wsl


def _summary(**kw) -> dict:
    s = {
        "reason": "answer", "answer": "未解出", "flag": None,
        "steps": 2, "cost": 0.01, "elapsed_s": 0.1, "cache_hit_rate": 0.0,
        "model": "m", "hint_name": "A", "usage": {}, "expect": "flag{x}",
    }
    s.update(kw)
    return s


class KeyPlaceholderTests(unittest.TestCase):
    def test_placeholder_detection(self):
        for v in ("", "sk-xxxxxxxx", "sk-xxx", "xxxx", "your-key", "<KEY>", "sk-0000"):
            self.assertTrue(runner.is_placeholder_key(v), v)
        for v in ("sk-c500b747399743e8", "ds", "zc"):
            self.assertFalse(runner.is_placeholder_key(v), v)

    def test_placeholder_key_treated_as_missing(self):
        self.assertEqual(runner.key_for("deepseek", {"DEEPSEEK_API_KEY": "sk-xxxxxxxx"}), "")
        self.assertEqual(runner.key_for("deepseek", {"ZC_API_KEY": "sk-xxxxxxxx",
                                                     "DEEPSEEK_API_KEY": "real-key"}), "real-key")


class PtySessionTests(unittest.TestCase):
    def setUp(self):
        if wsl.is_windows() and not wsl.wsl_available():
            self.skipTest("no WSL")
        self.td = tempfile.TemporaryDirectory()
        self.ws = Path(self.td.name)
        self.specs, self.dispatch = build(self.ws, self.ws / ".art",
                                          tools=["files", "session"])

    def tearDown(self):
        cleanup = getattr(self.dispatch, "cleanup", None)
        if cleanup:
            cleanup()
        self.td.cleanup()

    def test_pty_default_and_binary_payload(self):
        out = self.dispatch("session", {"action": "start", "command": "cat"})
        self.assertIn("已启动 s1", out)
        self.assertIn("PTY", out)
        self.dispatch("session", {"action": "send", "sid": "s1", "hex": "00ff00"})
        got = self.dispatch("session", {"action": "recv", "sid": "s1", "timeout": 1})
        self.assertTrue("00 ff 00" in got or "00ff00" in got.lower(), got)
        self.dispatch("session", {"action": "close", "sid": "s1"})

    def test_tty_false_uses_pipe(self):
        out = self.dispatch("session", {"action": "start", "command": "cat", "tty": False})
        self.assertIn("管道", out)
        self.dispatch("session", {"action": "send", "sid": "s1", "text": "hi", "newline": True})
        got = self.dispatch("session", {"action": "recv", "sid": "s1", "timeout": 1, "wait": "hi"})
        self.assertIn("hi", got)
        self.dispatch("session", {"action": "close", "sid": "s1"})


class KernelStopTests(unittest.TestCase):
    def test_request_stop_before_run(self):
        k = Kernel(llm=MockLLM([answer("x")]), dispatch=lambda n, a: "")
        k.request_stop()
        res = k.run(Task(instruction="x"))
        self.assertEqual(res.reason, "interrupted")


class MultiTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self._orig_root = runner.ROOT
        runner.ROOT = self.root

    def tearDown(self):
        runner.ROOT = self._orig_root
        self._tmp.cleanup()

    def _base(self, **kw) -> runner.RunSpec:
        base = dict(challenge_dir=self.root / "ch", expect="flag{x}", model="m",
                    tag="t", thinking_hint="基础提示", instruction="原样指令",
                    cost=0.9, steps=5, seconds=30)
        base.update(kw)
        return runner.RunSpec(**base)

    def test_three_solver_specs(self):
        seen = []

        def fake(spec, on_event=None):
            seen.append(spec)
            return _summary()

        with mock.patch.object(runner, "run_once", fake):
            res = multi.run_multi(self._base(), 3)
        self.assertEqual(len(seen), 3)
        by_i = {int(s.tag.rsplit("-s", 1)[1]): s for s in seen}
        self.assertEqual(sorted(by_i), [0, 1, 2])
        for i in range(3):
            s = by_i[i]
            self.assertEqual(s.tag, f"t-s{i}")
            self.assertEqual(s.alias_suffix, f"-s{i}")
            self.assertTrue(s.force)
            self.assertEqual(s.instruction, "原样指令")
            self.assertAlmostEqual(s.cost, 0.3)
            self.assertEqual(s.steps, 5)
            self.assertEqual(s.seconds, 30)
            self.assertIsNotNone(s.on_kernel)
            self.assertIn("基础提示", s.thinking_hint)
        for _name, text in multi.ANGLES:
            self.assertTrue(any(text in by_i[i].thinking_hint for i in range(3)))
        self.assertEqual(set(res), {"winner", "solvers", "winner_row"})

    def test_first_success_soft_stops_others(self):
        barrier = threading.Barrier(3)
        stopped = []

        class FakeKernel:
            def __init__(self, i):
                self.i = i
                self.ev = threading.Event()

            def request_stop(self):
                stopped.append(self.i)
                self.ev.set()

        def fake(spec, on_event=None):
            i = int(spec.tag.rsplit("-s", 1)[1])
            k = FakeKernel(i)
            spec.on_kernel(k)
            barrier.wait(timeout=3)
            if i == 0:
                return _summary(reason="success", flag="flag{x}", answer="flag{x}")
            k.ev.wait(timeout=3)
            return _summary(reason="interrupted", answer=None)

        with mock.patch.object(runner, "run_once", fake):
            res = multi.run_multi(self._base(), 3)
        self.assertEqual(res["winner"], "s0")
        self.assertEqual(set(stopped), {1, 2})
        self.assertEqual(res["winner_row"].get("answer"), "flag{x}")

    def test_all_answer_fallback_and_json(self):
        def fake(spec, on_event=None):
            i = int(spec.tag.rsplit("-s", 1)[1])
            if i == 1:
                return _summary(answer="first")
            time.sleep(0.1)
            return _summary(answer=f"late-{i}")

        with mock.patch.object(runner, "run_once", fake):
            res = multi.run_multi(self._base(), 3)
        self.assertEqual(res["winner"], "s1")
        out = self.root / "runs" / "multi-t.json"
        self.assertTrue(out.exists())
        data = json.loads(out.read_text(encoding="utf-8"))
        self.assertEqual(data["winner"], "s1")
        self.assertEqual(len(data["solvers"]), 3)
        self.assertEqual({s["angle"] for s in data["solvers"]},
                         {"static", "dynamic", "skill"})

    def test_stop_flag_prevents_submission(self):
        calls = []

        def fake(spec, on_event=None):
            calls.append(spec.tag)
            return _summary()

        stop = threading.Event()
        stop.set()
        with mock.patch.object(runner, "run_once", fake):
            res = multi.run_multi(self._base(), 3, stop_flag=stop)
        self.assertEqual(calls, [])
        self.assertIsNone(res["winner"])


class ConcurrentRunLifecycleTests(unittest.TestCase):
    def test_two_concurrent_runs_share_hide_refcount(self):
        from concurrent.futures import ThreadPoolExecutor
        import shutil

        with tempfile.TemporaryDirectory() as td:
            tmp_root = Path(td) / "zcroot"
            (tmp_root / "challenges" / "demo").mkdir(parents=True)
            src = ROOT / "challenges" / "demo-ret2win"
            for f in ("vuln", "README.md", "challenge.yaml"):
                shutil.copy(src / f, tmp_root / "challenges" / "demo" / f)
            (tmp_root / ".env").write_text("DEEPSEEK_API_KEY=sk-test\n", encoding="utf-8")
            seen = []

            class SlowLLM:
                def __init__(self, *a, **k):
                    self.model = k.get("model")
                def chat(self, messages, tools):
                    seen.append((tmp_root / "challenges").exists())
                    time.sleep(0.05)
                    msg = {"role": "assistant", "content": "flag{demo_r3t2w1n_0k}"}
                    msg["_usage"] = {"prompt_tokens": 10, "completion_tokens": 2}
                    return msg

            old_root, old_llm = runner.ROOT, runner.OpenAILLM
            runner.ROOT = tmp_root
            runner.OpenAILLM = SlowLLM
            try:
                from zc.cli import config
                ch = config.load(tmp_root / "challenges" / "demo")
                def one(i):
                    return runner.run_once(runner.RunSpec(
                        challenge_dir=ch.path, expect=ch.expect, flag=ch.flag,
                        model="deepseek-flash", tag=f"cc{i}", tools=[],
                        description=ch.description, title=ch.title,
                        steps=3, budget_wrapup=False, instruction="solve",
                    ))
                with ThreadPoolExecutor(max_workers=2) as pool:
                    futs = [pool.submit(one, i) for i in range(2)]
                    results = [f.result() for f in futs]
            finally:
                runner.ROOT, runner.OpenAILLM = old_root, old_llm
            self.assertTrue(all(r["reason"] == "success" for r in results))
            self.assertTrue(seen and all(x is False for x in seen))  # 跑题期间 challenges/ 已隐藏
            self.assertTrue((tmp_root / "challenges" / "demo" / "challenge.yaml").exists())
            self.assertTrue((tmp_root / ".env").exists())


class CompareAndBenchTests(unittest.TestCase):
    def test_compare_rows(self):
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            for i, steps in enumerate((5, 8)):
                d = base / f"r{i}"
                d.mkdir()
                (d / "summary.json").write_text(json.dumps({
                    "run": f"r{i}", "model": "m", "hint_name": "A", "reason": "success",
                    "steps": steps, "elapsed_s": 1.0, "cost": 0.01,
                    "cache_hit_rate": 0.9, "usage": {},
                }), encoding="utf-8")
            rows = runner.compare_rows([base / "r0", base / "r1"])
            self.assertEqual([r["steps"] for r in rows], [5, 8])
            self.assertEqual(rows[0]["hint"], "A")

    def test_bench_ok_rules_and_rows(self):
        self.assertTrue(bench._is_ok({"flag": "flag{x}", "reason": "answer"}, "flag{x}"))
        self.assertFalse(bench._is_ok({"flag": "flag{fake}", "reason": "answer"}, "flag{x}"))
        self.assertFalse(bench._is_ok(
            {"flag": "flag{x}", "reason": "answer", "suspicious": True}, "flag{x}"))
        r = bench.BenchRow("c", "m", "A", base_steps=5, base_cost=0.01, base_ok=1.0,
                           now_steps=9, now_cost=0.01, now_ok=1.0, n=1)
        self.assertTrue(r.regressed)
        r2 = bench.BenchRow("c", "m", "A", base_steps=10, base_cost=0.05, base_ok=1.0,
                            now_steps=4, now_cost=0.02, now_ok=1.0, n=1)
        self.assertTrue(r2.improved)
        self.assertFalse(r2.regressed)

    def test_bench_wiring(self):
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            ch_dir = d / "t1"
            ch_dir.mkdir()
            (ch_dir / "challenge.yaml").write_text(
                "name: t1\nexpect: flag{x}\ntools: [py, hint]\n"
                "hint_library:\n  a: hi\nhint_budget: 3\n"
                "escape_hint: escape\nescape_after: 7\n"
                "stagnation_threshold: 3\nstagnation_window: 5\n"
                "budget:\n  steps: 3\n  cost: 0.1\n  seconds: 30\n",
                encoding="utf-8")
            seen = []
            orig = runner.run_once

            def fake(spec, on_event=None):
                seen.append(spec)
                return {"flag": "flag{x}", "reason": "success", "steps": 1, "cost": 0.01}

            runner.run_once = fake
            try:
                rows = bench.bench(
                    d, {"t1": {"m": {"A": {"steps": 1, "cost": 0.01, "ok_rate": 1.0}}}},
                    models=["m"], repeats=1)
            finally:
                runner.run_once = orig
        self.assertEqual(len(seen), 1)
        spec = seen[0]
        self.assertEqual(spec.tools, ["py", "hint"])
        self.assertEqual(spec.hints_library, {"a": "hi"})
        self.assertEqual(spec.hint_budget, 3)
        self.assertEqual(spec.steps, 3)
        self.assertEqual(rows[0].now_ok, 1.0)
        self.assertFalse(rows[0].regressed)


if __name__ == "__main__":
    unittest.main()
