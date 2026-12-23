"""回归测试：P0-P4 修复（py 哨兵 / writeup 配对 / sha256 / batch / hide / chat / 配置等）。"""
from __future__ import annotations

import argparse
import contextlib
import hashlib
import importlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from zc import __version__
from zc.cli import bench, chat as chat_mod, config, doctor, hide, runner
from zc.core import Result
from zc.drivers import make_check, make_guard, write_writeup
from zc.drivers import boundary
from zc.drivers import pwn as pwn_driver
from zc.tools import py_session, search_tools
from zc.tools.output import run_capped

main_mod = importlib.import_module("zc.cli.main")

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

DEMO = ROOT / "challenges" / "demo-ret2win"


class FakeLLM:
    def __init__(self, answer: str = "flag{demo_r3t2w1n_0k}", *a, **kw):
        self.model = kw.get("model")
        self._answer = answer

    def chat(self, messages, tools):
        msg = {"role": "assistant", "content": self._answer}
        msg["_usage"] = {"prompt_tokens": 10, "completion_tokens": 2}
        return msg


def _write_transcript(path: Path, rows: list[dict]) -> None:
    with path.open("w", encoding="utf-8") as fh:
        for i, data in enumerate(rows):
            fh.write(json.dumps({
                "v": 1, "run_id": "t", "model": "m", "epoch": 0,
                "seq": i + 1, "step": data.get("_step", 0),
                "t": 0.0, "kind": "message",
                "data": {k: v for k, v in data.items() if k != "_step"},
            }, ensure_ascii=False) + "\n")


class PySessionRegressionTests(unittest.TestCase):
    def test_no_newline_output_and_persistent_state(self):
        with tempfile.TemporaryDirectory() as td:
            s = py_session.PySession(Path(td))
            try:
                out = s.run({"code": "print('hello', end='')", "timeout": 5})
                self.assertIn("exit=0", out)
                self.assertIn("hello", out)
                self.assertNotIn("超时", out)
                # 状态还在：没有因为误判超时被杀重启
                s.run({"code": "zz = 40"})
                out2 = s.run({"code": "print(zz + 2)"})
                self.assertIn("42", out2)
                # 真超时仍然 kill 并重启
                out3 = s.run({"code": "import time; time.sleep(5)", "timeout": 1})
                self.assertIn("超时", out3)
                out4 = s.run({"code": "print('alive')"})
                self.assertIn("alive", out4)
            finally:
                s.close()

    def test_sentinel_is_randomized(self):
        with tempfile.TemporaryDirectory() as td:
            a = py_session.PySession(Path(td))
            b = py_session.PySession(Path(td))
            try:
                a.run({"code": "x = 1"})
                b.run({"code": "x = 1"})
                self.assertNotEqual(a._end, b._end)
            finally:
                a.close()
                b.close()


class WriteupPairingTests(unittest.TestCase):
    def test_multiple_tool_calls_pair_by_id(self):
        with tempfile.TemporaryDirectory() as td:
            run_dir = Path(td)
            _write_transcript(run_dir / "transcript.jsonl", [
                {"role": "system", "content": "sys"},
                {"role": "user", "content": "solve"},
                {"role": "assistant", "content": None, "_step": 1, "tool_calls": [
                    {"id": "c1", "type": "function",
                     "function": {"name": "read_file", "arguments": '{"path": "a"}'}},
                    {"id": "c2", "type": "function",
                     "function": {"name": "list_dir", "arguments": '{"path": "."}'}},
                ]},
                # 故意逆序返回，验证按 id 配对而不是顺序/最后一个
                {"role": "tool", "tool_call_id": "c2", "name": "list_dir",
                 "content": "LISTDIR_RESULT", "_step": 1},
                {"role": "tool", "tool_call_id": "c1", "name": "read_file",
                 "content": "READFILE_RESULT", "_step": 1},
                {"role": "assistant", "content": "flag{done}", "_step": 2},
            ])
            (run_dir / "summary.json").write_text(json.dumps({
                "challenge": "demo", "model": "m", "reason": "success",
                "steps": 2, "gold": 0, "flag": "flag{done}",
            }), encoding="utf-8")
            text = write_writeup(run_dir).read_text(encoding="utf-8")
            read_part = text.split("`read_file`", 1)[1].split("### ", 1)[0]
            list_part = text.split("`list_dir`", 1)[1].split("### ", 1)[0]
            self.assertIn("READFILE_RESULT", read_part)
            self.assertNotIn("LISTDIR_RESULT", read_part)
            self.assertIn("LISTDIR_RESULT", list_part)
            self.assertNotIn("READFILE_RESULT", list_part)


class ShaExpectRegressionTests(unittest.TestCase):
    def test_summary_stores_full_sha_and_empty_expect(self):
        with tempfile.TemporaryDirectory() as td:
            tmp_root = Path(td) / "zcroot"
            tmp_root.mkdir()
            (tmp_root / ".env").write_text("DEEPSEEK_API_KEY=sk-test\n", encoding="utf-8")
            src = tmp_root / "ch" / "c1"
            src.mkdir(parents=True)
            flag = "flag{sha_regression}"
            sha = hashlib.sha256(flag.encode()).hexdigest()
            old_root, old_llm, old_env, old_skills = (
                runner.ROOT, runner.OpenAILLM, runner.load_env, runner.all_skill_dirs)
            runner.ROOT = tmp_root
            runner.OpenAILLM = lambda *a, **k: FakeLLM(flag, *a, **k)
            runner.load_env = lambda: {"DEEPSEEK_API_KEY": "sk-test"}
            runner.all_skill_dirs = lambda: [ROOT / "skills"]
            try:
                spec = runner.RunSpec(
                    challenge_dir=src, expect="", flag="", expect_sha256=sha,
                    model="deepseek-flash", tag="sha1", tools=[],
                    steps=2, budget_wrapup=False, instruction="solve",
                )
                summary = runner.run_once(spec)
            finally:
                runner.ROOT, runner.OpenAILLM, runner.load_env, runner.all_skill_dirs = (
                    old_root, old_llm, old_env, old_skills)
            self.assertEqual(summary["reason"], "success")
            self.assertEqual(summary["expect"], "")
            self.assertEqual(summary["expect_sha256"], sha)
            # 判据真的用 sha 命中
            self.assertTrue(make_check(None, sha)([{"role": "tool", "content": flag}]))

    def test_bench_is_ok_ignores_fake_sha_expect(self):
        self.assertTrue(bench._is_ok(
            {"reason": "success", "flag": None, "expect": "sha256:abcdef012345"},
            "sha256:abcdef012345"))
        self.assertTrue(bench._is_ok({"reason": "answer", "expect": "sha256:abcdef012345"}))
        self.assertFalse(bench._is_ok({"reason": "answer"}, "flag{x}"))

    def test_collect_from_runs_sha_ok_rate(self):
        with tempfile.TemporaryDirectory() as td:
            runs = Path(td)
            d = runs / "r1"
            d.mkdir()
            (d / "summary.json").write_text(json.dumps({
                "run": "r1", "challenge": "c", "model": "m", "hint_name": "A",
                "reason": "success", "flag": None, "steps": 3, "cost": 0.01,
                "expect": "sha256:abcdef012345",
            }), encoding="utf-8")
            data = bench.collect_from_runs(runs)
            self.assertEqual(data["c"]["m"]["A"]["ok_rate"], 1.0)

    def test_resume_sha_summary_success_and_no_fake_zc_flag(self):
        with tempfile.TemporaryDirectory() as td:
            tmp_root = Path(td) / "zcroot"
            tmp_root.mkdir()
            (tmp_root / ".env").write_text("DEEPSEEK_API_KEY=sk-test\n", encoding="utf-8")
            flag = "flag{resume_sha_ok}"
            sha = hashlib.sha256(flag.encode()).hexdigest()
            run_dir = tmp_root / "runs" / "old"
            (run_dir / "workspace").mkdir(parents=True)
            _write_transcript(run_dir / "transcript.jsonl", [
                {"role": "system", "content": "sys"},
                {"role": "user", "content": "solve"},
            ])
            (run_dir / "summary.json").write_text(json.dumps({
                "run": "old", "model": "deepseek-flash", "challenge": "nope",
                "expect": "", "expect_sha256": sha, "flag": None,
            }), encoding="utf-8")
            old_root, old_llm, old_env, old_skills = (
                runner.ROOT, runner.OpenAILLM, runner.load_env, runner.all_skill_dirs)
            old_main_llm = main_mod.OpenAILLM
            runner.ROOT = tmp_root
            runner.OpenAILLM = lambda *a, **k: FakeLLM(flag, *a, **k)
            main_mod.OpenAILLM = lambda *a, **k: FakeLLM(flag, *a, **k)
            runner.load_env = lambda: {"DEEPSEEK_API_KEY": "sk-test"}
            runner.all_skill_dirs = lambda: [ROOT / "skills"]
            captured: dict = {}
            orig_build = main_mod.build

            def cap_build(*a, **kw):
                captured["session_env"] = dict(kw.get("session_env") or {})
                return orig_build(*a, **kw)

            main_mod.build = cap_build
            buf = io.StringIO()
            try:
                with contextlib.redirect_stdout(buf):
                    rc = main_mod.main(["resume", str(run_dir), "--steps", "2", "--quiet"])
            finally:
                main_mod.build = orig_build
                main_mod.OpenAILLM = old_main_llm
                runner.ROOT, runner.OpenAILLM, runner.load_env, runner.all_skill_dirs = (
                    old_root, old_llm, old_env, old_skills)
            self.assertEqual(rc, 0)
            out = buf.getvalue()
            self.assertIn("续跑结果：success", out)
            self.assertNotIn("ZC_FLAG", captured.get("session_env") or {})


class BatchAndTagTests(unittest.TestCase):
    def test_batch_rerun_does_not_collide_and_aggregate_written(self):
        with tempfile.TemporaryDirectory() as td:
            tmp_root = Path(td) / "zcroot"
            ch = tmp_root / "challenges" / "b1"
            ch.mkdir(parents=True)
            (ch / "challenge.yaml").write_text(
                "name: b1\nexpect: flag{x}\ntools: [files]\n", encoding="utf-8")
            (tmp_root / ".env").write_text("DEEPSEEK_API_KEY=sk-test\n", encoding="utf-8")
            old_root, old_llm, old_env, old_skills = (
                runner.ROOT, runner.OpenAILLM, runner.load_env, runner.all_skill_dirs)
            runner.ROOT = tmp_root
            runner.OpenAILLM = lambda *a, **k: FakeLLM("flag{x}", *a, **k)
            runner.load_env = lambda: {"DEEPSEEK_API_KEY": "sk-test"}
            runner.all_skill_dirs = lambda: [ROOT / "skills"]
            buf = io.StringIO()
            try:
                with contextlib.redirect_stdout(buf):
                    rc1 = main_mod.main(["batch", str(tmp_root / "challenges"), "--quiet"])
                    rc2 = main_mod.main(["batch", str(tmp_root / "challenges"), "--quiet"])
                    rc3 = main_mod.main(["batch", str(tmp_root / "challenges"),
                                         "--tag", "custom", "--force", "--quiet"])
            finally:
                runner.ROOT, runner.OpenAILLM, runner.load_env, runner.all_skill_dirs = (
                    old_root, old_llm, old_env, old_skills)
            self.assertEqual((rc1, rc2, rc3), (0, 0, 0))
            runs = tmp_root / "runs"
            self.assertTrue((runs / "b1-deepseek-flash-A" / "summary.json").exists())
            self.assertTrue((runs / "b1-deepseek-flash-A-2" / "summary.json").exists())
            self.assertTrue((runs / "custom-b1-deepseek-flash-A" / "summary.json").exists())
            self.assertTrue((runs / "aggregate.md").exists())

    def test_runner_explicit_tag_collision_errors_and_auto_tag_suffixes(self):
        with tempfile.TemporaryDirectory() as td:
            tmp_root = Path(td) / "zcroot"
            (tmp_root / "runs" / "dup").mkdir(parents=True)
            (tmp_root / ".env").write_text("DEEPSEEK_API_KEY=sk-test\n", encoding="utf-8")
            src = tmp_root / "ch" / "c"
            src.mkdir(parents=True)
            old_root, old_llm, old_env, old_skills = (
                runner.ROOT, runner.OpenAILLM, runner.load_env, runner.all_skill_dirs)
            runner.ROOT = tmp_root
            runner.OpenAILLM = lambda *a, **k: FakeLLM("flag{x}", *a, **k)
            runner.load_env = lambda: {"DEEPSEEK_API_KEY": "sk-test"}
            runner.all_skill_dirs = lambda: [ROOT / "skills"]
            try:
                # 显式 tag 撞名：报错，不静默改名
                spec = runner.RunSpec(
                    challenge_dir=src, expect="flag{x}", model="deepseek-flash",
                    tag="dup", tools=["files"], steps=2, budget_wrapup=False,
                    instruction="solve",
                )
                with self.assertRaises(runner.RunnerError) as cm:
                    runner.run_once(spec)
                self.assertIn("--force", str(cm.exception))
                self.assertFalse((tmp_root / "runs" / "dup-2").exists())
                # 自动生成的 tag 撞名：加 -2 后缀并打印最终目录
                auto_spec = runner.RunSpec(
                    challenge_dir=src, expect="flag{x}", model="deepseek-flash",
                    tag="auto", auto_tag=True, tools=["files"], steps=2,
                    budget_wrapup=False, instruction="solve",
                )
                first = runner.run_once(auto_spec)
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    second = runner.run_once(auto_spec)
                self.assertEqual(first["run"], "auto")
                self.assertEqual(second["run"], "auto-2")
                self.assertIn("auto-2", buf.getvalue())
                self.assertTrue((tmp_root / "runs" / "auto-2" / "summary.json").exists())
            finally:
                runner.ROOT, runner.OpenAILLM, runner.load_env, runner.all_skill_dirs = (
                    old_root, old_llm, old_env, old_skills)


class HideConflictTests(unittest.TestCase):
    def test_conflict_preserves_hidden_copy(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "proj"
            (root / "challenges" / "c1").mkdir(parents=True)
            (root / "challenges" / "c1" / "challenge.yaml").write_text("name: c1", encoding="utf-8")
            (root / ".env").write_text("OLD=1\n", encoding="utf-8")
            hide_dir = hide.hide_paths(root)
            self.assertIsNotNone(hide_dir)
            # 隐藏期间原路径被重建 → 还原冲突
            (root / ".env").write_text("NEW=2\n", encoding="utf-8")
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                hide.unhide(hide_dir)
            # challenges 正常还原；.env 的隐藏副本不能被删
            self.assertTrue((root / "challenges" / "c1" / "challenge.yaml").exists())
            self.assertTrue((root / ".env").exists())
            self.assertEqual((root / ".env").read_text(encoding="utf-8"), "NEW=2\n")
            self.assertTrue(hide_dir.exists())
            hidden_env = hide_dir / ".env"
            self.assertTrue(hidden_env.exists())
            self.assertEqual(hidden_env.read_text(encoding="utf-8"), "OLD=1\n")


class ChatGuardAndHideTests(unittest.TestCase):
    def test_chat_has_guard_and_hides_project_paths(self):
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            tmp_root = base / "zcroot"
            (tmp_root / "challenges" / "c1").mkdir(parents=True)
            (tmp_root / "challenges" / "c1" / "challenge.yaml").write_text(
                "name: c1\nexpect: flag{x}\n", encoding="utf-8")
            (tmp_root / ".env").write_text("DEEPSEEK_API_KEY=sk-test\n", encoding="utf-8")
            ws = base / "work"
            ws.mkdir()
            state: dict = {}
            old_kernel = chat_mod.Kernel
            old_llm = chat_mod.OpenAILLM
            old_stdin = chat_mod._stdin_reader
            old_root, old_env, old_skills = (
                runner.ROOT, runner.load_env, runner.all_skill_dirs)

            class FakeKernel:
                def __init__(self, **kw):
                    self.kw = kw

                def report_external_usage(self, *a):
                    pass

                def update_system(self, s):
                    pass

                def close(self):
                    rec = self.kw.get("recorder")
                    if rec is not None:
                        rec.close()

                def run(self, task):
                    guard = self.kw.get("before_dispatch")
                    state["guard"] = guard
                    state["blocked"] = guard("read_file", {
                        "path": "challenges/c1/challenge.yaml"}) if guard else None
                    state["blocked_src"] = guard("exec", {
                        "command": "cat zc/runtime/zc_pwn.py"}) if guard else None
                    state["challenges_hidden"] = not (tmp_root / "challenges").exists()
                    state["env_hidden"] = not (tmp_root / ".env").exists()
                    return Result(reason="answer", answer="ok", messages=[], steps=1)

            args = argparse.Namespace(
                task="hello", workdir=str(ws), check=None, model=None,
                tag="chat-test", tools="files", steps=1, cost=None, seconds=None,
                reasoning_effort=None, force=False, quiet=True, allow_project_dir=False)
            chat_mod.Kernel = FakeKernel
            chat_mod.OpenAILLM = lambda *a, **k: FakeLLM("ok", *a, **k)
            chat_mod._stdin_reader = lambda *a, **k: None
            runner.ROOT = tmp_root
            runner.load_env = lambda: {"DEEPSEEK_API_KEY": "sk-test"}
            runner.all_skill_dirs = lambda: [ROOT / "skills"]
            buf = io.StringIO()
            try:
                with contextlib.redirect_stdout(buf):
                    rc = chat_mod.chat_once(args)
            finally:
                chat_mod.Kernel = old_kernel
                chat_mod.OpenAILLM = old_llm
                chat_mod._stdin_reader = old_stdin
                runner.ROOT, runner.load_env, runner.all_skill_dirs = (
                    old_root, old_env, old_skills)
            self.assertEqual(rc, 0)
            self.assertTrue(state["challenges_hidden"])
            self.assertTrue(state["env_hidden"])
            self.assertIn("已阻止", state["blocked"] or "")
            self.assertIn("已阻止", state["blocked_src"] or "")
            self.assertTrue((tmp_root / "challenges" / "c1" / "challenge.yaml").exists())
            self.assertTrue((tmp_root / ".env").exists())


class RunCappedTests(unittest.TestCase):
    def test_overflow_kills_and_caps_memory(self):
        import time
        t0 = time.monotonic()
        r = run_capped(
            [sys.executable, "-c", "while True: print('x' * 1000)"],
            timeout=10, max_bytes=64 * 1024)
        elapsed = time.monotonic() - t0
        self.assertTrue(r.overflow)
        self.assertFalse(r.timed_out)
        self.assertLessEqual(len(r.stdout), 64 * 1024)
        self.assertLess(elapsed, 5.0)

    def test_normal_and_timeout(self):
        r = run_capped([sys.executable, "-c", "import sys; print('out'); sys.stderr.write('err')"],
                       timeout=10)
        self.assertEqual(r.returncode, 0)
        self.assertIn(b"out", r.stdout)
        self.assertIn(b"err", r.stderr)
        r2 = run_capped([sys.executable, "-c", "import time; time.sleep(5)"], timeout=0.4)
        self.assertTrue(r2.timed_out)
        self.assertIsNotNone(r2.returncode)


class RecordRobustnessTests(unittest.TestCase):
    def test_bad_utf8_does_not_crash(self):
        from zc.core import record
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "t.jsonl"
            p.write_bytes(
                b'{"v":1,"run_id":"r","model":"m","epoch":0,"seq":1,"step":0,'
                b'"kind":"message","data":{"role":"user","content":"\xff\xfe"}}\n'
                b'{"v":1,"run_id":"r","model":"m","epoch":0,"seq":2,"step":0,'
                b'"kind":"message","data":{"role":"user","content":"ok"}}\n')
            rows = record.read_events(p)
            self.assertEqual(len(rows), 2)
            self.assertEqual(record.load_state(p)["seq_high"], 2)


class ConfigRegressionTests(unittest.TestCase):
    def _load(self, text: str):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        d = Path(td.name)
        (d / "challenge.yaml").write_text(text, encoding="utf-8")
        return config.load(d)

    def test_bad_numbers_raise_config_error_with_field(self):
        for field, body in (
            ("budget.steps", "name: t\nexpect: flag{x}\nbudget: {steps: abc}\n"),
            ("budget.cost", "name: t\nexpect: flag{x}\nbudget: {cost: lots}\n"),
            ("hint_budget", "name: t\nexpect: flag{x}\nhint_budget: lots\n"),
            ("repeat_block_after", "name: t\nexpect: flag{x}\nrepeat_block_after: x\n"),
            ("temperature", "name: t\nexpect: flag{x}\ntemperature: hot\n"),
        ):
            with self.subTest(field=field):
                with self.assertRaises(config.ConfigError) as cm:
                    self._load(body)
                self.assertIn(field, str(cm.exception))

    def test_cli_bad_number_no_traceback(self):
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            (d / "challenge.yaml").write_text(
                "name: t\nexpect: flag{x}\nbudget: {steps: abc}\n", encoding="utf-8")
            err = io.StringIO()
            with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
                rc = main_mod.main(["run", str(d), "--dry"])
            self.assertEqual(rc, 2)
            self.assertIn("budget.steps", err.getvalue())
            self.assertNotIn("Traceback", err.getvalue())

    def test_validate_four_silent_failures(self):
        # expect_sha256 长度/非法字符
        ch = self._load("name: t\nexpect_sha256: abc123\n")
        with self.assertRaises(config.ConfigError):
            config.validate(ch)
        ch = self._load("name: t\nexpect_sha256: " + "ab" * 32 + "\n")
        config.validate(ch)
        # tools 未知工具名
        ch = self._load("name: t\nexpect: flag{x}\ntools: [pwninfo, files]\n")
        with self.assertRaises(config.ConfigError) as cm:
            config.validate(ch)
        self.assertIn("pwninfo", str(cm.exception))
        ch = self._load("name: t\nexpect: flag{x}\ntools: [files, pwn_info, hint]\n")
        config.validate(ch)
        # 负 budget
        ch = self._load("name: t\nexpect: flag{x}\nbudget: {cost: -1}\n")
        with self.assertRaises(config.ConfigError):
            config.validate(ch)
        ch = self._load("name: t\nexpect: flag{x}\nbudget: {steps: -5}\n")
        with self.assertRaises(config.ConfigError):
            config.validate(ch)
        # remote 写了但解析为空
        ch = self._load("name: t\nexpect: flag{x}\nremote: 'no-port-here'\n")
        self.assertEqual(ch.remote, {})
        with self.assertRaises(config.ConfigError):
            config.validate(ch)

    def test_env_file_strips_quotes(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / ".env"
            p.write_text(
                'A="sk-double"\nB=\'sk-single\'\nC=plain\n# D="x"\nE=""\n',
                encoding="utf-8")
            env = runner.parse_env_file(p)
            self.assertEqual(env["A"], "sk-double")
            self.assertEqual(env["B"], "sk-single")
            self.assertEqual(env["C"], "plain")
            self.assertEqual(env["E"], "")
            self.assertNotIn("D", env)

    def test_bench_and_probe_table(self):
        self.assertIn("MiniMax-M4", runner.MODEL_PRICES)
        from zc.cli import probe as probe_mod
        from zc.core.providers import BASES
        self.assertEqual(probe_mod.PROVIDERS["minimax"][0], BASES["minimax"])
        self.assertEqual(probe_mod.PROVIDERS["qwen"][0], BASES["bailian"])
        self.assertIn("tests/bench_baseline.json", bench.__doc__ or "")

    def test_doctor_prints_version_and_cache(self):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            doctor.run_doctor()
        out = buf.getvalue()
        self.assertIn(__version__, out)
        self.assertIn("缓存", out)
        self.assertIn("ROOT=", out)
        self.assertIn("来源", out)

    def test_boundary_rules_single_source(self):
        ws = "/tmp/ws"
        for text in ("cat challenges/x/challenge.yaml", "cat .zc-hide-ab/.env",
                     "cat challenge.yaml", "cat /proc/1/environ"):
            self.assertTrue(runner.sensitive_hits(text, ws), text)
            self.assertTrue(pwn_driver._is_protected_ref(text, ws), text)
        self.assertEqual(boundary.block_label("cat .env", workspace=ws), None)
        self.assertIn(".env", boundary.classify("cat .env", workspace=ws))


class SearchEarlyStopTests(unittest.TestCase):
    def test_grep_stops_at_head_limit(self):
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td)
            for i in range(30):
                (ws / f"f{i:02d}.txt").write_text(f"needle line {i}\n", encoding="utf-8")
            calls = {"n": 0}
            orig = search_tools._looks_text

            def counting(p):
                calls["n"] += 1
                return orig(p)

            search_tools._looks_text = counting
            try:
                out = search_tools.grep_workspace(
                    "needle", workspace=ws, head_limit=2, output_mode="files_with_matches")
            finally:
                search_tools._looks_text = orig
            self.assertEqual(calls["n"], 2)
            self.assertIn("head_limit=2", out)


class PackagingTests(unittest.TestCase):
    def test_pyproject_declares_script_and_dependency(self):
        p = ROOT / "pyproject.toml"
        self.assertTrue(p.is_file())
        text = p.read_text(encoding="utf-8")
        self.assertIn("[project.scripts]", text)
        self.assertIn('zc = "zc.cli.main:main"', text)
        self.assertIn("pyyaml", text.lower())
        self.assertIn("license", text.lower())
        self.assertIn("classifiers", text.lower())
        self.assertIn('license = "MIT"', text)
        self.assertNotIn("license = {", text)

    def test_root_resolution_order_and_strong_markers(self):
        env = os.environ.copy()
        env["PYTHONPATH"] = str(ROOT) + os.pathsep + env.get("PYTHONPATH", "")
        env.pop("ZC_ROOT", None)
        code = "from zc.cli import runner; print(runner.ROOT)"
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            # 只有 .env 的普通项目不能当 ROOT
            env_only = base / "envonly"
            env_only.mkdir()
            (env_only / ".env").write_text("DEEPSEEK_API_KEY=other\n", encoding="utf-8")
            out0 = subprocess.check_output(
                [sys.executable, "-c", code], cwd=str(env_only), env=env, text=True)
            self.assertEqual(Path(out0.strip()).resolve(), ROOT.resolve())
            # 强标记：challenges/ + zc/
            proj = base / "proj"
            (proj / "challenges").mkdir(parents=True)
            (proj / "zc").mkdir()
            out = subprocess.check_output(
                [sys.executable, "-c", code], cwd=str(proj), env=env, text=True)
            self.assertEqual(Path(out.strip()).resolve(), proj.resolve())
            # 强标记：zc.toml
            toml_proj = base / "tomlproj"
            toml_proj.mkdir()
            (toml_proj / "zc.toml").write_text("", encoding="utf-8")
            out_t = subprocess.check_output(
                [sys.executable, "-c", code], cwd=str(toml_proj), env=env, text=True)
            self.assertEqual(Path(out_t.strip()).resolve(), toml_proj.resolve())
            empty = base / "empty"
            empty.mkdir()
            out2 = subprocess.check_output(
                [sys.executable, "-c", code], cwd=str(empty), env=env, text=True)
            self.assertEqual(Path(out2.strip()).resolve(), ROOT.resolve())
            env["ZC_ROOT"] = str(empty)
            out3 = subprocess.check_output(
                [sys.executable, "-c", code], cwd=str(proj), env=env, text=True)
            self.assertEqual(Path(out3.strip()).resolve(), empty.resolve())


class Round4RegressionTests(unittest.TestCase):
    def test_skills_fallback_to_package_data(self):
        pkg_skills = ROOT / "zc" / "skills_data"
        self.assertTrue(any(pkg_skills.glob("*.md")))
        old_root = runner.ROOT
        with tempfile.TemporaryDirectory() as td:
            runner.ROOT = Path(td)          # 安装态：ROOT 下没有 skills/
            try:
                d = runner.skills_dir()
                self.assertEqual(d.resolve(), pkg_skills.resolve())
                from zc.skills import load_skills
                self.assertGreater(len(load_skills([d])), 0)
            finally:
                runner.ROOT = old_root

    def test_bench_default_baseline_fallback(self):
        old_root = runner.ROOT
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            runner.ROOT = tmp
            try:
                self.assertEqual(bench.default_baseline(),
                                 tmp / "runs" / "bench_baseline.json")
                p = bench.save_baseline({"c": {}})
                self.assertEqual(p, tmp / "runs" / "bench_baseline.json")
                self.assertTrue(p.exists())
                (tmp / "tests").mkdir()
                (tmp / "tests" / "bench_baseline.json").write_text("{}", encoding="utf-8")
                self.assertEqual(bench.default_baseline(),
                                 tmp / "tests" / "bench_baseline.json")
            finally:
                runner.ROOT = old_root

    def test_cache_dir_follows_env_and_state_root(self):
        from zc.drivers import recon
        old_env = {k: os.environ.get(k) for k in ("ZC_CACHE_DIR", "ZC_STATE_DIR")}
        try:
            with tempfile.TemporaryDirectory() as td:
                a = Path(td) / "cache"
                os.environ["ZC_CACHE_DIR"] = str(a)
                self.assertEqual(recon.cache_dir(), a)
                os.environ.pop("ZC_CACHE_DIR", None)
                state = Path(td) / "state"
                os.environ["ZC_STATE_DIR"] = str(state)
                self.assertEqual(recon.cache_dir(), state / ".cache")
        finally:
            for k, v in old_env.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v

    def test_unknown_top_level_keys_warn(self):
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            (d / "challenge.yaml").write_text(
                "name: t\nexpect: flag{x}\nbudjet: {steps: 1}\nexpct_typo: 1\n",
                encoding="utf-8")
            ch = config.load(d)
            self.assertIn("budjet", ch.unknown_keys)
            self.assertIn("expct_typo", ch.unknown_keys)
            self.assertTrue(any("budjet" in w for w in ch.warnings))
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                config.validate(ch)
            self.assertIn("budjet", err.getvalue())
            out = io.StringIO()
            err2 = io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err2):
                rc = main_mod.main(["run", str(d), "--dry"])
            self.assertEqual(rc, 0)
            self.assertIn("budjet", out.getvalue() + err2.getvalue())

    def test_cli_tools_typo_rejected(self):
        self.assertEqual(
            config.validate_tool_names(["files", "pwn_info"]), None)
        with self.assertRaises(config.ConfigError) as cm:
            config.validate_tool_names(["files", "pwninfo"], where="--tools")
        self.assertIn("pwninfo", str(cm.exception))
        err = io.StringIO()
        with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
            rc = main_mod.main(["run", str(DEMO), "--dry", "--tools", "files,pwninfo"])
        self.assertEqual(rc, 2)
        self.assertIn("pwninfo", err.getvalue())

    def test_batch_continues_on_bad_config_and_writes_aggregate(self):
        with tempfile.TemporaryDirectory() as td:
            tmp_root = Path(td) / "zcroot"
            good = tmp_root / "challenges" / "good"
            good.mkdir(parents=True)
            (good / "challenge.yaml").write_text(
                "name: good\nexpect: flag{x}\ntools: [files]\n", encoding="utf-8")
            bad = tmp_root / "challenges" / "bad"
            bad.mkdir(parents=True)
            (bad / "challenge.yaml").write_text(
                "name: bad\nexpect: flag{x}\nbudget: {steps: abc}\n", encoding="utf-8")
            (tmp_root / ".env").write_text("DEEPSEEK_API_KEY=sk-test\n", encoding="utf-8")
            old_root, old_llm, old_env, old_skills = (
                runner.ROOT, runner.OpenAILLM, runner.load_env, runner.all_skill_dirs)
            runner.ROOT = tmp_root
            runner.OpenAILLM = lambda *a, **k: FakeLLM("flag{x}", *a, **k)
            runner.load_env = lambda: {"DEEPSEEK_API_KEY": "sk-test"}
            runner.all_skill_dirs = lambda: [ROOT / "skills"]
            out = io.StringIO()
            try:
                with contextlib.redirect_stdout(out):
                    rc = main_mod.main(["batch", str(tmp_root / "challenges"), "--quiet"])
            finally:
                runner.ROOT, runner.OpenAILLM, runner.load_env, runner.all_skill_dirs = (
                    old_root, old_llm, old_env, old_skills)
            self.assertEqual(rc, 0)
            self.assertTrue((tmp_root / "runs" / "good-deepseek-flash-A" / "summary.json").exists())
            self.assertTrue((tmp_root / "runs" / "aggregate.md").exists())
            self.assertIn("bad", out.getvalue())
            self.assertIn("budget.steps", out.getvalue())

    def test_bench_continues_on_bad_config(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            good = root / "good"
            good.mkdir()
            (good / "challenge.yaml").write_text(
                "name: good\nexpect: flag{x}\ntools: [files]\n", encoding="utf-8")
            bad = root / "bad"
            bad.mkdir()
            (bad / "challenge.yaml").write_text(
                "name: bad\nexpect: flag{x}\nbudget: {steps: abc}\n", encoding="utf-8")
            orig = runner.run_once
            runner.run_once = lambda spec, on_event=None: {
                "flag": "flag{x}", "reason": "success", "steps": 1, "cost": 0.01}
            try:
                rows = bench.bench(root, {}, models=["m"], repeats=1)
            finally:
                runner.run_once = orig
            self.assertTrue(any(r.challenge == "good" and not r.error for r in rows))
            self.assertTrue(any(r.challenge == "bad" and r.error for r in rows))

    def test_probe_paths_follow_runner_root(self):
        from zc.cli import probe as cli_probe
        old_root = runner.ROOT
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            runner.ROOT = tmp
            try:
                self.assertEqual(cli_probe.env_path(), tmp / ".env")
                self.assertEqual(cli_probe.default_out_dir(), tmp / "runs" / "profile")
            finally:
                runner.ROOT = old_root

    def test_version_changelog_and_readme_synced(self):
        self.assertEqual(__version__, "0.2.14")
        raw = (ROOT / "CHANGELOG.md").read_bytes()
        self.assertFalse(raw.startswith(b"\xef\xbb\xbf"), "CHANGELOG.md 不能带 UTF-8 BOM")
        self.assertIn("v0.2.14", raw.decode("utf-8"))
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn("261", readme)
        self.assertNotIn("143 tests", readme)
        self.assertNotIn("143 个", readme)
        req = (ROOT / "requirements.txt").read_text(encoding="utf-8")
        self.assertIn("pyproject", req)


class CliSmokeTests(unittest.TestCase):
    def test_run_dry(self):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = main_mod.main(["run", str(DEMO), "--dry"])
        self.assertEqual(rc, 0)
        out = buf.getvalue()
        self.assertIn("challenge=demo-ret2win", out)
        self.assertIn("model=", out)

    def test_report_compare_bench_save_only(self):
        with tempfile.TemporaryDirectory() as td:
            tmp_root = Path(td) / "zcroot"
            runs = tmp_root / "runs"
            for i in (1, 2):
                d = runs / f"r{i}"
                d.mkdir(parents=True)
                _write_transcript(d / "transcript.jsonl", [
                    {"role": "system", "content": "sys"},
                    {"role": "user", "content": "solve"},
                    {"role": "assistant", "content": "flag{x}", "_step": 1},
                ])
                (d / "summary.json").write_text(json.dumps({
                    "run": f"r{i}", "challenge": "c", "model": "m",
                    "hint_name": "A", "reason": "success", "flag": "flag{x}",
                    "steps": i, "cost": 0.01, "elapsed_s": 1.0,
                    "cache_hit_rate": 0.5, "usage": {"reasoning_tokens": 1},
                }), encoding="utf-8")
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc_report = main_mod.main(["report", str(runs / "r1"), "--force"])
                rc_compare = main_mod.main(["compare", str(runs / "r1"), str(runs / "r2")])
            self.assertEqual((rc_report, rc_compare), (0, 0))
            self.assertTrue((runs / "r1" / "writeup.md").exists())
            self.assertIn("r1", buf.getvalue())
            self.assertIn("r2", buf.getvalue())
            old_root = runner.ROOT
            runner.ROOT = tmp_root
            baseline = tmp_root / "b.json"
            try:
                with contextlib.redirect_stdout(io.StringIO()):
                    rc = main_mod.main(["bench", "--save-only", "--baseline", str(baseline)])
            finally:
                runner.ROOT = old_root
            self.assertEqual(rc, 0)
            self.assertTrue(baseline.exists())
            data = json.loads(baseline.read_text(encoding="utf-8"))
            self.assertIn("c", data)


if __name__ == "__main__":
    unittest.main()
