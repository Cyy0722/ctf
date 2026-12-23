"""第二轮改进的回归测试：session 桥超时 / provider 占位符路由 / 缓存 / 增量估算与判据。"""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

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

from zc.cli import runner
from zc.core import Kernel, MockLLM, Recorder, Task, answer, call
from zc.core.providers import is_placeholder_key, provider_of
from zc.drivers import make_check
from zc.drivers import compact as compact_mod
from zc.drivers import recon
from zc.tools import exploit as exploit_mod
from zc.tools import session as session_mod
from zc.tools import wsl


class BridgeTimeoutTests(unittest.TestCase):
    def test_request_times_out_and_kills_bridge(self):
        """桥不响应时要超时返回（不能永久阻塞），并且把桥进程收掉。"""
        with tempfile.TemporaryDirectory() as td:
            br = session_mod.Bridge(Path(td))
            br.timeout = 0.4
            proc = subprocess.Popen(
                [sys.executable, "-c", "import sys,time; sys.stdin.readline(); time.sleep(60)"],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, bufsize=0)
            br.proc = proc
            t0 = time.monotonic()
            resp = br.request({"op": "ping"})
            elapsed = time.monotonic() - t0
        self.assertFalse(resp.get("ok"))
        self.assertIn("超时", resp.get("error", ""))
        self.assertLess(elapsed, 5.0)
        self.assertIsNone(br.proc)
        self.assertIsNotNone(proc.poll())          # 已被 kill

    def test_readline_returns_line_when_ready(self):
        proc = subprocess.Popen([sys.executable, "-c", "print('hi', flush=True)"],
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, bufsize=0)
        try:
            line = session_mod.Bridge._readline(proc.stdout, 5.0)
            self.assertEqual(line.strip(), b"hi")
        finally:
            proc.stdout.close()
            proc.wait(timeout=5)


class ProviderPlaceholderRoutingTests(unittest.TestCase):
    def test_placeholder_official_key_falls_back_to_bailian(self):
        self.assertEqual(provider_of("glm-5.4", {"GLM_API_KEY": "sk-xxxxxxxx"}), "bailian")
        self.assertEqual(provider_of("kimi-k3.1-pro", {"KIMI_API_KEY": ""}), "bailian")
        self.assertEqual(provider_of("MiniMax-M4", {"MINIMAX_API_KEY": "sk-0000"}), "bailian")

    def test_real_key_still_routes_to_official(self):
        self.assertEqual(provider_of("glm-5.4", {"GLM_API_KEY": "real-key-123"}), "glm")
        self.assertEqual(provider_of("glm-5.4", {"GLM_API_KEY": "k"}), "glm")

    def test_short_repeated_key_is_not_placeholder(self):
        # 重复字符规则要求 >= 4 位：否则 GLM_API_KEY="k" 会被误判成占位符
        self.assertFalse(is_placeholder_key("k"))
        self.assertFalse(is_placeholder_key("zc"))
        self.assertTrue(is_placeholder_key("sk-0000"))
        self.assertTrue(is_placeholder_key("xxxx"))


class CacheTests(unittest.TestCase):
    def test_preload_so_is_shared_across_run_dirs(self):
        if not shutil_which_gcc():
            self.skipTest("no gcc/cc")
        if wsl.is_windows() and not wsl.wsl_available():
            self.skipTest("no WSL")
        with tempfile.TemporaryDirectory() as td:
            a = recon.preload_so_path(Path(td) / "run-a")
            b = recon.preload_so_path(Path(td) / "run-b")
            self.assertEqual(a, b)                 # 同一份源码 → 同一个缓存产物
            self.assertNotIn("run-a", str(a))
            ok1, why1 = recon.compile_preload(a, wsl_on=wsl.wsl_available())
            if not ok1:
                self.skipTest(f"编译不可用：{why1}")
            ok2, why2 = recon.compile_preload(b, wsl_on=wsl.wsl_available())
            self.assertTrue(ok2)
            self.assertEqual(why2, "cached")       # 第二次命中缓存，不重编

    def test_collect_recon_cached(self):
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td) / "ws"
            ws.mkdir()
            # 用与 demo 不同的字节，避免污染真实 demo 二进制共享的 recon 缓存
            (ws / "vuln").write_bytes(
                (ROOT / "challenges" / "demo-ret2win" / "vuln").read_bytes() + b"cache-test")
            calls = {"n": 0}

            def dispatch(name, args):
                calls["n"] += 1
                return ("$ pwn_info: vuln\nexit=0 | 1 ms\n═══ end ═══\n"
                        '{"facts": {"prot.pie": "no"}}\n═══ end ═══')

            names = {"pwn_info"}
            t1 = recon.collect_recon(ws, dispatch, names, binary="vuln")
            n1 = calls["n"]
            t2 = recon.collect_recon(ws, dispatch, names, binary="vuln")
            self.assertEqual(t1, t2)
            self.assertEqual(calls["n"], n1)       # 第二次命中缓存，没有再调工具
            # 关掉缓存（ZC_RECON_CACHE=0）要重新跑
            import os
            old = os.environ.get("ZC_RECON_CACHE")
            os.environ["ZC_RECON_CACHE"] = "0"
            try:
                recon.collect_recon(ws, dispatch, names, binary="vuln")
            finally:
                if old is None:
                    os.environ.pop("ZC_RECON_CACHE", None)
                else:
                    os.environ["ZC_RECON_CACHE"] = old
            self.assertEqual(calls["n"], n1 + 1)

    def test_detect_env_cached(self):
        calls = {"n": 0}
        orig = exploit_mod._detect_env_uncached

        def fake(ws):
            calls["n"] += 1
            return {"backend": "local", "ok": True, "pwntools": False,
                    "python": "3.x", "why": "", "call": calls["n"]}

        exploit_mod._detect_env_uncached = fake
        exploit_mod._ENV_CACHE.clear()
        try:
            a = exploit_mod.detect_env(Path("."))
            b = exploit_mod.detect_env(Path("."))
            c = exploit_mod.detect_env(Path("."), force=True)
        finally:
            exploit_mod._detect_env_uncached = orig
            exploit_mod._ENV_CACHE.clear()
        self.assertEqual(calls["n"], 2)            # 第三次 force=True 才重新探
        self.assertEqual(a["call"], b["call"])
        self.assertEqual(c["call"], 2)
        self.assertIsNot(a, b)                     # 返回副本，调用方改不坏缓存


class RunSpecFactoryTests(unittest.TestCase):
    def test_from_challenge_maps_all_fields(self):
        from zc.cli import config
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            (d / "challenge.yaml").write_text(
                "name: t\ntitle: 标题\ndescription: 描述\nbinary: vuln\nlibc: libc.so.6\n"
                "expect: flag{x}\nremote: '1.2.3.4:1337'\nsecret_files: [flag.txt]\n"
                "tools: [files, pwn_info]\ntemperature: 0.2\n"
                "budget: {steps: 7, cost: 1.5, seconds: 99}\n"
                "hints: {A: null, B: '给点提示'}\n"
                "stagnation_threshold: 4\nstagnation_window: 5\n"
                "escape_hint: '脱困'\nescape_skill: ''\nrepeat_block_after: 2\nbudget_wrapup: false\n",
                encoding="utf-8")
            ch = config.load(d)
            spec = runner.RunSpec.from_challenge(
                ch, model="m1", hint="给点提示", hint_name="B", tag="t1",
                steps=11, no_escape=True)
        self.assertEqual(spec.challenge_dir, d)
        self.assertEqual(spec.model, "m1")
        self.assertEqual(spec.hint, "给点提示")
        self.assertEqual(spec.hint_name, "B")
        self.assertEqual(spec.tag, "t1")
        self.assertEqual(spec.steps, 11)           # 显式覆盖 challenge 的 7
        self.assertEqual(spec.cost, 1.5)
        self.assertEqual(spec.seconds, 99)
        self.assertEqual(spec.expect, "flag{x}")
        self.assertEqual(spec.tools, ["files", "pwn_info"])
        self.assertEqual(spec.secret_files, ["flag.txt"])
        self.assertEqual(spec.remote, {"host": "1.2.3.4", "port": 1337})
        self.assertEqual(spec.temperature, 0.2)
        self.assertEqual(spec.stagnation_threshold, 4)
        self.assertEqual(spec.stagnation_window, 5)
        self.assertEqual(spec.escape_hint, "")     # no_escape=True
        self.assertEqual(spec.binary, "vuln")
        self.assertEqual(spec.libc, "libc.so.6")
        self.assertFalse(spec.budget_wrapup)
        self.assertEqual(spec.repeat_block_after, 2)


class CompactEstimateCacheTests(unittest.TestCase):
    def test_inplace_rewrite_invalidates_cache(self):
        llm = MockLLM([])
        c = compact_mod.Compactor(llm, context_tokens=100_000, reserve=0, keep_recent=0)
        msgs = [{"role": "system", "content": "s"},
                {"role": "user", "content": "u"},
                {"role": "assistant", "content": "a"}]
        e1 = c._estimate(msgs)
        # 模拟 Kernel.update_system：原地替换第一条（条数不变、内容变大）
        msgs[0] = {"role": "system", "content": "s" * 10_000}
        e2 = c._estimate(msgs)
        self.assertGreater(e2, e1 + 1000)

    def test_tail_append_is_incremental(self):
        c = compact_mod.Compactor(MockLLM([]), context_tokens=100_000, reserve=0, keep_recent=0)
        msgs = [{"role": "system", "content": "s"}]
        e1 = c._estimate(msgs)
        msgs.append({"role": "user", "content": "x" * 3200})
        e2 = c._estimate(msgs)
        self.assertAlmostEqual(e2 - e1, (len(json.dumps(msgs[1], ensure_ascii=False)) +
                                         len(', ') + 0) / 3.2, delta=2.0)


class ShaCheckIncrementalTests(unittest.TestCase):
    def test_append_only_history_and_reuse(self):
        flag = "flag{cached_secret}"
        sha = hashlib.sha256(flag.encode()).hexdigest()
        check = make_check(None, sha)
        tail = [{"role": "tool", "content": "nothing here"}]
        self.assertFalse(check(tail))
        tail.append({"role": "tool", "content": f"got {flag}!"})
        self.assertTrue(check(tail))
        # 同一个 check 换一份短历史（判据被复用）必须重新判定，不能沿用旧结论
        check2 = make_check(None, sha)
        self.assertTrue(check2([{"role": "tool", "content": flag}]))
        self.assertFalse(check2([{"role": "tool", "content": "flag{wrong_one}"}]))


class TrackRepeatTests(unittest.TestCase):
    def test_counter_matches_window(self):
        k = Kernel(llm=MockLLM([]), dispatch=lambda n, a: "", stagnation_window=2)
        c1 = {"name": "exec", "arguments": {"command": "a"}}
        c2 = {"name": "exec", "arguments": {"command": "b"}}
        self.assertEqual(k._track_repeat(c1, "r"), 0)      # 第一次不算重复
        self.assertEqual(k._track_repeat(c1, "r"), 2)
        self.assertEqual(k._track_repeat(c2, "r"), 0)      # 窗口里只剩一个 c2
        self.assertEqual(k._track_repeat(c1, "r"), 0)      # 窗口 [c2, c1] → 各 1 次
        self.assertEqual(k._track_repeat(c1, "r"), 2)      # 窗口 [c1, c1]


class ToolObservabilityTests(unittest.TestCase):
    def test_slow_calls_and_tool_end_recorded(self):
        with tempfile.TemporaryDirectory() as td:
            rec = Recorder(Path(td) / "t.jsonl", model="mock")
            llm = MockLLM([call("slow", {}), answer("done")])
            k = Kernel(llm=llm, dispatch=lambda n, a: (time.sleep(0.08) or "ok"),
                       tools=[{"type": "function", "function": {
                           "name": "slow", "description": "d", "parameters": {}}}],
                       recorder=rec)
            res = k.run(Task(instruction="x"))
            rec.close()
            rows = [json.loads(l) for l in
                    (Path(td) / "t.jsonl").read_text(encoding="utf-8").splitlines() if l.strip()]
        self.assertEqual(res.reason, "answer")
        slow = (res.metrics or {}).get("slowest_calls") or []
        self.assertTrue(slow, res.metrics)
        self.assertEqual(slow[0]["name"], "slow")
        self.assertGreaterEqual(slow[0]["ms"], 50)
        self.assertIn("slow", res.metrics.get("tool_ms", {}))
        kinds = [r.get("kind") for r in rows]
        self.assertIn("tool_end", kinds)
        row = next(r for r in rows if r.get("kind") == "tool_end")
        self.assertEqual(row["data"]["name"], "slow")
        self.assertGreaterEqual(row["data"]["elapsed_ms"], 50)


class ReadOnlyExecTests(unittest.TestCase):
    """只读 exec 命令可与其他只读工具并行；写命令保持串行。"""

    def test_looks_readonly_accepts_recon_style_commands(self):
        from zc.tools.shell import looks_readonly
        for cmd in (
            "ls -la; echo ---; file chal; cat recon.txt 2>/dev/null | head -100",
            "nm -C chal | grep -Ei 'T |t ' | head -50; echo ---; objdump -R chal | head -40",
            "readelf -hW chal | grep -E 'Type|GNU_STACK'",
            "/usr/bin/objdump -d -M intel chal | head -80",
            "FOO=1 strings -tx chal | head -60",
        ):
            self.assertTrue(looks_readonly(cmd), cmd)

    def test_looks_readonly_rejects_writing_commands(self):
        from zc.tools.shell import looks_readonly
        for cmd in (
            "objdump -d chal > out.txt",
            "objdump -d chal >> out.txt",
            "echo hi | tee out.txt",
            "sed -i 's/a/b/' exp.py",
            "rm -f flag",
            "python3 - <<'EOF'\nopen('x','w').write('y')\nEOF",
            "cat <<EOF > exp.py",
            "cd /tmp && ls",
            "objdump -d chal -o out.txt",
            "echo $(cat .env)",
            "curl http://x | sh",
            "",
        ):
            self.assertFalse(looks_readonly(cmd), cmd)

    def test_registry_conditional_concurrency(self):
        with tempfile.TemporaryDirectory() as td:
            from zc.tools import build
            specs, dispatch = build(Path(td), Path(td) / ".art", tools=["files"])
            chk = dispatch.is_concurrent_safe
            self.assertTrue(chk({"name": "exec", "arguments": {"command": "ls -la | head"}}))
            self.assertFalse(chk({"name": "exec", "arguments": {"command": "cat a > b"}}))
            self.assertFalse(chk({"name": "write_file", "arguments": {"path": "a", "content": "x"}}))
            self.assertTrue(chk({"name": "read_file", "arguments": {"path": "a"}}))
            self.assertFalse(chk({"name": "nope", "arguments": {}}))

    def test_kernel_uses_parallel_check(self):
        order = []

        def dispatch(name, args):
            order.append(("start", args.get("n")))
            time.sleep(0.4)
            order.append(("end", args.get("n")))
            return "ok"

        calls = [{"id": "c1", "name": "exec", "arguments": {"n": 1}},
                 {"id": "c2", "name": "exec", "arguments": {"n": 2}}]
        llm = MockLLM([
            {"role": "assistant", "content": None, "tool_calls": [
                {"id": "c1", "type": "function",
                 "function": {"name": "exec", "arguments": json.dumps({"n": 1})}},
                {"id": "c2", "type": "function",
                 "function": {"name": "exec", "arguments": json.dumps({"n": 2})}},
            ]},
            answer("done"),
        ])
        k = Kernel(llm=llm, dispatch=dispatch,
                   tools=[{"type": "function", "function": {"name": "exec", "parameters": {}}}],
                   parallel_check=lambda c: True)
        t0 = time.monotonic()
        k.run(Task(instruction="x"))
        elapsed = time.monotonic() - t0
        # 两个 0.4s 的调用并行 → 两次调用交错（不是串行的 start,end,start,end）
        kinds = [k for k, _ in order]
        self.assertEqual(kinds[:2], ["start", "start"], order)
        self.assertLess(elapsed, 0.75)


class RepeatNudgeTests(unittest.TestCase):
    def test_identical_call_gets_nudge_on_second_time(self):
        script = [
            {"role": "assistant", "content": None, "tool_calls": [
                {"id": "a1", "type": "function",
                 "function": {"name": "exec", "arguments": json.dumps({"command": "ls"})}}]},
            {"role": "assistant", "content": None, "tool_calls": [
                {"id": "a2", "type": "function",
                 "function": {"name": "exec", "arguments": json.dumps({"command": "ls"})}}]},
            answer("done"),
        ]
        k = Kernel(llm=MockLLM(script), dispatch=lambda n, a: "same output",
                   tools=[{"type": "function", "function": {"name": "exec", "parameters": {}}}])
        res = k.run(Task(instruction="x"))
        tools_msgs = [m for m in res.messages if m.get("role") == "tool"]
        self.assertEqual(len(tools_msgs), 2)
        self.assertNotIn("相同调用", tools_msgs[0]["content"])
        self.assertIn("相同调用", tools_msgs[1]["content"])
        self.assertTrue(tools_msgs[1]["content"].startswith("same output"))

    def test_different_result_does_not_nudge(self):
        n = {"i": 0}

        def dispatch(name, args):
            n["i"] += 1
            return f"output {n['i']}"

        script = [
            {"role": "assistant", "content": None, "tool_calls": [
                {"id": "a1", "type": "function",
                 "function": {"name": "exec", "arguments": json.dumps({"command": "ls"})}}]},
            {"role": "assistant", "content": None, "tool_calls": [
                {"id": "a2", "type": "function",
                 "function": {"name": "exec", "arguments": json.dumps({"command": "ls"})}}]},
            answer("done"),
        ]
        k = Kernel(llm=MockLLM(script), dispatch=dispatch,
                   tools=[{"type": "function", "function": {"name": "exec", "parameters": {}}}])
        res = k.run(Task(instruction="x"))
        tools_msgs = [m for m in res.messages if m.get("role") == "tool"]
        self.assertNotIn("相同调用", tools_msgs[1]["content"])


class PwnInfoGuardTests(unittest.TestCase):
    def test_repeat_pwn_info_on_main_binary_blocked(self):
        from zc.drivers import make_guard
        g = make_guard(fixture=True, recon=True, binary="chal")
        self.assertIn("已阻止", g("pwn_info", {"path": "chal"}) or "")
        self.assertIn("已阻止", g("pwn_info", {"path": "./chal"}) or "")
        # libc / 其他文件 / libc=True 仍放行
        self.assertIsNone(g("pwn_info", {"path": "libc.so.6"}))
        self.assertIsNone(g("pwn_info", {"path": "chal", "libc": True}))
        # 没给 binary（旧调用/测试）或 recon 关了 → 不拦
        self.assertIsNone(make_guard(fixture=True, recon=True)("pwn_info", {"path": "chal"}))
        self.assertIsNone(make_guard(fixture=True, recon=False, binary="chal")(
            "pwn_info", {"path": "chal"}))


class GenericEscapeTests(unittest.TestCase):
    def test_generic_escape_hint_exists_and_hook_fires(self):
        from zc.drivers import GENERIC_ESCAPE_HINT, make_escape
        self.assertTrue(GENERIC_ESCAPE_HINT.strip())
        hook = make_escape(GENERIC_ESCAPE_HINT, after_steps=3, cooldown=1)
        self.assertIsNone(hook({"step": 2, "stuck": 0, "cost": 0}))
        self.assertIn("假设", hook({"step": 3, "stuck": 0, "cost": 0}) or "")


def shutil_which_gcc() -> bool:
    import shutil
    return bool(shutil.which("gcc") or shutil.which("cc"))


if __name__ == "__main__":
    unittest.main()
