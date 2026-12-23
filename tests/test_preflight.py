"""起跑前侦察 / 本地夹具 / 工具层守卫 / 上下文与耗时改进的测试。"""
from __future__ import annotations

import os
import shutil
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

from zc.cli import config, runner
from zc.core import Kernel, MockLLM, Task, answer, call
from zc.drivers import annotate_tool_result, make_annotator, make_guard, system_prompt
from zc.drivers import recon
from zc.drivers.pwn import FLAG_RE
from zc.tools import build, wsl

DEMO = ROOT / "challenges" / "demo-ret2win"


class ReconTests(unittest.TestCase):
    def test_collect_recon_and_no_abs_path_leak(self):
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td) / "ws"
            ws.mkdir()
            shutil.copy(DEMO / "vuln", ws / "vuln")
            specs, dispatch = build(ws, ws / ".art", tools=["pwn_info"])
            names = {s["function"]["name"] for s in specs}
            text = recon.collect_recon(ws, dispatch, names, binary="vuln")
            self.assertIn("# 起跑前自动侦察", text)
            self.assertIn("prot.pie", text)
            # 绝对工作区路径不能出现在侦察文本里
            self.assertNotIn(str(ws), text)
            self.assertNotIn(str(ws).replace("\\", "/"), text)
            # 没有 pwn_info/pwnkit 工具时直接跳过
            self.assertEqual(recon.collect_recon(ws, dispatch, {"exec"}), "")

    def test_fixture_placeholder_is_not_flag_shaped(self):
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td) / "ws"
            ws.mkdir()
            rel, created = recon.ensure_fake_flag(ws)
            self.assertTrue(created)
            content = (ws / rel).read_text(encoding="utf-8")
            self.assertIn("ZC_LOCAL_DUMMY_FLAG_NOT_REAL", content)
            self.assertIsNone(FLAG_RE.search(content))
            rel2, created2 = recon.ensure_fake_flag(ws)
            self.assertFalse(created2)
            self.assertEqual(rel, rel2)

    def test_prepare_fixture_and_disable(self):
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td) / "ws"
            ws.mkdir()
            off = recon.prepare_fixture(ws, Path(td), wsl_on=wsl.wsl_available(),
                                        enabled_tools={"files"})
            self.assertFalse(off["enabled"])
            self.assertFalse((ws / "flag").exists())
            fx = recon.prepare_fixture(ws, Path(td), wsl_on=wsl.wsl_available(),
                                       enabled_tools={"files", "pwn_info"})
            self.assertTrue(fx["enabled"])
            self.assertTrue((ws / "flag").exists())
            self.assertIn("ZC_LOCAL_DUMMY_FLAG_NOT_REAL", recon.fixture_note(fx))
            if fx["preload"]:
                self.assertIn("LD_PRELOAD", fx["env"])
                self.assertTrue(Path(fx["preload_so"]).exists())
            else:
                self.assertTrue(fx["why"])

    def test_remote_only_fixture_has_no_placeholder(self):
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td) / "ws"
            ws.mkdir()
            self.assertTrue(recon.is_remote_only(
                expect_sha256="ab" * 32, remote={"host": "h", "port": 1}))
            self.assertFalse(recon.is_remote_only(
                expect="flag{x}", expect_sha256="ab" * 32, remote={"host": "h", "port": 1}))
            fx = recon.prepare_fixture(ws, Path(td), wsl_on=wsl.wsl_available(),
                                       enabled_tools={"files", "exploit"},
                                       remote_only=True)
            self.assertFalse(fx["enabled"])
            self.assertTrue(fx["remote_only"])
            self.assertFalse((ws / "flag").exists())
            note = recon.fixture_note(fx)
            self.assertIn("remote-only", note)
            self.assertNotIn("ZC_LOCAL_DUMMY_FLAG_NOT_REAL", note)

    def test_slim_recon(self):
        long = "\n".join(f"line {i:04d} " + "x" * 50 for i in range(200))
        s = recon.slim_recon(long, limit=2048)
        self.assertLessEqual(len(s.encode("utf-8")), 2048 + 200)
        self.assertIn("recon.txt", s)
        self.assertEqual(recon.slim_recon("short", limit=2048), "short")


class GuardTests(unittest.TestCase):
    def test_blocks_zc_source_but_allows_workspace(self):
        g = make_guard(fixture=True)
        self.assertIn("已阻止", g("read_file", {"path": "/mnt/d/zc/zc/runtime/zc_pwn.py"}))
        self.assertIn("已阻止", g("exec", {"command": "cd /mnt/d/zc && grep -rn def ."}))
        self.assertIn("已阻止", g("exec", {"command": "sed -n 1,20p /mnt/d/zc/zc/runtime/zc_pwn.py"}))
        self.assertIsNone(g("exec", {"command": "cd /mnt/d/zc/runs/r1/workspace && ls"}))
        self.assertIsNone(g("read_file", {"path": "chal"}))

    def test_second_libc_symbol_query_blocked(self):
        g = make_guard(fixture=True)
        cmd1 = "readelf -sW libc-2.31.so | grep puts"
        cmd2 = "nm -D libc-2.31.so | grep system"
        self.assertIsNone(g("exec", {"command": cmd1}))
        out = g("exec", {"command": cmd2})
        self.assertTrue(out and "已阻止" in out)
        self.assertIn("libcdb:tcache", out)
        # 普通 readelf -l chal 不算 libc 符号查询
        self.assertIsNone(g("exec", {"command": "readelf -l chal"}))

    def test_strace_and_flag_write_blocked(self):
        g = make_guard(fixture=True, max_strace=1)
        self.assertIsNone(g("exec", {"command": "strace -f ./chal"}))
        self.assertIn("已阻止", g("exec", {"command": "strace -f ./chal"}))
        self.assertIn("已阻止", g("exec", {"command": "echo 'flag{x}' > flag"}))
        self.assertIn("已阻止", g("write_file", {"path": "flag", "content": "x"}))
        self.assertIn("已阻止", g("exec", {"command": "rm -f /flag"}))
        self.assertIsNone(g("exec", {"command": "cat /flag"}))

    def test_full_disk_search_blocked(self):
        g = make_guard(fixture=True)
        self.assertIsNone(g("exec", {"command": "find . -name '*.py'"}))
        for cmd in ("find / -name 'zc_pwn*' -maxdepth 6",
                    "find /mnt/d/zc -name '*.py'",
                    "grep -rn zc_pwn /",
                    "grep -rn foo /mnt/d/cici"):
            out = g("exec", {"command": cmd})
            self.assertTrue(out and "已阻止" in out, cmd)
            self.assertIn("磁盘", out)
        g_off = make_guard(fixture=True, tools={"exec", "py"})
        out = g_off("exec", {"command": "find / -name 'zc_pwn*'"})
        self.assertIn("已阻止", out)
        self.assertNotIn("zc_pwn", out)

    def test_repeated_recon_commands_blocked(self):
        g = make_guard(fixture=True)
        self.assertIsNone(g("exec", {"command": "checksec --file=vuln"}))
        out = g("exec", {"command": "checksec --file=vuln"})
        self.assertIn("已阻止", out)
        self.assertIn("recon.txt", out)
        # 另一类侦察命令是「第 2 次」才拦：第一发放行，第二发拦截
        self.assertIsNone(g("exec", {"command": "readelf -l vuln"}))
        self.assertIn("已阻止", g("exec", {"command": "readelf -d vuln"}))
        g2 = make_guard(fixture=True)
        self.assertIsNone(g2("exec", {"command": "strings vuln | head"}))
        self.assertIn("已阻止", g2("exec", {"command": "strings vuln | grep flag"}))
        # recon 未生成时不做拦截
        g3 = make_guard(fixture=True, recon=False)
        self.assertIsNone(g3("exec", {"command": "checksec vuln"}))
        self.assertIsNone(g3("exec", {"command": "checksec vuln"}))

    def test_protected_answer_paths_blocked(self):
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td) / "runs" / "myrun" / "workspace"
            ws.mkdir(parents=True)
            g = make_guard(fixture=True, tools={"exec", "read_file", "exploit"}, workspace=ws)
            self.assertIsNone(g("exec", {"command": "cat recon.txt"}))
            self.assertIsNone(g("read_file", {"path": str(ws / "exp.py")}))
            self.assertIsNone(g("exec", {"command": f"find {ws} -name '*.py'"}))
            self.assertIsNone(g("exec", {"command": "grep -rn offset ."}))
            for name, args in (
                ("read_file", {"path": "/mnt/d/zc/challenges/x/challenge.yaml"}),
                ("exec", {"command": "cat ../other_run/summary.json"}),
                ("exec", {"command": "cat /mnt/d/zc/runs/old/summary.json"}),
                ("exec", {"command": "cat /proc/1/environ"}),
            ):
                out = g(name, args)
                self.assertTrue(out and "已阻止" in out, (name, args))

    def test_annotator_only_mentions_zc_pwn_with_exploit(self):
        r_off = make_annotator({"exec", "py"})("exec", {}, "No module named 'pwn'")
        self.assertNotIn("zc_pwn", r_off)
        r_on = make_annotator({"exec", "exploit"})("exploit", {}, "No module named 'pwn'")
        self.assertIn("zc_pwn", r_on)
        r_exec_on = make_annotator({"exec", "exploit"})("exec", {}, "No module named 'pwn'")
        self.assertNotIn("zc_pwn", r_exec_on)
        r_flag_off = make_annotator({"exec"})("exec", {}, "flag file missing")
        self.assertNotIn("exploit", r_flag_off)
        r_remote = make_annotator({"exec", "exploit"}, remote_only=True)(
            "exploit", {}, "flag file missing")
        self.assertIn("remote-only", r_remote)
        self.assertNotIn("占位", r_remote)
        r_nopwnkit = make_annotator({"exec"})(  # no pwnkit -> don't advertise libcdb
            "exec", {"command": "readelf -sW libc.so.6 | grep puts"}, "exit=0\nok")
        self.assertNotIn("libcdb", r_nopwnkit)

    def test_annotate_libc_and_flag_missing(self):
        r = annotate_tool_result("exec", {"command": "readelf -sW libc.so.6 | grep puts"}, "exit=0\nok")
        self.assertIn("libcdb:tcache", r)
        r2 = annotate_tool_result("exploit", {}, "flag file missing")
        self.assertIn("LD_PRELOAD", r2)

    def test_system_prompt_sections(self):
        p = system_prompt(Path("/tmp/ws"), recon_text="# 侦察\nprot.pie = 是",
                          skill_listing="- heap-tcache — 堆题",
                          fixture={"enabled": True, "flag_text": "ZC_LOCAL_DUMMY_FLAG_NOT_REAL",
                                   "preload": True},
                          has_skills=True,
                          tools=[{"type": "function", "function": {"name": "exec"}}])
        self.assertIn("<recon>", p)
        self.assertIn("prot.pie", p)
        self.assertIn("<skills>", p)
        self.assertIn("heap-tcache", p)
        self.assertIn("<local_fixture>", p)
        self.assertIn("LD_PRELOAD", p)


class ToolSizeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from zc import skills as skills_mod
        cls.skills_mod = skills_mod
        cls.td = tempfile.TemporaryDirectory()
        cls.ws = Path(cls.td.name) / "ws"
        cls.ws.mkdir()
        shutil.copy(DEMO / "vuln", cls.ws / "vuln")
        cls.specs, cls.dispatch = build(cls.ws, cls.ws / ".art",
                                        tools=["files", "pwn_info", "disasm"])
        cls.dispatch = staticmethod(cls.dispatch)

    @classmethod
    def tearDownClass(cls):
        cls.td.cleanup()

    def test_pwn_info_compact_payload(self):
        out = self.dispatch("pwn_info", {"path": "vuln"})
        self.assertLess(len(out), 6000)          # 旧格式约 12KB
        self.assertIn('"prot.pie"', out)
        self.assertIn("win", out)

    def test_disasm_default_limit_and_symbol_size(self):
        out = self.dispatch("disasm", {"path": "vuln", "start": "0x1252"})
        insns = [ln for ln in out.splitlines() if ln.startswith("0x")]
        self.assertLessEqual(len(insns), 150)
        out2 = self.dispatch("disasm", {"path": "vuln", "symbol": "win"})
        self.assertIn("按符号大小", out2)
        self.assertLess(len(out2), 2500)

    def test_skill_bodies_are_compact(self):
        for s in self.skills_mod.load_skills(ROOT / "skills"):
            self.assertLessEqual(len(s.body.encode("utf-8")), 1536,
                                 f"{s.name} 正文过大（{len(s.body.encode('utf-8'))}B）")

    def test_exec_default_timeout_is_short(self):
        from zc.tools import shell
        self.assertEqual(shell.DEFAULT_TIMEOUT, 30)
        self.assertIn("默认 30", shell.EXEC_SPEC["function"]["parameters"]
                      ["properties"]["timeout"]["description"])


class KernelMetricsTests(unittest.TestCase):
    def test_timeout_counts_as_failure_for_repeat_block(self):
        c = {"name": "exec", "arguments": {"command": "python3 exp.py"}}
        self.assertTrue(Kernel._looks_failed(c, "$ exec: x\nexit=0 | 超时 30s，进程已被杀\nbody"))
        self.assertFalse(Kernel._looks_failed(c, "$ exec: x\nexit=0 | 12 ms\nbody"))

    def test_tool_ms_metrics(self):
        def dispatch(name, args):
            time.sleep(0.01)
            return "ok"
        llm = MockLLM([call("exec", {"command": "sleep 0.01"}), answer("done")])
        k = Kernel(llm=llm, dispatch=dispatch)
        res = k.run(Task(instruction="x"))
        tm = res.metrics.get("tool_ms") or {}
        self.assertEqual(tm["exec"]["calls"], 1)
        self.assertGreaterEqual(tm["exec"]["total_ms"], 5.0)
        self.assertGreaterEqual(tm["exec"]["avg_ms"], 5.0)

    def test_config_temperature(self):
        with tempfile.TemporaryDirectory() as td:
            d = Path(td) / "c"
            shutil.copytree(DEMO, d)
            p = d / "challenge.yaml"
            p.write_text(p.read_text(encoding="utf-8") + "\ntemperature: 0.2\n", encoding="utf-8")
            ch = config.load(d)
            self.assertAlmostEqual(ch.temperature, 0.2)


class FakeLLM:
    seen: list = []

    def __init__(self, *args, **kwargs):
        self.model = kwargs.get("model")

    def chat(self, messages, tools):
        FakeLLM.seen.append((list(messages), list(tools)))
        msg = {"role": "assistant", "content": "the flag is flag{demo_r3t2w1n_0k}"}
        msg["_usage"] = {"prompt_tokens": 100, "completion_tokens": 10}
        return msg


class RunnerPreflightTests(unittest.TestCase):
    def test_run_once_preflight_and_fixture(self):
        with tempfile.TemporaryDirectory() as td:
            tmp_root = Path(td) / "zcroot"
            (tmp_root / "challenges" / "demo").mkdir(parents=True)
            for f in ("vuln", "vuln.c", "README.md", "challenge.yaml"):
                shutil.copy(DEMO / f, tmp_root / "challenges" / "demo" / f)
            (tmp_root / ".env").write_text("DEEPSEEK_API_KEY=sk-test\n", encoding="utf-8")
            old_root, old_llm, old_skills = runner.ROOT, runner.OpenAILLM, runner.all_skill_dirs
            runner.ROOT = tmp_root
            runner.OpenAILLM = FakeLLM
            runner.all_skill_dirs = lambda: [ROOT / "skills"]
            FakeLLM.seen = []
            try:
                ch = config.load(tmp_root / "challenges" / "demo")
                spec = runner.RunSpec(
                    challenge_dir=ch.path, expect=ch.expect, flag=ch.flag,
                    model="deepseek-flash", tag="pf-test", tools=["files", "pwn_info", "skills"],
                    secret_files=["vuln.c"], description=ch.description, title=ch.title,
                    binary=ch.binary, steps=5, budget_wrapup=False,
                )
                summary = runner.run_once(spec)
            finally:
                runner.ROOT, runner.OpenAILLM, runner.all_skill_dirs = old_root, old_llm, old_skills
            self.assertEqual(summary["reason"], "success")
            pf = summary["preflight"]
            self.assertTrue(pf["recon_written"])
            self.assertGreater(pf["recon_chars"], 500)
            self.assertLessEqual(pf["recon_injected_chars"], 4300)
            self.assertTrue(pf["fixture"]["enabled"])
            ws = tmp_root / "runs" / "pf-test" / "workspace"
            self.assertTrue((ws / "recon.txt").exists())
            self.assertTrue((ws / "flag").exists())
            self.assertIn("ZC_LOCAL_DUMMY_FLAG_NOT_REAL",
                          (ws / "flag").read_text(encoding="utf-8"))
            sys_msg, user_msg = FakeLLM.seen[0][0][0]["content"], FakeLLM.seen[0][0][1]["content"]
            self.assertIn("<recon>", sys_msg)
            self.assertIn("<skills>", sys_msg)
            self.assertIn("<local_fixture>", sys_msg)
            self.assertIn("【起跑前置】", user_msg)
            # guard 已挂上：读 zc 源码会被 before_dispatch 拦截
            self.assertIn("已阻止", runner.make_guard()("read_file", {"path": "zc/runtime/zc_pwn.py"}))

    def test_run_once_remote_only_no_flag_placeholder(self):
        import hashlib
        with tempfile.TemporaryDirectory() as td:
            tmp_root = Path(td) / "zcroot"
            (tmp_root / "challenges" / "demo").mkdir(parents=True)
            for f in ("vuln", "vuln.c", "README.md", "challenge.yaml"):
                shutil.copy(DEMO / f, tmp_root / "challenges" / "demo" / f)
            (tmp_root / ".env").write_text("DEEPSEEK_API_KEY=sk-test\n", encoding="utf-8")
            old_root, old_llm, old_skills = runner.ROOT, runner.OpenAILLM, runner.all_skill_dirs
            runner.ROOT = tmp_root
            runner.OpenAILLM = FakeLLM
            runner.all_skill_dirs = lambda: [ROOT / "skills"]
            FakeLLM.seen = []
            try:
                ch = config.load(tmp_root / "challenges" / "demo")
                sha = hashlib.sha256("flag{demo_r3t2w1n_0k}".encode()).hexdigest()
                spec = runner.RunSpec(
                    challenge_dir=ch.path, expect="", flag="", expect_sha256=sha,
                    model="deepseek-flash", tag="pf-remote", tools=["files", "pwn_info"],
                    secret_files=["vuln.c"], description=ch.description, title=ch.title,
                    binary=ch.binary, steps=5, budget_wrapup=False,
                    remote={"host": "127.0.0.1", "port": 1337},
                )
                summary = runner.run_once(spec)
            finally:
                runner.ROOT, runner.OpenAILLM, runner.all_skill_dirs = old_root, old_llm, old_skills
            self.assertTrue(summary["preflight"]["fixture"]["remote_only"])
            ws = tmp_root / "runs" / "pf-remote" / "workspace"
            self.assertFalse((ws / "flag").exists())
            sys_msg, user_msg = FakeLLM.seen[0][0][0]["content"], FakeLLM.seen[0][0][1]["content"]
            self.assertIn("remote-only", sys_msg)
            self.assertIn("【remote-only】", user_msg)
            self.assertNotIn("ZC_LOCAL_DUMMY_FLAG_NOT_REAL", sys_msg)


if __name__ == "__main__":
    unittest.main()
