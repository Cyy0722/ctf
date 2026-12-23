"""v0.2.0 升级测试：Claude Code / Pi 对齐的新能力。

覆盖：edit / grep / glob / todo_write、输出截断续写、非重试错误快速失败、
before_dispatch 拦截、微压缩（microcompact）、反应式压缩、整段压缩（analysis 剥离 /
文件清单 / 熔断 / compact_now）、project_context 与 <env> 系统提示段。
"""
from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from zc.core import (
    Kernel, LLMError, MockLLM, Task, answer, call, check_rewrite,
    verify_pairing,
)
from zc.core.kernel import (
    CLEARED_TOOL_RESULT, OUTPUT_LIMIT_NUDGE, check_microcompact_rewrite,
)
from zc.drivers import make_check, system_prompt
from zc.drivers.compact import Compactor, CONTINUE_NOTE, SUMMARY_MARKER, format_compact_summary
from zc.cli import runner
from zc.tools import build


class ToolWorkspace(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.td = tempfile.TemporaryDirectory()
        cls.ws = Path(cls.td.name) / "ws"
        cls.ws.mkdir()
        (cls.ws / "app.py").write_text("line1\nprint('hello world')\nHELLO = 1\n", encoding="utf-8")
        (cls.ws / "sub").mkdir()
        (cls.ws / "sub" / "b.py").write_text("hello from b\n# TODO fix\n", encoding="utf-8")
        (cls.ws / "notes.md").write_text("hello markdown\n", encoding="utf-8")
        (cls.ws / ".env").write_text("SECRET=hello_secret\n", encoding="utf-8")
        (cls.ws / "blob.bin").write_bytes(b"\x00\x01hello\x00binary")
        (cls.ws / "long.txt").write_text("\n".join(f"row {i}" for i in range(1, 151)), encoding="utf-8")
        cls.specs, cls.dispatch = build(
            cls.ws, cls.ws / ".art",
            tools=["files", "grep", "glob", "todo"],
        )
        cls.dispatch = staticmethod(cls.dispatch)

    @classmethod
    def tearDownClass(cls):
        cleanup = getattr(cls.dispatch, "cleanup", None)
        if cleanup:
            cleanup()
        cls.td.cleanup()


class EditToolTests(ToolWorkspace):
    def test_edit_requires_read_first(self):
        (self.ws / "edit1.txt").write_text("alpha\nbeta\ngamma\n", encoding="utf-8")
        out = self.dispatch("edit", {"path": "edit1.txt", "old_text": "beta", "new_text": "BETA"})
        self.assertIn("exit=1", out)
        self.assertIn("read_file", out)
        self.dispatch("read_file", {"path": "edit1.txt"})
        out = self.dispatch("edit", {"path": "edit1.txt", "old_text": "beta", "new_text": "BETA"})
        self.assertIn("exit=0", out)
        self.assertIn("Successfully replaced 1 block", out)
        self.assertIn("+BETA", out)
        self.assertIn("BETA", (self.ws / "edit1.txt").read_text(encoding="utf-8"))

    def test_edit_unique_and_replace_all(self):
        (self.ws / "edit2.txt").write_text("foo\nbar\nfoo\n", encoding="utf-8")
        self.dispatch("read_file", {"path": "edit2.txt"})
        out = self.dispatch("edit", {"path": "edit2.txt", "old_text": "foo", "new_text": "baz"})
        self.assertIn("exit=1", out)
        self.assertIn("不唯一", out)
        out = self.dispatch("edit", {"path": "edit2.txt", "old_text": "foo", "new_text": "baz",
                                     "replace_all": True})
        self.assertIn("exit=0", out)
        self.assertIn("2 block", out)
        self.assertEqual((self.ws / "edit2.txt").read_text(encoding="utf-8"), "baz\nbar\nbaz\n")

    def test_edit_multi_and_overlap(self):
        (self.ws / "edit3.txt").write_text("one\ntwo\nthree\nfour\n", encoding="utf-8")
        self.dispatch("read_file", {"path": "edit3.txt"})
        out = self.dispatch("edit", {"path": "edit3.txt", "edits": [
            {"old_text": "one", "new_text": "ONE"},
            {"old_text": "three", "new_text": "THREE"},
        ]})
        self.assertIn("exit=0", out)
        self.assertIn("2 block", out)
        self.assertEqual((self.ws / "edit3.txt").read_text(encoding="utf-8"),
                         "ONE\ntwo\nTHREE\nfour\n")
        # 重叠编辑被拒绝
        out = self.dispatch("edit", {"path": "edit3.txt", "edits": [
            {"old_text": "ONE\ntwo", "new_text": "x"},
            {"old_text": "two\nTHREE", "new_text": "y"},
        ]})
        self.assertIn("exit=1", out)
        self.assertIn("重叠", out)

    def test_edit_not_found_and_write_then_edit(self):
        self.dispatch("read_file", {"path": "app.py"})
        out = self.dispatch("edit", {"path": "app.py", "old_text": "no-such-text", "new_text": "x"})
        self.assertIn("exit=1", out)
        self.assertIn("没匹配", out)
        # write_file 之后允许 edit（state 登记）
        self.dispatch("write_file", {"path": "new_exp.py", "content": "x = 1\nprint(x)\n"})
        out = self.dispatch("edit", {"path": "new_exp.py", "old_text": "x = 1", "new_text": "x = 2"})
        self.assertIn("exit=0", out)


class SearchToolTests(ToolWorkspace):
    def test_grep_content(self):
        out = self.dispatch("grep", {"pattern": "hello", "output_mode": "content"})
        self.assertIn("app.py:2:", out)
        self.assertIn("sub/b.py:1:", out)
        self.assertIn("notes.md:1:", out)
        # 跳过 .env 与二进制
        self.assertNotIn("SECRET", out)
        self.assertNotIn("blob.bin", out)

    def test_grep_modes_and_filters(self):
        out = self.dispatch("grep", {"pattern": "hello"})
        self.assertIn("app.py", out)
        self.assertIn("sub/b.py", out)
        self.assertNotIn(".env", out)
        out = self.dispatch("grep", {"pattern": "hello", "glob": "*.md"})
        self.assertIn("notes.md", out)
        self.assertNotIn("app.py", out)
        out = self.dispatch("grep", {"pattern": "hello", "output_mode": "count"})
        self.assertIn("app.py:1", out)
        out = self.dispatch("grep", {"pattern": "HELLO", "case_insensitive": True,
                                     "output_mode": "content"})
        self.assertIn("app.py:3:", out)
        out = self.dispatch("grep", {"pattern": "[bad"})
        self.assertIn("exit=1", out)

    def test_glob(self):
        out = self.dispatch("glob", {"pattern": "**/*.py"})
        self.assertIn("app.py", out)
        self.assertIn("sub/b.py", out)
        out = self.dispatch("glob", {"pattern": "*.md"})
        self.assertIn("notes.md", out)
        self.assertNotIn("app.py", out)
        out = self.dispatch("glob", {"pattern": "**/*.py", "limit": 1})
        self.assertIn("共 2 个", out)

    def test_read_file_default_reads_up_to_2000_lines(self):
        out = self.dispatch("read_file", {"path": "long.txt"})
        self.assertIn("row 150", out)
        self.assertIn("150 |", out)


class TodoTests(ToolWorkspace):
    def test_todo_write(self):
        out = self.dispatch("todo_write", {"todos": [
            {"content": "recon", "status": "completed"},
            {"content": "write exploit", "status": "in_progress"},
            {"content": "verify remote", "status": "pending"},
        ]})
        self.assertIn("exit=0", out)
        self.assertIn("[x] recon", out)
        self.assertIn("[~] write exploit", out)
        self.assertIn("进度：1/3", out)
        todos = self.dispatch.registry.ctx.extras["todos"]
        self.assertEqual(len(todos), 3)
        out = self.dispatch("todo_write", {"todos": [{"content": "a", "status": "bogus"}]})
        self.assertIn("exit=1", out)
        out = self.dispatch("todo_write", {"todos": [
            {"content": "a", "status": "in_progress"},
            {"content": "b", "status": "in_progress"},
        ]})
        self.assertIn("2 项同时 in_progress", out)


class FakeReplyLLM:
    """可编排的假 LLM：按序返回消息或抛 LLMError。"""

    def __init__(self, actions, model="fake-v1"):
        self.actions = list(actions)
        self.model = model
        self.calls = 0
        self.seen: list[list[dict]] = []

    def chat(self, messages, tools):
        self.calls += 1
        self.seen.append([dict(m) for m in messages])
        item = self.actions[min(self.calls - 1, len(self.actions) - 1)]
        if isinstance(item, BaseException):
            raise item
        msg = dict(item)
        msg.setdefault("_usage", {"prompt_tokens": 100, "completion_tokens": 10})
        return msg


class KernelUpgradeTests(unittest.TestCase):
    def test_output_limit_recovery(self):
        llm = MockLLM([
            {"role": "assistant", "content": "partial answer...", "_finish_reason": "length"},
            answer("final flag{recovered_ok}"),
        ])
        k = Kernel(llm=llm, dispatch=lambda n, a: "")
        res = k.run(Task(instruction="solve", success=make_check("flag{recovered_ok}")))
        self.assertEqual(res.reason, "success")
        self.assertEqual(res.steps, 2)
        # 第二次模型调用前，历史里应该带着续写提示
        self.assertTrue(any(OUTPUT_LIMIT_NUDGE in str(m.get("content") or "")
                            for m in llm.seen[-1]))

    def test_non_retryable_error_fails_fast(self):
        llm = FakeReplyLLM([LLMError("HTTP 401: invalid_api_key")])
        k = Kernel(llm=llm, dispatch=lambda n, a: "", retry_base=0)
        res = k.run(Task(instruction="x"))
        self.assertEqual(res.reason, "fatal")
        self.assertEqual(llm.calls, 1)

    def test_retryable_error_retries(self):
        llm = FakeReplyLLM([LLMError("HTTP 500: server error"), answer("done")])
        k = Kernel(llm=llm, dispatch=lambda n, a: "", retry_base=0)
        res = k.run(Task(instruction="x"))
        self.assertEqual(res.reason, "answer")
        self.assertEqual(llm.calls, 2)

    def test_before_dispatch_blocks_tool(self):
        called = []
        llm = MockLLM([call("exec", {"command": "rm -rf /"}), answer("ok")])
        k = Kernel(
            llm=llm, dispatch=lambda n, a: called.append(1) or "ran",
            before_dispatch=lambda n, a: "【拦截】该命令不被允许" if n == "exec" else None,
        )
        res = k.run(Task(instruction="x"))
        self.assertEqual(res.reason, "answer")
        self.assertEqual(called, [])
        tool_msgs = [m for m in res.messages if m.get("role") == "tool"]
        self.assertIn("拦截", tool_msgs[0]["content"])

    def test_microcompact_hook_valid(self):
        seen_tool = {}

        def clearer(msgs):
            out = None
            for i, m in enumerate(msgs):
                if isinstance(m, dict) and m.get("role") == "tool" and m.get("content") != CLEARED_TOOL_RESULT:
                    if out is None:
                        out = list(msgs)
                    nm = dict(m)
                    nm["content"] = CLEARED_TOOL_RESULT
                    out[i] = nm
            return out if out is not None else msgs

        llm = MockLLM([call("exec", {"command": "echo hi"}), answer("done")])
        k = Kernel(llm=llm, dispatch=lambda n, a: "exit=0\n" + "X" * 120, microcompact=clearer)
        res = k.run(Task(instruction="x"))
        seen_tool["final"] = res
        # 第二次调用模型时，第一条 tool 结果已被清成占位符
        tool_in_prompt = [m for m in llm.seen[-1] if m.get("role") == "tool"]
        self.assertEqual(tool_in_prompt[0]["content"], CLEARED_TOOL_RESULT)

    def test_microcompact_hook_invalid_rejected(self):
        def bad(msgs):
            out = [dict(m) for m in msgs]
            out[1] = dict(out[1], content="tampered")
            return out

        llm = MockLLM([call("exec", {"command": "echo hi"}), answer("done")])
        k = Kernel(llm=llm, dispatch=lambda n, a: "exit=0\nok", microcompact=bad)
        k.run(Task(instruction="original instruction"))
        self.assertEqual(llm.seen[-1][1]["content"], "original instruction")

    def test_check_microcompact_rewrite_unit(self):
        old = [
            {"role": "system", "content": "s"},
            {"role": "assistant", "content": None, "tool_calls": [
                {"id": "c1", "type": "function", "function": {"name": "exec", "arguments": "{}"}}]},
            {"role": "tool", "tool_call_id": "c1", "name": "exec", "content": "big output"},
        ]
        new = [old[0], old[1], dict(old[2], content=CLEARED_TOOL_RESULT)]
        ok, how = check_microcompact_rewrite(old, new)
        self.assertTrue(ok)
        self.assertEqual(how, "clear")
        bad = [old[0], dict(old[1], content="changed"), old[2]]
        self.assertFalse(check_microcompact_rewrite(old, bad)[0])
        bad2 = [old[0], old[1], dict(old[2], content="arbitrary truncation")]
        self.assertFalse(check_microcompact_rewrite(old, bad2)[0])

    def test_reactive_compact_on_prompt_too_long(self):
        summary_msg = {"role": "user", "content": f"{SUMMARY_MARKER}\n## 目标\nsolve"}
        llm = FakeReplyLLM([
            LLMError("HTTP 400: This model's maximum context length is 8192 tokens"),
            answer("flag{reactive_ok}"),
        ])
        calls = {"n": 0}

        def force(msgs):
            calls["n"] += 1
            return list(msgs) + [dict(summary_msg)]

        k = Kernel(llm=llm, dispatch=lambda n, a: "", force_compact=force, retry_base=0)
        res = k.run(Task(instruction="solve", success=make_check("flag{reactive_ok}")))
        self.assertEqual(res.reason, "success")
        self.assertEqual(calls["n"], 1)
        self.assertEqual(llm.calls, 2)
        self.assertTrue(any(SUMMARY_MARKER in str(m.get("content") or "")
                            for m in llm.seen[-1]))


class CompactorTests(unittest.TestCase):
    @staticmethod
    def _msgs():
        return [
            {"role": "system", "content": "sys prompt"},
            {"role": "user", "content": "solve the challenge"},
            {"role": "assistant", "content": None, "tool_calls": [
                {"id": "c1", "type": "function",
                 "function": {"name": "read_file", "arguments": '{"path": "a.py"}'}}]},
            {"role": "tool", "tool_call_id": "c1", "name": "read_file", "content": "A" * 400},
            {"role": "assistant", "content": None, "tool_calls": [
                {"id": "c2", "type": "function",
                 "function": {"name": "write_file",
                              "arguments": '{"path": "exp.py", "content": "print(1)"}'}}]},
            {"role": "tool", "tool_call_id": "c2", "name": "write_file", "content": "ok saved"},
            {"role": "assistant", "content": "recent assistant message"},
        ]

    def test_microcompact_clears_old_results(self):
        c = Compactor(None, context_tokens=1000, reserve=100, micro_trigger=0.05,
                      micro_keep_results=1, micro_min_chars=10)
        msgs = self._msgs()
        new = c.microcompact(msgs)
        self.assertIsNot(new, msgs)
        # 原 list / 原 dict 不被就地改动
        self.assertTrue(msgs[3]["content"].startswith("AAAA"))
        self.assertEqual(new[3]["content"], CLEARED_TOOL_RESULT)
        self.assertEqual(new[5]["content"], "ok saved")          # 最近 2 条保留
        ok, _ = check_microcompact_rewrite(msgs, new)
        self.assertTrue(ok)
        self.assertIsNone(verify_pairing(new))
        # 低于阈值时 noop（同一对象）
        c2 = Compactor(None, context_tokens=10_000_000, micro_trigger=0.5)
        self.assertIs(c2.microcompact(msgs), msgs)

    def test_compaction_strips_analysis_and_tracks_files(self):
        class SumLLM:
            def __init__(self):
                self.calls = 0
                self.prompts = []

            def chat(self, messages, tools):
                self.calls += 1
                self.prompts.append(messages[-1]["content"])
                return {"role": "assistant",
                        "content": "<analysis>scratch draft</analysis>\n"
                                   "<summary>## 目标与用户意图\nsolve challenge\n"
                                   "## 关键事实（地址/偏移/保护）\nwin=0x4011b6</summary>"}

        llm = SumLLM()
        c = Compactor(llm, context_tokens=200, reserve=20, keep_recent=1)
        msgs = self._msgs()
        new = c(msgs)
        self.assertEqual(llm.calls, 1)
        self.assertNotEqual(new, msgs)
        ok, how = check_rewrite(msgs, new)
        self.assertTrue(ok, how)
        self.assertIsNone(verify_pairing(new))
        summary_msg = new[-1]
        self.assertIn(SUMMARY_MARKER, summary_msg["content"])
        self.assertNotIn("<analysis>", summary_msg["content"])
        self.assertNotIn("scratch draft", summary_msg["content"])
        self.assertIn("win=0x4011b6", summary_msg["content"])
        self.assertIn("<read-files>", summary_msg["content"])
        self.assertIn("a.py", summary_msg["content"])
        self.assertIn("<modified-files>", summary_msg["content"])
        self.assertIn("exp.py", summary_msg["content"])
        self.assertIn(CONTINUE_NOTE, summary_msg["content"])
        # 头部单元保留
        self.assertEqual(new[:2], msgs[:2])
        # 摘要器 prompt 里带结构化段落要求
        self.assertIn("<summary>", llm.prompts[0])
        self.assertIn("关键事实", llm.prompts[0])

    def test_compact_now_ignores_threshold_and_circuit_breaker(self):
        class FailLLM:
            def __init__(self):
                self.calls = 0

            def chat(self, messages, tools):
                self.calls += 1
                raise LLMError("HTTP 500: summarizer down")

        llm = FailLLM()
        c = Compactor(llm, context_tokens=10_000_000, reserve=20, keep_recent=1,
                      max_consecutive_failures=2)
        msgs = self._msgs()
        # 阈值远未达到：普通调用 noop
        self.assertIs(c(msgs), msgs)
        self.assertEqual(llm.calls, 0)
        # compact_now 强制调用；连续失败 2 次后熔断
        for _ in range(4):
            c.compact_now(msgs)
        self.assertEqual(llm.calls, 2)
        self.assertEqual(c.consecutive_failures, 2)

    def test_format_compact_summary(self):
        s = format_compact_summary("<analysis>x</analysis><summary>\n## 目标\nabc\n</summary>")
        self.assertEqual(s, "## 目标\nabc")
        self.assertEqual(format_compact_summary("plain text"), "plain text")

    def test_state_facts_of_includes_todos(self):
        from zc.drivers.compact import state_facts_of
        class K:
            _fail_counts = {("exec", "find /"): 2}
            _solved = True
        facts = state_facts_of(K(), 7, "/ws",
                               [{"content": "写信", "status": "in_progress"}])
        self.assertEqual(facts["step"], 7)
        self.assertEqual(facts["cwd"], "/ws")
        self.assertTrue(facts["solved"])
        self.assertEqual(facts["todos"], ["in_progress: 写信"])
        self.assertEqual(facts["failed_routes"][0]["tool"], "exec")

    def test_flatten_total_input_cap_keeps_head_and_tail(self):
        from zc.drivers.compact import _flatten, MAX_INPUT_CHARS
        msgs = [{"role": "tool", "content": f"ROW{i:04d}-" + "x" * 1000}
                for i in range(80)]
        text = _flatten(msgs)
        self.assertLessEqual(len(text), MAX_INPUT_CHARS)
        self.assertIn("中间省略", text)
        self.assertIn("ROW0000", text)
        self.assertIn("ROW0079", text)


class PromptContextTests(unittest.TestCase):
    def test_context_files_and_env_info(self):
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td)
            (ws / "ZC.md").write_text("Always verify exploits locally first.", encoding="utf-8")
            (ws / "AGENTS.md").write_text("Prefer pwntools when available.", encoding="utf-8")
            files = runner.load_context_files(ws, home=Path(td) / "nohome")
            names = [p for p, _ in files]
            self.assertIn("./ZC.md", names)
            self.assertIn("./AGENTS.md", names)
            env = runner.build_env_info(ws, wsl_on=True,
                                        pwn_env={"ok": True, "backend": "wsl", "python": "3.12",
                                                 "pwntools": False},
                                        remote={"host": "h", "port": 1})
            p = system_prompt(ws, tools=[{"type": "function", "function": {"name": "exec"}}],
                              context_files=files, env_info=env)
            self.assertIn("<project_context>", p)
            self.assertIn('path="./ZC.md"', p)
            self.assertIn("Always verify exploits locally", p)
            self.assertIn("<env>", p)
            self.assertIn("use zc_pwn", p)
            self.assertIn("h:1", p)
            # 新通用规则
            self.assertIn("edit", p)
            self.assertIn("todo_write", p)

    def test_sensitive_scan_text_only_exec_like(self):
        self.assertEqual(runner._sensitive_scan_text("write_file", {"path": "exp.py", "content": "ZC_ x"}), "")
        self.assertEqual(runner._sensitive_scan_text("exec", {"command": "cat .env"}), "cat .env")
        self.assertIn("connect.demo", runner._sensitive_scan_text("session", {"action": "connect",
                                                                            "host": "connect.demo", "port": 1}))


class ChatModelSwitchTests(unittest.TestCase):
    def test_apply_model_switch_same_provider_and_missing_key(self):
        from zc.cli import chat as chat_mod
        from zc.drivers.compact import Compactor
        llm = MockLLM([answer("x")])
        k = Kernel(llm=llm, dispatch=lambda n, a: "", system="old")
        k._live_msgs = [{"role": "system", "content": "old"}]
        c = Compactor(llm, context_tokens=128_000)
        env = {"DEEPSEEK_API_KEY": "k1"}
        res = chat_mod.apply_model_switch(
            "deepseek-v4-pro", env=env, llm=llm, provider="deepseek", key="k1",
            kernel=k, compactor=c, build_system=lambda m, p: f"sys {m} {p}")
        self.assertIsNotNone(res)
        self.assertEqual(res["llm"].model, "deepseek-v4-pro")
        self.assertEqual(c.context_tokens, runner.CONTEXT_TOKENS["deepseek-v4-pro"])
        self.assertIn("deepseek-v4-pro", k.system)
        self.assertIn("deepseek-v4-pro", k._live_msgs[0]["content"])
        # 缺 key：不改
        k._live_msgs = [{"role": "system", "content": "keep"}]
        self.assertIsNone(chat_mod.apply_model_switch(
            "glm-5.4", env={}, llm=llm, provider="deepseek", key="k1",
            kernel=k, compactor=c, build_system=lambda m, p: "changed"))
        self.assertEqual(k._live_msgs[0]["content"], "keep")

    def test_apply_model_switch_cross_provider_rebuilds(self):
        from zc.cli import chat as chat_mod
        from zc.drivers.compact import Compactor
        created = []

        class FakeLLM:
            def __init__(self, **kw):
                self.model = kw.get("model")
                self.kw = kw
                created.append(self)

        old_llm = FakeLLM(model="deepseek-flash")
        k = Kernel(llm=old_llm, dispatch=lambda n, a: "", system="old")
        c = Compactor(old_llm, context_tokens=128_000)
        orig = chat_mod.OpenAILLM
        chat_mod.OpenAILLM = FakeLLM
        try:
            res = chat_mod.apply_model_switch(
                "glm-5.4", env={"GLM_API_KEY": "g1"}, llm=old_llm,
                provider="deepseek", key="k1", kernel=k, compactor=c,
                build_system=lambda m, p: f"sys {m} {p}")
        finally:
            chat_mod.OpenAILLM = orig
        self.assertIsNotNone(res)
        self.assertEqual(res["provider"], "glm")
        self.assertEqual(res["key"], "g1")
        self.assertIs(k.llm, res["llm"])
        self.assertIs(c.llm, res["llm"])
        self.assertEqual(len(created), 2)   # old_llm + 新建的 llm
        self.assertEqual(created[-1].kw["api_key"], "g1")

    def test_compact_events_printed(self):
        import io
        from contextlib import redirect_stdout
        from zc.cli import chat as chat_mod
        from zc.core.events import Event
        buf = io.StringIO()
        with redirect_stdout(buf):
            chat_mod._event_printer(False)(Event(
                "compacted", 3, {"ok": True, "before": 12, "after": 5}))
            chat_mod._event_printer(False)(Event(
                "microcompacted", 4, {"ok": True, "before": 12, "after": 12}))
        out = buf.getvalue()
        self.assertIn("上下文已压缩：12 → 5 条", out)
        self.assertIn("旧工具结果已清理", out)


if __name__ == "__main__":
    unittest.main()
