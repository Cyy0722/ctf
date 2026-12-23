"""内核单元测试（MockLLM，不联网、不花钱）。"""
from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from zc.core import (
    Budget, Kernel, MockLLM, Recorder, Task, answer, call, check_rewrite,
    extract_usage, heal_orphan_tool_calls, load_messages, loose_json,
    parse_text_calls, sanitize, units_of, verify_pairing,
)
from zc.drivers import make_check


class KernelTests(unittest.TestCase):
    def test_basic_loop_and_success(self):
        seen = []
        def dispatch(name, args):
            seen.append((name, args))
            return "exit=0\nhi"
        llm = MockLLM([
            call("exec", {"command": "echo hi"}),
            answer("the flag is flag{test_ok}"),
        ])
        k = Kernel(llm=llm, dispatch=dispatch, tools=[])
        res = k.run(Task(instruction="solve", success=make_check("flag{test_ok}")))
        self.assertEqual(res.reason, "success")
        self.assertEqual(res.steps, 2)
        self.assertEqual(seen, [("exec", {"command": "echo hi"})])
        self.assertIn("flag{test_ok}", res.answer)
        # 历史自洽：assistant tool_calls 有对应 tool 消息
        self.assertIsNone(verify_pairing(res.messages))

    def test_answer_without_success_criterion(self):
        llm = MockLLM([answer("done")])
        k = Kernel(llm=llm, dispatch=lambda n, a: "")
        res = k.run(Task(instruction="do it"))
        self.assertEqual(res.reason, "answer")
        self.assertEqual(res.answer, "done")

    def test_steps_budget(self):
        llm = MockLLM([
            call("exec", {"command": "echo 1"}),
            call("exec", {"command": "echo 2"}),
            answer("never"),
        ])
        k = Kernel(llm=llm, dispatch=lambda n, a: "ok", budget_wrapup=False)
        res = k.run(Task(instruction="loop", budget=Budget(steps=2)))
        self.assertEqual(res.reason, "steps")
        self.assertEqual(res.steps, 2)

    def test_parallel_calls_results_keep_order(self):
        llm = MockLLM([
            {
                "role": "assistant", "content": None,
                "tool_calls": [
                    {"id": "a", "type": "function",
                     "function": {"name": "exec", "arguments": '{"command":"echo A"}'}},
                    {"id": "b", "type": "function",
                     "function": {"name": "exec", "arguments": '{"command":"echo B"}'}},
                ],
            },
            answer("ok"),
        ])
        k = Kernel(llm=llm, dispatch=lambda n, a: "out:" + a.get("command", ""))
        res = k.run(Task(instruction="parallel"))
        tool_msgs = [m for m in res.messages if m.get("role") == "tool"]
        self.assertEqual([m["tool_call_id"] for m in tool_msgs], ["a", "b"])
        self.assertEqual([m["content"] for m in tool_msgs], ["out:echo A", "out:echo B"])

    def test_parallel_tools_whitelist_gates_batch(self):
        k = Kernel(llm=MockLLM([]), dispatch=lambda n, a: "ok",
                   parallel_tools={"read_file", "list_dir"})
        self.assertTrue(k._batch_parallel_safe(
            [{"name": "read_file"}, {"name": "list_dir"}]))
        self.assertFalse(k._batch_parallel_safe(
            [{"name": "read_file"}, {"name": "exec"}]))
        # 未传 parallel_tools = 旧黑名单兼容路径
        k2 = Kernel(llm=MockLLM([]), dispatch=lambda n, a: "ok")
        self.assertTrue(k2._batch_parallel_safe([{"name": "exec"}, {"name": "exec"}]))

    def test_orphan_heal_and_pairing(self):
        msgs = [
            {"role": "assistant", "content": None, "tool_calls": [
                {"id": "c1", "type": "function", "function": {"name": "exec", "arguments": "{}"}},
                {"id": "c2", "type": "function", "function": {"name": "exec", "arguments": "{}"}},
            ]},
            {"role": "tool", "tool_call_id": "c1", "name": "exec", "content": "ok"},
        ]
        added = heal_orphan_tool_calls(msgs)
        self.assertEqual(len(added), 1)
        self.assertEqual(added[0]["tool_call_id"], "c2")
        self.assertIsNone(verify_pairing(msgs))

    def test_units_and_rewrite_rules(self):
        msgs = [
            {"role": "system", "content": "s"},
            {"role": "user", "content": "u"},
            {"role": "assistant", "content": None, "tool_calls": [
                {"id": "c1", "type": "function", "function": {"name": "exec", "arguments": "{}"}}]},
            {"role": "tool", "tool_call_id": "c1", "name": "exec", "content": "o"},
            {"role": "assistant", "content": "done"},
        ]
        units = units_of(msgs)
        self.assertEqual(len(units), 4)
        ok, _ = check_rewrite(msgs, msgs)
        self.assertTrue(ok)
        # 删掉中间完整单元 → 允许
        pruned = msgs[:2] + msgs[4:]
        ok, how = check_rewrite(msgs, pruned)
        self.assertTrue(ok)
        self.assertEqual(how, "prune")
        # 篡改保留的字节 → 拒绝
        tampered = [dict(m) for m in msgs]
        tampered[1] = {"role": "user", "content": "hacked"}
        ok, _ = check_rewrite(msgs, tampered)
        self.assertFalse(ok)

    def test_recorder_and_resume(self):
        with tempfile.TemporaryDirectory() as td:
            tdir = Path(td)
            rec = Recorder(tdir / "transcript.jsonl", model="mock-v1")
            llm = MockLLM([call("exec", {"command": "echo 1"}), answer("no flag yet")])
            k = Kernel(llm=llm, dispatch=lambda n, a: "ok", recorder=rec, budget_wrapup=False)
            r1 = k.run(Task(instruction="find flag", success=make_check("flag{never}"),
                            budget=Budget(steps=2)))
            rec.close()
            self.assertEqual(r1.reason, "steps")
            state_path = tdir / "transcript.jsonl"
            self.assertEqual(len(load_messages(state_path)), len(r1.messages))

            llm2 = MockLLM([answer("flag{resumed_ok}")])
            k2 = Kernel(llm=llm2, dispatch=lambda n, a: "ok")
            r2 = k2.resume(state_path, Task(instruction="find flag",
                                            success=make_check("flag{resumed_ok}")))
            k2.close()
            self.assertEqual(r2.reason, "success")
            self.assertIn("flag{resumed_ok}", r2.answer or "")


class LLMParsingTests(unittest.TestCase):
    def test_loose_json(self):
        self.assertEqual(loose_json('{"a": 1}')[0], {"a": 1})
        self.assertEqual(loose_json('```json\n{"a": 2}\n```')[0], {"a": 2})
        self.assertEqual(loose_json("{'a': 3}")[0], {"a": 3})
        self.assertTrue(loose_json("not json")[1])

    def test_text_tool_call_fallback(self):
        content = '<tool_call>{"name": "exec", "arguments": {"command": "ls"}}</tool_call>'
        calls = parse_text_calls(content, valid_names={"exec"})
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0]["name"], "exec")
        self.assertTrue(calls[0]["synthetic"])
        self.assertEqual(calls[0]["arguments"], {"command": "ls"})
        # 正文夹带 JSON 不当成调用
        self.assertEqual(parse_text_calls('结果是 {"name": "exec", "arguments": {}} 哈哈',
                                          valid_names={"exec"}), [])

    def test_extract_usage_variants(self):
        u = extract_usage({
            "prompt_tokens": 100, "completion_tokens": 20,
            "prompt_cache_hit_tokens": 60, "prompt_cache_miss_tokens": 40,
            "completion_tokens_details": {"reasoning_tokens": 7},
        })
        self.assertEqual(u["cache_hit_tokens"], 60)
        self.assertEqual(u["cache_miss_tokens"], 40)
        self.assertEqual(u["reasoning_tokens"], 7)
        bad = extract_usage({"prompt_tokens": "oops", "cache_hit_tokens": 999})
        self.assertEqual(bad["prompt_tokens"], 0)
        self.assertTrue(bad["anomalies"])

    def test_sanitize(self):
        msg = {"role": "assistant", "content": None,
               "reasoning_content": "think",
               "tool_calls": [{"id": "x", "type": "function",
                               "function": {"name": "exec", "arguments": "{}"}}]}
        clean = sanitize(msg, keep_reasoning=False)
        self.assertNotIn("reasoning_content", clean)
        self.assertEqual(clean["tool_calls"][0]["id"], "x")
        self.assertIsNone(clean["content"])
        clean2 = sanitize(msg, keep_reasoning=True)
        self.assertEqual(clean2["reasoning_content"], "think")

    def test_sanitize_multimodal_content_and_salt_ids(self):
        msg = {
            "role": "assistant",
            "content": [{"type": "text", "text": "hello "},
                        {"type": "text", "text": "world"}],
            "tool_calls": [{"type": "function",
                            "function": {"name": "exec", "arguments": "{}"}},
                           {"type": "function",
                            "function": {"name": "exec", "arguments": "{}"}}],
        }
        c1 = sanitize(msg, salt="run1_1_")
        c2 = sanitize(msg, salt="run1_2_")
        self.assertEqual(c1["content"], "hello world")
        ids1 = [c["id"] for c in c1["tool_calls"]]
        ids2 = [c["id"] for c in c2["tool_calls"]]
        self.assertEqual(ids1, ["call_run1_1_0", "call_run1_1_1"])
        self.assertEqual(len(set(ids1 + ids2)), 4)

    def test_kernel_synth_ids_unique_across_steps(self):
        def call_no_id(arg):
            return {"role": "assistant", "content": None,
                    "tool_calls": [{"type": "function",
                                    "function": {"name": "exec",
                                                 "arguments": '{"command":"%s"}' % arg}}]}
        llm = MockLLM([call_no_id("echo 1"), call_no_id("echo 2"), answer("done")])
        k = Kernel(llm=llm, dispatch=lambda n, a: "ok")
        res = k.run(Task(instruction="x"))
        self.assertIsNone(verify_pairing(res.messages))
        tc_ids = [m["tool_calls"][0]["id"] for m in res.messages
                  if m.get("role") == "assistant" and m.get("tool_calls")]
        self.assertEqual(len(tc_ids), 2)
        self.assertEqual(len(set(tc_ids)), 2)


if __name__ == "__main__":
    unittest.main()
