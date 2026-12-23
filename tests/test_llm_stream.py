"""llm.py 流式解析分支测试（reasoning / tool_call 分片 / usage / 坏 JSON / 空流 / idle 超时）。"""
from __future__ import annotations

import json
import os
import sys
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from zc.core.llm import LLMError, OpenAILLM


class FakeResp:
    def __init__(self, lines):
        self._lines = list(lines)

    def readline(self):
        if self._lines:
            return self._lines.pop(0)
        return b""

    def close(self):
        pass


class SlowResp:
    def readline(self):
        time.sleep(1.0)
        return b""

    def close(self):
        pass


def _sse(obj) -> bytes:
    return ("data: " + json.dumps(obj, ensure_ascii=False) + "\n").encode("utf-8")


class StreamParseTests(unittest.TestCase):
    def setUp(self):
        self.llm = OpenAILLM(base_url="http://x", api_key="k", model="m")

    def test_reasoning_content_and_fragmented_tool_calls(self):
        lines = [
            _sse({"choices": [{"delta": {"reasoning_content": "think "}}]}),
            _sse({"choices": [{"delta": {"reasoning_content": "more"}}]}),
            _sse({"choices": [{"delta": {"content": "hel"}}]}),
            _sse({"choices": [{"delta": {"content": "lo"}}]}),
            # index 乱序、缺 id：先到 index 1
            _sse({"choices": [{"delta": {"tool_calls": [
                {"index": 1, "function": {"name": "b", "arguments": "{}"}}]}}]}),
            _sse({"choices": [{"delta": {"tool_calls": [
                {"index": 0, "id": "call_x",
                 "function": {"name": "a", "arguments": '{"x":'}}]}}]}),
            _sse({"choices": [{"delta": {"tool_calls": [
                {"index": 0, "function": {"arguments": "1}"}}]}}]}),
            # 只有 usage 的块（choices 为空）也能收到 usage
            _sse({"usage": {"prompt_tokens": 5, "completion_tokens": 2}, "choices": []}),
            b": keep-alive comment\n",
            b"data: [DONE]\n",
        ]
        msg = self.llm._read_stream(FakeResp(lines))
        self.assertEqual(msg["content"], "hello")
        self.assertEqual(msg["reasoning_content"], "think more")
        calls = msg["tool_calls"]
        self.assertEqual([c["function"]["name"] for c in calls], ["a", "b"])
        self.assertEqual(calls[0]["id"], "call_x")
        self.assertEqual(json.loads(calls[0]["function"]["arguments"]), {"x": 1})
        self.assertTrue(calls[1]["id"].startswith("stream_"))
        self.assertEqual(msg["_usage"]["prompt_tokens"], 5)
        self.assertEqual(msg["_usage"]["completion_tokens"], 2)

    def test_arguments_as_dict_and_message_fallback(self):
        lines = [
            _sse({"choices": [{"delta": {"tool_calls": [
                {"index": 0, "id": "c1", "function": {"name": "echo",
                                                       "arguments": {"text": "hi"}}}]},
                "finish_reason": None}]}),
            _sse({"choices": [{"message": {"content": "tail"},
                               "finish_reason": "stop"}]}),
        ]
        msg = self.llm._read_stream(FakeResp(lines))
        self.assertEqual(json.loads(msg["tool_calls"][0]["function"]["arguments"]),
                         {"text": "hi"})
        self.assertEqual(msg["content"], "tail")
        self.assertEqual(msg["_finish_reason"], "stop")

    def test_bad_json_raises(self):
        with self.assertRaises(LLMError):
            self.llm._read_stream(FakeResp([b"data: {not-json}\n"]))

    def test_empty_stream_raises(self):
        with self.assertRaises(LLMError):
            self.llm._read_stream(FakeResp([b"\n", b"data: [DONE]\n"]))

    def test_no_content_raises(self):
        with self.assertRaises(LLMError):
            self.llm._read_stream(FakeResp([
                _sse({"choices": [{"delta": {}}]}),
                b"data: [DONE]\n",
            ]))

    def test_idle_timeout(self):
        old = os.environ.get("ZC_STREAM_IDLE_TIMEOUT")
        os.environ["ZC_STREAM_IDLE_TIMEOUT"] = "0.15"
        try:
            t0 = time.monotonic()
            with self.assertRaises(LLMError) as cm:
                self.llm._read_stream(SlowResp())
            elapsed = time.monotonic() - t0
        finally:
            if old is None:
                os.environ.pop("ZC_STREAM_IDLE_TIMEOUT", None)
            else:
                os.environ["ZC_STREAM_IDLE_TIMEOUT"] = old
        self.assertIn("超时", str(cm.exception))
        self.assertLess(elapsed, 1.5)

    def test_tool_call_without_content_sets_content_none(self):
        lines = [
            _sse({"choices": [{"delta": {"tool_calls": [
                {"index": 0, "id": "c", "function": {"name": "x", "arguments": "{}"}}]}}]}),
            b"data: [DONE]\n",
        ]
        msg = self.llm._read_stream(FakeResp(lines))
        self.assertIsNone(msg["content"])


if __name__ == "__main__":
    unittest.main()
