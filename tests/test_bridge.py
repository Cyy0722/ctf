"""pwn/bridge.py 进程内单测：Hub 请求分发 + recv_loop 边界。"""
from __future__ import annotations

import base64
import os
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from zc.tools.pwn import bridge


class FakeSession:
    kind = "fake"

    def __init__(self, chunks=None, *, eof_when_empty=False):
        self.chunks = list(chunks or [])
        self.eof = False
        self.eof_when_empty = eof_when_empty
        self.sent = b""
        self.closed = False

    def send(self, data, timeout=5.0):
        self.sent += data
        return len(data)

    def read_once(self, timeout):
        if self.chunks:
            item = self.chunks.pop(0)
            if isinstance(item, tuple):
                return item
            return item, False
        return b"", self.eof_when_empty

    def alive(self):
        return not self.closed

    def exit_code(self):
        return None

    def close(self):
        self.closed = True


class RecvLoopTests(unittest.TestCase):
    def test_wait_returns_early(self):
        s = FakeSession([b"abc", b"def"])
        data, eof = bridge.recv_loop(s, timeout=2.0, wait="bc")
        self.assertEqual(data, b"abc")
        self.assertFalse(eof)
        self.assertEqual(s.chunks, [b"def"])

    def test_collects_multiple_chunks_until_timeout(self):
        s = FakeSession([b"ab", b"cd"])
        data, eof = bridge.recv_loop(s, timeout=2.0)
        self.assertEqual(data, b"abcd")
        self.assertFalse(eof)

    def test_eof_marks_session_eof(self):
        s = FakeSession([b"ab"], eof_when_empty=True)
        data, eof = bridge.recv_loop(s, timeout=2.0)
        self.assertEqual(data, b"ab")
        self.assertTrue(eof)
        self.assertTrue(s.eof)

    def test_max_bytes_caps_output(self):
        s = FakeSession([b"x" * 100])
        data, _ = bridge.recv_loop(s, timeout=2.0, max_bytes=10)
        self.assertEqual(len(data), 10)

    def test_zero_timeout_returns_immediately(self):
        # timeout=0 是非阻塞读：有就绪数据就取一次，没有就立刻返回
        s = FakeSession([b"abc"])
        data, eof = bridge.recv_loop(s, timeout=0)
        self.assertEqual(data, b"abc")
        self.assertFalse(eof)
        s2 = FakeSession([])
        data2, eof2 = bridge.recv_loop(s2, timeout=0)
        self.assertEqual(data2, b"")
        self.assertFalse(eof2)


class HubTests(unittest.TestCase):
    def test_ping_unknown_op_and_bad_session(self):
        hub = bridge.Hub()
        self.assertTrue(hub.handle({"op": "ping"})["ok"])
        self.assertFalse(hub.handle({"op": "nope"})["ok"])
        self.assertFalse(hub.handle({"op": "recv", "sid": "missing"})["ok"])
        self.assertFalse(hub.handle({"op": "close", "sid": "missing"})["ok"])
        self.assertFalse(hub.handle({"op": "spawn", "argv": []})["ok"])
        self.assertFalse(hub.handle({"op": "connect", "host": "h", "port": 0})["ok"])
        self.assertFalse(hub.handle({"op": "connect", "host": "", "port": 1})["ok"])

    def test_send_recv_list_close_with_fake_session(self):
        hub = bridge.Hub()
        sess = FakeSession([b"hello world"])
        hub.sessions["s1"] = sess
        r = hub.handle({"op": "recv", "sid": "s1", "timeout": 1, "wait": "world"})
        self.assertTrue(r["ok"])
        self.assertEqual(base64.b64decode(r["data_b64"]), b"hello world")
        self.assertFalse(r["eof"])
        self.assertEqual(r["bytes"], 11)
        payload = b"ping\n"
        r = hub.handle({"op": "send", "sid": "s1",
                        "data_b64": base64.b64encode(payload).decode()})
        self.assertTrue(r["ok"])
        self.assertEqual(r["sent"], len(payload))
        self.assertEqual(sess.sent, payload)
        r = hub.handle({"op": "list"})
        self.assertEqual(r["sessions"][0]["sid"], "s1")
        self.assertEqual(r["sessions"][0]["kind"], "fake")
        r = hub.handle({"op": "close", "sid": "s1"})
        self.assertTrue(r["ok"])
        self.assertTrue(sess.closed)
        self.assertEqual(hub.handle({"op": "list"})["sessions"], [])

    def test_close_all(self):
        hub = bridge.Hub()
        a, b = FakeSession(), FakeSession()
        hub.sessions["a"], hub.sessions["b"] = a, b
        self.assertTrue(hub.handle({"op": "close_all"})["ok"])
        self.assertTrue(a.closed and b.closed)
        self.assertEqual(hub.sessions, {})

    def test_spawn_real_process_posix(self):
        if os.name == "nt":
            self.skipTest("Windows 管道不支持 select（会话桥只在 POSIX/WSL 跑）")
        hub = bridge.Hub()
        r = hub.handle({
            "op": "spawn",
            "argv": [sys.executable, "-u", "-c",
                     "import sys; print('ready', flush=True); "
                     "line = sys.stdin.readline(); print('got:' + line.strip(), flush=True)"],
        })
        self.assertTrue(r["ok"], r)
        sid = r["sid"]
        try:
            rv = hub.handle({"op": "recv", "sid": sid, "timeout": 3, "wait": "ready"})
            self.assertIn(b"ready", base64.b64decode(rv["data_b64"]))
            hub.handle({"op": "send", "sid": sid,
                        "data_b64": base64.b64encode(b"hi\n").decode()})
            rv = hub.handle({"op": "recv", "sid": sid, "timeout": 3, "wait": "got:hi"})
            self.assertIn(b"got:hi", base64.b64decode(rv["data_b64"]))
        finally:
            hub.handle({"op": "close", "sid": sid})


if __name__ == "__main__":
    unittest.main()
