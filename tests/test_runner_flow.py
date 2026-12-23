"""集成测试：run_once 全流程（Mock LLM + 临时 ROOT：工作区复制 / 隐藏 / 清理 / summary / writeup）。"""
from __future__ import annotations

import os
import shutil
import sys
import tempfile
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
from zc.cli.hide import hide_paths, recover_stale_hides


class FakeLLM:
    """接替 runner.OpenAILLM：按脚本回消息，不联网。"""
    script: list[dict] = []
    seen: list = []

    def __init__(self, *args, **kwargs):
        self.model = kwargs.get("model")

    def chat(self, messages, tools):
        FakeLLM.seen.append((list(messages), list(tools)))
        msg = dict(FakeLLM.script.pop(0))
        msg["_usage"] = {"prompt_tokens": 100, "completion_tokens": 10}
        return msg


class HideTests(unittest.TestCase):
    def test_hide_and_restore(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "proj"
            (root / "challenges" / "c1").mkdir(parents=True)
            (root / "challenges" / "c1" / "challenge.yaml").write_text("name: c1", encoding="utf-8")
            (root / ".env").write_text("DEEPSEEK_API_KEY=sk-x", encoding="utf-8")
            hide = hide_paths(root)
            self.assertIsNotNone(hide)
            self.assertFalse((root / "challenges").exists())
            self.assertFalse((root / ".env").exists())
            # 模拟进程被杀后恢复
            recovered = recover_stale_hides(root)
            self.assertTrue(recovered)
            self.assertTrue((root / "challenges" / "c1" / "challenge.yaml").exists())
            self.assertTrue((root / ".env").exists())


class RunOnceFlowTests(unittest.TestCase):
    def test_run_once_end_to_end_with_mock_llm(self):
        with tempfile.TemporaryDirectory() as td:
            tmp_root = Path(td) / "zcroot"
            (tmp_root / "challenges" / "demo").mkdir(parents=True)
            src = ROOT / "challenges" / "demo-ret2win"
            for f in ("vuln", "vuln.c", "README.md", "challenge.yaml"):
                shutil.copy(src / f, tmp_root / "challenges" / "demo" / f)
            (tmp_root / ".env").write_text("DEEPSEEK_API_KEY=sk-test\n", encoding="utf-8")

            old_root = runner.ROOT
            old_llm = runner.OpenAILLM
            old_skill_dirs = runner.all_skill_dirs
            runner.ROOT = tmp_root
            runner.OpenAILLM = FakeLLM
            runner.all_skill_dirs = lambda: [ROOT / "skills"]
            FakeLLM.seen = []
            FakeLLM.script = [
                {"role": "assistant", "content": None,
                 "tool_calls": [{"id": "c1", "type": "function",
                                 "function": {"name": "list_dir",
                                              "arguments": '{"path": "."}'}}]},
                {"role": "assistant", "content": "the flag is flag{demo_r3t2w1n_0k}"},
            ]
            try:
                ch = config.load(tmp_root / "challenges" / "demo")
                spec = runner.RunSpec(
                    challenge_dir=ch.path, expect=ch.expect, flag=ch.flag,
                    model="deepseek-flash", hint=None, hint_name="A",
                    tag="flow-test", tools=[], secret_files=["vuln.c"],
                    description=ch.description, title=ch.title,
                    binary=ch.binary, remote=ch.remote,
                    steps=10, budget_wrapup=False,
                )
                summary = runner.run_once(spec)
            finally:
                runner.ROOT = old_root
                runner.OpenAILLM = old_llm
                runner.all_skill_dirs = old_skill_dirs

            self.assertEqual(summary["reason"], "success")
            self.assertEqual(summary["flag"], "flag{demo_r3t2w1n_0k}")
            run_dir = tmp_root / "runs" / "flow-test"
            self.assertTrue((run_dir / "summary.json").exists())
            self.assertTrue((run_dir / "writeup.md").exists())
            self.assertTrue((run_dir / "transcript.jsonl").exists())
            self.assertIn("flag{demo_r3t2w1n_0k}",
                          (run_dir / "writeup.md").read_text(encoding="utf-8"))
            ws = run_dir / "workspace"
            self.assertTrue((ws / "vuln").exists())
            self.assertFalse((ws / "challenge.yaml").exists())   # 判据不进工作区
            self.assertFalse((ws / "vuln.c").exists())           # secret_files 排除
            # 跑完 challenges / .env 已还原
            self.assertTrue((tmp_root / "challenges" / "demo" / "challenge.yaml").exists())
            self.assertTrue((tmp_root / ".env").exists())
            # 系统提示里包含 pwn 工作流与题目信息
            sys_msg = FakeLLM.seen[0][0][0]["content"]
            self.assertIn("<tools>", sys_msg)
            self.assertIn("pwn 工作流", sys_msg)
            self.assertIn("入门 ret2win", sys_msg)
            self.assertIn("zc_pwn", sys_msg)


if __name__ == "__main__":
    unittest.main()
