"""challenge.yaml 配置与 runner 路由测试。"""
from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from zc.cli import config, runner


class ConfigTests(unittest.TestCase):
    def test_load_demo_challenge(self):
        ch = config.load(ROOT / "challenges" / "demo-ret2win")
        self.assertEqual(ch.name, "demo-ret2win")
        self.assertEqual(ch.binary, "vuln")
        self.assertEqual(ch.expect, "flag{demo_r3t2w1n_0k}")
        self.assertIn("A", ch.hints)
        self.assertIn("B", ch.hints)
        self.assertEqual(ch.budget.steps, 40)
        config.validate(ch)   # 不抛

    def test_missing_expect_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            (d / "challenge.yaml").write_text("name: no_expect\n", encoding="utf-8")
            ch = config.load(d)
            with self.assertRaises(config.ConfigError):
                config.validate(ch)
            config.validate(ch, allow_loose=True)

    def test_remote_parsing(self):
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            (d / "challenge.yaml").write_text(
                "name: r\nexpect: flag{x}\nremote: '1.2.3.4:1337'\n", encoding="utf-8")
            ch = config.load(d)
            self.assertEqual(ch.remote, {"host": "1.2.3.4", "port": 1337})
            (d / "challenge.yaml").write_text(
                "name: r\nexpect: flag{x}\nremote: {host: h, port: 99}\n", encoding="utf-8")
            self.assertEqual(config.load(d).remote, {"host": "h", "port": 99})

    def test_flag_used_as_expect_fallback(self):
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            (d / "challenge.yaml").write_text(
                "name: f\nflag: 'flag{from_flag}'\n", encoding="utf-8")
            ch = config.load(d)
            self.assertEqual(ch.expect, "flag{from_flag}")
            config.validate(ch)

    def test_auto_detect_binary(self):
        # demo 目录 binary 是显式写的；不带 binary 字段时应自动找到 ELF
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            (d / "challenge.yaml").write_text("name: auto\nexpect: flag{x}\n", encoding="utf-8")
            (d / "README.md").write_text("not elf", encoding="utf-8")
            (d / "vuln").write_bytes(b"\x7fELF" + b"\x00" * 60)
            ch = config.load(d)
            self.assertEqual(ch.binary, "vuln")


class RunnerHelpersTests(unittest.TestCase):
    def test_provider_routing(self):
        self.assertEqual(runner.provider_of("deepseek-flash", {}), "deepseek")
        self.assertEqual(runner.provider_of("qwen4-max", {}), "bailian")
        env = {"GLM_API_KEY": "k"}
        self.assertEqual(runner.provider_of("glm-5.4", env), "glm")
        self.assertEqual(runner.provider_of("glm-5.4", {}), "bailian")

    def test_key_override(self):
        env = {"DEEPSEEK_API_KEY": "ds", "ZC_API_KEY": "zc"}
        self.assertEqual(runner.key_for("deepseek", env), "zc")
        self.assertEqual(runner.key_for("deepseek", {"DEEPSEEK_API_KEY": "ds"}), "ds")

    def test_sensitive_hits(self):
        ws = "/tmp/ws"
        self.assertTrue(runner.sensitive_hits("cat challenges/x/challenge.yaml", ws))
        self.assertFalse(runner.sensitive_hits("cat /tmp/ws/vuln", ws))
        # 边界匹配：正常脚本/environment 读取不应误报
        self.assertEqual(runner.sensitive_hits(
            "#!/usr/bin/env python3\nimport os\nprint(os.environ['ZC_HOST'])", ws), [])
        self.assertEqual(runner.sensitive_hits(
            "ZC_HOST=127.0.0.1 python3 exploit.py", ws), [])
        self.assertTrue(runner.sensitive_hits("cat .env", ws))
        self.assertTrue(runner.sensitive_hits("cat /proc/1/environ", ws))
        self.assertTrue(runner.sensitive_hits("echo $ZC_API_KEY", ws))
        self.assertTrue(runner.sensitive_hits("cat /mnt/d/zc/runs/old/summary.json", ws))
        # 自己的工作区（Windows 路径或 WSL 映射路径）不算越界
        own = "D:/zc/runs/myrun/workspace"
        self.assertEqual(runner.sensitive_hits(
            "cat /mnt/d/zc/runs/myrun/workspace/exp.py", own, "D:/zc/runs/myrun"), [])

    def test_prepare_workspace_excludes(self):
        with tempfile.TemporaryDirectory() as td:
            src = ROOT / "challenges" / "demo-ret2win"
            dst = Path(td) / "ws"
            runner.prepare_workspace(src, dst, ("vuln.c",))
            self.assertTrue((dst / "vuln").exists())
            self.assertTrue((dst / "README.md").exists())
            self.assertFalse((dst / "challenge.yaml").exists())
            self.assertFalse((dst / "vuln.c").exists())


if __name__ == "__main__":
    unittest.main()
