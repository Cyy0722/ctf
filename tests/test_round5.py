"""第五轮回归：fortify open / 进程组超时 / seccomp 误报 / build-id / 去节表 ELF /
state_root / 原子占位 / readonly / zc_pwn / probe 离线分支 / 技能同步。"""
from __future__ import annotations

import contextlib
import io
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
RUNTIME = ROOT / "zc" / "runtime"
for p in (str(ROOT), str(RUNTIME)):
    if p not in sys.path:
        sys.path.insert(0, p)

from zc import paths
from zc.cli import probe as cli_probe
from zc.cli import runner
from zc.drivers import recon
from zc.tools import shell
from zc.tools import wsl as wsl_mod
from zc.tools.output import run_capped
from zc.tools.pwnkit_ev import elfread, probe as ev_probe
import zc_pwn  # noqa: E402

DEMO = ROOT / "challenges" / "demo-ret2win" / "vuln"
P016 = ROOT / "challenges" / "p016-fmt" / "chal"
P028 = ROOT / "challenges" / "p028-tcache" / "chal"


def _strip_sections(data: bytes) -> bytes:
    """ELF64 LE：清零 e_shoff/e_shnum/e_shstrndx（去掉节表）。"""
    buf = bytearray(data)
    struct.pack_into("<Q", buf, 40, 0)
    struct.pack_into("<H", buf, 60, 0)
    struct.pack_into("<H", buf, 62, 0)
    return bytes(buf)


def _minimal_elf(extra: bytes = b"") -> bytes:
    hdr = b"\x7fELF\x02\x01\x01" + b"\x00" * 9
    hdr += struct.pack("<HHIQQQIHHHHHH", 2, 0x3e, 1, 0x400000, 64, 0, 0,
                       64, 56, 1, 64, 0, 0)
    ph = struct.pack("<IIQQQQQQ", 1, 5, 0, 0x400000, 0x400000, 120, 120, 0x1000)
    return hdr + ph + extra


def _pid_alive(pid: int) -> bool:
    if os.name == "nt":
        try:
            r = subprocess.run(
                ["tasklist", "/FI", f"PID eq {pid}"],
                capture_output=True, timeout=5,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
            out = (r.stdout or b"").decode("utf-8", "ignore")
        except Exception:
            return False
        return str(pid) in out
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def _wait_dead(pid: int, timeout: float = 1.5) -> bool:
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if not _pid_alive(pid):
            return True
        time.sleep(0.05)
    return not _pid_alive(pid)


class FakeFlagSourceTests(unittest.TestCase):
    def test_fortify_and_freopen_forwarders_exist(self):
        src = (ROOT / "zc" / "runtime" / "fakeflag.c").read_text(encoding="utf-8")
        for name in ("__open_2", "__open64_2", "__openat_2", "__openat64_2"):
            self.assertRegex(src, rf"(?m)^\s*int\s+{re.escape(name)}\s*\(")
        for name in ("freopen", "freopen64"):
            self.assertRegex(src, rf"(?m)^\s*FILE\s*\*\s*{re.escape(name)}\s*\(")
        # glibc 不导出 _IO_freopen（2.31/2.43 实测），引用它会让 preload 加载失败
        self.assertNotIn("_IO_freopen", src)

    def test_fortify_open_and_freopen_runtime(self):
        """真实编译 -D_FORTIFY_SOURCE=2 程序：__open_2 + freopen 都必须命中重定向。"""
        win = os.name == "nt"
        if win and not wsl_mod.wsl_available():
            self.skipTest("WSL 不可用")
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            so = base / "fakeflag.so"
            ok, why = recon.compile_preload(so, wsl_on=win)
            if not ok:
                self.skipTest(f"无可用 gcc：{why}")
            (base / "main.c").write_text(
                "#include <fcntl.h>\n"
                "#include <stdio.h>\n"
                "#include <string.h>\n"
                "#include <unistd.h>\n"
                "#include <sys/stat.h>\n"
                "int main(int argc, char **argv) {\n"
                "    int fl = argc > 1 ? (O_RDONLY|O_CLOEXEC) : O_RDONLY;\n"
                "    struct stat st;\n"
                "    if (stat(\"/flag\", &st) != 0) return 1;\n"
                "    if (access(\"/flag\", R_OK) != 0) return 2;\n"
                "    int fd = open(\"/flag\", fl);\n"
                "    if (fd < 0) return 3;\n"
                "    char b[64] = {0};\n"
                "    if (read(fd, b, sizeof(b) - 1) <= 0) return 4;\n"
                "    FILE *f = fopen(\"/flag\", \"r\");\n"
                "    if (!f) return 5;\n"
                "    if (!fgets(b, sizeof(b), f)) return 6;\n"
                "    if (freopen(\"/flag\", \"r\", stdin) != stdin) return 7;\n"
                "    if (!fgets(b, sizeof(b), stdin)) return 8;\n"
                "    return strstr(b, \"flag{\") ? 0 : 9;\n"
                "}\n", encoding="utf-8")
            (base / "myflag").write_text("flag{runtime_ok}\n", encoding="utf-8")
            cflags = ["gcc", "-O2", "-D_FORTIFY_SOURCE=2", "-o", "t", "main.c"]
            if win:
                rc = wsl_mod.run_wsl(cflags, cwd=base, timeout=30)
                if rc.returncode != 0:
                    self.skipTest("WSL gcc 不可用")
                run_argv = ["env", f"LD_PRELOAD={wsl_mod.to_wsl_path(so)}",
                            f"ZC_FAKE_FLAG={wsl_mod.to_wsl_path(base / 'myflag')}",
                            "./t", "arg"]
                for args in (["./t", "arg"], ["./t"]):
                    run_argv[-2:] = args
                    r = wsl_mod.run_wsl(run_argv, cwd=base, timeout=20)
                    self.assertEqual(r.returncode, 0,
                                     (r.stdout or b"").decode("utf-8", "replace")
                                     + (r.stderr or b"").decode("utf-8", "replace"))
            else:
                cc = shutil.which("gcc")
                if not cc:
                    self.skipTest("无 gcc")
                rc = subprocess.run([cc, *cflags[1:]], cwd=str(base),
                                    capture_output=True, timeout=30)
                self.assertEqual(rc.returncode, 0, rc.stderr.decode("utf-8", "replace"))
                env = dict(os.environ, LD_PRELOAD=str(so), ZC_FAKE_FLAG=str(base / "myflag"))
                for args in (["./t", "arg"], ["./t"]):
                    r = subprocess.run(args, cwd=str(base), env=env,
                                       capture_output=True, timeout=20)
                    self.assertEqual(r.returncode, 0,
                                     r.stdout.decode("utf-8", "replace")
                                     + r.stderr.decode("utf-8", "replace"))


class ProcessTreeTimeoutTests(unittest.TestCase):
    def test_run_capped_timeout_kills_grandchild_and_is_fast(self):
        with tempfile.TemporaryDirectory() as td:
            pidfile = Path(td) / "pid.txt"
            code = (
                "import subprocess, sys, time\n"
                "p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)'])\n"
                f"open({str(pidfile)!r}, 'w').write(str(p.pid))\n"
                "time.sleep(30)\n"
            )
            t0 = time.monotonic()
            r = run_capped([sys.executable, "-c", code], timeout=1.2)
            elapsed = time.monotonic() - t0
            self.assertTrue(r.timed_out)
            self.assertLess(elapsed, 3.0)          # 修复前两个 reader 各自 join(2) ≈ 5s
            self.assertTrue(pidfile.exists())
            pid = int(pidfile.read_text().strip())
            self.assertTrue(_wait_dead(pid), f"孙进程 {pid} 仍存活")

    def test_shell_timeout_kills_tree_and_is_fast(self):
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td)
            (ws / "spawn_sleep.py").write_text(
                "import subprocess, sys, time\n"
                "p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)'])\n"
                "open(sys.argv[1], 'w').write(str(p.pid))\n"
                "time.sleep(30)\n",
                encoding="utf-8")
            cmd = f'"{sys.executable}" spawn_sleep.py pid.txt'
            t0 = time.monotonic()
            out = shell.run_command(cmd, workspace=ws, timeout=1.2)
            elapsed = time.monotonic() - t0
            self.assertIn("超时", out)
            self.assertLess(elapsed, 3.0)          # 修复前等待 join(2) 等 ≈ 3s
            pidfile = ws / "pid.txt"
            self.assertTrue(pidfile.exists())
            pid = int(pidfile.read_text().strip())
            self.assertTrue(_wait_dead(pid), f"孙进程 {pid} 仍存活")


class SeccompNoFalsePositiveTests(unittest.TestCase):
    BINARIES = (
        ROOT / "challenges" / "demo-ret2win" / "vuln",
        ROOT / "challenges" / "p013-payload_pls" / "chal",
        ROOT / "challenges" / "p016-fmt" / "chal",
        ROOT / "challenges" / "p028-tcache" / "chal",
    )

    def test_weak_magic_not_reported_as_seccomp_bpf(self):
        for p in self.BINARIES:
            if not p.is_file():
                continue
            with self.subTest(binary=p.parent.name):
                ev = ev_probe.probe_binary(p)
                self.assertIsNone(ev.value("risk.seccomp_bpf"))
                self.assertFalse(any(h.kind == "risk:seccomp_bpf" for h in ev.hypotheses))

    def test_strong_bpf_still_detected(self):
        insns = [(0x20, 0, 0, 4), (0x15, 1, 0, 0xC000003E),
                 (0x06, 0, 0, 0), (0x06, 0, 0, 0x7FFF0000)]
        blob = b"".join(struct.pack("<HBBI", *x) for x in insns)
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "bpf"
            p.write_bytes(_minimal_elf(blob))
            ev = ev_probe.probe_binary(p)
        self.assertTrue(ev.value("risk.seccomp_bpf"))
        self.assertTrue(any(h.kind == "risk:seccomp_bpf" for h in ev.hypotheses))


class BuildIdAndSectionlessElfTests(unittest.TestCase):
    def test_libc_build_id_hex(self):
        expect = {
            "p013-payload_pls/libc.so.6": "8e9fd827446c24067541ac5390e6f527fb5947bb",
            "p016-fmt/libc.so.6": "8e9fd827446c24067541ac5390e6f527fb5947bb",
            "p028-tcache/libc-2.31.so": "5792732f783158c66fb4f3756458ca24e46e827d",
        }
        for rel, bid in expect.items():
            p = ROOT / "challenges" / rel
            if not p.is_file():
                continue
            with self.subTest(libc=rel):
                ev = ev_probe.probe_libc(p)
                got = ev.value("libc.build_id")
                self.assertRegex(got or "", r"^[0-9a-f]{40}$")
                self.assertEqual(got, bid)

    def test_sectionless_elf_keeps_dynsym_plt_got(self):
        if not P016.is_file():
            self.skipTest("p016 chal missing")
        normal = elfread.load(P016)
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "chal"
            p.write_bytes(_strip_sections(P016.read_bytes()))
            elf = elfread.load(p)
            ev = ev_probe.probe_binary(p)
            evn = ev_probe.probe_binary(P016)
        self.assertFalse(elf.has_sections)
        self.assertFalse(elf.has_symtab)
        self.assertFalse(elf.is_stripped)
        self.assertEqual([s.name for s in elf.imports()],
                         [s.name for s in normal.imports()])
        self.assertLessEqual(len(elf.imports()), 20)       # 不再多读无效项
        self.assertEqual(len(elf.jmprel), len(normal.jmprel))
        self.assertEqual(set(elf.got_map()), set(normal.got_map()))
        self.assertEqual(set(elf.plt_map()), set(normal.plt_map()))
        self.assertEqual(ev.value("elf.has_sections"), False)
        self.assertEqual(ev.value("elf.has_symtab"), False)
        self.assertIsNone(ev.value("elf.stripped"))
        self.assertEqual(evn.value("elf.has_sections"), True)
        self.assertEqual(evn.value("elf.has_symtab"), True)
        for key in ("plt.puts", "got.puts", "prot.pie", "prot.nx"):
            self.assertEqual(ev.value(key), evn.value(key), key)
        self.assertGreater(len(ev.facts), 40)


class StateRootTests(unittest.TestCase):
    def test_state_root_priority(self):
        old = os.environ.get("ZC_STATE_DIR")
        old_root_env = os.environ.get("ZC_ROOT")
        try:
            with tempfile.TemporaryDirectory() as td:
                base = Path(td)
                strong = base / "proj"
                (strong / "challenges").mkdir(parents=True)
                (strong / "zc").mkdir()
                self.assertEqual(paths.state_root(cwd=strong), strong.resolve())
                toml = base / "toml"
                toml.mkdir()
                (toml / "zc.toml").write_text("", encoding="utf-8")
                self.assertEqual(paths.state_root(cwd=toml), toml.resolve())
                only_env = base / "other"
                only_env.mkdir()
                (only_env / ".env").write_text("X=1\n", encoding="utf-8")
                self.assertEqual(paths.state_root(cwd=only_env), Path.home() / ".zc")
                state = base / "state"
                os.environ["ZC_STATE_DIR"] = str(state)
                self.assertEqual(paths.state_root(cwd=strong), state.resolve())
                os.environ.pop("ZC_STATE_DIR", None)
                os.environ["ZC_ROOT"] = str(only_env)
                self.assertEqual(paths.state_root(cwd=strong), only_env.resolve())
        finally:
            if old is None:
                os.environ.pop("ZC_STATE_DIR", None)
            else:
                os.environ["ZC_STATE_DIR"] = old
            if old_root_env is None:
                os.environ.pop("ZC_ROOT", None)
            else:
                os.environ["ZC_ROOT"] = old_root_env

    def test_runner_state_dir_and_cache_respect_state_env(self):
        old = {k: os.environ.get(k) for k in ("ZC_STATE_DIR", "ZC_CACHE_DIR")}
        old_root = runner.ROOT
        try:
            with tempfile.TemporaryDirectory() as td:
                state = Path(td) / "state"
                os.environ["ZC_STATE_DIR"] = str(state)
                os.environ.pop("ZC_CACHE_DIR", None)
                runner.ROOT = Path(td) / "pkg"
                self.assertEqual(runner.state_dir(), state)
                self.assertEqual(recon.cache_dir(), state / ".cache")
        finally:
            runner.ROOT = old_root
            for k, v in old.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v


class TagRaceTests(unittest.TestCase):
    def test_concurrent_auto_tag_claims_unique_dirs(self):
        with tempfile.TemporaryDirectory() as td:
            tmp_root = Path(td) / "zcroot"
            tmp_root.mkdir()
            old_root = runner.ROOT
            old_state = os.environ.pop("ZC_STATE_DIR", None)
            runner.ROOT = tmp_root
            n = 8
            barrier = threading.Barrier(n)

            def one(_):
                spec = runner.RunSpec(
                    challenge_dir=tmp_root, expect="flag{x}", model="m",
                    tag="race", auto_tag=True, tools=["files"], instruction="x")
                st = runner._RunState(spec=spec, env={}, provider="p", key="k")
                barrier.wait(timeout=5)
                runner._prepare_run_dir(st)
                return st.tag, st.run_dir

            try:
                with contextlib.redirect_stdout(io.StringIO()):
                    with ThreadPoolExecutor(max_workers=n) as pool:
                        got = list(pool.map(one, range(n)))
            finally:
                runner.ROOT = old_root
                if old_state is not None:
                    os.environ["ZC_STATE_DIR"] = old_state
            tags = [t for t, _ in got]
            self.assertEqual(len(set(tags)), n, tags)
            self.assertTrue(all(d.is_dir() for _, d in got))


class ReadonlyShellTests(unittest.TestCase):
    def test_awk_and_find_rejected(self):
        for cmd in (
            "awk 'BEGIN{system(\"rm -rf /\")}'",
            "find . -delete",
            "find . -name '*.py' -exec rm {} ;",
            "find . -execdir rm {} +",
            "find . -fprint out.txt",
            "find . -fls out.txt",
            "find . -name '*.py'",
            "find . -type f | head",
        ):
            self.assertFalse(shell.looks_readonly(cmd), cmd)
        for cmd in ("cat f | grep x", "ls -la | head"):
            self.assertTrue(shell.looks_readonly(cmd), cmd)


class ZcPwnExtraTests(unittest.TestCase):
    def test_bind_now_without_sections(self):
        if not P028.is_file():
            self.skipTest("p028 chal missing")
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "chal"
            p.write_bytes(_strip_sections(P028.read_bytes()))
            elf = zc_pwn.ELF(str(p))
            self.assertFalse(elf.sections)
            self.assertEqual(elf.checksec()["relro"], "full")

    def test_address_shifts_symbols_plt_got_bss_search(self):
        if not DEMO.is_file():
            self.skipTest("demo missing")
        elf = zc_pwn.ELF(str(DEMO))
        sym = elf.symbols["win"]
        bss = elf.bss()
        plt_puts = elf.plt["puts"]
        got_puts = elf.got["puts"]
        srch = elf.search(b"Input:")
        new_base = 0x555555554000
        elf.address = new_base
        d = new_base - elf.base_vaddr
        self.assertEqual(elf.address, new_base)
        self.assertEqual(elf.symbols["win"], sym + d)
        self.assertEqual(elf.bss(), bss + d)
        self.assertEqual(elf.plt["puts"], plt_puts + d)
        self.assertEqual(elf.got["puts"], got_puts + d)
        self.assertEqual(elf.search(b"Input:"), [a + d for a in srch])
        # 再设一次也保持相对关系
        elf.address = new_base + 0x1000
        self.assertEqual(elf.symbols["win"], sym + d + 0x1000)
        self.assertEqual(elf.bss(), bss + d + 0x1000)

    def test_process_forwards_kwargs_and_shell(self):
        calls = []

        class Dummy:
            def __init__(self, *a, **k):
                calls.append((a, k))

        orig = zc_pwn.Process
        zc_pwn.Process = Dummy
        try:
            zc_pwn.process("echo hi", shell=True)
            zc_pwn.process(["x"], cwd="/tmp", shell=True)
        finally:
            zc_pwn.Process = orig
        self.assertEqual(calls[0][0][0], "echo hi")          # shell=True 保留整串
        self.assertTrue(calls[0][1].get("shell"))
        self.assertEqual(calls[1][1].get("cwd"), "/tmp")
        self.assertTrue(calls[1][1].get("shell"))
        if os.name != "nt":
            p = zc_pwn.process("echo shell_ok", shell=True)
            try:
                self.assertIn(b"shell_ok", p.recvall(timeout=2))
            finally:
                p.close()


class ProbeOfflineTests(unittest.TestCase):
    CALL = {"id": "call_1", "type": "function",
            "function": {"name": "echo", "arguments": '{"text": "ping"}'}}
    CALL2 = {"id": "call_2", "type": "function",
             "function": {"name": "echo", "arguments": '{"text": "pong"}'}}

    @staticmethod
    def _resp(content=None, calls=None, finish="stop", usage=None):
        msg = {"role": "assistant", "content": content}
        if calls is not None:
            msg["tool_calls"] = calls
        return {
            "choices": [{"message": msg, "finish_reason": finish}],
            "usage": usage or {"prompt_tokens": 5, "completion_tokens": 2},
        }

    def _p(self):
        return {"name": "prov", "base_url": "https://x.test/v1",
                "api_key": "k", "model": "m"}

    def test_probe_full_success_all_post_branches(self):
        script = [
            (self._resp("可用", usage={"prompt_tokens": 5,
                                     "prompt_tokens_details": {"cached_tokens": 1}}), None),
            (self._resp(None, calls=[self.CALL], finish="tool_calls"), None),
            (self._resp("ok"), None),
            (self._resp("ok2"), None),
            (self._resp("think", usage={"prompt_tokens": 1}), None),
            (self._resp("effort"), None),
            (self._resp(None, calls=[self.CALL, self.CALL2], finish="tool_calls"), None),
        ]
        seen = []

        def fake_post(base, key, payload, timeout=120):
            seen.append(payload)
            return script.pop(0)

        with mock.patch.object(cli_probe, "post", side_effect=fake_post):
            res = cli_probe.probe(self._p())
        checks = res["checks"]
        self.assertTrue(checks["plain"]["ok"])
        self.assertIn("prompt_tokens_details.cached_tokens", checks["plain"]["usage_paths"])
        self.assertTrue(checks["tools"]["ok"])
        self.assertTrue(checks["tools"]["arguments_is_str"])
        self.assertTrue(checks["tool_history_content_none"]["ok"])
        self.assertEqual(checks["tool_history_content_none"]["reply"], "ok")
        self.assertTrue(checks["tool_history_content_empty"]["ok"])
        self.assertTrue(checks["thinking_enabled"]["ok"])
        self.assertTrue(checks["reasoning_effort_high"]["ok"])
        self.assertTrue(checks["parallel"]["ok"])
        self.assertEqual(checks["parallel"]["count"], 2)
        self.assertEqual(len(seen), 7)
        self.assertEqual(seen[4]["thinking"], {"type": "enabled"})
        self.assertEqual(seen[5]["reasoning_effort"], "high")
        self.assertIsNone(seen[2]["messages"][1]["content"])
        self.assertEqual(seen[3]["messages"][1]["content"], "")

    def test_probe_plain_error_returns_early(self):
        with mock.patch.object(cli_probe, "post",
                               return_value=(None, {"http": 401, "body": "bad"})):
            res = cli_probe.probe(self._p())
        self.assertFalse(res["checks"]["plain"]["ok"])
        self.assertEqual(res["checks"]["plain"]["http"], 401)
        self.assertEqual(list(res["checks"]), ["plain"])

    def test_probe_tools_error_returns_early(self):
        script = [(self._resp("ok"), None), (None, {"error": "boom"})]
        with mock.patch.object(cli_probe, "post", side_effect=script):
            res = cli_probe.probe(self._p())
        self.assertTrue(res["checks"]["plain"]["ok"])
        self.assertFalse(res["checks"]["tools"]["ok"])
        self.assertIn("boom", res["checks"]["tools"]["error"])
        self.assertNotIn("thinking_enabled", res["checks"])

    def test_probe_no_calls_and_later_errors(self):
        script = [
            (self._resp("ok"), None),
            (self._resp(None, calls=[]), None),
            (None, {"error": "t-err"}),
            (None, {"error": "r-err"}),
            (None, {"error": "p-err"}),
        ]
        with mock.patch.object(cli_probe, "post", side_effect=script):
            res = cli_probe.probe(self._p())
        checks = res["checks"]
        self.assertIsNone(checks["tool_history_content_none"]["ok"])
        self.assertIn("note", checks["tool_history_content_none"])
        self.assertFalse(checks["thinking_enabled"]["ok"])
        self.assertIn("t-err", checks["thinking_enabled"]["error"])
        self.assertFalse(checks["reasoning_effort_high"]["ok"])
        self.assertFalse(checks["parallel"]["ok"])
        self.assertIn("p-err", checks["parallel"]["error"])

    def test_probe_cross_offline(self):
        provs = [
            {"name": "a", "base_url": "https://x.test/v1", "api_key": "k", "model": "m1"},
            {"name": "b", "base_url": "https://x.test/v1", "api_key": "k", "model": "m2"},
        ]
        script = [
            (self._resp(None, calls=[self.CALL], finish="tool_calls"), None),
            (self._resp("from a"), None),
            (None, {"http": 400, "body": "bad history"}),
        ]
        with mock.patch.object(cli_probe, "post", side_effect=script):
            rows = cli_probe.probe_cross(provs)
        self.assertEqual(len(rows), 1)
        self.assertTrue(rows[0]["m1_accepts_A_history"]["ok"])
        self.assertFalse(rows[0]["m2_accepts_A_history"]["ok"])


class SkillsSyncTests(unittest.TestCase):
    def test_skills_and_package_copies_identical(self):
        src = {p.name: p.read_bytes() for p in (ROOT / "skills").glob("*.md")}
        dst = {p.name: p.read_bytes() for p in (ROOT / "zc" / "skills_data").glob("*.md")}
        self.assertTrue(src)
        self.assertEqual(src, dst)
        script = ROOT / "scripts" / "sync_skills.py"
        self.assertTrue(script.is_file())
        rc = subprocess.run([sys.executable, str(script), "--check"],
                            cwd=str(ROOT), capture_output=True, text=True, timeout=30)
        self.assertEqual(rc.returncode, 0, rc.stdout + rc.stderr)


if __name__ == "__main__":
    unittest.main()
