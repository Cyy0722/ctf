"""pwnkit 命令行入口（CLI + JSON API + 本地前端工作台）。"""
from __future__ import annotations

import argparse
import json
import re
import shlex
import shutil
import os
import subprocess
import sys
from pathlib import Path

from .config import (
    Action,
    ConfigError,
    GlobalConfig,
    Module,
    load_global,
    load_modules,
    module_dir_abs,
)
from .runner import (GuardError, RunError, action_is_dangerous, build_plan,
                     effective_backend, execute, merge_binary, resolve_params,
                     tty_available)

EXIT_OK = 0
EXIT_TOOL = 1
EXIT_CONFIG = 2
EXIT_GUARD = 3

VERSION = "1.0"


# --------------------------------------------------------------------------- #
# 小工具
# --------------------------------------------------------------------------- #
def _project_root() -> Path:
    env = os.environ.get("PWNKIT_HOME")
    if env:
        return Path(env).resolve()
    return Path(__file__).resolve().parent.parent


def _load() -> tuple[GlobalConfig, dict[str, Module]]:
    cfg = load_global(_project_root())
    return cfg, load_modules(cfg)


def _fail(msg: str, code: int) -> int:
    print(f"错误: {msg}", file=sys.stderr)
    return code


def _kv_table(rows: list[tuple[str, str]], indent: str = "  ") -> str:
    if not rows:
        return ""
    width = max(len(r[0]) for r in rows)
    return "\n".join(f"{indent}{k.ljust(width)}  {v}" for k, v in rows)


def _parse_params(items: list[str]) -> dict[str, str]:
    out: dict[str, str] = {}
    for item in items:
        if "=" not in item:
            raise ConfigError(f"--param 需要 KEY=VALUE 形式，收到 {item!r}")
        k, v = item.split("=", 1)
        out[k.strip()] = v
    return out


# --------------------------------------------------------------------------- #
# list
# --------------------------------------------------------------------------- #
def cmd_list(args: argparse.Namespace) -> int:
    cfg, mods = _load()
    if args.json:
        payload = {
            "root": cfg.root,
            "modules": [
                {
                    "id": m.id,
                    "name": m.name,
                    "version": m.version,
                    "backend": m.backend,
                    "dir": m.dir,
                    "desc": m.desc,
                    "tags": m.tags,
                    "actions": [
                        {
                            "id": a.id,
                            "desc": a.desc,
                            "interactive": a.interactive,
                            "mutating": a.mutating,
                            "dangerous": action_is_dangerous(m.id, a),
                        }
                        for a in m.actions.values()
                    ],
                }
                for m in mods.values()
            ],
        }
        print(json.dumps(payload, ensure_ascii=False, indent=2))
        return EXIT_OK

    print(f"pwnkit {VERSION}  工具根目录: {cfg.root}  后端: WSL2 / 原生")
    print()
    for m in mods.values():
        exists = "ok" if Path(module_dir_abs(cfg, m)).is_dir() else "缺失!"
        print(f"■ {m.id:<11} {m.name} {m.version}  [{m.backend}/{exists}]")
        print(f"  {m.desc}")
        acts = "  ".join(
            f"{a.id}{'*' if a.interactive else ''}{'!' if a.mutating else ''}"
            f"{'^' if action_is_dangerous(m.id, a) else ''}"
            for a in m.actions.values()
        )
        print(f"  动作: {acts}")
        print()
    print("  * = 交互式（需在真实终端）   ! = 会写入工具目录，默认禁止")
    print("  ^ = 危险动作（API 默认禁止，需 --allow-dangerous）")
    print("  用 `pwnkit info <模块>` 看详情，`pwnkit run <模块>:<动作>` 运行。")
    return EXIT_OK


# --------------------------------------------------------------------------- #
# info
# --------------------------------------------------------------------------- #
def _action_dict(a: Action, mod_id: str = "") -> dict:
    return {
        "id": a.id,
        "desc": a.desc,
        "usage": a.usage,
        "cmd": a.cmd,
        "params": [
            {
                "name": p.name,
                "type": p.type,
                "required": p.required,
                "default": p.default,
                "choices": p.choices,
                "desc": p.desc,
            }
            for p in a.params
        ],
        "interactive": a.interactive,
        "mutating": a.mutating,
        "dangerous": action_is_dangerous(mod_id, a) if mod_id else bool(a.dangerous),
        "isolate": a.isolate,
        "cwd": a.cwd,
        "env": a.env,
        "timeout": a.timeout,
    }


def cmd_info(args: argparse.Namespace) -> int:
    cfg, mods = _load()
    mod = mods.get(args.module)
    if mod is None:
        return _fail(f"没有模块 {args.module}；可选：{', '.join(mods)}", EXIT_CONFIG)

    mdir = module_dir_abs(cfg, mod)
    if args.json:
        print(
            json.dumps(
                {
                    "id": mod.id,
                    "name": mod.name,
                    "version": mod.version,
                    "backend": mod.backend,
                    "dir": mdir,
                    "desc": mod.desc,
                    "tags": mod.tags,
                    "tools": mod.tools,
                    "actions": [_action_dict(a, mod.id) for a in mod.actions.values()],
                },
                ensure_ascii=False,
                indent=2,
            )
        )
        return EXIT_OK

    print(f"{mod.name} {mod.version}   (模块 {mod.id}, 后端 {mod.backend})")
    print(f"目录: {mdir}")
    print(mod.desc)
    if mod.tags:
        print(f"标签: {', '.join(mod.tags)}")
    print()
    print("启动器:")
    print(_kv_table([(k, str(Path(mdir) / v["launcher"])) for k, v in mod.tools.items()]))
    print()
    for a in mod.actions.values():
        flags = []
        if a.interactive:
            flags.append("交互式")
        if a.mutating:
            flags.append("会写入工具目录")
        if action_is_dangerous(mod.id, a):
            flags.append("危险动作（API 默认禁止）")
        if a.isolate:
            flags.append("沙箱副本")
        suffix = f"  ({', '.join(flags)})" if flags else ""
        print(f"▸ {mod.id}:{a.id}{suffix}")
        if a.desc:
            print(f"    {a.desc}")
        if a.usage:
            print(f"    例: {a.usage}")
        if a.params:
            print(
                _kv_table(
                    [
                        (
                            "--param " + p.name,
                            " ".join(
                                filter(
                                    None,
                                    [
                                        f"[{p.type}]",
                                        "必填" if p.required else f"默认={p.default}" if p.default else "可选",
                                        f"可选值: {', '.join(p.choices)}" if p.choices else "",
                                        p.desc,
                                    ],
                                )
                            ),
                        )
                        for p in a.params
                    ],
                    indent="      ",
                )
            )
        print()
    return EXIT_OK


# --------------------------------------------------------------------------- #
# run
# --------------------------------------------------------------------------- #
def _split_target(target: str) -> tuple[str, str]:
    if ":" in target:
        mod, act = target.split(":", 1)
        return mod, act
    return target, ""


def cmd_run(args: argparse.Namespace) -> int:
    cfg, mods = _load()
    mid, aid = _split_target(args.target)
    mod = mods.get(mid)
    if mod is None:
        return _fail(f"没有模块 {mid}；可选：{', '.join(mods)}", EXIT_CONFIG)

    if not aid:
        return _fail(
            f"请指定动作：pwnkit run {mid}:<动作>；可选：{', '.join(mod.actions)}", EXIT_CONFIG
        )
    action = mod.actions.get(aid)
    if action is None:
        return _fail(f"模块 {mid} 没有动作 {aid}；可选：{', '.join(mod.actions)}", EXIT_CONFIG)

    try:
        params = merge_binary(action, _parse_params(args.param), args.binary)
        values = resolve_params(action, params)
        if action.interactive and not tty_available():
            return _fail(
                f"{mod.id}:{action.id} 是交互式动作，需要真实终端（当前 stdin/stdout 不是 TTY）。\n"
                f"  在终端里直接跑：pwnkit run {mod.id}:{action.id}"
                + (f" -b {args.binary}" if args.binary else ""),
                EXIT_CONFIG)
        # 没给 --allow-write 时传 None，让配置里的 allow_mutating / PWNKIT_ALLOW_MUTATING 生效
        plan = build_plan(cfg, mod, action, values, args.binary, args.raw,
                          allow_mutating=True if getattr(args, "allow_write", False) else None)
        if args.timeout is not None and args.timeout < 0:
            return _fail("--timeout 不能为负（0 表示用默认值）", EXIT_CONFIG)
        if args.timeout:                     # 0 表示用默认值，不覆盖
            plan.timeout = args.timeout
        if args.json:
            plan.interactive = False
    except GuardError as exc:
        print(str(exc), file=sys.stderr)
        return EXIT_GUARD
    except (ConfigError, RunError) as exc:
        return _fail(str(exc), EXIT_CONFIG)

    if args.dry_run or args.print_cmd:
        if args.json:
            print(json.dumps(plan.as_dict(), ensure_ascii=False, indent=2))
        else:
            for note in plan.notes:
                print(f"# {note}")
            print(f"# backend : {plan.backend}")
            print(f"# cwd     : {plan.display_cwd or plan.cwd}")
            for k, v in plan.env.items():
                print(f"# env     : {k}={v}")
            print(plan.command_line())
        return EXIT_OK

    try:
        result = execute(plan, keep_scratch=args.keep_scratch)
    except RunError as exc:
        return _fail(str(exc), EXIT_TOOL)

    if args.json:
        print(json.dumps(result.as_dict(), ensure_ascii=False, indent=2))
    else:
        for note in plan.notes:
            print(f"# {note}", file=sys.stderr)
        if result.stdout:
            sys.stdout.write(result.stdout)
            if not result.stdout.endswith("\n"):
                sys.stdout.write("\n")
        if result.stderr:
            sys.stderr.write(result.stderr)
            if not result.stderr.endswith("\n"):
                sys.stderr.write("\n")
        if not result.ok:
            print(
                f"[pwnkit] {mid}:{aid} 退出码 {result.exit_code}，耗时 {result.duration:.2f}s",
                file=sys.stderr,
            )
    return EXIT_OK if result.ok else EXIT_TOOL


# --------------------------------------------------------------------------- #
# doctor
# --------------------------------------------------------------------------- #
# --------------------------------------------------------------------------- #
# doctor 的失败分类（审计第 20 条：以前只取 stderr 最后一行、截 110 字，
# "被策略拦截"和"工具真报错"在输出里长得一样，用户看不出该动哪）
# --------------------------------------------------------------------------- #
FAIL_HINTS = {
    "blocked": (
        "被安全策略拦截（不是配置问题）：WorkBuddy → 设置 → 安全中心 → 命令安全 → "
        "程序黑名单 → 移除对应程序",
        "证据层不受影响：pwnkit brief -b <题目> 仍可用",
    ),
    "missing": ("缺少可执行文件或 WSL 发行版：Windows 上执行 wsl --install，或跑包内 setup-wsl.ps1",
                "也可检查 config/pwnkit.toml 里的 [backend].wsl_exe"),
    "timeout": ("命令 60 秒未返回：先手动跑一次同一条命令，确认不是卡在等输入",
                "只读版本号却超时，通常是 WSL 实例坏了：wsl --shutdown 后重试"),
    "pyerror": ("脚本自己抛异常（看 stderr 的 Traceback）：多半是参数或依赖问题，不是环境问题",
                "把 stderr 完整贴出来比只留最后一行有用"),
    "exit": ("命令正常启动但退出码非零：看 stderr 里工具的原始报错",
             "常见原因：版本参数不兼容、缺少 cpp 工具链、license 未配置"),
    "missing_launcher": ("启动器/脚本不存在：检查模块 [tools] 的 launcher 名与 dir",
                         "工具没装在工具根目录时，按 README 对应小节补齐"),
    "other": ("未归类的失败，见原始输出", ""),
}

BLOCKED_PAT = re.compile(r"(?i)(access is denied|被策略|黑名单|blocked by|not permitted|"
                         r"operation not permitted|permission denied)")
PYERR_PAT = re.compile(r"Traceback \(most recent call last\)")


def classify_failure(argv: list[str], returncode: int | None, text: str,
                     exc: BaseException | None = None) -> tuple[str, str]:
    """返回 (reason, hint)。reason 取值见 FAIL_HINTS。"""
    blob = f"{text}\n{exc}" if exc else text
    if isinstance(exc, PermissionError):
        return "blocked", " ".join(FAIL_HINTS["blocked"])
    if isinstance(exc, FileNotFoundError):
        return "missing", " ".join(FAIL_HINTS["missing"])
    if isinstance(exc, subprocess.TimeoutExpired):
        return "timeout", " ".join(FAIL_HINTS["timeout"])
    if isinstance(exc, RunError) and any(k in str(exc) for k in ("不存在", "找不到", "not found")):
        # 这条是"模块的 launcher 找不到"，不是"没装 WSL"，别给错处置
        return "missing_launcher", ("启动器/脚本不存在：检查该模块 [tools] 里的 launcher 文件名与 dir",
                                    "工具没装在工具根目录时，按 README 对应小节补齐即可")
    if BLOCKED_PAT.search(blob):
        return "blocked", " ".join(FAIL_HINTS["blocked"])
    if PYERR_PAT.search(blob):
        return "pyerror", " ".join(FAIL_HINTS["pyerror"])
    if "command not found" in blob or "No such file or directory" in blob:
        return "missing", " ".join(FAIL_HINTS["missing"])
    if returncode not in (0, None):
        return "exit", " ".join(FAIL_HINTS["exit"])
    return "other", ""


def cmd_doctor(args: argparse.Namespace) -> int:
    cfg, mods = _load()
    rows: list[dict] = []

    def _decode(raw: bytes) -> str:
        # wsl.exe 的部分输出是 UTF-16LE（满屏 \x00），按 UTF-8 解会得到 "U b u n t u"
        if raw.count(b"\x00") > len(raw) // 4:
            return raw.decode("utf-16-le", "replace").strip("\x00").strip()
        return raw.decode("utf-8", "replace").strip()

    def probe(name: str, argv: list[str], backend: str, cwd: str | None = None, env=None) -> None:
        shown = " ".join(shlex.quote(a) for a in argv)
        try:
            proc = subprocess.run(
                argv, cwd=cwd, env={**os.environ, **(env or {})}, capture_output=True, timeout=60
            )
            out_text = _decode(proc.stdout or b"")
            err_text = _decode(proc.stderr or b"")
            text = out_text if proc.returncode == 0 and out_text else err_text or out_text
            lines = [ln for ln in text.splitlines() if ln.strip()]
            if proc.returncode == 0:
                rows.append({"name": name, "ok": True, "backend": backend, "cmd": shown,
                             "detail": (lines[0] if lines else "")[:110]})
                return
            reason, hint = classify_failure(argv, proc.returncode, f"{err_text}\n{out_text}")
            head = (lines[0] if lines else "")[:80]
            tail = (lines[-1] if lines else "")[:80]
            detail = f"退出码 {proc.returncode} · {reason}: {tail or head}"
            rows.append({"name": name, "ok": False, "backend": backend, "cmd": shown,
                         "reason": reason, "hint": hint, "detail": detail[:140],
                         "stderr": err_text[-1200:] or out_text[-1200:]})
        except BaseException as exc:  # noqa: BLE001 - 诊断要吞掉一切
            reason, hint = classify_failure(argv, None, "", exc)
            rows.append({"name": name, "ok": False, "backend": backend, "cmd": shown,
                         "reason": reason, "hint": hint,
                         "detail": f"{reason}: {type(exc).__name__}: {exc}"[:140],
                         "stderr": f"{type(exc).__name__}: {exc}"[-1200:]})

    root_ok = Path(cfg.root).is_dir()
    rows.append(
        {
            "name": "工具根目录",
            "ok": root_ok,
            "detail": cfg.root if root_ok else f"不存在: {cfg.root}",
            "backend": "-",
        }
    )

    if any(m.backend == "wsl" for m in mods.values()):
        probe("WSL", [cfg.wsl_exe, "-l", "-q"], "wsl")
        # 堆利用高度依赖本地 glibc：≥2.32 的 tcache 有 safe-linking，经典手法会失效
        probe("glibc（堆行为前提）", [cfg.wsl_exe, "bash", "-c", "ldd --version | head -1"], "wsl")

    targets = [mods[m] for m in args.modules if m in mods] if args.modules else list(mods.values())
    for mod in targets:
        mdir = module_dir_abs(cfg, mod)
        # native 模块（如 IDA）只能在 Windows 侧跑；Linux/WSL 里跑 doctor 时标 SKIP 而不是 FAIL
        if mod.backend == "native" and os.name != "nt":
            for cname in mod.checks:
                rows.append({"name": f"{mod.id}.{cname}", "ok": True, "skipped": True,
                             "detail": "需在 Windows 侧运行（native 模块，Linux 下跳过）",
                             "backend": mod.backend})
            continue
        for cname, ccmd in mod.checks.items():
            if not Path(mdir).is_dir():
                rows.append(
                    {"name": f"{mod.id}.{cname}", "ok": False, "detail": "模块目录缺失",
                     "backend": mod.backend}
                )
                continue
            try:
                dummy = Action(id="check", cmd=ccmd)
                plan = build_plan(cfg, mod, dummy, {}, None, [])
                probe(f"{mod.id}.{cname}", plan.argv, mod.backend, plan.cwd, plan.env)
            except BaseException as exc:  # noqa: BLE001 - 诊断要吞掉一切
                reason, hint = classify_failure(list(ccmd), None, "", exc)
                rows.append({
                    "name": f"{mod.id}.{cname}", "ok": False, "backend": mod.backend,
                    "reason": reason, "hint": hint,
                    "cmd": " ".join(shlex.quote(str(a)) for a in ccmd),
                    "detail": f"{reason}: {type(exc).__name__}: {exc}"[:140],
                    "stderr": f"{type(exc).__name__}: {exc}"[-1200:],
                })

    if args.json:
        print(json.dumps({"root": cfg.root, "checks": rows}, ensure_ascii=False, indent=2))
    else:
        print(f"pwnkit doctor — 根目录 {cfg.root}\n")
        for r in rows:
            mark = "SKIP" if r.get("skipped") else ("OK  " if r["ok"] else "FAIL")
            print(f"  [{mark}] {r['name']:<22} {r['detail']}")
            if not r["ok"] and getattr(args, "verbose", False):
                if r.get("cmd"):
                    print(f"         $ {r['cmd']}")
                for ln in (r.get("stderr") or "").splitlines()[:8]:
                    if ln.strip():
                        print(f"         | {ln.rstrip()[:120]}")
        bad = [r for r in rows if not r["ok"]]
        skipped = sum(1 for r in rows if r.get("skipped"))
        total = len(rows) - skipped
        print()
        print(f"  {total - len(bad)}/{total} 项通过" + (f"（{skipped} 项跳过）" if skipped else ""))
        reasons = {r.get("reason") for r in bad if r.get("reason")}
        if reasons:
            print()
            print("  失败原因分类：")
            for reason in sorted(reasons):
                names = [r["name"] for r in bad if r.get("reason") == reason]
                hint = FAIL_HINTS.get(reason, ("", ""))[0]
                print(f"    {reason:<8} {', '.join(names)}")
                if hint:
                    print(f"             {hint}")
                    for extra in FAIL_HINTS.get(reason, ("", ""))[1:]:
                        if extra:
                            print(f"             {extra}")
            print("  加 --verbose 看每条失败的完整 stderr 与命令。")
        elif bad:
            print("  失败项不影响模块加载，只是该动作跑不起来；检查对应目录/后端。")
    return EXIT_OK if not any(not r["ok"] for r in rows) else EXIT_TOOL


# --------------------------------------------------------------------------- #
# brief（证据采集，不依赖 WSL）
# --------------------------------------------------------------------------- #
def cmd_brief(args: argparse.Namespace) -> int:
    from .evidence import brief as brief_mod
    from .evidence import batch as batch_mod

    if args.corpus:
        return batch_mod.run(args.corpus, args.limit, args.out)

    if not args.binary:
        return _fail("需要 -b/--bin 指定目标文件，或用 --corpus 指定题库目录", EXIT_CONFIG)

    b = brief_mod.build(args.binary, args.libc, auto_libc=not args.no_auto_libc)
    if args.format == "json":
        text = brief_mod.render_json(b)
    elif args.format == "prompt":
        text = brief_mod.render_prompt(b)
    else:
        text = brief_mod.render_md(b)

    if args.out:
        out = Path(args.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text + "\n", encoding="utf-8")
        print(f"已写入 {out}")
    else:
        print(text)
    return EXIT_OK if not b.binary.errors else EXIT_TOOL


# --------------------------------------------------------------------------- #
# paths
# --------------------------------------------------------------------------- #
def cmd_paths(args: argparse.Namespace) -> int:
    cfg, mods = _load()
    if args.json:
        print(json.dumps({**cfg.display(), "project_root": str(cfg.project_root)},
                         ensure_ascii=False, indent=2))
        return EXIT_OK
    print("全局配置（config/pwnkit.toml，可用环境变量覆盖）")
    print(_kv_table(list(cfg.display().items())))
    print()
    print("模块目录")
    print(_kv_table([(m.id, f"{module_dir_abs(cfg, m)}  [{m.backend}]") for m in mods.values()]))
    return EXIT_OK


# --------------------------------------------------------------------------- #
# api
# --------------------------------------------------------------------------- #
def cmd_env(args: argparse.Namespace) -> int:
    """列出工具链可用性，并给出 PATH 包装的用法。"""
    cfg, mods = _load()
    tools = ["gdb", "gdb-pwndbg", "gdb-gef", "gdb-peda", "pwn", "checksec",
             "ropgadget", "one_gadget", "libcdb", "strace", "seccomp-tools",
             "gcc", "nasm", "patchelf", "ruby", "python3"]
    found: dict[str, str] = {}
    if os.name == "nt":
        inner = " ; ".join(f'printf "%s=%s\n" {t} "$(command -v {t} 2>/dev/null)"' for t in tools)
        r = subprocess.run([cfg.wsl_exe, "bash", "-c", inner], capture_output=True, text=True,
                           errors="replace", timeout=60)
        for line in r.stdout.splitlines():
            k, _, v = line.partition("=")
            if v:
                found[k] = v
    else:
        for t in tools:
            path = shutil.which(t)
            if path:
                found[t] = path
    backends = sorted({effective_backend(m.backend) for m in mods.values()})
    if getattr(args, "json", False):
        print(json.dumps({"root": cfg.root, "backends": backends, "tools": found},
                         ensure_ascii=False, indent=2))
        return EXIT_OK
    print(f"pwnkit 根目录 {cfg.root}   后端 {', '.join(backends)}")
    print("\n工具链：")
    for t in tools:
        print(f"  {t:<14} {found.get(t, '缺失')}")
    print("\n使用方式：")
    env_sh = str(Path(cfg.root) / "env.sh")
    bin_dir = str(Path(cfg.root) / "bin")
    print(f"  source '{env_sh}'        # 当前 shell 里加别名/函数（自带，不依赖 /mnt/d/pwn）")
    print(f"  或把 '{bin_dir}' 加进 PATH（gdb / pwn / checksec / ropgadget / libcdb / one_gadget / seccomp-tools）")
    print("\n性能提示：pwntools:asm 每次约 0.8s（起 as+ld）；批量用 pwntools:asm-batch，"
          "循环里别反复 asm()。")
    return EXIT_OK


def cmd_api(args: argparse.Namespace) -> int:
    from .api import serve

    cfg, mods = _load()
    host = args.host or cfg.api_host
    port = args.port or cfg.api_port
    serve(cfg, mods, host, port,
          token=getattr(args, "token", None),
          allow_remote=bool(getattr(args, "allow_remote", False)),
          allow_dangerous=bool(getattr(args, "allow_dangerous", False)))
    return EXIT_OK


def cmd_ui(args: argparse.Namespace) -> int:
    """启动本地工作台（API + 前端页面），并尝试用系统浏览器打开。"""
    import threading
    import time as _time
    import webbrowser

    from .api import serve

    cfg, mods = _load()
    host = args.host or cfg.api_host
    port = args.port or cfg.api_port
    shown_host = "127.0.0.1" if host in ("0.0.0.0", "::", "") else host
    url = f"http://{shown_host}:{port}/"
    if not getattr(args, "no_browser", False):
        def _open() -> None:
            _time.sleep(0.8)
            try:
                webbrowser.open(url)
            except Exception:  # noqa: BLE001
                pass
        threading.Thread(target=_open, daemon=True).start()
    # 工作台是给操作员本人用的：默认放行"危险动作"（exp 脚本 / gdb:batch 等），
    # 因为 token 只在同源页面里注入 + Host/Origin 校验；想收紧就加 --safe。
    allow_danger = bool(getattr(args, "allow_dangerous", False)) or not bool(getattr(args, "safe", False))
    print(f"  [ui] 工作台地址 {url}")
    if allow_danger:
        print("  [ui] 危险动作：已放行（exp / gdb:batch / seccomp:dump 等；加 --safe 可收紧）")
    serve(cfg, mods, host, port,
          token=getattr(args, "token", None),
          allow_remote=bool(getattr(args, "allow_remote", False)),
          allow_dangerous=allow_danger)
    return EXIT_OK


# --------------------------------------------------------------------------- #
# parser
# --------------------------------------------------------------------------- #
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="pwnkit",
        description="pwnkit — pwn 工具集：证据层 brief + 执行层模块 + CLI + 本地 JSON API + 前端工作台（pwnkit ui）",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "示例:\n"
            "  pwnkit list\n"
            "  pwnkit info pwntools\n"
            "  pwnkit run pwntools:checksec -b ./chall\n"
            "  pwnkit run gdb:debug -b ./chall -- -ex \"b main\"\n"
            "  pwnkit run ropgadget:search -b ./chall -p only=\"pop|ret\"\n"
            "  pwnkit run one_gadget:list -p libc=/lib/x86_64-linux-gnu/libc.so.6 -p level=2\n"
            "  pwnkit run libcdb:find -p symbol=printf -p offset=0x64e10\n"
            "  pwnkit run ida:analyze -b ./chall\n"
            "  pwnkit brief -b ./chall\n"
            "  pwnkit brief -b ./chall --format prompt -o brief.txt\n"
            "  pwnkit brief --corpus D:////ctf////files --limit 50 -o report.json\n"
            "  pwnkit api --port 8765\n"
            "  pwnkit ui                    # 起服务并打开前端工作台\n"
        ),
    )
    p.add_argument("-v", "--version", action="version", version=f"pwnkit {VERSION}")
    sub = p.add_subparsers(dest="cmd", required=True)

    sp = sub.add_parser("list", help="列出所有模块")
    sp.add_argument("--json", action="store_true")
    sp.set_defaults(func=cmd_list)

    sp = sub.add_parser("info", help="查看模块详情 / 动作 / 参数")
    sp.add_argument("module")
    sp.add_argument("--json", action="store_true")
    sp.set_defaults(func=cmd_info)

    sp = sub.add_parser("run", help="运行某个模块的某个动作：run <模块>:<动作>")
    sp.add_argument("target", help="形如 gdb:debug")
    sp.add_argument("-b", "--bin", dest="binary", help="目标二进制 / libc 路径")
    sp.add_argument("-p", "--param", action="append", default=[], metavar="K=V",
                    help="动作参数，可重复")
    sp.add_argument("--timeout", type=int, help="超时秒数；0 表示用动作默认值")
    sp.add_argument("--json", action="store_true", help="输出 JSON 结果")
    sp.add_argument("--dry-run", action="store_true", help="只打印将要执行的命令")
    sp.add_argument("--print-cmd", action="store_true", help="同 --dry-run")
    sp.add_argument("--allow-write", action="store_true", help="允许执行会写入工具目录的动作")
    sp.add_argument("--keep-scratch", action="store_true", help="保留隔离分析的临时目录")
    sp.set_defaults(func=cmd_run, raw=[])

    sp = sub.add_parser("doctor", help="自检：工具是否可执行")
    sp.add_argument("modules", nargs="*", help="只检查这些模块")
    sp.add_argument("--json", action="store_true")
    sp.add_argument("--verbose", action="store_true",
                    help="失败项展开完整命令与 stderr（默认只看分类和处置）")
    sp.set_defaults(func=cmd_doctor)

    sp = sub.add_parser("brief", help="采集证据：事实 / 未知 / 假设（纯静态，不需要 WSL）")
    sp.add_argument("-b", "--bin", dest="binary", help="目标二进制")
    sp.add_argument("--libc", help="配套 libc（默认自动找同目录 libc.so.6）")
    sp.add_argument("--no-auto-libc", action="store_true", help="不自动查找同目录 libc")
    sp.add_argument("--format", default="md", choices=["md", "json", "prompt"],
                    help="md=人读，json=程序用，prompt=直接贴给 AI")
    sp.add_argument("-o", "--out", help="写入文件")
    sp.add_argument("--corpus", help="批量模式：对整个目录跑（用于回归测试）")
    sp.add_argument("--limit", type=int, help="批量模式限制文件数")
    sp.set_defaults(func=cmd_brief)

    sp = sub.add_parser("paths", help="显示路径与全局配置")
    sp.add_argument("--json", action="store_true")
    sp.set_defaults(func=cmd_paths)

    sp = sub.add_parser("env", help="工具链可用性 + PATH 包装用法")
    sp.add_argument("--json", action="store_true")
    sp.set_defaults(func=cmd_env)

    sp = sub.add_parser("api", help="启动本地 JSON API + 前端工作台（浏览器访问 http://127.0.0.1:8765/）")
    sp.add_argument("--host", help="默认 127.0.0.1；改成 0.0.0.0 前请先想清楚")
    sp.add_argument("--port", type=int)
    sp.add_argument("--token", help="固定令牌（默认随机生成并存入 ~/.pwnkit/api-token）")
    sp.add_argument("--allow-remote", action="store_true",
                    help="允许非本机 Host/Origin（等于放开跨站与 rebinding 防护）")
    sp.add_argument("--allow-dangerous", action="store_true",
                    help="允许通过 API 触发 exec/script/gdb/ida 等任意代码执行动作")
    sp.set_defaults(func=cmd_api)

    sp = sub.add_parser("ui", help="启动工作台并自动打开浏览器（API + 前端页面，最常用）")
    sp.add_argument("--host", help="默认 127.0.0.1")
    sp.add_argument("--port", type=int)
    sp.add_argument("--token", help="固定令牌（默认用 ~/.pwnkit/api-token）")
    sp.add_argument("--allow-remote", action="store_true",
                    help="允许非本机 Host/Origin（不建议）")
    sp.add_argument("--allow-dangerous", action="store_true",
                    help="允许通过工作台触发 gdb:batch / seccomp:dump / pwntools:exec 等危险动作（ui 默认已放行）")
    sp.add_argument("--safe", action="store_true",
                    help="收紧：工作台里禁掉危险动作（gdb:batch / pwntools:script / seccomp:dump 等）")
    sp.add_argument("--no-browser", action="store_true", help="只起服务，不自动开浏览器")
    sp.set_defaults(func=cmd_ui)

    return p


def _fix_raw(args: argparse.Namespace, argv: list[str]) -> None:
    """不再改 os.environ。

    以前这里写 PWNKIT_ALLOW_MUTATING=1，而 runner 会把整个 os.environ 复制给子进程，
    于是 pwntools:script 里再调 pwnkit 时写保护默认就是开的（--allow-write 的副作用
    被"继承"了）。现在改成按调用传参，见 cmd_run。
    """
    return None


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    head, sep, tail = _split_dashdash(argv)
    parser = build_parser()
    try:
        args = parser.parse_args(head)
    except SystemExit as exc:
        return int(exc.code or 0)
    if sep and hasattr(args, "raw"):
        args.raw = tail
    _fix_raw(args, argv)
    try:
        return int(args.func(args) or 0)
    except ConfigError as exc:
        return _fail(str(exc), EXIT_CONFIG)


def _split_dashdash(argv: list[str]) -> tuple[list[str], bool, list[str]]:
    if "--" in argv:
        i = argv.index("--")
        return argv[:i], True, argv[i + 1:]
    return argv, False, []


if __name__ == "__main__":
    raise SystemExit(main())
