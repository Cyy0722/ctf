"""命令模板渲染 + 执行。

一个动作的执行分三步：
  1. 校验参数、套用默认值（Param）
  2. 把 {binary} {root} {dir} {tools} {launcher:xx} 等占位符替换成目标后端路径
  3. 按后端（wsl / native）包装成真实 argv，然后执行

安全约束（对应"不要动 D:\\pwn"）：
  * mutating 动作默认拒绝执行，除非显式 --allow-write 或配置里打开
  * isolate 动作会把目标二进制复制到临时目录再分析，产物不会落回 D:\\pwn
"""
from __future__ import annotations

import os
import re
import shlex
import shutil
import subprocess
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .config import Action, ConfigError, GlobalConfig, Module
from .paths import is_win_abs, to_backend, to_native_exe

# 这些动作等价于"任意代码执行 / 任意 GUI 操作"，API 默认不给（与模块 TOML 的 dangerous 取并集）
DANGEROUS_ACTIONS = {
    ("pwntools", "exec"),
    ("pwntools", "script"),
    ("pwntools", "repl"),
    ("gdb", "debug"),
    ("gdb", "attach"),
    ("gdb", "server"),
    ("ida", "gui"),
}


def action_is_dangerous(mod_id: str, action: Action) -> bool:
    return bool(action.dangerous or (mod_id, action.id) in DANGEROUS_ACTIONS)


class GuardError(Exception):
    """被安全策略拦住（例如会写入 D:\\pwn 的动作）。"""


class RunError(Exception):
    """执行层面的错误。"""


_LAUNCHER = re.compile(r"^\{launcher:([A-Za-z0-9_.\-]+)\}$")


class _Ctx(dict):
    def __missing__(self, key: str) -> str:
        raise ConfigError(
            f"命令模板引用了未知占位符 {{{key}}}，可用：{', '.join(sorted(self))}"
        )


@dataclass
class Plan:
    module: str
    action: str
    backend: str
    argv: list[str]
    cwd: str | None
    env: dict[str, str]
    interactive: bool
    timeout: int | None
    mutating: bool
    mutating_allowed: bool = False
    notes: list[str] = field(default_factory=list)
    cleanup: list[Path] = field(default_factory=list)
    display_cwd: str | None = None

    def command_line(self) -> str:
        return " ".join(shlex.quote(a) for a in self.argv)

    def as_dict(self) -> dict[str, Any]:
        return {
            "module": self.module,
            "action": self.action,
            "backend": self.backend,
            "argv": self.argv,
            "cwd": self.display_cwd or self.cwd,
            "env": self.env,
            "interactive": self.interactive,
            "timeout": self.timeout,
            "mutating": self.mutating,
            "notes": self.notes,
        }


@dataclass
class Result:
    ok: bool
    exit_code: int
    stdout: str
    stderr: str
    duration: float
    plan: Plan

    def as_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "exit_code": self.exit_code,
            "duration": round(self.duration, 3),
            "stdout": self.stdout,
            "stderr": self.stderr,
            "plan": self.plan.as_dict(),
        }


# --------------------------------------------------------------------------- #
# 参数处理
# --------------------------------------------------------------------------- #
def merge_binary(action: Action, given: dict[str, str], binary: str | None) -> dict[str, str]:
    """--bin 的值自动填进声明的 binary 参数，省得两边都写。"""
    if binary and action.param("binary") is not None and not given.get("binary"):
        merged = dict(given)
        merged["binary"] = binary
        return merged
    return given


def resolve_params(action: Action, given: dict[str, str]) -> dict[str, str]:
    for key in given:
        if action.param(key) is None:
            known = ", ".join(p.name for p in action.params) or "(无)"
            raise ConfigError(f"动作 {action.id} 不认识参数 --param {key}；可用参数：{known}")

    values: dict[str, str] = {}
    missing: list[str] = []
    for p in action.params:
        val = given.get(p.name, p.default)
        if val is None or val == "":
            if p.required:
                missing.append(p.name)
            continue
        if p.type == "int":
            try:
                int(str(val))
            except ValueError:
                raise ConfigError(f"参数 {p.name} 需要整数，收到 {val!r}") from None
        if p.choices and str(val) not in p.choices:
            raise ConfigError(f"参数 {p.name} 只能是 {p.choices}，收到 {val!r}")
        values[p.name] = str(val)

    if missing:
        raise ConfigError(
            f"动作 {action.id} 缺少必填参数：{', '.join('--param ' + m + '=...' for m in missing)}"
        )
    return values


# --------------------------------------------------------------------------- #
# 构造执行计划
# --------------------------------------------------------------------------- #
WSL_BLOCKED_HINT = (
    "wsl.exe 被安全策略拦截（WinError 5 拒绝访问）。\n"
    "  解除：WorkBuddy → 设置 → 安全中心 → 命令安全 → 程序黑名单，移除 wsl.exe\n"
    "  或换一个可用的发行版入口：把 config/pwnkit.toml 的 [backend].wsl_exe 指到允许的程序\n"
    "  不需要 WSL 的替代：pwnkit brief（证据层纯 Python）"
)


def effective_backend(backend: str) -> str:
    """在 Linux/macOS 上，wsl 后端没有意义，直接本地执行。

    PWNKIT_BACKEND=local 可强制本地（比如 WSL 里跑、或在 Windows 上调试 local 路径）。
    """
    if os.environ.get("PWNKIT_BACKEND", "").strip().lower() == "local":
        return "local"
    if backend == "wsl" and os.name != "nt":
        return "local"
    return backend


def build_plan(
    cfg: GlobalConfig,
    mod: Module,
    action: Action,
    params: dict[str, str],
    binary: str | None,
    raw_args: list[str],
    allow_mutating: bool | None = None,
) -> Plan:
    # allow_mutating 为 None 时才回落到进程级配置；API 一律按请求传，避免一次请求永久解闸
    allowed = cfg.allow_mutating if allow_mutating is None else allow_mutating
    if action.mutating and not allowed:
        raise GuardError(
            f"动作 {mod.id}:{action.id} 会写入工具目录（{cfg.root}），默认被禁止。\n"
            "  该操作不会自动执行，确认要写时加 --allow-write（或设 PWNKIT_ALLOW_MUTATING=1）。"
        )

    notes: list[str] = []
    cleanup: list[Path] = []
    backend = effective_backend(mod.backend)
    module_dir = str(Path(cfg.root) / mod.dir)

    binary = _abs_if_exists(binary or params.get("binary"))
    for key, val in list(params.items()):
        params[key] = _abs_if_exists(val)
    if action.isolate and binary:
        binary, scratch = _isolate(binary, cfg, mod)
        cleanup.append(scratch)
        # 必须回写：动作若声明了 binary 参数，下面按 params 渲染时会覆盖 ctx["binary"]，
        # 不写回就会拿到"原始路径"，等于隔离白做了（产物可能落回题目目录）
        params["binary"] = binary
        notes.append(f"已在临时沙箱中分析副本：{binary}（原文件未被修改）")

    # ---- 占位符上下文（值统一按后端形式给出）----
    ctx = _Ctx()
    ctx["root"] = to_backend(cfg.root, backend) or ""
    ctx["dir"] = to_backend(module_dir, backend) or ""
    ctx["tools"] = to_backend(str(cfg.tools_dir), backend) or ""
    if binary:
        ctx["binary"] = to_backend(binary, backend) or ""
        parent = str(Path(binary).parent)
        ctx["binary_dir"] = to_backend(parent, backend) or ""
        ctx["binary_name"] = Path(binary).name
        if is_win_abs(binary) and not Path(binary).exists():
            notes.append(f"提示：{binary} 在 Windows 侧不存在，仍交给后端解析")
    for p in action.params:
        if p.name in params:
            ctx[p.name] = to_backend(params[p.name], backend) if p.type == "path" else params[p.name]

    argv = _render(action.cmd, ctx, mod, module_dir, backend, raw_args)

    # ---- wsl 后端：.sh 启动器要显式走 bash ----
    if backend == "wsl":
        if argv and argv[0].endswith(".sh"):
            argv = ["bash"] + argv

    cwd = _resolve_cwd(action, binary, params, module_dir, cleanup)
    env = {k: _render_one(v, ctx) for k, v in mod.env.items()}
    env.update({k: _render_one(v, ctx) for k, v in action.env.items()})

    # ---- 组装真实命令行 ----
    if backend == "wsl":
        real_argv = _wrap_wsl(cfg, argv, cwd, env)
        real_cwd = None
        real_env: dict[str, str] = {}
    else:
        real_argv = argv
        real_cwd = cwd
        real_env = env

    timeout = action.timeout if action.timeout is not None else cfg.default_timeout

    plan = Plan(
        mutating=action.mutating,
        mutating_allowed=allowed,
        module=mod.id,
        action=action.id,
        backend=backend,
        argv=real_argv,
        cwd=real_cwd,
        env=real_env,
        interactive=action.interactive,
        timeout=timeout,
        notes=notes,
        cleanup=cleanup,
    )
    plan.display_cwd = to_backend(cwd, backend) if cwd else None
    return plan


def _abs_if_exists(p: str | None) -> str | None:
    """存在的路径转绝对路径：cwd 是绝对的，参数就不能还是相对。"""
    if not p:
        return p
    if p.startswith("/"):
        return p            # WSL 侧绝对路径，交给后端原样使用
    path = Path(p)
    try:
        if path.exists():
            return str(path.resolve())
    except OSError:
        pass
    return p


def _render(
    cmd: list[str],
    ctx: _Ctx,
    mod: Module,
    module_dir: str,
    backend: str,
    raw_args: list[str],
) -> list[str]:
    out: list[str] = []
    for token in cmd:
        if token == "{@}":
            out.extend(_abs_if_exists(a) or a for a in raw_args)
            continue
        m = _LAUNCHER.match(token)
        if m:
            out.append(_launcher_path(mod, module_dir, m.group(1), backend))
            continue
        out.append(_render_one(token, ctx))
    if any("{binary}" in t for t in cmd) and "binary" not in ctx:
        raise ConfigError(f"模块 {mod.id} 的该动作需要 --bin/--param binary=... 指定目标文件")
    return out


def _render_one(token: str, ctx: _Ctx) -> str:
    if "{" not in token:
        return token
    return token.format_map(ctx)


def _launcher_path(mod: Module, module_dir: str, tool: str, backend: str) -> str:
    info = mod.tools.get(tool)
    if info is None:
        raise ConfigError(
            f"模块 {mod.id} 里没有工具 {tool}；已声明：{', '.join(sorted(mod.tools)) or '(空)'}"
        )
    raw = str(Path(module_dir) / info["launcher"])
    if not Path(raw).exists():
        raise RunError(f"启动器不存在：{raw}")
    if backend == "native":
        # exe 必须给 Linux 路径（.exe 走 interop）；参数路径才翻成 Windows 形式
        return to_native_exe(raw) or raw
    return to_backend(raw, backend) or raw


def _resolve_cwd(
    action: Action,
    binary: str | None,
    params: dict[str, str],
    module_dir: str,
    cleanup: list[Path],
) -> str | None:
    mode = action.cwd
    if mode == "binary":
        return str(Path(binary).parent.resolve()) if binary else module_dir
    if mode == "script":
        script = params.get("script")
        return str(Path(script).parent.resolve()) if script else module_dir
    if mode == "module":
        return module_dir
    if mode == "home":
        return str(Path.home())
    if mode == "scratch":
        isolated = [p for p in cleanup if p.is_dir()]
        if isolated:
            return str(isolated[0])
        scratch_dir = Path(tempfile.mkdtemp(prefix="pwnkit-run-"))
        cleanup.append(scratch_dir)      # 否则 execute 的 finally 不会删，反复跑会攒垃圾
        return str(scratch_dir)
    return None


def _wrap_wsl(cfg: GlobalConfig, argv: list[str], cwd: str | None, env: dict[str, str]) -> list[str]:
    inner = shlex.join(argv)
    if env:
        inner = "env " + " ".join(f"{k}={shlex.quote(v)}" for k, v in env.items()) + " " + inner
    if cwd:
        inner = f"cd {shlex.quote(to_backend(cwd, 'wsl'))} && exec {inner}"
    else:
        inner = "exec " + inner
    wrapper = [cfg.wsl_exe]
    if cfg.wsl_distro:
        wrapper += ["-d", cfg.wsl_distro]
    wrapper += ["bash", "-c", inner]
    return wrapper


def _isolate(binary: str, cfg: GlobalConfig, mod: Module) -> tuple[str, Path]:
    src = Path(binary)
    if not src.is_file():
        raise RunError(f"隔离分析失败，找不到文件：{binary}")
    scratch = Path(tempfile.mkdtemp(prefix=f"pwnkit-{mod.id}-"))
    dst = scratch / src.name
    shutil.copy2(src, dst)
    _chmod_x(dst)
    return str(dst), scratch


def _chmod_x(path: Path) -> None:
    try:
        path.chmod(path.stat().st_mode | 0o111)
    except OSError:
        pass


# --------------------------------------------------------------------------- #
# 执行
# --------------------------------------------------------------------------- #
def execute(plan: Plan, keep_scratch: bool = False) -> Result:
    started = time.time()
    try:
        if plan.interactive and tty_available():
            code = subprocess.call(plan.argv, cwd=plan.cwd, env=_child_env(plan))
            return Result(code == 0, code, "", "", time.time() - started, plan)
        proc = subprocess.run(
            plan.argv,
            cwd=plan.cwd,
            env=_child_env(plan),
            capture_output=True,
            timeout=plan.timeout,
        )
        return Result(
            proc.returncode == 0,
            proc.returncode,
            _decode(proc.stdout),
            _decode(proc.stderr),
            time.time() - started,
            plan,
        )
    except FileNotFoundError as exc:
        if plan.backend == "wsl":
            raise RunError(
                "找不到 wsl.exe：WSL 未安装，或不在 PATH。\n"
                "  安装：包内 setup-wsl.ps1，或管理员执行 wsl --install\n"
                "  检查：pwnkit doctor"
            ) from exc
        raise RunError(f"启动失败，找不到可执行文件：{exc.filename}") from exc
    except subprocess.TimeoutExpired as exc:
        raise RunError(
            f"执行超时（{plan.timeout}s）。可加 --timeout 或改 config/pwnkit.toml 的 [run].default_timeout。"
        ) from exc
    except PermissionError as exc:
        if plan.backend == "wsl":
            raise RunError(WSL_BLOCKED_HINT) from exc
        raise RunError(f"没有执行权限：{exc.filename or '(未知路径)'}") from exc
    except OSError as exc:
        raise RunError(f"启动失败（{type(exc).__name__}）：{exc}") from exc
    finally:
        if plan.cleanup and not keep_scratch:
            for d in plan.cleanup:
                shutil.rmtree(d, ignore_errors=True)


def _child_env(plan: Plan) -> dict[str, str]:
    env = os.environ.copy()
    # 关键：不要把这个开关漏给子进程。否则 pwntools:script 里再调 pwnkit，
    # 写保护的闸门会是开着的（--allow-write 的副作用被"继承"了）。
    if not plan.mutating_allowed:
        env.pop("PWNKIT_ALLOW_MUTATING", None)
    env.update({k: str(v) for k, v in plan.env.items()})
    # native 模块在 WSL/Linux 里跑时，子进程是 Windows exe（interop）：
    # Linux 环境变量不会自动进 Windows 进程，必须把变量名列进 WSLENV 才会跨边界传递。
    if plan.backend == "native" and os.name != "nt" and plan.env:
        entries = [p for p in env.get("WSLENV", "").split(":") if p]
        have = {p.split("/", 1)[0] for p in entries}
        for key in plan.env:
            if key not in have and ":" not in key and "=" not in key:
                entries.append(key)
                have.add(key)
        if entries:
            env["WSLENV"] = ":".join(entries)
    return env


def _decode(data: bytes | None) -> str:
    raw = data or b""
    for enc in ("utf-8", "gbk"):
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", "replace")


def tty_available() -> bool:
    """当前是否在真实终端里（交互式动作的前置条件）。"""
    try:
        import sys

        return sys.stdin.isatty() and sys.stdout.isatty()
    except Exception:
        return False


def run_action(
    cfg: GlobalConfig,
    mod: Module,
    action: Action,
    params: dict[str, str],
    binary: str | None = None,
    raw_args: list[str] | None = None,
    keep_scratch: bool = False,
) -> Result:
    values = resolve_params(action, merge_binary(action, params, binary))
    plan = build_plan(cfg, mod, action, values, binary, raw_args or [])
    return execute(plan, keep_scratch=keep_scratch)
