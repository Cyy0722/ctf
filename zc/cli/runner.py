"""跑一次 pwn 任务的执行器（Kernel + tools + driver）。

CLI 与测试都走这里，保证行为一致。
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from ..core import Budget, Kernel, OpenAILLM, Recorder, Task
from ..core.llm import resolve_reasoning_effort
from ..core.providers import (BASES, CONTEXT_TOKENS, FALLBACK_PRICE, MODEL_PRICES,
                              NEEDED_VARS, base_url_for, context_tokens_of,
                              is_placeholder_key, prices_of, provider_of,
                              thinking_supported)
from ..drivers import (GENERIC_ESCAPE_HINT, make_annotator, make_check, make_escape,
                       make_guard, system_prompt, write_writeup)
from ..drivers import compact as compact_mod
from ..drivers import recon as recon_mod
from ..skills import SkillBook, load_skills
from ..tools import DEFAULT_TOOLS, build
from ..tools import wsl as wsl_mod
from .hide import hide_paths, recover_stale_hides, unhide

from .. import paths as _paths

_DEFAULT_ROOT, ROOT_SOURCE = _paths.resolve_root()
ROOT = _DEFAULT_ROOT


def _resolve_root() -> Path:
    """兼容旧入口：只返回 ROOT（来源见 ROOT_SOURCE）。"""
    return ROOT


def state_dir() -> Path:
    """可写状态根（runs/.zc-work）：ZC_STATE_DIR > 测试覆盖的 runner.ROOT > state_root()。"""
    env = (os.environ.get("ZC_STATE_DIR") or "").strip()
    if env:
        return Path(env)
    # 测试/嵌入方显式改了 runner.ROOT（临时目录）时，状态仍落在它下面（向后兼容）
    if ROOT != _DEFAULT_ROOT:
        return ROOT
    return _paths.state_root()


def plain_expect(value) -> str:
    """summary 里的 expect：`sha256:` 前缀是假的明文 expect，一律当空。"""
    s = str(value or "").strip()
    return "" if s.startswith("sha256:") else s


def _env_bool(name: str, default: bool) -> bool:
    raw = str(os.environ.get(name) or "").strip().lower()
    if not raw:
        return default
    if raw in ("0", "false", "no", "off"):
        return False
    if raw in ("1", "true", "yes", "on"):
        return True
    return default


def skills_dir() -> Path:
    """内置技能目录：仓库根的 skills/（开发态）→ 包内 zc/skills_data/（安装态）。"""
    repo_dir = ROOT / "skills"
    if repo_dir.is_dir() and any(repo_dir.glob("*.md")):
        return repo_dir
    return Path(__file__).resolve().parents[1] / "skills_data"


def user_skills_dir() -> Path:
    """用户自写技能目录（~/.zc/skills，ZC_USER_SKILLS 可覆盖）。"""
    env = (os.environ.get("ZC_USER_SKILLS") or "").strip()
    return Path(env) if env else (Path.home() / ".zc" / "skills")


def all_skill_dirs() -> list[Path]:
    """内置在前、用户的在后（用户同名技能覆盖内置）。"""
    return [skills_dir(), user_skills_dir()]


class RunnerError(RuntimeError):
    pass


def parse_env_file(path: Path) -> dict[str, str]:
    """只解析 .env 文件（KEY=VALUE，忽略注释/空行；不读真实环境变量）。"""
    out: dict[str, str] = {}
    try:
        text = Path(path).read_text(encoding="utf-8")
    except OSError:
        return out
    for line in text.splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            k, v = line.split("=", 1)
            v = v.strip()
            if v and v[0] in ('"', "'"):
                end = v.find(v[0], 1)
                if end != -1:
                    v = v[1:end]
            out[k.strip()] = v
    return out


def load_env() -> dict[str, str]:
    """合并环境变量与 .env 文件（真实环境变量 > .env）。"""
    env = parse_env_file(ROOT / ".env")
    env.update({k: v for k, v in os.environ.items()
                if k in env or k.endswith("_API_KEY") or k.startswith("ZC_")})
    return env


def key_for(provider: str, env: dict[str, str]) -> str:
    """全局覆盖 ZC_API_KEY 优先，其次各 provider 自己的 key（占位符视为未配置）。"""
    override = (env.get("ZC_API_KEY") or "").strip()
    if override and not is_placeholder_key(override):
        return override
    return _provider_key(provider, env)


def _provider_key(provider: str, env: dict[str, str]) -> str:
    if provider == "deepseek":
        for k in (env.get("DEEPSEEK_API_KEY"), env.get("ZC_API_KEY")):
            if k and not is_placeholder_key(k):
                return k
        return ""
    if provider == "bailian":
        k = env.get("QWEN_API_KEY", "")
    else:
        k = env.get(f"{provider.upper()}_API_KEY", "")
    return "" if is_placeholder_key(k) else k


def prepare_workspace(src: str | Path, dst: Path,
                      exclude: tuple[str, ...] = ()) -> None:
    """把题目复制到运行目录；排除 challenge.yaml 与题目声明的 secret_files。"""
    src = Path(src).resolve()
    if dst.exists():
        shutil.rmtree(dst)
    pats = ("challenge.yaml", "challenge.json") + tuple(exclude)
    shutil.copytree(src, dst, ignore=shutil.ignore_patterns(*pats))


def _contains(f: Path, needle: bytes, chunk: int = 1 << 16) -> bool:
    if not needle:
        return False
    prev = b""
    with f.open("rb") as fh:
        while True:
            block = fh.read(chunk)
            if not block:
                return False
            buf = prev + block
            if needle in buf:
                return True
            keep = len(needle) - 1
            prev = buf[-keep:] if keep > 0 else b""
    return False


def scan_for_leak(ws: Path, expect: str) -> list[str]:
    """复制后扫描：workspace 里任何文件包含 expect 就算泄露。"""
    if not expect:
        return []
    needle = expect.encode("utf-8")
    hits: list[str] = []
    for f in ws.rglob("*"):
        if not f.is_file():
            continue
        try:
            if _contains(f, needle):
                hits.append(str(f.relative_to(ws)))
        except OSError:
            continue
    return hits


@dataclass
class RunSpec:
    challenge_dir: Path
    expect: str = ""
    expect_sha256: str = ""
    flag: str = ""
    flag_re: str = ""
    model: str = ""
    hint: str | None = None
    hint_name: str = "A"
    tag: str | None = None
    #: True 表示 tag 是程序自动生成的（撞名时自动加 -2 后缀）；显式 --tag 为 False
    auto_tag: bool = False
    steps: int | None = None
    cost: float | None = None
    seconds: float | None = None
    stagnation_threshold: int = 0
    stagnation_window: int = 0
    hints_library: dict[str, str] | None = None
    hint_budget: int = 2
    escape_hint: str = ""
    escape_skill: str = ""
    escape_after: int = 14
    tools: list[str] = field(default_factory=list)
    secret_files: list[str] = field(default_factory=list)
    force: bool = False
    quiet: bool = False
    replay_reasoning: bool = True
    thinking: bool = True
    reasoning_effort: str | None = None
    thinking_hint: str = ""
    cwd_alias: bool = True
    temperature: float | None = None
    repeat_block_after: int = 3
    budget_wrapup: bool = True
    alias_suffix: str = ""
    on_kernel: Callable[[Any], None] | None = None
    instruction: str | None = None
    description: str = ""
    title: str = ""
    binary: str = ""
    libc: str = ""
    remote: dict = field(default_factory=dict)

    @classmethod
    def from_challenge(cls, ch, *, model: str | None = None, hint: str | None = None,
                       hint_name: str = "A", tag: str | None = None,
                       no_escape: bool = False, **over) -> "RunSpec":
        """从 config.Challenge 生成 RunSpec。

        cmd_run / cmd_batch / bench 都走这里：``RunSpec`` 的字段只在这里出现一次，
        给 dataclass 加字段不用再改三份（以前三份已经漂移过：bench 漏 reasoning_effort、
        cmd_resume 漏 stagnation_*）。``over`` 里的同名参数覆盖默认值。
        """
        base = dict(
            challenge_dir=ch.path,
            expect=ch.expect, expect_sha256=ch.expect_sha256,
            flag=ch.flag, flag_re=ch.flag_regex,
            model=model or (ch.models[0] if ch.models else ""),
            hint=hint, hint_name=hint_name, tag=tag,
            steps=ch.budget.steps, cost=ch.budget.cost, seconds=ch.budget.seconds,
            stagnation_threshold=ch.stagnation_threshold,
            stagnation_window=ch.stagnation_window,
            hints_library=ch.hint_library, hint_budget=ch.hint_budget,
            escape_hint="" if no_escape else ch.escape_hint,
            escape_skill="" if no_escape else ch.escape_skill,
            escape_after=ch.escape_after,
            tools=list(ch.tools), secret_files=list(ch.secret_files),
            temperature=getattr(ch, "temperature", None),
            thinking_hint=ch.thinking_hint,
            repeat_block_after=ch.repeat_block_after,
            budget_wrapup=ch.budget_wrapup,
            description=ch.description, title=ch.title,
            binary=ch.binary, libc=ch.libc, remote=dict(ch.remote or {}),
        )
        base.update(over)
        return cls(**base)


#: 越界访问的命令特征（翻答案 / 别的 run / 环境变量）——规则统一在 drivers.boundary。
SENSITIVE = ("challenges/", "runs/", ".env", "ZC_", "/proc/")


def sensitive_hits(cmd: str, ws: "str | Path",
                   own_root: "str | Path | None" = None) -> list[str]:
    from ..drivers import boundary
    return boundary.classify(cmd, workspace=ws, own_root=own_root)


def _unlink_alias(alias: Path) -> None:
    alias = Path(alias)
    try:
        if os.path.islink(alias):
            alias.unlink()
        elif alias.is_dir():
            os.rmdir(alias)
        elif os.path.lexists(alias):
            alias.unlink()
    except OSError:
        pass


def _link_alias(alias: Path, target: Path) -> bool:
    alias = Path(alias)
    target = Path(target)
    try:
        alias.parent.mkdir(parents=True, exist_ok=True)
        if not target.exists():
            return False
        if os.path.lexists(alias):
            _unlink_alias(alias)
        try:
            os.symlink(target, alias, target_is_directory=True)
            return True
        except Exception:
            if os.name != "nt":
                return False
            try:
                r = subprocess.run(["cmd", "/c", "mklink", "/J", str(alias), str(target)],
                                   capture_output=True)
                return r.returncode == 0
            except Exception:
                return False
    except Exception:
        return False


def compose_escape(hint: str, skill_name: str, book) -> str:
    if not skill_name:
        return hint
    s = book.skills.get(skill_name) if book else None
    if s is None:
        raise RunnerError(f"escape_skill={skill_name!r} 不存在（可用：{', '.join(book.skills) if book else '无'}）")
    body = s.body.strip()
    if len(body.encode("utf-8")) > 2048:
        raise RunnerError(f"escape_skill={skill_name!r} 正文 {len(body.encode())}B > 2048B：脱困提示不能带大技能")
    return (hint + "\n\n" if hint else "") + f"【技能：{s.name}】\n{body}"


#: 项目/用户指令文件名（对齐 Claude Code 的 CLAUDE.md / Pi 的 AGENTS.md）
CONTEXT_FILE_NAMES = ("ZC.md", "AGENTS.md")
MAX_CONTEXT_FILE_BYTES = 20 * 1024


def load_context_files(ws: Path, home: Path | None = None) -> list[tuple[str, str]]:
    """读工作区的 ZC.md / AGENTS.md 与用户级 ~/.zc/ZC.md，作为 <project_context> 注入。"""
    out: list[tuple[str, str]] = []
    seen: set[str] = set()
    home_base = (home if home is not None else Path.home()) / ".zc"
    for base, names, label in ((ws, CONTEXT_FILE_NAMES, "./"),
                               (home_base, ("ZC.md",), "~/.zc/")):
        for name in names:
            p = Path(base) / name
            try:
                if not p.is_file():
                    continue
                key = str(p.resolve())
                if key in seen:
                    continue
                seen.add(key)
                data = p.read_bytes()[:MAX_CONTEXT_FILE_BYTES]
                text = data.decode("utf-8", "replace").strip()
                if text:
                    out.append((label + name, text))
            except OSError:
                continue
    return out


def build_env_info(ws: Path, *, wsl_on: bool, pwn_env: dict | None = None,
                   remote: dict | None = None) -> dict[str, str]:
    """<env> 段的环境信息（对齐 Claude Code computeEnvInfo）。"""
    import platform as _platform
    info: dict[str, str] = {
        "platform": f"{_platform.system()} {_platform.release()} ({os.name})",
        "workspace": str(ws),
    }
    if os.name == "nt":
        info["wsl"] = ("available — Linux ELF 工具(pwn_info/disasm/gadgets/session/exploit)自动经 WSL 执行；"
                       "直接调 Linux 命令用 exec(wsl=true)") if wsl_on else "unavailable"
        info["shell"] = "Windows (cmd/PowerShell)；Linux 命令请用 exec(wsl=true)"
    else:
        info["shell"] = os.environ.get("SHELL") or "/bin/sh"
    if pwn_env:
        if pwn_env.get("ok"):
            info["exploit-python"] = (
                f"{pwn_env.get('backend')} python {pwn_env.get('python') or '?'}; "
                f"pwntools={'yes' if pwn_env.get('pwntools') else 'no (use zc_pwn)'}")
        else:
            info["exploit-python"] = f"unavailable ({pwn_env.get('why') or '?'})"
    if remote and remote.get("host") and remote.get("port"):
        info["remote"] = f"{remote['host']}:{remote['port']}"
    return info


def _sensitive_scan_text(name: str, args: dict) -> str:
    """只对「会执行/访问外部」的工具参数做越界检查；写文件内容/只读工具不算。"""
    args = args if isinstance(args, dict) else {}
    if name in ("exec", "shell"):
        return str(args.get("command") or "")
    if name == "session":
        bits = [str(args.get("command") or ""), str(args.get("host") or "")]
        argv = args.get("argv")
        if isinstance(argv, list):
            bits.append(" ".join(str(x) for x in argv))
        return " ".join(b for b in bits if b)
    if name == "exploit":
        bits = [str(args.get("path") or "")]
        extra = args.get("args")
        if isinstance(extra, list):
            bits.append(" ".join(str(x) for x in extra))
        return " ".join(b for b in bits if b)
    return ""


_HIDE_LOCK = threading.Lock()


class _RunLifecycle:
    """一次 run_once 的隐藏目录/初始化协调状态（多 solver 并发用）。"""

    __slots__ = ("in_setup", "hidden")

    def __init__(self) -> None:
        self.in_setup = True
        self.hidden = False


#: 同进程并发 run_once（multi solver）共享隐藏目录：
#: - 所有 solver 先完成 setup（读 .env / 挑战目录复制 workspace），再统一隐藏；
#: - 隐藏期间用引用计数，最后一个 solver 结束才 unhide；
#: - 隐藏期间新来的 run_once 等 unhide 后再做 setup。
_lifecycle_cond = threading.Condition()
_setup_active = 0
_hide_depth = 0
_shared_hide: Path | None = None


def _lifecycle_enter() -> _RunLifecycle:
    global _setup_active
    lc = _RunLifecycle()
    with _lifecycle_cond:
        while _hide_depth > 0:
            _lifecycle_cond.wait()
        if _setup_active == 0:
            try:
                recover_stale_hides(ROOT)
            except Exception:
                pass
        _setup_active += 1
    return lc


def _lifecycle_acquire_hide(lc: _RunLifecycle) -> Path | None:
    global _setup_active, _hide_depth, _shared_hide
    with _lifecycle_cond:
        if lc.in_setup:
            lc.in_setup = False
            _setup_active -= 1
            _lifecycle_cond.notify_all()
        while _setup_active > 0:
            _lifecycle_cond.wait()
        if _hide_depth == 0:
            _shared_hide = hide_paths(ROOT)
        _hide_depth += 1
        lc.hidden = True
        return _shared_hide


def _lifecycle_release(lc: _RunLifecycle) -> None:
    global _setup_active, _hide_depth, _shared_hide
    with _lifecycle_cond:
        if lc.hidden:
            lc.hidden = False
            _hide_depth -= 1
            if _hide_depth == 0:
                hide = _shared_hide
                _shared_hide = None
                try:
                    unhide(hide)
                except Exception:
                    pass
            _lifecycle_cond.notify_all()
        elif lc.in_setup:
            lc.in_setup = False
            _setup_active -= 1
            _lifecycle_cond.notify_all()


def run_once(spec: RunSpec, on_event=None) -> dict:
    lc = _lifecycle_enter()
    try:
        return _run_once_impl(spec, on_event, lc)
    finally:
        _lifecycle_release(lc)


@dataclass
class _RunState:
    """一次 run_once 的中间状态（拆 _run_once_impl 用，避免 290 行长函数）。"""

    spec: RunSpec
    env: dict
    provider: str
    key: str
    on_event: Callable | None = None
    lc: _RunLifecycle | None = None
    tag: str = ""
    run_dir: Path | None = None
    ws: Path | None = None
    alias: Path | None = None
    alias_on: bool = False
    cwd_alias: str | None = None
    wsl_on: bool = False
    fixture: dict = field(default_factory=dict)
    local_env: dict = field(default_factory=dict)
    session_env: dict = field(default_factory=dict)
    skill_book: Any = None
    enabled: set | None = None
    has_skills: bool = False
    esc: str = ""
    specs: list[dict] = field(default_factory=list)
    dispatch: Callable | None = None
    extras: dict = field(default_factory=dict)
    tool_names: set[str] = field(default_factory=set)
    main_binary: str = ""
    recon_text: str = ""
    recon_injected: str = ""
    llm: Any = None
    rec: Recorder | None = None
    compactor: Any = None
    kernel: Kernel | None = None
    hints_used: list[dict] = field(default_factory=list)
    escaped: list[int] = field(default_factory=list)
    suspicious: list[dict] = field(default_factory=list)
    reasoning_chars_total: int = 0
    reasoning_segments: int = 0


def _prepare_run_dir(st: _RunState) -> None:
    spec = st.spec
    tag = spec.tag or f"{st.provider}-{spec.model}-{time.strftime('%H%M%S')}"
    auto_tag = bool(getattr(spec, "auto_tag", False)) or not spec.tag
    base = tag
    runs = state_dir() / "runs"
    runs.mkdir(parents=True, exist_ok=True)
    if spec.force:
        run_dir = runs / tag
        run_dir.mkdir(parents=True, exist_ok=True)
    elif auto_tag:
        # 原子占位：并发进程同时算到 -2 时，mkdir(exist_ok=False) 只有一个能赢
        n = 1
        while True:
            cand_tag = base if n == 1 else f"{base}-{n}"
            cand = runs / cand_tag
            try:
                cand.mkdir(exist_ok=False)
                run_dir, tag = cand, cand_tag
                if n > 1:
                    print(f"  run 目录 {base} 已存在，自动改用 {tag}：{run_dir}")
                break
            except FileExistsError:
                n += 1
    else:
        run_dir = runs / tag
        try:
            run_dir.mkdir(exist_ok=False)
        except FileExistsError:
            raise RunnerError(
                f"run 目录已存在：{run_dir}\n"
                f"  换一个 --tag，或加 --force 追加到已有目录（不建议：transcript 会混）") from None
    st.tag = tag
    st.run_dir = run_dir


def _prepare_workspace_and_fixture(st: _RunState) -> None:
    spec = st.spec
    run_dir = st.run_dir
    assert run_dir is not None
    ws = run_dir / "workspace"
    prepare_workspace(spec.challenge_dir, ws, tuple(spec.secret_files))
    flag_plain = spec.flag or plain_expect(spec.expect)
    leaks = scan_for_leak(ws, flag_plain)
    if leaks:
        raise RunnerError(
            "题目目录里有文件包含 expect（会泄露答案）：" + ", ".join(leaks) + "\n"
            "  从 challenge 目录里删掉它们，或把它们加进 secret_files"
        )

    alias = state_dir() / f".zc-work{spec.alias_suffix}"
    alias_on = (bool(getattr(spec, "cwd_alias", True))
                and str(os.environ.get("ZC_CWD_ALIAS", "1")).strip() != "0"
                and _link_alias(alias, ws))
    st.ws = ws
    st.alias = alias
    st.alias_on = alias_on
    st.cwd_alias = str(alias) if alias_on else None

    skill_book = SkillBook(load_skills(all_skill_dirs()), dirs=all_skill_dirs())
    enabled = set(spec.tools) if spec.tools else None       # None = 默认 pwn 全套
    enabled_set = enabled if enabled is not None else set(DEFAULT_TOOLS)
    has_skills = (enabled is None or "skills" in enabled) and bool(len(skill_book))
    want_hints = bool(spec.hints_library) and (enabled is None or "hint" in enabled)
    esc = compose_escape(spec.escape_hint, spec.escape_skill, skill_book)
    if not esc and _env_bool("ZC_ESCAPE_GENERIC", True):
        # 题目没配 escape_hint 时兜底：卡住也要有人提醒换思路（短、最多 3 次）
        esc = GENERIC_ESCAPE_HINT
    wsl_on = (os.name == "nt" and wsl_mod.wsl_available())
    st.skill_book = skill_book
    st.enabled = enabled
    st.has_skills = has_skills
    st.esc = esc
    st.wsl_on = wsl_on

    # 起跑前夹具：workspace 放 ./flag 占位 + 编译 /flag -> ./flag 的 LD_PRELOAD stub
    remote_only = recon_mod.is_remote_only(spec.expect, spec.flag, spec.expect_sha256,
                                           spec.remote)
    try:
        fixture = recon_mod.prepare_fixture(ws, run_dir, wsl_on=wsl_on,
                                            enabled_tools=enabled_set,
                                            remote_only=remote_only)
    except Exception as exc:
        fixture = {"enabled": False, "why": f"{type(exc).__name__}: {exc}"}
    local_env = dict(fixture.get("env") or {})
    session_env: dict[str, str] = {}
    if flag_plain:
        session_env["ZC_FLAG"] = flag_plain
    session_env.update(local_env)
    st.fixture = fixture
    st.local_env = local_env
    st.session_env = session_env

    specs, dispatch = build(
        ws, run_dir / "artifacts",
        tools=enabled,
        hint_budget=spec.hint_budget,
        hints=spec.hints_library if want_hints else None,
        session_env=session_env or None,
        local_env=local_env or None,
        skills=(skill_book if has_skills else None),
        remote=spec.remote or None,
    )
    st.specs = specs
    st.dispatch = dispatch
    ctx = getattr(getattr(dispatch, "registry", None), "ctx", None)
    st.extras = getattr(ctx, "extras", {}) or {}
    st.tool_names = {
        str(((s.get("function") or {}).get("name") or ""))
        for s in specs if isinstance(s, dict)
    }
    st.main_binary = (spec.binary or recon_mod.detect_binary(ws) or "")


def _prepare_recon(st: _RunState) -> None:
    """起跑前静态侦察：pwnkit brief（含 libc）+ pwn_info libc 精简偏移，写 <recon> 与 recon.txt。"""
    spec = st.spec
    assert st.ws is not None and st.dispatch is not None
    try:
        recon_text = recon_mod.collect_recon(
            st.ws, st.dispatch, st.tool_names,
            binary=st.main_binary, libc=spec.libc)
    except Exception:
        recon_text = ""
    if recon_text:
        try:
            (st.ws / "recon.txt").write_text(recon_text, encoding="utf-8")
        except OSError:
            pass
    st.recon_text = recon_text
    # <recon> 只注入摘要（约 4KB），完整侦察留在 recon.txt（省每步的 cache-miss 输入）
    st.recon_injected = recon_mod.slim_recon(recon_text) if recon_text else ""


def _build_kernel(st: _RunState) -> None:
    spec = st.spec
    assert st.ws is not None and st.run_dir is not None and st.dispatch is not None
    llm = OpenAILLM(base_url=base_url_for(st.provider, st.env), api_key=st.key,
                    model=spec.model,
                    timeout=300, thinking=bool(spec.thinking and thinking_supported(st.provider)),
                    reasoning_effort=spec.reasoning_effort,
                    temperature=spec.temperature)
    rec = Recorder(st.run_dir / "transcript.jsonl", model=spec.model)
    compactor = compact_mod.Compactor(llm, context_tokens=CONTEXT_TOKENS.get(spec.model, 128_000))
    st.llm, st.rec, st.compactor = llm, rec, compactor

    def emit(e) -> None:
        if st.on_event:
            st.on_event(e)
        kind = getattr(e, "kind", "")
        if kind == "reasoning":
            data = getattr(e, "data", None) or {}
            try:
                n = int(data.get("chars") or 0)
            except (TypeError, ValueError):
                n = 0
            st.reasoning_chars_total += n
            st.reasoning_segments += 1
        if kind == "escape":
            st.escaped.append(e.step)
        if kind == "tool_start" and (e.data or {}).get("name") == "get_hint":
            st.hints_used.append({"step": e.step,
                                  "scope": ((e.data or {}).get("arguments") or {}).get("scope")})
        if kind == "tool_start":
            name = str((e.data or {}).get("name") or "")
            args = (e.data or {}).get("arguments")
            cmd = _sensitive_scan_text(name, args if isinstance(args, dict) else {})
            hit = sensitive_hits(cmd, st.ws, st.run_dir) if cmd else []
            if hit:
                st.suspicious.append({"step": e.step, "why": hit[0],
                                      "cmd": cmd[:120], "tool": name})
                print(f"  ! 越界访问警告（{','.join(hit)}）：{cmd[:120]}")

    ctx_files = load_context_files(st.ws)
    env_info = build_env_info(st.ws, wsl_on=st.wsl_on, pwn_env=st.extras.get("pwn_env"),
                              remote=spec.remote)
    kernel = None

    def _state_facts(step: int) -> dict:
        return compact_mod.state_facts_of(
            kernel, step, st.cwd_alias or str(st.ws), st.extras.get("todos"))

    kernel = Kernel(
        llm=llm, dispatch=st.dispatch, tools=st.specs,
        system=system_prompt(
            st.ws, spec.hint, description=spec.description, title=spec.title,
            has_skills=st.has_skills, tools=st.specs, model=spec.model, provider=st.provider,
            wsl=st.wsl_on,
            thinking_hint=spec.thinking_hint,
            cwd_alias=st.cwd_alias,
            pwn_env=st.extras.get("pwn_env"),
            remote=spec.remote,
            session_unavailable=st.extras.get("session_unavailable"),
            context_files=ctx_files,
            env_info=env_info,
            recon_text=st.recon_injected,
            skill_listing=(st.skill_book.listing() if st.has_skills else None),
            fixture=st.fixture,
        ),
        escape_after=(make_escape(st.esc, after_steps=spec.escape_after) if st.esc else None),
        after_dispatch=make_annotator(st.tool_names,
                                      remote_only=bool(st.fixture.get("remote_only"))),
        before_dispatch=make_guard(fixture=bool(st.fixture.get("enabled")),
                                   remote_only=bool(st.fixture.get("remote_only")),
                                   tools=st.tool_names, recon=bool(st.recon_text),
                                   workspace=st.ws, binary=st.main_binary),
        before_call=compactor,
        microcompact=compactor.microcompact,
        force_compact=compactor.compact_now,
        replay_reasoning=_env_bool("ZC_REPLAY_REASONING", spec.replay_reasoning),
        parallel_tools=getattr(st.dispatch, "parallel_tools", None),
        parallel_check=getattr(st.dispatch, "is_concurrent_safe", None),
        stagnation_threshold=spec.stagnation_threshold,
        stagnation_window=spec.stagnation_window,
        recorder=rec, on_event=emit,
        repeat_block_after=spec.repeat_block_after,
        state_facts=_state_facts,
        budget_wrapup=spec.budget_wrapup,
    )
    compactor.on_usage = kernel.report_external_usage
    if spec.on_kernel is not None:
        try:
            spec.on_kernel(kernel)
        except Exception:
            pass
    st.kernel = kernel


def _build_instruction(st: _RunState) -> str:
    spec = st.spec
    assert st.ws is not None
    if spec.instruction is not None:
        return spec.instruction
    instruction = ""
    readme = st.ws / "README.md"
    if readme.exists():
        instruction = readme.read_text(encoding="utf-8", errors="replace")
    if not instruction.strip():
        instruction = spec.description or spec.title or "解出这道 pwn 题，拿到 flag。"
    notes: list[str] = []
    if st.recon_text:
        notes.append(
            "【起跑前置】系统 <recon> 段（约 4KB 摘要，完整内容在工作区 recon.txt）是已生成的静态侦察"
            "（保护/PLT-GOT/符号/libc 偏移）；题面就是工作区 README.md 全文。"
            "无需再 checksec/readelf/strings/pwn_info/pwnkit brief，也无需 read_file README.md；"
            "直接看 <recon>/recon.txt 写 exploit。")
    if st.fixture.get("enabled"):
        tail = ("直接 exploit(remote=true) 打远程。" if "exploit" in st.tool_names
                else "直接连接远程服务拿真 flag。")
        notes.append(
            "【本地夹具】./flag 是占位（内容不是真 flag）；绝对路径 /flag 由 LD_PRELOAD stub "
            "重定向到它。本地看到占位串即说明利用链已通：不要改二进制、补/删 flag、strace 反复确认，"
            + tail)
    elif st.fixture.get("remote_only"):
        tail = ("控制流验证通过后直接 exploit(remote=true) 取真 flag。" if "exploit" in st.tool_names
                else "控制流验证通过后连接远程服务取真 flag。")
        notes.append(
            "【remote-only】本题判据是 sha256 且有远程服务：本地不放 ./flag 占位，"
            "不要 ls/cat flag 或改 flag 文件。本地运行只验证控制流（到 win/打印 marker/拿到 shell），"
            + tail)
    if notes:
        instruction = "\n".join(notes) + "\n\n" + instruction
    return instruction


def _write_summary(st: _RunState, result, elapsed: float) -> dict:
    spec = st.spec
    assert st.run_dir is not None and st.ws is not None
    from ..drivers import find_flag
    summary = {
        "run": st.tag, "provider": st.provider, "model": spec.model,
        "reasoning_effort": (resolve_reasoning_effort(spec.reasoning_effort)
                             if thinking_supported(st.provider) else None),
        "temperature": spec.temperature,
        "reasoning_chars_total": st.reasoning_chars_total,
        "reasoning_chars_avg": (st.reasoning_chars_total / st.reasoning_segments
                                if st.reasoning_segments else 0),
        "flag": find_flag(result, plain_expect(spec.expect) or None, spec.flag_re or None),
        "hints_used": st.hints_used,
        "hints_count": len(st.hints_used),
        "escaped": bool(st.escaped),
        "escape_steps": st.escaped,
        "suspicious": bool(st.suspicious),
        "suspicious_steps": st.suspicious,
        "solved_without_hint": (not st.hints_used) and result.ok,
        "challenge": str(Path(spec.challenge_dir).name),
        "workdir": str(st.ws),
        "hint": spec.hint, "hint_name": spec.hint_name,
        "expect": spec.expect or "",
        "expect_sha256": spec.expect_sha256 or "",
        "binary": spec.binary, "remote": spec.remote or None,
        "reason": result.reason, "ok": result.ok, "steps": result.steps,
        "elapsed_s": round(elapsed, 1), "answer": result.answer,
        "usage": result.usage, "cost": result.cost,
        "cache_hit_rate": result.cache_hit_rate, "error": result.error,
        "metrics": result.metrics,
        "preflight": {
            "recon_chars": len(st.recon_text or ""),
            "recon_injected_chars": len(st.recon_injected or ""),
            "recon_written": bool(st.recon_text),
            "fixture": {k: v for k, v in (st.fixture or {}).items() if k != "env"},
        },
    }
    (st.run_dir / "summary.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    write_writeup(st.run_dir, result, challenge=spec.challenge_dir.name,
                  model=spec.model, expect=plain_expect(spec.expect) or None,
                  flag_re=spec.flag_re or None)
    return summary


def _run_once_impl(spec: RunSpec, on_event=None, lc: _RunLifecycle | None = None) -> dict:
    lc = lc or _RunLifecycle()
    env = load_env()
    provider = provider_of(spec.model, env)
    key = key_for(provider, env)
    if not key:
        need = " 或 ".join(NEEDED_VARS.get(provider, [f"{provider.upper()}_API_KEY"]))
        raise RunnerError(
            f"模型 {spec.model!r} 走 {provider!r}，但缺 key。\n"
            f"  在 {ROOT / '.env'} 里加一行：{need}=<你的 key>\n"
            f"  （也可以用环境变量 {need} 直接注入）"
        )
    st = _RunState(spec=spec, env=env, provider=provider, key=key,
                   on_event=on_event, lc=lc)
    _prepare_run_dir(st)
    _prepare_workspace_and_fixture(st)
    _prepare_recon(st)
    _build_kernel(st)
    instruction = _build_instruction(st)

    t0 = time.monotonic()
    # 跑题期间把 challenges/ 和 .env 挪走（多 solver 共享：所有 setup 完才隐藏，最后一个结束才还原）
    _lifecycle_acquire_hide(lc)
    try:
        result = st.kernel.run(Task(
            instruction=instruction,
            workspace=st.ws,
            success=make_check(plain_expect(spec.expect) or None,
                               spec.expect_sha256 or None, spec.flag_re or None),
            budget=Budget(steps=spec.steps, cost=spec.cost,
                          seconds=spec.seconds,
                          **MODEL_PRICES.get(spec.model, FALLBACK_PRICE)),
        ))
    finally:
        try:
            st.kernel.close()
            cleanup = getattr(st.dispatch, "cleanup", None)
            if cleanup:
                cleanup()
            if st.alias_on and st.alias is not None:
                _unlink_alias(st.alias)
        finally:
            _lifecycle_release(lc)
    elapsed = time.monotonic() - t0
    return _write_summary(st, result, elapsed)


def hint_label(s: dict) -> str:
    if s.get("hint_name"):
        return str(s["hint_name"])
    return "A" if not s.get("hint") else "?"


def row_from_summary(s: dict) -> dict:
    return {
        "run": s.get("run"),
        "model": s.get("model"),
        "hint": hint_label(s),
        "reason": s.get("reason"),
        "steps": s.get("steps"),
        "elapsed": s.get("elapsed_s"),
        "cost": s.get("cost"),
        "hit": s.get("cache_hit_rate"),
        "think": (s.get("usage") or {}).get("reasoning_tokens", 0),
    }


def compare_rows(run_dirs: list[Path]) -> list[dict]:
    """读若干 run 目录的 summary.json，输出对比用行。"""
    rows = []
    for d in run_dirs:
        f = Path(d) / "summary.json"
        if not f.exists():
            continue
        row = row_from_summary(json.loads(f.read_text(encoding="utf-8")))
        row["run"] = row["run"] or Path(d).name
        rows.append(row)
    return rows


def median_summary(summaries: list[dict]) -> list[str]:
    """同题（challenge/model/hint）重复多次时，给出中位数（评测更稳，抵抗单次方差）。"""
    import statistics
    groups: dict[tuple[str, str, str], list[dict]] = {}
    for s in summaries or []:
        if not isinstance(s, dict):
            continue
        key = (str(s.get("challenge") or ""), str(s.get("model") or ""), hint_label(s))
        groups.setdefault(key, []).append(s)
    lines: list[str] = []
    for (ch, model, hl), items in groups.items():
        if len(items) < 2:
            continue
        steps = [float(i.get("steps") or 0) for i in items]
        elapsed = [float(i.get("elapsed_s") or 0) for i in items]
        cost = [float(i.get("cost") or 0) for i in items]
        ok = sum(1 for i in items if i.get("ok") or i.get("reason") == "success")
        lines.append(
            f"  {ch}/{model}/{hl}: n={len(items)} 成功={ok}/{len(items)} "
            f"中位步数={statistics.median(steps):g} 中位用时={statistics.median(elapsed):.1f}s "
            f"中位cost={statistics.median(cost):.4f}")
    return lines


def format_table(rows: list[dict]) -> str:
    if not rows:
        return "(没有数据)"
    head = f"{'run':24} {'model':16} {'hint':6} {'结果':8} {'步':>2} {'用时':>7} {'cost':>8} {'hit':>5} {'思考':>6}"
    lines = [head, "-" * len(head)]
    for r in rows:
        lines.append(
            f"{str(r['run'])[:24]:24} {str(r['model'])[:16]:16} {str(r['hint'])[:6]:6} "
            f"{str(r['reason'])[:8]:8} {r['steps'] or 0:>2} {r['elapsed'] or 0:>6.1f}s "
            f"{r['cost'] or 0:>8.4f} {r['hit'] or 0:>5.2f} {r['think'] or 0:>6}"
        )
    return "\n".join(lines)
