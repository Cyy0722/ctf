"""challenge.yaml 的解析与校验。

pwn 题目目录示例：

    challenges/demo-ret2win/
      challenge.yaml   # 题干 / flag 判据 / 远程地址 / 提示 / 预算
      README.md        # 题面（会被当作 instruction 交给模型）
      vuln             # 题目二进制（binary: 指定，或自动识别 ELF）
      libc.so.6        # 可选：题目给的 libc
      flag.txt         # 可选：本地假 flag 文件（写进 secret_files 就不复制进工作区）

字段：
    name / title / description
    binary: vuln            # 相对题目目录；省略则自动找第一个 ELF
    libc: libc.so.6         # 可选
    remote: "host:port"     # 可选；也可写 {host: ..., port: ...}
    expect: "flag{...}"     # 精确判据（推荐）
    expect_sha256: "..."    # 只存哈希的判据（推荐用于不想把 flag 写进 yaml 的题）
    flag: "flag{...}"       # 明文 flag：expect 缺省时当 expect 用；运行时注入 ZC_FLAG 环境变量
    flag_regex: "..."       # 可选：宽松模式 / sha256 提取用的正则（默认内置 flag/ctf/pwn/zc{...}）
    secret_files: [flag.txt]  # 复制工作区时排除
    tools: [...]            # 省略 = pwn 全套默认
    budget: {steps, cost, seconds, tokens}
    models: [deepseek-flash]
    hints: {A: null, B: "...", C: "..."}
    hint_library: {scope: "..."} + hint_budget
    escape_hint / escape_skill / escape_after
    stagnation_threshold / stagnation_window / thinking_hint / repeat_block_after / budget_wrapup / repeats
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import yaml


class ConfigError(ValueError):
    pass


#: challenge.yaml 允许的顶层键（拼错会静默忽略 → load 收集为 warnings）
KNOWN_KEYS = frozenset({
    "name", "title", "description", "binary", "libc", "remote",
    "expect", "expect_sha256", "flag", "flag_regex", "secret_files",
    "tools", "budget", "models", "hints", "hint",
    "hint_library", "hint_budget",
    "escape_hint", "escape_skill", "escape_after",
    "stagnation_threshold", "stagnation_window", "thinking_hint",
    "repeat_block_after", "budget_wrapup", "repeats", "temperature",
})
_BUDGET_KEYS = frozenset({"steps", "cost", "seconds", "tokens"})


@dataclass
class BudgetCfg:
    steps: int | None = None
    cost: float | None = None
    seconds: float | None = None
    tokens: int | None = None


@dataclass
class Challenge:
    path: Path
    name: str
    expect: str = ""
    expect_sha256: str = ""
    flag: str = ""
    flag_regex: str = ""
    title: str = ""
    description: str = ""
    binary: str = ""
    libc: str = ""
    remote: dict = field(default_factory=dict)
    hints: dict[str, str | None] = field(default_factory=lambda: {"A": None})
    budget: BudgetCfg = field(default_factory=BudgetCfg)
    models: list[str] = field(default_factory=lambda: ["deepseek-flash"])
    hint_library: dict[str, str] = field(default_factory=dict)
    hint_budget: int = 2
    escape_hint: str = ""
    escape_skill: str = ""
    escape_after: int = 14
    stagnation_threshold: int = 0
    stagnation_window: int = 0
    thinking_hint: str = ""
    repeat_block_after: int = 3
    budget_wrapup: bool = True
    #: 按需启用的工具；空 = 用 tools.DEFAULT_TOOLS（pwn 全套）
    tools: list[str] = field(default_factory=list)
    secret_files: list[str] = field(default_factory=list)
    repeats: int | dict[str, int] = 1
    #: 采样温度（可选；评测建议固定 0~0.2 降低同题方差；CLI --temperature 优先）
    temperature: float | None = None
    #: 写了 remote 字段但解析不出 host+port（validate 报错，避免静默无远程）
    remote_invalid: bool = False
    #: 未知顶层键（拼写错误等；validate/--dry 会提示，不静默吞掉）
    unknown_keys: list[str] = field(default_factory=list)
    #: 给用户看的配置警告（validate / --dry 打印）
    warnings: list[str] = field(default_factory=list)

    @property
    def workspace(self) -> Path:
        return self.path

    def repeats_for(self, hint: str) -> int:
        if isinstance(self.repeats, dict):
            return int(self.repeats.get(hint) or self.repeats.get("default") or 1)
        return max(int(self.repeats), 1)


def _as_str_list(v) -> list[str]:
    if v is None:
        return []
    if isinstance(v, str):
        return [x.strip() for x in v.replace(",", " ").split() if x.strip()]
    if isinstance(v, list):
        return [str(x).strip() for x in v if str(x).strip()]
    raise ConfigError(f"应为字符串或列表，收到 {type(v).__name__}")


def _parse_remote(v) -> dict:
    if not v:
        return {}
    if isinstance(v, dict):
        host = str(v.get("host") or "").strip()
        try:
            port = int(v.get("port") or 0)
        except (TypeError, ValueError):
            port = 0
    else:
        s = str(v).strip()
        host, port = s, 0
        if ":" in s:
            h, _, p = s.rpartition(":")
            try:
                port = int(p)
                host = h
            except ValueError:
                host, port = s, 0
    if host and 0 < port < 65536:
        return {"host": host, "port": port}
    return {}


def _to_int(raw, field: str, where: Path, default=None):
    if raw is None or (isinstance(raw, str) and not raw.strip()):
        return default
    if isinstance(raw, bool):
        raise ConfigError(f"{where}: {field} 必须是整数，收到 {raw!r}")
    try:
        return int(raw)
    except (TypeError, ValueError):
        raise ConfigError(f"{where}: {field} 必须是整数，收到 {raw!r}") from None


def _to_float(raw, field: str, where: Path, default=None):
    if raw is None or (isinstance(raw, str) and not raw.strip()):
        return default
    if isinstance(raw, bool):
        raise ConfigError(f"{where}: {field} 必须是数字，收到 {raw!r}")
    try:
        return float(raw)
    except (TypeError, ValueError):
        raise ConfigError(f"{where}: {field} 必须是数字，收到 {raw!r}") from None


def _autodetect_binary(folder: Path) -> str:
    try:
        for f in sorted(folder.iterdir()):
            if not f.is_file() or f.name.startswith("."):
                continue
            if f.suffix.lower() in (".c", ".h", ".md", ".txt", ".py", ".yaml", ".yml", ".sh", ".json"):
                continue
            try:
                with f.open("rb") as fh:
                    if fh.read(4) == b"\x7fELF":
                        return f.name
            except OSError:
                continue
    except OSError:
        pass
    return ""


def load(path: str | Path) -> Challenge:
    p = Path(path)
    if p.is_dir():
        p = p / "challenge.yaml"
    if not p.exists():
        raise ConfigError(f"找不到 {p}（需要 challenge.yaml）")

    try:
        raw = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
    except yaml.YAMLError as e:
        raise ConfigError(f"{p} 解析失败: {e}") from e
    if not isinstance(raw, dict):
        raise ConfigError(f"{p} 顶层必须是映射")

    folder = p.parent
    unknown_keys = sorted(str(k) for k in raw if str(k) not in KNOWN_KEYS)
    warnings = [f"未知顶层键 {k!r}（拼写错误？将被忽略）" for k in unknown_keys]
    name = str(raw.get("name") or folder.name)
    flag = str(raw.get("flag") or "").strip()
    expect = str(raw.get("expect") or "").strip() or flag
    expect_sha256 = str(raw.get("expect_sha256") or "").strip().lower()

    hints_raw = raw.get("hints", raw.get("hint"))
    hints: dict[str, str | None]
    if hints_raw is None:
        hints = {"A": None}
    elif isinstance(hints_raw, str):
        hints = {"C": hints_raw}
    elif isinstance(hints_raw, dict):
        hints = {str(k): (None if v is None else str(v)) for k, v in hints_raw.items()}
    else:
        raise ConfigError("hints 应为映射（A/B/C -> 文本）")

    b = raw.get("budget") or {}
    if not isinstance(b, dict):
        raise ConfigError("budget 应为映射")
    for k in sorted(str(x) for x in b if str(x) not in _BUDGET_KEYS):
        warnings.append(f"budget 里有未知键 {k!r}（拼写错误？将被忽略）")
    steps_cfg = _to_int(b.get("steps"), "budget.steps", p, None)
    if steps_cfg is not None and steps_cfg == 0:
        steps_cfg = None
    budget = BudgetCfg(
        steps=steps_cfg,
        cost=_to_float(b.get("cost"), "budget.cost", p, None),
        seconds=_to_float(b.get("seconds"), "budget.seconds", p, None),
        tokens=_to_int(b.get("tokens"), "budget.tokens", p, None),
    )

    models = _as_str_list(raw.get("models")) or ["deepseek-flash"]

    lib_raw = raw.get("hint_library") or {}
    if not isinstance(lib_raw, dict):
        raise ConfigError("hint_library 应为映射（scope -> 文本）")
    hint_library = {str(k): str(v) for k, v in lib_raw.items()}

    repeats_raw = raw.get("repeats", 1)
    if isinstance(repeats_raw, dict):
        repeats: int | dict[str, int] = {
            str(k).upper(): _to_int(v, f"repeats.{k}", p, 1)
            for k, v in repeats_raw.items()
        }
    else:
        repeats = max(_to_int(repeats_raw, "repeats", p, 1) or 1, 1)

    binary = str(raw.get("binary") or "").strip()
    if not binary:
        binary = _autodetect_binary(folder)
    libc = str(raw.get("libc") or "").strip()
    rb_raw = raw.get("repeat_block_after")
    repeat_block_after = max(_to_int(rb_raw, "repeat_block_after", p, 3), 0)
    temperature = _to_float(raw.get("temperature"), "temperature", p, None)
    remote_raw = raw.get("remote")
    remote = _parse_remote(remote_raw)
    remote_invalid = remote_raw is not None and not remote

    return Challenge(
        path=folder,
        name=name,
        expect=expect,
        expect_sha256=expect_sha256,
        flag=flag,
        flag_regex=str(raw.get("flag_regex") or "").strip(),
        title=str(raw.get("title") or ""),
        description=str(raw.get("description") or ""),
        binary=binary,
        libc=libc,
        remote=remote,
        remote_invalid=remote_invalid,
        unknown_keys=unknown_keys,
        warnings=warnings,
        hints=hints,
        budget=budget,
        models=models,
        hint_library=hint_library,
        hint_budget=_to_int(raw.get("hint_budget"), "hint_budget", p, 2),
        escape_hint=str(raw.get("escape_hint") or ""),
        escape_skill=str(raw.get("escape_skill") or "").strip(),
        escape_after=_to_int(raw.get("escape_after"), "escape_after", p, 14),
        stagnation_threshold=_to_int(
            raw.get("stagnation_threshold"), "stagnation_threshold", p, 0),
        stagnation_window=_to_int(
            raw.get("stagnation_window"), "stagnation_window", p, 0),
        thinking_hint=str(raw.get("thinking_hint") or "").strip(),
        repeat_block_after=repeat_block_after,
        budget_wrapup=bool(raw.get("budget_wrapup", True)),
        tools=_as_str_list(raw.get("tools")),
        secret_files=[str(x) for x in (raw.get("secret_files") or [])],
        repeats=repeats,
        temperature=temperature,
    )


def validate_tool_names(names, *, where: str = "tools") -> None:
    """工具名白名单校验（yaml 的 tools: 与 CLI --tools 共用）。"""
    from ..tools import BASE_TOOL_NAMES, OPTIONAL_TOOLS
    valid = set(BASE_TOOL_NAMES) | set(OPTIONAL_TOOLS)
    unknown = [str(t) for t in (names or []) if str(t) not in valid]
    if unknown:
        raise ConfigError(
            f"{where} 含未知工具名：{', '.join(unknown)}"
            f"（可选：{', '.join(sorted(valid))}）")


def validate(c: Challenge, *, allow_loose: bool = False) -> None:
    if c.warnings:
        import sys
        for w in c.warnings:
            print(f"[config] 警告：{c.path} {w}", file=sys.stderr)
    if not c.expect and not c.expect_sha256 and not allow_loose:
        raise ConfigError(
            f"{c.path} 缺 expect / expect_sha256：判据必须是精确串"
            f"（workspace 里任何文件都可能含 flag 格式串）。确实要宽松正则请加 --allow-loose"
        )
    if c.expect_sha256:
        import re
        if not re.fullmatch(r"[0-9a-f]{64}", str(c.expect_sha256).strip().lower()):
            raise ConfigError(
                f"{c.path} 的 expect_sha256 必须是 64 位 hex，收到 {c.expect_sha256!r}"
                f"（{len(str(c.expect_sha256))} 位）")
    if not c.models:
        raise ConfigError(f"{c.path} 没指定 models")
    if c.tools:
        validate_tool_names(c.tools, where=f"{c.path} 的 tools")
    for name, val in (("escape_after", c.escape_after),
                      ("stagnation_threshold", c.stagnation_threshold),
                      ("stagnation_window", c.stagnation_window)):
        if val is not None and val < 0:
            raise ConfigError(f"{c.path} 的 {name} 不能为负：{val}")
    for name, val in (("steps", c.budget.steps), ("cost", c.budget.cost),
                      ("seconds", c.budget.seconds), ("tokens", c.budget.tokens)):
        if val is not None and val < 0:
            raise ConfigError(f"{c.path} 的 budget.{name} 不能为负：{val}")
    if c.hint_budget is not None and c.hint_budget < 0:
        raise ConfigError(f"{c.path} 的 hint_budget 不能为负：{c.hint_budget}")
    if c.remote_invalid:
        raise ConfigError(
            f"{c.path} 的 remote 无法解析：应为 host:port 或 {{host: ..., port: ...}}"
            f"（端口 1-65535）")
    if c.binary:
        bp = c.path / c.binary
        if not bp.is_file():
            raise ConfigError(f"{c.path} 的 binary={c.binary!r} 不存在")
    if c.libc and not (c.path / c.libc).is_file():
        raise ConfigError(f"{c.path} 的 libc={c.libc!r} 不存在")
    if c.flag_regex:
        import re
        try:
            re.compile(c.flag_regex)
        except re.error as e:
            raise ConfigError(f"flag_regex 非法: {e}") from e
