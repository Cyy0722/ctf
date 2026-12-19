"""配置加载与校验。

两级配置：
  config/pwnkit.toml   全局（工具根目录、WSL、超时、API 端口）
  modules/*.toml       每个工具一个模块，声明它的动作 / 参数 / 命令模板

这里只负责"读 + 校验 + 规范化"，不执行任何东西。
"""
from __future__ import annotations

import os
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

BACKENDS = {"wsl", "native"}
PARAM_TYPES = {"str", "path", "int", "bool"}
CWD_MODES = {"binary", "script", "module", "home", "scratch"}


class ConfigError(Exception):
    """配置写错了，给出人能看懂的提示。"""


# --------------------------------------------------------------------------- #
# 全局配置
# --------------------------------------------------------------------------- #
@dataclass
class GlobalConfig:
    project_root: Path
    root: str                      # 工具包根目录，如 D:\pwn
    modules_dir: Path
    tools_dir: Path
    wsl_exe: str = "wsl.exe"
    wsl_distro: str = ""
    default_timeout: int = 180
    allow_mutating: bool = False
    api_host: str = "127.0.0.1"
    api_port: int = 8765
    root_source: str = ""

    def display(self) -> dict[str, Any]:
        return {
            "root": f"{self.root}  ({self.root_source})",
            "modules_dir": str(self.modules_dir),
            "tools_dir": str(self.tools_dir),
            "wsl_exe": self.wsl_exe,
            "wsl_distro": self.wsl_distro or "(默认发行版)",
            "default_timeout": self.default_timeout,
            "allow_mutating": self.allow_mutating,
            "api": f"{self.api_host}:{self.api_port}",
        }


def _resolve_root(project_root: Path, configured: str | None) -> tuple[str, str]:
    """工具根目录解析顺序：环境变量 > vendor 自带 > 配置值 > 默认。

    Linux/WSL 里跑时 D://pwn 不存在，要翻成 /mnt/d/pwn 并自动探测。
    """
    env = os.environ.get("PWNKIT_ROOT")
    if env:
        return env, "环境变量 PWNKIT_ROOT"
    want = str(configured or "auto").strip()
    if want.lower() in ("auto", "", "vendor"):
        for cand in (project_root / "vendor" / "pwn",
                     project_root.parent / "vendor" / "pwn"):
            if cand.is_dir():
                return str(cand), f"自带 vendor ({cand})"
        if os.name != "nt":
            for cand in (Path("/mnt/d/pwn"), project_root.parent / "pwn",
                         project_root / "pwn"):
                if cand.is_dir():
                    return str(cand), f"Linux 侧自动探测 ({cand})"
            return "/mnt/d/pwn", "默认值（/mnt/d/pwn 不存在）"
        return r"D://pwn", "默认值（未找到 vendor/pwn）"
    if os.name != "nt" and len(want) > 1 and want[1] == ":":
        want = "/mnt/" + want[0].lower() + want[2:].replace("\\", "/")
    return want, "配置文件"


def _as_int(value: Any, where: str, key: str, default: int | None = None) -> int | None:
    """把配置里的数字转成 int；写错了要报 ConfigError（带位置），不是裸 traceback。"""
    if value is None:
        return default
    try:
        return int(value)
    except (TypeError, ValueError) as exc:
        raise ConfigError(f"{where} 的 {key} 需要整数，收到 {value!r}") from exc


def load_global(project_root: Path | str) -> GlobalConfig:
    project_root = Path(project_root).resolve()
    cfg_file = project_root / "config" / "pwnkit.toml"
    data: dict[str, Any] = {}
    if cfg_file.is_file():
        try:
            with cfg_file.open("rb") as fh:
                data = tomllib.load(fh)
        except tomllib.TOMLDecodeError as exc:
            raise ConfigError(f"{cfg_file} 解析失败: {exc}") from exc

    p = data.get("paths", {})
    b = data.get("backend", {})
    r = data.get("run", {})
    a = data.get("api", {})

    root, root_source = _resolve_root(project_root, p.get("root"))

    modules_dir = Path(p.get("modules") or "modules")
    if not modules_dir.is_absolute():
        modules_dir = project_root / modules_dir
    tools_dir = Path(p.get("tools") or "tools")
    if not tools_dir.is_absolute():
        tools_dir = project_root / tools_dir

    allow = os.environ.get("PWNKIT_ALLOW_MUTATING")
    allow_mutating = (
        str(allow).strip().lower() in {"1", "true", "yes", "on"}
        if allow is not None
        else bool(r.get("allow_mutating", False))
    )

    cfg_obj = GlobalConfig(
        project_root=project_root,
        root=str(root),
        modules_dir=modules_dir.resolve(),
        tools_dir=tools_dir.resolve(),
        wsl_exe=b.get("wsl_exe", "wsl.exe"),
        wsl_distro=b.get("wsl_distro", ""),
        default_timeout=_as_int(r.get("default_timeout", 180), "config/pwnkit.toml", "default_timeout", 180),
        allow_mutating=allow_mutating,
        api_host=a.get("host", "127.0.0.1"),
        api_port=_as_int(a.get("port", 8765), "config/pwnkit.toml", "[api].port", 8765),
    )
    cfg_obj.root_source = root_source
    return cfg_obj


# --------------------------------------------------------------------------- #
# 模块配置
# --------------------------------------------------------------------------- #
@dataclass
class Param:
    name: str
    desc: str = ""
    default: str | None = None
    required: bool = False
    type: str = "str"
    choices: list[str] | None = None


@dataclass
class Action:
    id: str
    cmd: list[str]
    desc: str = ""
    usage: str = ""
    params: list[Param] = field(default_factory=list)
    interactive: bool = False
    mutating: bool = False
    isolate: bool = False
    dangerous: bool = False       # 会执行外部代码/读任意文件/写任意路径；API 默认禁止
    timeout: int | None = None
    cwd: str = "binary"
    env: dict[str, str] = field(default_factory=dict)

    def param(self, name: str) -> Param | None:
        for p in self.params:
            if p.name == name:
                return p
        return None


@dataclass
class Module:
    id: str
    name: str
    version: str
    dir: str
    backend: str
    desc: str = ""
    tags: list[str] = field(default_factory=list)
    tools: dict[str, dict[str, str]] = field(default_factory=dict)
    env: dict[str, str] = field(default_factory=dict)      # 模块级环境变量，action/checks 都继承
    actions: dict[str, Action] = field(default_factory=dict)
    checks: dict[str, list[str]] = field(default_factory=dict)

    @property
    def launchers(self) -> dict[str, str]:
        return {k: v.get("launcher", "") for k, v in self.tools.items()}


def _as_str_list(value: Any, where: str) -> list[str]:
    if not isinstance(value, list) or not all(isinstance(x, str) for x in value):
        raise ConfigError(f"{where} 必须是字符串数组")
    return list(value)


def _load_params(raw: Any, where: str) -> list[Param]:
    out: list[Param] = []
    for i, item in enumerate(raw or []):
        if not isinstance(item, dict) or "name" not in item:
            raise ConfigError(f"{where}.params[{i}] 缺少 name")
        ptype = item.get("type", "str")
        if ptype not in PARAM_TYPES:
            raise ConfigError(f"{where}.params[{i}].type 只能是 {sorted(PARAM_TYPES)}")
        default = item.get("default")
        out.append(
            Param(
                name=str(item["name"]),
                desc=str(item.get("desc", "")),
                default=None if default is None else str(default),
                required=bool(item.get("required", False)),
                type=ptype,
                choices=[str(c) for c in item["choices"]] if item.get("choices") else None,
            )
        )
    names = [p.name for p in out]
    if len(names) != len(set(names)):
        raise ConfigError(f"{where}.params 里有重复的参数名")
    return out


def _load_action(raw: dict[str, Any], where: str) -> Action:
    if "id" not in raw:
        raise ConfigError(f"{where} 缺少 id")
    if "cmd" not in raw:
        raise ConfigError(f"{where}.cmd 缺失（命令模板不能为空）")
    cwd = str(raw.get("cwd", "binary"))
    if cwd not in CWD_MODES:
        raise ConfigError(f"{where}.cwd 只能是 {sorted(CWD_MODES)}")
    env = raw.get("env", {}) or {}
    if not isinstance(env, dict) or not all(isinstance(v, str) for v in env.values()):
        raise ConfigError(f"{where}.env 必须是 名称->字符串 的表")
    timeout = raw.get("timeout")
    return Action(
        id=str(raw["id"]),
        cmd=_as_str_list(raw["cmd"], f"{where}.cmd"),
        desc=str(raw.get("desc", "")),
        usage=str(raw.get("usage", "")),
        params=_load_params(raw.get("params"), where),
        interactive=bool(raw.get("interactive", False)),
        mutating=bool(raw.get("mutating", False)),
        isolate=bool(raw.get("isolate", False)),
        dangerous=bool(raw.get("dangerous", False)),
        timeout=_as_int(timeout, where, "timeout"),
        cwd=cwd,
        env={str(k): str(v) for k, v in env.items()},
    )


def load_module(path: Path) -> Module:
    where = path.name
    try:
        with path.open("rb") as fh:
            data = tomllib.load(fh)
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"{where} 解析失败: {exc}") from exc

    for key in ("id", "name", "version", "dir", "backend"):
        if key not in data:
            raise ConfigError(f"{where} 缺少必填字段 {key}")
    backend = str(data["backend"])
    if backend not in BACKENDS:
        raise ConfigError(f"{where}.backend 只能是 {sorted(BACKENDS)}")

    tools_raw = data.get("tools", {}) or {}
    tools: dict[str, dict[str, str]] = {}
    for tname, tinfo in tools_raw.items():
        if not isinstance(tinfo, dict) or "launcher" not in tinfo:
            raise ConfigError(f"{where}.tools.{tname} 缺少 launcher")
        tools[str(tname)] = {k: str(v) for k, v in tinfo.items()}

    actions: dict[str, Action] = {}
    for i, araw in enumerate(data.get("actions", []) or []):
        act = _load_action(araw, f"{where}:actions[{i}]")
        if act.id in actions:
            raise ConfigError(f"{where} 里动作 id 重复: {act.id}")
        actions[act.id] = act
    if not actions:
        raise ConfigError(f"{where} 至少要有一个 [[actions]]")

    env_raw = data.get("env", {}) or {}
    if not isinstance(env_raw, dict) or not all(isinstance(v, str) for v in env_raw.values()):
        raise ConfigError(f"{where}.env 必须是 名称->字符串 的表")
    env = {str(k): str(v) for k, v in env_raw.items()}

    checks: dict[str, list[str]] = {}
    for cname, ccmd in (data.get("checks", {}) or {}).items():
        checks[str(cname)] = _as_str_list(ccmd, f"{where}.checks.{cname}")

    return Module(
        id=str(data["id"]),
        name=str(data["name"]),
        version=str(data["version"]),
        dir=str(data["dir"]),
        backend=backend,
        desc=str(data.get("desc", "")),
        tags=[str(t) for t in data.get("tags", [])],
        tools=tools,
        env=env,
        actions=actions,
        checks=checks,
    )


def load_modules(cfg: GlobalConfig) -> dict[str, Module]:
    if not cfg.modules_dir.is_dir():
        raise ConfigError(f"模块目录不存在: {cfg.modules_dir}")
    mods: dict[str, Module] = {}
    for path in sorted(cfg.modules_dir.glob("*.toml")):
        mod = load_module(path)
        if mod.id in mods:
            raise ConfigError(f"模块 id 重复: {mod.id} ({path.name})")
        mods[mod.id] = mod
    if not mods:
        raise ConfigError(f"{cfg.modules_dir} 里没有任何 .toml 模块配置")
    return mods


def module_dir_abs(cfg: GlobalConfig, mod: Module) -> str:
    return str(Path(cfg.root) / mod.dir)
