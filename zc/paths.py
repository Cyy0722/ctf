"""路径解析：项目根（ROOT）/ 缓存目录的单一事实来源。

ROOT 解析顺序（越靠前越优先）：
  1. 环境变量 ZC_ROOT
  2. 当前目录是「强标记项目根」：同时有 challenges/ 与 zc/，或有 zc.toml
  3. 包祖父目录（仓库开发态 / site-packages 父级）

之所以不再把「有 .env」当项目根：几乎所有项目都有 .env，误认会把别人的 key 发出去、
把 runs/ 建在别人项目里，甚至跑题时把别人的 .env 改名藏到父目录。
"""
from __future__ import annotations

import os
from pathlib import Path


def _is_project_dir(p: Path) -> bool:
    return (((p / "challenges").is_dir() and (p / "zc").is_dir())
            or (p / "zc.toml").is_file())


def resolve_root(cwd: str | Path | None = None) -> tuple[Path, str]:
    """返回 (ROOT, 来源)。来源取值：ZC_ROOT / cwd / package。"""
    env = (os.environ.get("ZC_ROOT") or "").strip()
    if env:
        return Path(env).resolve(), "ZC_ROOT"
    try:
        here = Path(cwd).resolve() if cwd is not None else Path.cwd()
    except OSError:
        here = Path(__file__).resolve().parent.parent
    if _is_project_dir(here):
        return here, "cwd"
    return Path(__file__).resolve().parent.parent, "package"


def state_root(cwd: str | Path | None = None) -> Path:
    """可写状态目录（runs/ .cache/ .zc-work*）：ZC_STATE_DIR → ZC_ROOT → 强标记 cwd → ~/.zc。

    pip 安装后包目录（site-packages）可能只读，不能把运行状态写进去；
    只读资源（skills_data / runtime）仍走包目录。
    """
    env = (os.environ.get("ZC_STATE_DIR") or "").strip()
    if env:
        return Path(env).resolve()
    root_env = (os.environ.get("ZC_ROOT") or "").strip()
    if root_env:
        return Path(root_env).resolve()
    try:
        here = Path(cwd).resolve() if cwd is not None else Path.cwd()
    except OSError:
        here = Path.cwd()
    if _is_project_dir(here):
        return here
    return Path.home() / ".zc"
