"""zc doctor：检查运行环境（Python / 依赖 / key / WSL / pwn 工具链 / 技能 / 题目）。

只打印，不改系统；不打印任何 key 的值。
"""
from __future__ import annotations

import sys

from .. import __version__
from ..drivers import recon as recon_mod
from ..skills import load_skills
from ..tools import exploit as exploit_mod
from ..tools import wsl
from . import runner

WSL_TOOLS = ["python3", "gdb", "objdump", "readelf", "checksec",
             "ROPgadget", "one_gadget", "gcc", "patchelf", "nc", "socat"]


def _mark(ok: bool) -> str:
    return "OK  " if ok else "MISS"


def _cache_line() -> str:
    try:
        d = recon_mod.cache_dir()
        recon_n = len(list(d.glob("recon-*.txt"))) if d.is_dir() else 0
        so_n = len(list(d.glob("fakeflag-*.so"))) if d.is_dir() else 0
        state = "开" if recon_mod._cache_enabled("ZC_RECON_CACHE") else "关"
        return f"[INFO] 缓存：{d}（recon={recon_n}，fakeflag={so_n}；recon 缓存={state}）"
    except Exception as exc:
        return f"[INFO] 缓存：不可用（{type(exc).__name__}: {exc}）"


def run_doctor() -> int:
    print(f"Zc {__version__} doctor | ROOT={runner.ROOT}（来源：{runner.ROOT_SOURCE}） "
          f"| Python {sys.version.split()[0]}")
    print(f"STATE={runner.state_dir()}（runs/.cache/.zc-work 可写状态目录）")
    print(_cache_line())
    warnings = 0

    # 1) Python 与依赖
    py_ok = sys.version_info >= (3, 10)
    print(f"[{_mark(py_ok)}] Python >= 3.10")
    if not py_ok:
        warnings += 1
    try:
        import yaml  # noqa: F401
        yaml_ok = True
    except Exception as exc:
        yaml_ok = False
        print(f"       无法 import yaml：{exc}")
    print(f"[{_mark(yaml_ok)}] PyYAML（challenge.yaml 解析）")
    if not yaml_ok:
        warnings += 1

    # 2) API key（只看有没有，不打印值）
    env = runner.load_env()
    have_any = False
    for var in ("DEEPSEEK_API_KEY", "QWEN_API_KEY", "GLM_API_KEY", "KIMI_API_KEY",
                "MINIMAX_API_KEY", "ZC_API_KEY"):
        v = (env.get(var) or "").strip()
        if v and runner.is_placeholder_key(v):
            print(f"[MISS] {var} 看起来是占位符（示例值），不算已配置")
            continue
        if v:
            print(f"[OK  ] {var} 已设置（{len(v)} 字符，未显示）")
            have_any = True
    if not have_any:
        print(f"[MISS] 没有任何 API key —— 在 {runner.ROOT / '.env'} 里填 DEEPSEEK_API_KEY（见 .env.example）")
        warnings += 1
    if (env.get("ZC_BASE_URL") or "").strip():
        print(f"[INFO] ZC_BASE_URL={env['ZC_BASE_URL']}  ZC_MODEL={env.get('ZC_MODEL') or '(默认)'}")

    # 3) 执行环境（Linux ELF 在 Windows 上要靠 WSL）
    if wsl.is_windows():
        wsl_ok = wsl.wsl_available()
        print(f"[{_mark(wsl_ok)}] WSL 可用" + ("" if wsl_ok else f"（{wsl.wsl_why() or '未安装'}）"))
        if not wsl_ok:
            warnings += 1
        else:
            found = wsl.probe_wsl_tools(WSL_TOOLS)
            for name in WSL_TOOLS:
                print(f"       {'OK  ' if found.get(name) else 'MISS'} {name}")
            if not found.get("python3"):
                print("       python3 缺失：session/exploit 都不可用")
                warnings += 1
            if not found.get("gcc"):
                print("       gcc 缺失：本地 /flag 重定向夹具不会编译（只保留 ./flag 占位）")
    else:
        print("[INFO] 非 Windows：直接使用本机 Linux 工具链")

    # 4) exploit 执行环境探测（pwntools / zc_pwn）
    info = exploit_mod.detect_env(runner.ROOT, force=True)   # doctor 永远重新探一次
    if info.get("ok"):
        backend = "WSL" if info.get("backend") == "wsl" else "本机"
        print(f"[OK  ] exploit 环境：{backend} python {info.get('python') or '?'} | "
              f"pwntools={'可用' if info.get('pwntools') else '未安装（用备用库 zc_pwn）'} | "
              f"capstone={'可用' if info.get('capstone') else '未安装'}")
        if not info.get("pwntools"):
            print("       想要 pwntools：bash scripts/setup_wsl.sh（在 WSL 里执行）")
    else:
        print(f"[MISS] exploit 环境不可用：{info.get('why') or '未知'}")
        warnings += 1

    # 4.5) pwnkit（可选）
    try:
        from ..tools import pwnkit_bridge
        pk = pwnkit_bridge.find_home()
        if pk:
            print(f"[OK  ] pwnkit：{pk}")
        else:
            print("[INFO] 未找到 pwnkit（D:\\pwnkit）：不注册 pwnkit 工具，brief 由 pwn_info 替代")
    except Exception as exc:
        print(f"[INFO] pwnkit 探测失败：{exc}")

    # 5) 技能与题目
    skills = load_skills(runner.all_skill_dirs())
    print(f"[INFO] 技能 {len(skills)} 个：{', '.join(s.name for s in skills) or '无'}")
    ch_root = runner.ROOT / "challenges"
    chs = sorted(d.name for d in ch_root.iterdir()
                 if d.is_dir() and (d / "challenge.yaml").exists()) if ch_root.is_dir() else []
    print(f"[INFO] 示例题 {len(chs)} 个：{', '.join(chs) or '无'}")

    print(f"\n结论：{'环境基本可用' if warnings == 0 else f'有 {warnings} 项需要处理'}")
    return 0 if warnings == 0 else 1
