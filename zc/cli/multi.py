"""多 solver 并行下注（对齐 cici multi.py）：N 个互补方向的 solver 同时跑同一道 pwn 题。

每个 solver 各自 tag / cwd 别名 / 方向卡（拼进 thinking_hint），
共享 --cost C（每个 solver 分 C/N；steps/seconds 每 solver 各自一份），
先出 flag 即软停其余 solver（Kernel.request_stop）。
"""
from __future__ import annotations

import json
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import replace
from pathlib import Path
from typing import Any

from . import runner

#: pwn 方向卡：静态分析 / 动态调试 / 套路迁移（第 4 个 solver 起循环复用）
ANGLES = [
    ("static",
     "本题方向：静态分析优先。基于系统 <recon>/recon.txt 直接 disasm 关键函数，"
     "尽快确认漏洞类型、偏移与目标地址，写出 exploit 本地验证。"),
    ("dynamic",
     "本题方向：动态/交互优先。用 session（默认 PTY）或 exploit 实跑观察菜单、提示串与崩溃，"
     "必要时 pwnkit gdb:batch 看寄存器/内存，从行为反推利用链。"),
    ("skill",
     "本题方向：套路迁移优先。先看 <skills> 里最接近的技能"
     "（stack-overflow-ret2win / rop-ret2libc / format-string / heap-tcache / shellcode-orw），"
     "按技能步骤与模板推进，再按本题细节调整。"),
]


def _is_win(summary: dict, expect: str) -> bool:
    """是否算「先出 flag」：reason=success，或 flag/answer 与 expect 相等。"""
    if summary.get("reason") == "success":
        return True
    if expect and (summary.get("flag") == expect or summary.get("answer") == expect):
        return True
    return False


def _solver_entry(i: int, angle: str, summary: dict, expect: str) -> dict:
    cost = summary.get("cost")
    return {
        "i": i,
        "angle": angle,
        "reason": summary.get("reason") or ("error" if summary.get("error") else "unknown"),
        "steps": int(summary.get("steps") or 0),
        "cost": float(cost) if isinstance(cost, (int, float)) else 0.0,
        "flag": summary.get("flag"),
        "ok": _is_win(summary, expect),
    }


def run_multi(base_spec, n: int, *, on_event=None,
              stop_flag: "threading.Event | None" = None) -> dict:
    """N 个 solver 并行跑同一道题（各自方向卡/tag/别名），先出 flag 即软停其余。"""
    n = max(0, int(n or 0))
    base_tag = base_spec.tag or f"multi-{time.strftime('%H%M%S')}"
    specs = []
    for i in range(n):
        angle_name, angle_text = ANGLES[i % len(ANGLES)]
        hint = ((base_spec.thinking_hint or "") + "\n" + angle_text).strip()
        cost = (base_spec.cost / n) if base_spec.cost else None
        specs.append((angle_name, replace(
            base_spec,
            tag=f"{base_tag}-s{i}",
            alias_suffix=f"-s{i}",
            force=True,
            thinking_hint=hint,
            cost=cost,
            on_kernel=None,          # 下面按 solver 包一层
        )))

    lock = threading.Lock()
    cancelled = threading.Event()
    kernels: dict[int, Any] = {}
    solvers: dict[int, dict] = {}
    win: tuple[int, dict] | None = None
    first_answer: tuple[int, dict] | None = None

    def _request_stop(k: Any) -> None:
        try:
            k.request_stop()
        except Exception:
            pass

    def _stop_all(exclude: int | None = None) -> None:
        with lock:
            items = [(i, k) for i, k in kernels.items() if i != exclude]
        for _, k in items:
            _request_stop(k)

    def _on_kernel_for(i: int):
        def _cb(k: Any) -> None:
            with lock:
                kernels[i] = k
                should_stop = cancelled.is_set()
                orig = base_spec.on_kernel
            if should_stop:
                _request_stop(k)
            if orig is not None:
                try:
                    orig(k)
                except Exception:
                    pass
        return _cb

    for i, (_, spec) in enumerate(specs):
        spec.on_kernel = _on_kernel_for(i)

    def _user_stopped() -> bool:
        return bool(stop_flag is not None and stop_flag.is_set())

    def _run_one(i: int):
        if cancelled.is_set() or _user_stopped():
            return None
        angle_name, spec = specs[i]
        return angle_name, runner.run_once(spec, on_event=on_event)

    done_evt = threading.Event()
    if stop_flag is not None:
        def _watch() -> None:
            while not done_evt.is_set():
                if stop_flag.wait(0.05):
                    cancelled.set()
                    _stop_all()
                    return
        threading.Thread(target=_watch, daemon=True).start()

    if not _user_stopped() and n:
        with ThreadPoolExecutor(max_workers=n) as pool:
            futures: dict[Any, int] = {}
            for i in range(n):
                if _user_stopped() or cancelled.is_set():
                    break
                futures[pool.submit(_run_one, i)] = i
            for fut in as_completed(futures):
                i = futures[fut]
                try:
                    got = fut.result()
                except Exception as e:
                    angle_name = specs[i][0]
                    summary = {"reason": "error", "steps": 0, "cost": 0.0,
                               "flag": None, "answer": None,
                               "error": f"{type(e).__name__}: {e}"}
                else:
                    if got is None:
                        continue
                    angle_name, summary = got
                expect = base_spec.expect or ""
                is_win = _is_win(summary, expect)
                entry = _solver_entry(i, angle_name, summary, expect)
                with lock:
                    solvers[i] = entry
                    if is_win and win is None:
                        win = (i, summary)
                        cancelled.set()
                    if summary.get("reason") == "answer" and first_answer is None:
                        first_answer = (i, summary)
                if is_win:
                    _stop_all(exclude=i)
    done_evt.set()

    chosen = win if win is not None else first_answer
    winner_i, winner_row = chosen if chosen is not None else (None, {})
    winner = f"s{winner_i}" if winner_i is not None else None
    solver_list = [solvers[i] for i in sorted(solvers)]
    payload = {"winner": winner, "solvers": solver_list}
    out = Path(runner.state_dir()) / "runs" / f"multi-{base_tag}.json"
    try:
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
                       encoding="utf-8")
    except OSError:
        pass
    return {"winner": winner, "solvers": solver_list, "winner_row": winner_row or {}}
