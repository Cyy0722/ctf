"""zc chat：交互式对话（REPL）。

和 `run` 的区别：
    run  —— 一个任务跑到判据满足或预算耗尽
    chat —— 模型答完停下，等你说下一句；随时可以插话纠正方向

用法：
    python -m zc chat --workdir ./work
    python -m zc chat --task "先看看 ./vuln 的保护" --workdir ./work

输入 /model <name> 运行中切换模型；/exit 或 Ctrl-D 结束。

架构备注（已知限制）：chat 的 hide 直接调 hide_paths/unhide，不走 runner._lifecycle
引用计数——同进程里并发跑 run + chat 时，chat 先 unhide 会把 run 藏起来的 challenges/
提前还原（跨进程无影响）。需要同进程并发时再接入 lifecycle。
"""
from __future__ import annotations

import os
import queue
import sys
import threading
import time
from pathlib import Path

from ..core import Budget, Kernel, OpenAILLM, Recorder, Task
from ..drivers import make_annotator, make_check, make_guard, system_prompt
from ..drivers import compact as compact_mod
from ..skills import SkillBook, load_skills
from ..tools import DEFAULT_TOOLS, build
from ..tools import wsl as wsl_mod
from . import config, runner
from .hide import hide_paths, recover_stale_hides, unhide

DEFAULT_CHAT_TOOLS = ",".join(DEFAULT_TOOLS)


def _event_printer(quiet: bool):
    def emit(e) -> None:
        if quiet:
            return
        kind = getattr(e, "kind", "")
        step = getattr(e, "step", "?")
        d = getattr(e, "data", None) or {}
        if kind == "tool_start":
            args = d.get("arguments") or {}
            brief = (args.get("command") or args.get("path") or args.get("action")
                     or args.get("code") or "")
            print(f"  [{step}] {d.get('name')}: {str(brief)[:110]}")
        elif kind == "assistant":
            text = str(d.get("content") or "").strip()
            if text:
                print(f"\n助手：{text}\n")
        elif kind == "escape":
            print(f"  [{step}] 脱困提示已注入")
        elif kind == "stagnation":
            print(f"  [{step}] 停滞（连续 {d.get('streak')} 步相似）")
        elif kind == "compacted":
            if d.get("ok"):
                print(f"  [{step}] 上下文已压缩：{d.get('before')} → {d.get('after')} 条")
            else:
                print(f"  [{step}] 压缩未生效：{d.get('error') or d.get('how') or '未知'}")
        elif kind == "microcompacted":
            if d.get("ok"):
                print(f"  [{step}] 旧工具结果已清理：{d.get('before')} → {d.get('after')} 条")
            else:
                print(f"  [{step}] 微压缩未生效：{d.get('error') or '未知'}")
        elif kind == "budget":
            print(f"  [{step}] 预算用尽：{d.get('limit')}")
        elif kind == "fatal":
            print(f"  [{step}] 错误：{d.get('error')}")
    return emit


def apply_model_switch(name: str, *, env: dict, llm, provider: str, key: str,
                       kernel=None, compactor=None, rec=None,
                       build_system=None, reasoning_effort=None) -> dict | None:
    """运行中切换模型（/model）。成功返回更新后的 {llm, provider, key, model}；缺 key 返回 None。

    - 同 provider + 同 key：只改 llm.model；
    - 换 provider 或 key：重建 OpenAILLM 并替换 kernel.llm / compactor.llm；
    - 同步 compactor.context_tokens、Budget 单价、Recorder.model、system prompt <model> 段。
    """
    name = str(name or "").strip()
    if not name:
        return None
    prov = runner.provider_of(name, env)
    nkey = runner.key_for(prov, env)
    if not nkey:
        print(f"! 切换失败：{name} 走 {prov}，但没有 key"
              f"（在 {runner.ROOT / '.env'} 里配 {prov.upper()}_API_KEY）", file=sys.stderr)
        return None
    if prov == provider and nkey == key:
        llm.model = name
    else:
        llm = OpenAILLM(
            base_url=runner.base_url_for(prov, env), api_key=nkey, model=name,
            timeout=300, thinking=runner.thinking_supported(prov),
            reasoning_effort=reasoning_effort)
        provider = prov
        key = nkey
    llm.model = name
    if kernel is not None:
        kernel.llm = llm
    if compactor is not None:
        compactor.llm = llm
        compactor.context_tokens = runner.context_tokens_of(name)
    if rec is not None:
        try:
            rec.model = name
        except Exception:
            pass
    if kernel is not None:
        if build_system is not None:
            kernel.update_system(build_system(name, provider))
        b = getattr(kernel, "_budget", None)
        if b is not None:
            pr = runner.prices_of(name)
            b.price_in = pr.get("price_in", b.price_in)
            b.price_in_cached = pr.get("price_in_cached", b.price_in_cached)
            b.price_out = pr.get("price_out", b.price_out)
    if rec is not None:
        try:
            rec.append("system_updated", 0, {"model": name, "provider": provider})
        except Exception:
            pass
    print(f"模型已切换：{name}（{provider}）")
    return {"llm": llm, "provider": provider, "key": key, "model": name}


def _stdin_reader(inbox: "queue.Queue[str | None]", stop: threading.Event,
                  on_command=None) -> None:
    while not stop.is_set():
        try:
            line = input()
        except EOFError:
            inbox.put(None)
            return
        except KeyboardInterrupt:
            inbox.put(None)
            return
        text = line.strip()
        if not text:
            continue
        if text in ("/exit", "/quit", ":q"):
            inbox.put(None)
            return
        if on_command is not None:
            try:
                if on_command(text):
                    continue
            except Exception as e:
                print(f"! 命令执行失败：{type(e).__name__}: {e}", file=sys.stderr)
                continue
        inbox.put(text)


def chat_once(args) -> int:
    ws = Path(args.workdir).resolve()
    if not ws.exists():
        print(f"! 工作目录不存在：{ws}", file=sys.stderr)
        return 1
    if not args.allow_project_dir:
        for bad, why in ((ws / "zc", "含 zc/ 包（像是 Zc 自己的源码）"),
                         (ws / ".git", "含 .git/（像是别人的仓库）")):
            if bad.exists():
                print(f"! --workdir 指向了可疑目录：{ws}", file=sys.stderr)
                print(f"  它{why}", file=sys.stderr)
                print("  换个目录，或加 --allow-project-dir", file=sys.stderr)
                return 1

    env = runner.load_env()
    model = (args.model or env.get("ZC_MODEL") or "deepseek-flash").strip()
    provider = runner.provider_of(model, env)
    key = runner.key_for(provider, env)
    if not key:
        print(f"! 模型 {model!r} 走 {provider!r}，但缺 key", file=sys.stderr)
        print(f"  在 {runner.ROOT / '.env'} 里加一行：{provider.upper()}_API_KEY=<你的 key>",
              file=sys.stderr)
        return 1

    tag = args.tag or f"chat-{time.strftime('%Y%m%d-%H%M%S')}"
    run_dir = runner.state_dir() / "runs" / tag
    if run_dir.exists() and not args.force:
        print(f"! run 目录已存在：{run_dir}", file=sys.stderr)
        return 1
    run_dir.mkdir(parents=True, exist_ok=True)

    tools_raw = str(getattr(args, "tools", "") or DEFAULT_CHAT_TOOLS)
    enabled = {t.strip() for t in tools_raw.replace(" ", ",").split(",") if t.strip()}
    config.validate_tool_names(sorted(enabled), where="--tools")
    skill_book = SkillBook(load_skills(runner.all_skill_dirs()), dirs=runner.all_skill_dirs())
    has_skills = "skills" in enabled and bool(len(skill_book))
    specs, dispatch = build(ws, run_dir / "artifacts", tools=enabled,
                            skills=skill_book if has_skills else None)
    ctx = getattr(getattr(dispatch, "registry", None), "ctx", None)
    extras = getattr(ctx, "extras", {}) or {}
    tool_names = {
        str(((sp_["function"] or {}).get("name") or ""))
        for sp_ in specs if isinstance(sp_, dict)
    }

    llm = OpenAILLM(base_url=runner.base_url_for(provider, env), api_key=key,
                    model=model, timeout=300, thinking=runner.thinking_supported(provider),
                    reasoning_effort=getattr(args, "reasoning_effort", None))
    rec = Recorder(run_dir / "transcript.jsonl", model=model)
    inbox: "queue.Queue[str | None]" = queue.Queue()
    compactor = compact_mod.Compactor(llm, context_tokens=runner.context_tokens_of(model))
    wsl_on = (os.name == "nt" and wsl_mod.wsl_available())
    env_info = runner.build_env_info(ws, wsl_on=wsl_on, pwn_env=extras.get("pwn_env"))
    ctx_files = runner.load_context_files(ws)

    def _build_system(model_name: str, provider_name: str) -> str:
        return system_prompt(
            ws, has_skills=has_skills, tools=specs, model=model_name,
            provider=provider_name, wsl=wsl_on,
            pwn_env=extras.get("pwn_env"),
            session_unavailable=extras.get("session_unavailable"),
            context_files=ctx_files,
            env_info=env_info,
        )

    kernel = None

    def _state_facts(step: int) -> dict:
        return compact_mod.state_facts_of(kernel, step, str(ws), extras.get("todos"))

    kernel = Kernel(
        llm=llm, dispatch=dispatch, tools=specs,
        system=_build_system(model, provider),
        after_dispatch=make_annotator(tool_names),
        before_dispatch=make_guard(fixture=False, remote_only=False,
                                   tools=tool_names, recon=False, workspace=ws),
        before_call=compactor, microcompact=compactor.microcompact,
        force_compact=compactor.compact_now,
        replay_reasoning=runner._env_bool("ZC_REPLAY_REASONING", False),
        state_facts=_state_facts,
        parallel_tools=getattr(dispatch, "parallel_tools", None),
        parallel_check=getattr(dispatch, "is_concurrent_safe", None),
        recorder=rec,
        on_event=_event_printer(args.quiet),
        inbox=inbox,
        interactive=True,
    )
    compactor.on_usage = kernel.report_external_usage

    def switch_model(name: str) -> bool:
        nonlocal model, provider, key, llm
        res = apply_model_switch(
            name, env=env, llm=llm, provider=provider, key=key,
            kernel=kernel, compactor=compactor, rec=rec,
            build_system=_build_system,
            reasoning_effort=getattr(args, "reasoning_effort", None))
        if not res:
            return False
        llm, provider, key, model = (
            res["llm"], res["provider"], res["key"], res["model"])
        return True

    def _on_command(text: str) -> bool:
        if text == "/model" or text.startswith("/model "):
            arg = text[len("/model"):].strip()
            if not arg:
                print(f"当前模型：{model}（{provider}）；可用："
                      f"{', '.join(runner.MODEL_PRICES)}")
            else:
                switch_model(arg)
            return True
        return False

    first = args.task or ""
    if not first.strip():
        print("交互模式：输入问题开始，/exit 结束（/model <name> 可运行中切换模型）。")
        try:
            first = input("你> ").strip()
        except (EOFError, KeyboardInterrupt):
            return 0
        if not first:
            return 0
    while first.startswith("/model"):
        _on_command(first)
        try:
            first = input("你> ").strip()
        except (EOFError, KeyboardInterrupt):
            return 0
        if not first:
            return 0

    print(f"（记录写入 {run_dir}）\n")
    stop = threading.Event()
    threading.Thread(target=_stdin_reader, args=(inbox, stop, _on_command),
                     daemon=True).start()

    # 与 run 一致：跑题期间把项目根的 challenges/ 与 .env 藏起来，结束后还原。
    # 注意：这里不走 runner._lifecycle 引用计数（同进程并发 run+chat 的限制见模块 docstring）。
    try:
        recover_stale_hides(runner.ROOT)
    except Exception:
        pass
    hidden = None
    try:
        hidden = hide_paths(runner.ROOT)
        result = kernel.run(Task(
            instruction=first,
            workspace=ws,
            success=make_check(args.check or None),
            budget=Budget(
                steps=(args.steps if (args.steps or 0) > 0 else None),
                cost=args.cost, seconds=args.seconds,
                **runner.prices_of(model),
            ),
        ))
    finally:
        stop.set()
        kernel.close()
        cleanup = getattr(dispatch, "cleanup", None)
        if cleanup:
            cleanup()
        if hidden is not None:
            try:
                unhide(hidden)
            except Exception:
                pass

    print(f"\n== {result.reason} | {result.steps} 步 | {result.cost:.4f} 元 | 记录 {run_dir.name}")
    return 0
