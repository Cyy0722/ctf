"""zc 命令行。

    python -m zc run challenges/demo-ret2win
    python -m zc run challenges/demo-ret2win --model deepseek-flash --hint B
    python -m zc chat --workdir ./work
    python -m zc resume runs/<tag>
    python -m zc report runs/<tag>
    python -m zc doctor
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path

from .. import __version__
from ..core import Budget, Kernel, OpenAILLM, Recorder, Task
from ..drivers import (make_annotator, make_check, make_guard, system_prompt,
                       write_writeup)
from ..drivers import recon as recon_mod
from ..skills import SkillBook, load_skills
from ..tools import build
from ..tools import wsl as wsl_mod
from . import chat, config, doctor, multi, runner


def _print_event(e) -> None:
    if e.kind == "assistant":
        content = (e.data.get("content") or "").replace("\n", " ")[:70]
        print(f"  [{e.step:02d}] {e.data.get('tool_calls')} {content}")
    elif e.kind == "tool_end":
        print(f"  [{e.step:02d}]   ↳ {e.data.get('name')} {e.data.get('chars')}B")
    elif e.kind == "compacted":
        d = e.data or {}
        if d.get("ok"):
            print(f"  [{e.step:02d}] 上下文已压缩：{d.get('before')} → {d.get('after')} 条")
        else:
            print(f"  [{e.step:02d}] 压缩未生效：{d.get('error') or d.get('how') or '未知'}")
    elif e.kind == "microcompacted":
        d = e.data or {}
        if d.get("ok"):
            print(f"  [{e.step:02d}] 旧工具结果已清理：{d.get('before')} → {d.get('after')} 条")
        else:
            print(f"  [{e.step:02d}] 微压缩未生效：{d.get('error') or '未知'}")
    elif e.kind in ("done", "fatal", "budget"):
        data = {k: v for k, v in e.data.items() if k != "answer"}
        print(f"  [{e.step:02d}] {e.kind} {json.dumps(data, ensure_ascii=False)}")


def _split_list(raw: str | None) -> list[str]:
    if not raw:
        return []
    return [x.strip() for x in raw.replace(" ", ",").split(",") if x.strip()]


def cmd_run(args) -> int:
    ch = config.load(args.challenge)
    config.validate(ch, allow_loose=args.allow_loose)
    models = args.model or ch.models
    hints = ch.hints
    if args.hint:
        names = [h.strip().upper() for h in args.hint.split(",") if h.strip()]
        avail = sorted(ch.hints)
        unknown = [n for n in names if n not in {k.upper() for k in ch.hints}]
        if unknown or not names:
            raise config.ConfigError(
                f"{ch.name}: 没有 hint 档 {', '.join(unknown) or args.hint!r}"
                f"（可用：{', '.join(avail) or '(无)'}）")
        hints = {k: v for k, v in hints.items() if k.upper() in names}

    steps = args.steps if args.steps is not None else ch.budget.steps
    if steps is not None and steps <= 0:
        steps = None
    cost = args.cost if args.cost is not None else ch.budget.cost
    seconds = args.seconds if args.seconds is not None else ch.budget.seconds
    if args.stagnation is not None and args.stagnation < 0:
        raise config.ConfigError(f"--stagnation 不能为负：{args.stagnation}")
    tools = _split_list(args.tools) if args.tools else ch.tools
    config.validate_tool_names(tools, where="--tools" if args.tools else "tools")

    plan = [(m, k, v) for m in models for k, v in hints.items()]
    plan_reps = [(m, k, v, args.repeats or ch.repeats_for(k)) for m, k, v in plan]
    if args.dry:
        print(f"challenge={ch.path.name} binary={ch.binary!r} libc={ch.libc!r} "
              f"expect={ch.expect!r} remote={ch.remote or None}")
        for w in ch.warnings:
            print(f"  警告：{w}")
        steps_s = "不限" if steps is None else str(steps)
        cost_s = "不限" if cost is None else f"{cost} 元"
        seconds_s = "不限" if seconds is None else f"{seconds}s"
        tools_s = ",".join(tools) if tools else "(默认 pwn 全套)"
        print(f"  tools={tools_s}")
        for m, k, v, reps in plan_reps:
            print(f"  model={m:18} hint={k} × {reps} 次  {len(v or '')} 字符  "
                  f"budget=steps {steps_s} / {cost_s} / {seconds_s}")
        total = sum(r for *_, r in plan_reps)
        if cost is None:
            print(f"共 {len(plan_reps)} 组、{total} 次请求，成本上限 不限")
        else:
            print(f"共 {len(plan_reps)} 组、{total} 次请求，成本上限 {total * cost:.2f} 元")
        return 0

    rows = []
    for m, k, v, reps in plan_reps:
        for r in range(reps):
            base = f"{args.tag}-{m}-{k}" if args.tag else f"{ch.name}-{m}-{k}"
            tag = base + (f"-r{r}" if reps > 1 else "")
            print(f"== {tag}")
            spec = runner.RunSpec.from_challenge(
                ch, model=m, hint=v, hint_name=k, tag=tag,
                auto_tag=not bool(args.tag),
                no_escape=args.no_escape,
                force=args.force, tools=tools, steps=steps, cost=cost, seconds=seconds,
                stagnation_threshold=(args.stagnation if args.stagnation is not None
                                      else ch.stagnation_threshold),
                reasoning_effort=args.reasoning_effort,
                temperature=(args.temperature if args.temperature is not None
                             else getattr(ch, "temperature", None)),
            )
            try:
                if args.multi and args.multi >= 2:
                    res = multi.run_multi(spec, args.multi,
                                          on_event=None if args.quiet else _print_event)
                    print(f"  → multi {args.multi}: winner={res['winner']} " + " | ".join(
                        f"s{x['i']} {x['reason']} {x['steps']}步 ¥{x['cost']:.4f}"
                        for x in res["solvers"]))
                    if res["winner_row"]:
                        rows.append(res["winner_row"])
                        print(f"  flag: {res['winner_row'].get('flag')}")
                    continue
                s = runner.run_once(spec, on_event=None if args.quiet else _print_event)
            except runner.RunnerError as e:
                print(f"  ! {e}")
                continue
            rows.append(s)
            print(f"  → {s['reason']} 步={s['steps']} {s['elapsed_s']}s "
                  f"cost={s['cost']:.4f} hit={s['cache_hit_rate']}")
            if s.get("workdir"):
                print(f"  目录：{Path(str(s['workdir'])).parent}")
            if s.get("flag"):
                print(f"  flag: {s['flag']}")

    print(f"\n完成 {len(rows)} 次")
    if rows:
        print(runner.format_table([runner.row_from_summary(r) for r in rows]))
        med = runner.median_summary(rows)
        if med:
            print("\n重复组中位数：")
            print("\n".join(med))
    return 0


def cmd_chat(args) -> int:
    return chat.chat_once(args)


def cmd_batch(args) -> int:
    root = Path(args.root)
    dirs = sorted(d for d in root.iterdir()
                  if d.is_dir() and (d / "challenge.yaml").exists())
    if not dirs:
        print(f"{root} 下没有含 challenge.yaml 的子目录")
        return 2
    rows = []
    out = Path(args.out or (runner.state_dir() / "runs" / "aggregate.md"))
    try:
        for d in dirs:
            try:
                ch = config.load(d)
                config.validate(ch, allow_loose=args.allow_loose)
            except config.ConfigError as e:
                print(f"  ! {d.name}: {e}")
                continue
            for m in (args.model or ch.models):
                for k, v in ch.hints.items():
                    reps = ch.repeats_for(k)
                    for r in range(reps):
                        tag = f"{ch.name}-{m}-{k}" + (f"-r{r}" if reps > 1 else "")
                        if getattr(args, "tag", None):
                            tag = f"{args.tag}-{tag}"
                        print(f"== {tag}")
                        spec = runner.RunSpec.from_challenge(
                            ch, model=m, hint=v, hint_name=k, tag=tag,
                            auto_tag=True,   # batch 的 tag 是程序生成的：重复跑自动加后缀
                            force=bool(getattr(args, "force", False)),
                            no_escape=args.no_escape, reasoning_effort=args.reasoning_effort,
                            temperature=(args.temperature if args.temperature is not None
                                         else getattr(ch, "temperature", None)),
                        )
                        try:
                            s = runner.run_once(spec, on_event=None if args.quiet else _print_event)
                        except runner.RunnerError as e:
                            print(f"  ! {e}")
                            continue
                        rows.append(s)
                        print(f"  → {s['reason']} 步={s['steps']} {s['elapsed_s']}s "
                              f"cost={s['cost']:.4f} hit={s['cache_hit_rate']}")
                        if s.get("workdir"):
                            print(f"  目录：{Path(str(s['workdir'])).parent}")
    finally:
        if rows:
            out.parent.mkdir(parents=True, exist_ok=True)
            lines = ["# 批量跑汇总", "",
                     "| 题 | 模型 | 提示 | 结果 | 步 | 用时 | cost | hit |",
                     "|---|---|---|---|---|---|---|---|"]
            for s in rows:
                lines.append(
                    f"| {s.get('challenge')} | {s.get('model')} | {runner.hint_label(s)} | "
                    f"{s.get('reason')} | {s.get('steps')} | {s.get('elapsed_s')}s | "
                    f"{float(s.get('cost') or 0):.4f} | {float(s.get('cache_hit_rate') or 0):.2f} |")
            out.write_text("\n".join(lines) + "\n", encoding="utf-8")
            print(f"\n汇总写入 {out}")
            print(runner.format_table([runner.row_from_summary(r) for r in rows]))
    return 0


def cmd_compare(args) -> int:
    dirs = [Path(p) for p in args.runs]
    rows = runner.compare_rows(dirs)
    print(runner.format_table(rows))
    if len(rows) > 1:
        print(f"\n基线：{rows[0]['run']}（下面每一行都相对它）")
    by_model: dict[str, list[dict]] = {}
    for r in rows:
        by_model.setdefault(str(r["model"]), []).append(r)
    for model, rs in by_model.items():
        if len(rs) < 2:
            continue
        base = rs[0]
        print(f"\n{model} 相对 {base['run']}:")
        for r in rs[1:]:
            dstep = (r["steps"] or 0) - (base["steps"] or 0)
            dcost = (r["cost"] or 0) - (base["cost"] or 0)
            print(f"  {str(r['run']):24} 步 {dstep:+d}  cost {dcost:+.4f}")
    return 0


def cmd_probe(args) -> int:
    from . import probe as probe_mod
    return probe_mod.run(args.providers or None, out_dir=args.out)


def cmd_bench(args) -> int:
    from . import bench as bench_mod
    baseline_path = Path(args.baseline) if args.baseline else bench_mod.default_baseline()
    if args.save_only:
        data = bench_mod.collect_from_runs()
        p = bench_mod.save_baseline(data, baseline_path)
        groups = sum(len(h) for per_model in data.values() for h in per_model.values())
        print(f"基线已保存 {p}（{groups} 组）")
        return 0
    baseline = bench_mod.load_baseline(baseline_path)
    rows = bench_mod.bench(
        args.root, baseline,
        only=[x.strip() for x in args.only.split(",")] if args.only else None,
        models=args.model,
        hints=[x.strip() for x in args.hint.split(",") if x.strip()] if args.hint else None,
        repeats=args.repeats or 1,
        quiet=args.quiet,
    )
    print()
    print(bench_mod.format_bench(rows))
    print()
    print(bench_mod.summary_line(rows))
    if args.save:
        p = bench_mod.save_baseline(
            bench_mod.merge_rows_into_baseline(baseline, rows), baseline_path)
        print(f"基线已更新 {p}")
    return 1 if any(r.regressed for r in rows) else 0


def cmd_report(args) -> int:
    run_dir = Path(args.run_dir)
    sp = run_dir / "summary.json"
    if not sp.exists():
        print(f"找不到 {sp}", file=sys.stderr)
        return 2
    s = json.loads(sp.read_text(encoding="utf-8"))
    wp = run_dir / "writeup.md"
    if wp.exists() and not args.force:
        print(f"已存在 {wp}（--force 覆盖）")
        return 0
    p = write_writeup(run_dir, None, challenge=str(s.get("challenge") or run_dir.name),
                      model=str(s.get("model") or ""),
                      expect=runner.plain_expect(s.get("expect")) or None)
    print(f"写入 {p}")
    return 0


def cmd_resume(args) -> int:
    run_dir = Path(args.run_dir)
    sp = run_dir / "summary.json"
    if not sp.exists():
        print(f"找不到 {sp}", file=sys.stderr)
        return 2
    s = json.loads(sp.read_text(encoding="utf-8"))
    model = s.get("model") or "deepseek-flash"
    env = runner.load_env()
    provider = runner.provider_of(model, env)
    key = runner.key_for(provider, env)
    if not key:
        print(f"{provider} 没有 key（检查 {runner.ROOT / '.env'}）", file=sys.stderr)
        return 2
    ws = run_dir / "workspace"
    if not ws.is_dir():
        print(f"找不到工作区 {ws}", file=sys.stderr)
        return 2

    ch = None
    ch_path = runner.ROOT / "challenges" / str(s.get("challenge") or "")
    if (ch_path / "challenge.yaml").exists():
        try:
            ch = config.load(ch_path)
        except Exception:
            ch = None

    skill_book = SkillBook(load_skills(runner.all_skill_dirs()), dirs=runner.all_skill_dirs())
    tools = (ch.tools if ch and ch.tools else None)
    enabled = set(tools) if tools else None
    enabled_set = enabled if enabled is not None else set(runner.DEFAULT_TOOLS)
    has_skills = (enabled is None or "skills" in enabled) and bool(len(skill_book))
    wsl_on = (os.name == "nt" and wsl_mod.wsl_available())
    remote_cfg = (ch.remote if ch else s.get("remote")) or None
    summary_expect = str(s.get("expect") or "")
    summary_sha = str(s.get("expect_sha256") or "").strip().lower()
    if summary_expect.startswith("sha256:") and not summary_sha:
        # 兼容旧 summary：expect 里可能存了完整 sha256:<64hex>（12 位截断的无法恢复）
        maybe = summary_expect[len("sha256:"):]
        if re.fullmatch(r"[0-9a-f]{64}", maybe):
            summary_sha = maybe
    plain_summary_expect = runner.plain_expect(summary_expect)
    if ch is not None:
        remote_only = recon_mod.is_remote_only(ch.expect, ch.flag, ch.expect_sha256, remote_cfg)
    else:
        remote_only = bool((summary_expect.startswith("sha256:") or summary_sha)
                           and (remote_cfg or {}).get("host")
                           and (remote_cfg or {}).get("port"))
    try:
        fixture = recon_mod.prepare_fixture(ws, run_dir, wsl_on=wsl_on,
                                            enabled_tools=enabled_set,
                                            remote_only=remote_only)
    except Exception as exc:
        fixture = {"enabled": False, "why": f"{type(exc).__name__}: {exc}"}
    local_env = dict(fixture.get("env") or {})
    session_env = {}
    flag_plain = str(s.get("flag") or "").strip()
    if flag_plain.startswith("sha256:"):
        flag_plain = ""          # 绝不能把假 expect 当 flag 注入
    if flag_plain:
        session_env["ZC_FLAG"] = flag_plain
    session_env.update(local_env)
    specs, dispatch = build(
        ws, run_dir / "artifacts", tools=enabled,
        skills=skill_book if has_skills else None,
        hints=(ch.hint_library if ch and ch.hint_library else None),
        session_env=session_env or None,
        local_env=local_env or None,
        remote=ch.remote if ch else s.get("remote") or None,
    )
    ctx = getattr(getattr(dispatch, "registry", None), "ctx", None)
    extras = getattr(ctx, "extras", {}) or {}
    tool_names = {
        str(((sp_["function"] or {}).get("name") or ""))
        for sp_ in specs if isinstance(sp_, dict)
    }
    recon_path = ws / "recon.txt"
    recon_text = ""
    if recon_path.is_file():
        try:
            recon_text = recon_mod.slim_recon(recon_path.read_text(encoding="utf-8"))
        except OSError:
            recon_text = ""
    llm = OpenAILLM(base_url=runner.base_url_for(provider, env), api_key=key, model=model,
                    timeout=300, thinking=runner.thinking_supported(provider),
                    reasoning_effort=args.reasoning_effort)
    rec = Recorder(run_dir / "transcript.jsonl", model=model)
    from ..drivers import compact as compact_mod
    compactor = compact_mod.Compactor(llm, context_tokens=runner.CONTEXT_TOKENS.get(model, 128_000))
    kernel = None

    def _resume_state_facts(step: int) -> dict:
        return compact_mod.state_facts_of(kernel, step, str(ws), extras.get("todos"))

    kernel = Kernel(
        llm=llm, dispatch=dispatch, tools=specs,
        system=system_prompt(ws, s.get("hint"), description=(ch.description if ch else ""),
                             title=(ch.title if ch else ""), has_skills=has_skills,
                             tools=specs, model=model, provider=provider,
                             wsl=wsl_on,
                             pwn_env=extras.get("pwn_env"),
                             remote=remote_cfg,
                             session_unavailable=extras.get("session_unavailable"),
                             context_files=runner.load_context_files(ws),
                             env_info=runner.build_env_info(ws, wsl_on=wsl_on,
                                                            pwn_env=extras.get("pwn_env"),
                                                            remote=remote_cfg),
                             recon_text=recon_text,
                             skill_listing=(skill_book.listing() if has_skills else None),
                             fixture=fixture),
        recorder=rec, after_dispatch=make_annotator(tool_names,
                                                    remote_only=bool(fixture.get("remote_only"))),
        before_dispatch=make_guard(fixture=bool(fixture.get("enabled")),
                                   remote_only=bool(fixture.get("remote_only")),
                                   tools=tool_names, recon=bool(recon_text),
                                   workspace=ws,
                                   binary=(ch.binary if ch else recon_mod.detect_binary(ws))),
        before_call=compactor, microcompact=compactor.microcompact,
        force_compact=compactor.compact_now,
        replay_reasoning=runner._env_bool("ZC_REPLAY_REASONING", True),
        state_facts=_resume_state_facts,
        parallel_tools=getattr(dispatch, "parallel_tools", None),
        parallel_check=getattr(dispatch, "is_concurrent_safe", None),
        stagnation_threshold=(ch.stagnation_threshold if ch is not None else 0),
        stagnation_window=(ch.stagnation_window if ch is not None else 0),
        repeat_block_after=(ch.repeat_block_after if ch is not None else 3),
        budget_wrapup=(ch.budget_wrapup if ch is not None else True),
        on_event=None if args.quiet else _print_event,
    )
    compactor.on_usage = kernel.report_external_usage
    try:
        result = kernel.resume(
            run_dir / "transcript.jsonl",
            Task(instruction="",
                 success=make_check(plain_summary_expect or None,
                                    (ch.expect_sha256 if ch else None) or summary_sha or None,
                                    (ch.flag_regex if ch else None) or None),
                 budget=Budget(steps=(args.steps if (args.steps or 0) > 0 else None),
                               cost=args.cost,
                               **runner.MODEL_PRICES.get(model, runner.FALLBACK_PRICE))),
        )
    finally:
        kernel.close()
        cleanup = getattr(dispatch, "cleanup", None)
        if cleanup:
            cleanup()
    print(f"续跑结果：{result.reason} 步={result.steps} cost={result.cost:.4f}")
    if result.answer:
        print(f"答复：{str(result.answer)[:600]}")
    return 0


def cmd_doctor(args) -> int:
    return doctor.run_doctor()


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="zc", description=f"Zc {__version__} — pwn 解题 agent")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("run", help="跑一个 pwn challenge")
    p.add_argument("challenge", help="题目目录（含 challenge.yaml）")
    p.add_argument("--model", action="append", help="覆盖 challenge.yaml 的 models")
    p.add_argument("--hint", help="只跑指定 hint（A/B/C，逗号分隔）")
    p.add_argument("--multi", type=int, default=0,
                   help="多 solver 并行下注（如 3：静态/动态/套路三个方向；默认 0=单 solver）")
    p.add_argument("--tools", default=None,
                   help="覆盖 challenge.yaml 的 tools（逗号分隔；exec 永远在）")
    p.add_argument("--steps", type=int, default=None,
                   help="步数上限（默认用 challenge.yaml；0 或负数 = 不限）")
    p.add_argument("--cost", type=float, default=None, help="覆盖成本上限，元（默认不限）")
    p.add_argument("--seconds", type=float, default=None, help="覆盖时间上限，秒（默认不限）")
    p.add_argument("--reasoning-effort", choices=["low", "high", "max"], default=None,
                   help="推理强度（默认 high；环境变量 ZC_REASONING_EFFORT 可覆盖）")
    p.add_argument("--temperature", type=float, default=None,
                   help="采样温度（默认不传；0 = 尽量确定）")
    p.add_argument("--tag", help="run 目录名前缀")
    p.add_argument("--dry", action="store_true", help="只打印计划不真跑")
    p.add_argument("--repeats", type=int, default=None, help="覆盖 challenge.yaml 的 repeats")
    p.add_argument("--force", action="store_true", help="允许追加到已存在的 run 目录")
    p.add_argument("--no-escape", action="store_true", help="关闭脱困注入")
    p.add_argument("--stagnation", type=int, default=None,
                   help="停滞阈值（0 = 关闭；默认用 challenge.yaml）")
    p.add_argument("--allow-loose", action="store_true", help="允许没有 expect 的宽松判据")
    p.add_argument("--quiet", action="store_true")
    p.set_defaults(func=cmd_run)

    p = sub.add_parser("chat", help="交互式对话（模型答完等你下一句）")
    p.add_argument("--task", help="开场白（不给就等输入）")
    p.add_argument("--workdir", default=".", help="在哪个目录干活")
    p.add_argument("--check", help="可选的自动验收命令（退出码 0 即成功）")
    p.add_argument("--model", default=None,
                   help="模型（默认取 .env 的 ZC_MODEL，再退回 deepseek-flash）")
    p.add_argument("--tag", help="run 目录名")
    p.add_argument("--tools", default=None,
                   help="工具开关（逗号分隔；默认 pwn 全套）")
    p.add_argument("--steps", type=int, default=None, help="步数上限（0 或负数 = 不限）")
    p.add_argument("--cost", type=float, default=None, help="成本上限，元（默认不限）")
    p.add_argument("--seconds", type=float, default=None, help="时间上限，秒（默认不限）")
    p.add_argument("--reasoning-effort", choices=["low", "high", "max"], default=None,
                   help="推理强度（默认 high）")
    p.add_argument("--force", action="store_true")
    p.add_argument("--quiet", action="store_true")
    p.add_argument("--allow-project-dir", action="store_true")
    p.set_defaults(func=cmd_chat)

    p = sub.add_parser("resume", help="断点续跑")
    p.add_argument("run_dir")
    p.add_argument("--steps", type=int, default=10,
                   help="步数上限（默认 10；0 或负数 = 不限）")
    p.add_argument("--cost", type=float, default=0.5)
    p.add_argument("--reasoning-effort", choices=["low", "high", "max"], default=None)
    p.add_argument("--quiet", action="store_true")
    p.set_defaults(func=cmd_resume)

    p = sub.add_parser("report", help="从 transcript 重建 writeup")
    p.add_argument("run_dir")
    p.add_argument("--force", action="store_true")
    p.set_defaults(func=cmd_report)

    p = sub.add_parser("batch", help="扫目录跑所有 challenge")
    p.add_argument("root")
    p.add_argument("--model", action="append")
    p.add_argument("--tag", help="run 目录名前缀（默认 {题}-{模型}-{提示}）")
    p.add_argument("--force", action="store_true", help="允许追加到已存在的 run 目录")
    p.add_argument("--out", help="汇总 md 路径")
    p.add_argument("--reasoning-effort", choices=["low", "high", "max"], default=None)
    p.add_argument("--temperature", type=float, default=None)
    p.add_argument("--allow-loose", action="store_true")
    p.add_argument("--no-escape", action="store_true")
    p.add_argument("--quiet", action="store_true")
    p.set_defaults(func=cmd_batch)

    p = sub.add_parser("compare", help="对比若干 run 的指标（相对第一个 run）")
    p.add_argument("runs", nargs="+")
    p.set_defaults(func=cmd_compare)

    p = sub.add_parser("probe", help="探测供应商 API（usage / tool_calls / 跨模型）")
    p.add_argument("providers", nargs="*")
    p.add_argument("--out", default=None, help="产物目录，默认 runs/profile/")
    p.set_defaults(func=cmd_probe)

    p = sub.add_parser("bench", help="回归基准：固定题集对比基线")
    p.add_argument("root", nargs="?", default="challenges")
    p.add_argument("--baseline", default=None,
                   help="基线 JSON 路径（默认 tests/bench_baseline.json）")
    p.add_argument("--only", help="只跑这些题（逗号分隔）")
    p.add_argument("--model", action="append", help="只跑这些模型")
    p.add_argument("--hint", help="只跑这些档（逗号分隔）")
    p.add_argument("--repeats", type=int, default=None)
    p.add_argument("--save", action="store_true", help="跑完更新基线")
    p.add_argument("--save-only", action="store_true", help="只从 runs/ 重新生成基线，不跑")
    p.add_argument("--quiet", action="store_true")
    p.set_defaults(func=cmd_bench)

    p = sub.add_parser("doctor", help="检查运行环境（Python/key/WSL/pwntools/技能/题目）")
    p.set_defaults(func=cmd_doctor)

    return ap


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except KeyboardInterrupt:
        print("已中断（run 的收尾已执行：隐藏文件已还原、内核已关闭）；"
              "需要续跑可用 zc resume runs/<tag>", file=sys.stderr)
        return 130
    except (config.ConfigError, runner.RunnerError) as e:
        print(f"错误：{e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
