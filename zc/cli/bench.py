"""回归基准：用固定 pwn 题集测 agent 能力有没有退化（对齐 cici bench.py）。

不是性能测试——测的是「同一批题、同样的模型，步数/成本/成功率变了没有」。

    python -m zc bench challenges                # 基线默认 tests/bench_baseline.json
    python -m zc bench challenges --baseline tests/bench_baseline.json
    python -m zc bench challenges --only p016-fmt --repeats 1
    python -m zc bench challenges --save          # 用本次结果更新基线
    python -m zc bench --save-only                # 只从 runs/ 汇总基线，不跑
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

from . import config, runner

def default_baseline() -> Path:
    """默认基线：仓库开发态优先 tests/bench_baseline.json，否则回退 state_root/runs/。"""
    p = runner.ROOT / "tests" / "bench_baseline.json"
    if p.is_file():
        return p
    return runner.state_dir() / "runs" / "bench_baseline.json"


BASELINE_DEFAULT = default_baseline()
STEP_WARN = 0.5       # 步数增加 >50% 判退化
COST_WARN = 0.5       # 成本增加 >50% 判退化


@dataclass
class BenchRow:
    challenge: str
    model: str
    hint: str
    base_steps: float | None = None
    base_cost: float | None = None
    base_ok: float | None = None
    now_steps: float = 0.0
    now_cost: float = 0.0
    now_ok: float = 0.0
    n: int = 0
    error: str | None = None

    @property
    def ok_regressed(self) -> bool:
        return (self.base_ok or 0) > 0.5 and self.now_ok < 0.5

    @property
    def steps_regressed(self) -> bool:
        if not self.base_steps:
            return False
        return self.now_steps > self.base_steps * (1 + STEP_WARN)

    @property
    def cost_regressed(self) -> bool:
        if not self.base_cost:
            return False
        return self.now_cost > self.base_cost * (1 + COST_WARN)

    @property
    def regressed(self) -> bool:
        return self.ok_regressed or self.steps_regressed or self.cost_regressed

    @property
    def improved(self) -> bool:
        if self.now_ok > 0.5 and (self.base_ok or 0) < 0.5:
            return True
        if self.base_steps and self.now_steps < self.base_steps * 0.7 and self.now_ok > 0.5:
            return True
        return False


def _is_ok(summary: dict, expect: str | None = None) -> bool:
    """成功判定：拿到真 flag 才算；越界找过答案（suspicious）一律不算成功。

    `sha256:` 前缀的是 summary 里的「假 expect」占位符，不是明文 flag：
    按没有明文 expect 处理（走 reason=success/answer 分支）。
    """
    if summary.get("suspicious"):
        return False
    expect_s = str(expect if expect is not None else (summary.get("expect") or "")).strip()
    if expect_s.startswith("sha256:"):
        expect_s = ""
    flag = summary.get("flag")
    if expect_s:
        return bool(flag) and flag == expect_s
    return summary.get("reason") in ("answer", "success")


def collect_from_runs(runs_dir: Path | None = None) -> dict:
    """从历史 runs/*/summary.json 汇总基线（按 challenge/model/hint 分组，取最近 3 次）。"""
    runs_dir = Path(runs_dir) if runs_dir else (runner.state_dir() / "runs")
    groups: dict[tuple[str, str, str], list[tuple[float, dict]]] = {}
    if not runs_dir.is_dir():
        return {}
    for d in sorted(runs_dir.iterdir()):
        f = d / "summary.json"
        if not d.is_dir() or not f.exists():
            continue
        try:
            s = json.loads(f.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            continue
        mtime = f.stat().st_mtime
        ch = Path(str(s.get("challenge") or "").rstrip("/")).name
        model = s.get("model")
        hint = s.get("hint_name") or ("A" if not s.get("hint") else "?")
        if not ch or not model:
            continue
        groups.setdefault((ch, model, hint), []).append((mtime, s))

    out: dict = {}
    recent = 3
    for (ch, model, hint), pairs in groups.items():
        rows = [s for _, s in sorted(pairs, key=lambda x: x[0])[-recent:]]
        steps = [r.get("steps") or 0 for r in rows]
        costs = [r.get("cost") or 0.0 for r in rows]
        expect = rows[0].get("expect")
        ok = sum(1 for r in rows if _is_ok(r, expect))
        out.setdefault(ch, {}).setdefault(model, {})[hint] = {
            "steps": round(sum(steps) / len(steps), 2),
            "cost": round(sum(costs) / len(costs), 4),
            "ok_rate": round(ok / len(rows), 2),
            "n": len(rows),
        }
    return out


def load_baseline(path: Path | str | None = None) -> dict:
    p = Path(path) if path is not None else default_baseline()
    if not p.exists():
        return {}
    return json.loads(p.read_text(encoding="utf-8"))


def save_baseline(data: dict, path: Path | str | None = None) -> Path:
    p = Path(path) if path is not None else default_baseline()
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(data, ensure_ascii=False, indent=2, sort_keys=True), encoding="utf-8")
    return p


def merge_rows_into_baseline(baseline: dict, rows: list[BenchRow]) -> dict:
    data = json.loads(json.dumps(baseline or {}))
    for r in rows:
        if r.error or not r.n:
            continue
        data.setdefault(r.challenge, {}).setdefault(r.model, {})[r.hint] = {
            "steps": r.now_steps, "cost": r.now_cost, "ok_rate": r.now_ok, "n": r.n,
        }
    return data


def bench(
    challenges_root: Path | str,
    baseline: dict,
    *,
    only: list[str] | None = None,
    models: list[str] | None = None,
    hints: list[str] | None = None,
    repeats: int = 1,
    tag_prefix: str = "bench",
    quiet: bool = True,
) -> list[BenchRow]:
    root = Path(challenges_root)
    if not root.is_dir():
        raise runner.RunnerError(f"题目根目录不存在：{root}（在该目录下找 <题>/challenge.yaml）")
    dirs = sorted(d for d in root.iterdir() if d.is_dir() and (d / "challenge.yaml").exists())
    if only:
        want = {x.strip() for x in only}
        dirs = [d for d in dirs if d.name in want]

    rows: list[BenchRow] = []
    for d in dirs:
        try:
            ch = config.load(d)
            config.validate(ch, allow_loose=True)
        except config.ConfigError as e:
            rows.append(BenchRow(challenge=d.name, model="", hint="", error=str(e)))
            if not quiet:
                print(f"  {d.name}: 配置错误：{e}")
            continue
        base_for_ch = baseline.get(ch.name, {})
        use_models = models or list(base_for_ch) or ch.models
        for model in use_models:
            hints_src = base_for_ch.get(model) or {k: None for k in ch.hints}
            if hints:
                unknown = [h for h in hints if h not in ch.hints]
                if unknown:
                    avail = ", ".join(sorted(ch.hints)) or "(无)"
                    raise runner.RunnerError(
                        f"{ch.name}: 没有 hint 档 {', '.join(unknown)}（可用：{avail}）")
                hint_names = list(dict.fromkeys(hints))
            else:
                hint_names = [h for h in hints_src if h in ch.hints] or list(ch.hints)
            for hint_name in hint_names:
                hint_text = ch.hints.get(hint_name)
                steps: list[int] = []
                costs: list[float] = []
                oks = 0
                err = None
                for i in range(max(repeats, 1)):
                    tag = f"{tag_prefix}-{ch.name}-{model}-{hint_name}" + (
                        f"-r{i}" if repeats > 1 else "")
                    try:
                        s = runner.run_once(runner.RunSpec.from_challenge(
                            ch, model=model, hint=hint_text, hint_name=hint_name, tag=tag,
                            auto_tag=True,
                        ), on_event=None)
                    except runner.RunnerError as e:
                        err = str(e)
                        break
                    steps.append(s.get("steps") or 0)
                    costs.append(s.get("cost") or 0.0)
                    oks += 1 if _is_ok(s, ch.expect) else 0

                b = (base_for_ch.get(model) or {}).get(hint_name) or {}
                row = BenchRow(
                    challenge=ch.name, model=model, hint=hint_name,
                    base_steps=b.get("steps"), base_cost=b.get("cost"), base_ok=b.get("ok_rate"),
                    now_steps=round(sum(steps) / len(steps), 2) if steps else 0.0,
                    now_cost=round(sum(costs) / len(costs), 4) if costs else 0.0,
                    now_ok=round(oks / len(steps), 2) if steps else 0.0,
                    n=len(steps), error=err,
                )
                rows.append(row)
                if not quiet:
                    print(f"  {ch.name}/{model}/{hint_name}: 步 {row.now_steps} "
                          f"cost {row.now_cost:.4f} ok {row.now_ok}")
    return rows


def format_bench(rows: list[BenchRow]) -> str:
    if not rows:
        return "(没有可跑的题)"
    head = (f"{'题':14} {'模型':16} {'档':3} {'步数 基线→现在':>18} "
            f"{'cost 基线→现在':>20} {'成功':>6} 判定")
    lines = [head, "-" * len(head)]
    for r in rows:
        if r.error:
            lines.append(f"{r.challenge:14} {str(r.model)[:16]:16} {r.hint:3} "
                         f"{'—':>18} {'—':>20} {'—':>6} 错误: {r.error[:40]}")
            continue
        bs = "—" if r.base_steps is None else f"{r.base_steps:g}"
        bc = "—" if r.base_cost is None else f"{r.base_cost:.4f}"
        step_s = f"{bs}→{r.now_steps:g}"
        cost_s = f"{bc}→{r.now_cost:.4f}"
        verdict = "✓" if r.improved else ("✗ 退化" if r.regressed else "")
        lines.append(f"{r.challenge:14} {str(r.model)[:16]:16} {r.hint:3} "
                     f"{step_s:>18} {cost_s:>20} "
                     f"{r.base_ok if r.base_ok is not None else '—'}→{r.now_ok:<4} {verdict}")
    return "\n".join(lines)


def summary_line(rows: list[BenchRow]) -> str:
    bad = [r for r in rows if r.regressed]
    good = [r for r in rows if r.improved]
    return f"共 {len(rows)} 组：改善 {len(good)}、退化 {len(bad)}、其余持平"
