# 第四轮拆解（v0.2.10 现状）—— 复核 + 新发现

复核方式：跑全套测试、重建依赖/覆盖数据、逐条验证上一轮清单是否真的落地（含复现脚本）、
再针对「这轮改动带出来的东西」查边界。205 tests OK（7.6 s；本机 0 跳过，你那边 4 skipped 是条件跳过：无 WSL / 无 pwnkit / 无系统 libc 等）。

---

## 一、上一轮清单核对：真的都落地了

| 项 | 复核结果 |
|---|---|
| py 无换行输出 | ✅ `py_session._read` 按 `line.find(done_b)`；哨兵每次 spawn 随机；复跑 `print('hello', end='')` 立即返回 |
| writeup 多调用配对 | ✅ 按 `tool_call_id` 索引 + 顺序回退（`pwn.py` `write_writeup`） |
| sha256 假 expect | ✅ summary 存完整 `expect_sha256` + `expect=""`；`plain_expect()`；`bench._is_ok` 走 reason/sha；`ZC_FLAG` 不再注假值 |
| 重跑目录冲突 | ✅ 自动 `-2/-3`；`batch --tag/--force`；`cmd_resume` 的 `summary_sha` 兜底 |
| hide 还原冲突 | ✅ 有冲突不 rmtree、打印并保留 `.zc-hide-*` |
| chat 守卫/隐藏 | ✅ `make_guard(fixture=False, recon=False, workspace=ws)` + `hide_paths`/`finally unhide` |
| run_capped | ✅ `output.run_capped` + `CappedResult`，接进 exploit（3 处）/ pwnkit `_run_cli` / disasm `_run` |
| record 容错 | ✅ `read_events(errors="replace")` |
| 配置校验 | ✅ `_to_int/_to_float` + validate 四查（sha256 64hex / tools / 负 budget / remote 非法） |
| `.env` 去引号 | ✅ `parse_env_file` |
| 测试补齐 | ✅ 新增 test_regressions(625)/test_coverage(216)/test_llm_stream(135)/test_bridge(148)/test_zc_pwn；覆盖见下 |
| grep 早停 | ✅ 到 `head_limit` 即 `truncated=True; break`（空分支已删） |
| pyproject / ROOT | ✅ wheel 能构建（`zc-0.2.10-py3-none-any.whl`），`[project.scripts] zc=...`，`ROOT` 三级解析 |
| boundary / kernel 拆分 / 价格表 / probe 表 | ✅ `drivers/boundary.py` 92% 覆盖；kernel 拆出 5 个方法（run 340→197 行）；`MiniMax-M4` 有 TODO 占位；`probe` 用 `BASES` |

**覆盖率（205 tests 的进程内行覆盖）**
- 大涨：`cli/main.py` 6→73%、`hint_tool` 0→91%、`bridge.py` 0→57%、`zc_pwn` 0→62%、
  `llm` 42→66%、`disasm` 44→51%、`chat` 27→61%、`doctor` 11→67%。
- 仍偏低：`cli/probe.py` 29%、`tools/wsl.py` 36%（Windows-only，可接受）、`disasm` 51%、
  `bridge` 57%、`chat` 61%、`zc_pwn` 62%、`kernel` 63%、`llm` 66%。
- 跳过数按环境变（本机 0，你那边 4）：都是 `skipTest` 条件（WSL / pwnkit / 系统 libc / gcc），不是 flaky。

---

## 二、这轮改动带出来的新问题（都有复现）

### 1. ★★★ `runner.ROOT` 的 cwd 兜底太宽：会给别人的项目当 ROOT，还会把它的 `.env` 藏走
`zc/cli/runner.py:33-44`：
```python
    cwd = Path.cwd()
    if (cwd / "challenges").is_dir() or (cwd / ".env").exists():
        return cwd
    return Path(__file__).resolve().parent.parent.parent
```
只要当前目录有个 `.env`（几乎所有项目都有），就会把它当 ROOT：
- 用它 `.env` 里的 key 去请求（可能 401，也可能把别的项目的 key 发出去）；
- `runs/` 建在别人项目里；
- **跑题时 `hide_paths(ROOT)` 会把那个项目的 `.env` 改名挪到父目录** `../.zc-hide-xxxx/.env`；
  进程被 kill 就留在那儿，要等下次在**同一目录**跑 zc 才会 `recover_stale_hides` 还原。

建议：只认强标记 ——
```python
    if ((cwd / "challenges").is_dir() and (cwd / "zc").is_dir()) or (cwd / "zc.toml").exists():
        return cwd
```
或者只在 `cwd/.env` 里出现 `DEEPSEEK_API_KEY` / `ZC_*` 且 `cwd/challenges` 存在时才认。
`doctor` 里顺手打印 `ROOT` 的来源（env / cwd / package）。

### 2. ★★★ pip 安装后没有 `skills/`（wheel 里 0 个）
实测构建：`python -m pip wheel --no-deps --no-build-isolation .` → `zc-0.2.10-py3-none-any.whl`，
`unzip -l | grep skills/` = **0**。`runner.skills_dir()` = `ROOT/"skills"`，安装场景 ROOT 落到
site-packages → 目录不存在 → `<skills>` 段为空、`skill()` 工具不注册（核心卖点没了）。
同理 `cli/bench.py:19 BASELINE_DEFAULT = runner.ROOT/"tests"/"bench_baseline.json"` 在安装后指向
site-packages/tests/（不存在，`--save` 还会 mkdir 到那儿）。
建议：
- 技能挪进包内 `zc/skills_data/*.md`，`[tool.setuptools.package-data] zc = ["runtime/*", "skills_data/*"]`；
  `skills_dir()` 依次找 `ROOT/skills`（仓库开发态）→ `Path(zc.__file__).parent/"skills_data"`。
- bench 默认基线改成 `ROOT/"runs"/"bench_baseline.json"`（仓库里仍可用 `tests/bench_baseline.json` 作首选，找不到再回退）。

### 3. ★★ 显式 `--tag` 撞名被静默改名
实测：`RunSpec(tag="mytag")` 连跑两次 → 第一次 `runs/mytag`，第二次**悄悄**写成 `runs/mytag-2`
（`runner.py:490-499` 的 while 循环对显式 tag 一样生效）。CLI 进度行还打印 `== mytag`。
建议：
```python
    auto_tag = spec.tag is None
    if run_dir.exists() and not spec.force:
        if not auto_tag:
            raise RunnerError(f"run 目录已存在：{run_dir}（换 --tag，或加 --force）")
        ... 自动加 -2/-3 ...
```
并在 run 结束打印实际目录（`summary["run"]`）；batch 的 `--tag` 前缀也按此规则（重复跑加后缀是合理的，
因为 batch 的 tag 是程序生成的）。

### 4. ★★ 测试仍然往仓库 `.cache/` 写（14:31/14:44/14:51 又多了 3 个 recon-*.txt，现共 7 个文件）
根因：`drivers/recon.py:35 cache_dir()` = `Path(__file__).resolve().parents[2]/.cache`
—— **不跟 `runner.ROOT`、也不跟 `ZC_ROOT`**，测试里 `runner.ROOT = tmp_root` 对它无效；
`test_improvements` 为避开缓存换了二进制字节 → 字节一换就多一份缓存。
建议：`cache_dir()` 优先级 `ZC_CACHE_DIR` → （同款 ROOT 判定，读 `ZC_ROOT` 或 cwd 强标记）`.cache` → 包祖父 `.cache`；
并给测试加 `tests/__init__.py`（或各模块 `setUpModule`）设 `ZC_CACHE_DIR=tempfile.mkdtemp()`。
顺带把 `.cache` 里的 7 个文件清掉（已确认是测试产物）。

---

## 三、配置 / CLI 校验剩下的边角

### 5. ★★ challenge.yaml 未知顶层键静默忽略
实测 `expct_typo: 1` / `budjet: {steps: 1}` 不报错，`budget.steps` 仍是 `None`（预算没生效）。
建议 `config.load()` 收集未知键 → `challenge.warnings`；`validate()` 打印（或 `--dry` 里提示），
拼错 `budjet/expct/expect_sha256` 立刻能看见。

### 6. ★★ `--tools` 拼错不校验
实测 `python -m zc run challenges/demo-ret2win --dry --tools files,pwninfo` 通过（真跑时 `pwn_info` 静默不注册）；
yaml 里的 `tools:` 已在 `validate` 校验，CLI 这条路径漏了。建议把校验抽成
`config.validate_tool_names(names, where)`，`cmd_run` / chat 的 `--tools` 复用。

### 7. ★★ `cmd_batch` / `bench.bench` 单题配置坏 → 整批中断，前面跑完的 rows 也不落盘
`cli/main.py:154-155`、`cli/bench.py` 里 `config.load/validate` 都在 try 之外：
一题 yaml 写错 → `ConfigError` 冒到 `main()` → return 2，`aggregate.md` 不写（写盘在循环之后）。
建议每题 `try: ch = config.load(d); config.validate(...) except ConfigError as e: print(...); continue`，
aggregate 放 `finally` 或先累计再写。

---

## 四、结构与清理（低风险）

8. **`runner._run_once_impl` 292 行 / cc 90** 还没拆（kernel 拆干净了）。建议按阶段：
   `_prepare_run_dir(spec)`（含 auto-tag）、`_prepare_workspace_and_fixture(...)`、`_prepare_recon(...)`、
   `_build_kernel(...)`、`_write_summary(...)`。拆完 runner 里的 `Kernel(...)` 30 行也能顺手收进 `build_kernel`。
9. **`disasm` 后端解析仍重复**：`disasm.py:234-238` 与 `252-256`（`_try_llvm_objdump` / `_try_objdump`
   的 5 行结果判定逐字相同）→ 抽 `_backend_lines(res, limit)`（上轮建议 5 未落地）。
10. **`shell.win_to_wsl`（`shell.py:132`）现在零调用点**（全走 `wsl.wsl_argv`）；`recon._win_to_wsl` 只剩
    Windows 编译分支在用。留一个薄壳还是删掉，二选一并在 CHANGELOG 说明。
11. **`cli/probe.py:20-21` 的 `ENV_PATH` / `OUT_DIR` 在 import 时固化**：ROOT 现在是 cwd 敏感 + 测试会
    monkeypatch `runner.ROOT` → 两个常量会过期。改函数内现算（`runner.ROOT / ".env"`）。
12. **`kernel` 里 `_exec_parallel` / `_exec_serial` 尾部重复**（record tool_end → repeat nudge →
    `_append_tool_result`），以及 `run()` 里 output-limit 分支内联 tmsg 没用 `_append_tool_result`。
    抽一个 `_finalize_tool_result(c, result, step, msgs, run_tail, ms, ...)` 就齐了。
13. **`chat` 的 hide 不经过 `runner._lifecycle` 引用计数**：同进程里 run + chat 并发会互相踩
    （chat 先 unhide 会把 run 藏起来的 challenges 还原）。目前跨进程没影响，记在架构备注。

---

## 五、文档 / 版本

14. **`CHANGELOG.md` 文件开头有 UTF-8 BOM**（`head -c 3` → `ef bb bf`），且没有本轮条目；
    `zc/__init__.py __version__ = "0.2.10"` 未动；**README 仍写 143 tests**（现 205，4 skipped）。
    建议：`sed -i '1s/^\xEF\xBB\xBF//' CHANGELOG.md`；补一条 v0.2.11（本轮的 6 个 P0 + 全部 P1~P3）；
    `__version__` → 0.2.11；README 三处测试数改 205（冒烟行）。
15. `pyproject.toml` 缺 `license` / `classifiers`；`requirements.txt` 与 `pyproject.dependencies` 双写
    （保留可以，加一行注释说明以哪份为准）。

---

## 六、建议动手顺序

1. **#1 ROOT cwd 兜底**（会动别人 `.env` 的事，优先）+ #2 技能进包（pip 安装可用性）。
2. **#3 显式 --tag**、**#4 缓存路径/测试隔离**（顺手清 `.cache`）。
3. **#5 #6 #7 配置/CLI 校验**（三个都能各配一个回归测试）。
4. **#8 #9 #12 拆分/去重**、#10 #11 清理。
5. **#14 #15 文档版本 + 去 BOM**。

（前四轮已落地的项不再列；历史文档：`OPTIMIZATION-REVIEW.md` / `PATCH-SUGGESTIONS.md` / `ARCHITECTURE-REVIEW.md`。）
