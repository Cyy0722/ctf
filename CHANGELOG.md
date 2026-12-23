# Changelog

## v0.2.14（2026-12-23）—— 第七轮：CLI 参数校验 / probe 健壮性 / 证据一致性

- **`--hint` 写错不再静默跑错档**：`zc bench --hint Z` 与 `zc run --hint Z` 均报错并列出可用档位
  （以前 bench 回退跑基线档、run 打印「共 0 组」exit 0）。
- **probe 畸形响应防护**：`choices:[null]`、`tool_calls:[null]`、非 dict 响应不再 AttributeError；
  单个 provider 异常只记一条失败并继续，且每探完一个就写盘（不丢已测结果）。
- **libc.binsh 改虚拟地址**：`elfread.ELF.offset_to_vaddr()`（PT_LOAD，逆 `vaddr_to_offset`），
  `probe_libc` 输出 vaddr，与 `libc_base + 偏移` 的 offset_basis 一致。
- **Ctrl-C**：`main()` 捕获 `KeyboardInterrupt`，打印中断提示并返回 130，不再整屏 traceback。
- **负值校验**：`escape_after` / `stagnation_threshold` / `stagnation_window` 与 CLI `--stagnation`
  拒绝负数；`escape_after=0` 表示只按 stuck/预算判定（不再第 2 步必触发）。
- **Kernel 复用**：`run()` 开头重置 `_recent/_recent_counts/_recent_sigs/_escape_texts/_stuck_streak`。
- **测试**：并行时序测试放宽余量；新增 `tests/test_round7.py`（含 DEFAULT_DENY 全入口锁定：
  read_file/write_file/edit/list_dir/grep/glob）。共 261 tests。

## v0.2.13（2026-12-23）—— 第六轮：disasm 虚拟地址 / 工具输出与拒绝清单

- **disasm 非 PIE 地址体系**：按 PT_LOAD 把文件偏移换算成虚拟地址，capstone / wsl-capstone /
  llvm-objdump / objdump 后端与 `_ok` 头部统一用 vaddr（之前非 PIE 打的是文件偏移 0x1214，
  应为 0x401214）；llvm-objdump / objdump 补 `--start-address/--stop-address`。
- **grep 拒绝清单**：显式 `path=.env`（文件分支）也走 `_is_denied`，不再泄漏 API key；
  提前到 head_limit 时 header 标 `≥ N 处 / ≥ N 文件`，content 模式也统计命中文件数。
- **<recon> 摘要**：libc 精简偏移块排到 brief 之前，`slim_recon` 默认上限 2048 → 4096，
  libc.system/puts/binsh 不再被 brief 挤出摘要。
- **大输出回溯**：`py` 与 `session recv` 的 render 接上 `ctx.dump`（80KB 输出有「全量见」artifact）；
  `read_file` 二进制分支不再把整份文件复制进 artifacts。
- **边角**：session recv 显式 `timeout: 0` 保留为 0（bridge 做一次非阻塞读）；
  `make_escape` 换工具只更新工具名、不再永久关闭脱困；`pwnkit gdb:batch` 的 extra 白名单
  只允许 `-ex <常见调试命令>`（拒绝 shell/python/source/call/x 等）。
- **测试**：247 tests（新增 `tests/test_round6.py`）。

## v0.2.12（2026-12-23）—— 第五轮：证据层 / 运行时 / 夹具 / 打包

- **fakeflag 补 fortify 转发**：新增 `__open_2/__open64_2/__openat_2/__openat64_2`
  （`-O2 -D_FORTIFY_SOURCE` 下 `open("/flag", runtime_flags)` 走这些符号，以前得到假阴性 ENOENT）；
  `freopen/freopen64` 改为 syscall open + dup2 到原流 fd + fseek/clearerr 重置
  （glibc 不导出内部 freopen 别名，之前的 `_IO_freopen` 会让 preload 加载失败）。
- **子进程进程组**：`shell.run_command` / `output.run_capped` 用 `start_new_session=True` +
  `killpg` 杀整组（`./chal` 不再成孤儿）；reader 共享同一 join deadline，超时不再多等 2~4s。
- **seccomp 误报**：只认强信号（BPF 解码成功或含 `AUDIT_ARCH_X86_64`），
  不再把通用常量 `0x80000000` 当 seccomp 证据（4 道题全部误报）。
- **libc.build_id**：解析 NT_GNU_BUILD_ID note（20 字节 desc → hex），以前正则恒为 None。
- **去节表 ELF**：dynsym 条数按 `(DT_STRTAB−DT_SYMTAB)/DT_SYMENT` 精确界定（回退 DT_HASH），
  重定位从 `DT_JMPREL/DT_PLTRELSZ` 读取；PLT/GOT 不再丢失、不再读出垃圾导入；
  拆出 `has_sections` / `has_symtab`，`elf.stripped` 在无节表时为 None（无法判断）。
- **状态根分离**：新增 `paths.state_root()`（`ZC_STATE_DIR` → `ZC_ROOT` → 强标记 cwd → `~/.zc`），
  `runs/`、`.cache/`、`.zc-work*` 不再写进 site-packages；`doctor` 打印 ROOT/STATE。
- **边角**：auto-tag 用 `mkdir(exist_ok=False)` 原子占位；只读白名单移除 `awk`/`find`；
  `zc_pwn.ELF` 无节表时 `_bind_now` 走 PT_DYNAMIC，设置 `address` 后 symbols/plt/got 一起平移；
  `process()` 透传 `shell` 等参数；`pyproject` 用 PEP 639 `license = "MIT"` + setuptools>=77；
  `scripts/sync_skills.py --check` 与一致性测试；`cli/probe.py` 7 个 post 分支离线覆盖。
- **测试**：235 tests（新增 `tests/test_round5.py`，含真实编译的 fortify/freopen 运行回归）。

## v0.2.11（2026-12-23）—— 边界收紧 / 打包可用性 / 配置校验补漏

- **ROOT 判定收紧**：`ZC_ROOT` > 强标记 cwd（`challenges/` 与 `zc/` 同时存在，或 `zc.toml`）> 包祖父目录；
  不再把任意带 `.env` 的目录当项目根（避免误用别人 key、误建 runs/、误藏别人 `.env`）。
  新增 `zc/paths.py` 统一解析；`doctor` 打印 ROOT 来源。
- **技能/基线进包**：内置技能复制到 `zc/skills_data/*.md` 并加入 package-data；`runner.skills_dir()`
  仓库 `ROOT/skills` → 包内 `zc/skills_data` 两级回退；`bench` 默认基线 `tests/bench_baseline.json`
  不存在时回退 `ROOT/runs/bench_baseline.json`（跟随 ROOT 动态计算）。
- **显式 `--tag` 撞名不再静默改名**：自动生成的 tag（含 batch/bench）撞名加 `-2/-3` 并打印最终目录；
  显式 `--tag` 撞名报错并提示 `--force`。CLI 跑完打印实际 run 目录。
- **测试缓存隔离**：`recon.cache_dir()` 依次读 `ZC_CACHE_DIR` → 同款 ROOT 判定 `.cache` → 包祖父 `.cache`；
  测试模块 `setUpModule` 设临时 `ZC_CACHE_DIR`，清理仓库 `.cache/` 历史产物。
- **配置/CLI 校验**：challenge.yaml 未知顶层键（含 budget 子键）收集到 `Challenge.warnings`，
  `validate()`/`--dry` 提示；新增 `config.validate_tool_names()` 供 yaml 与 `--tools`（run/chat）复用；
  `batch`/`bench` 单题配置坏不再中断整批，`batch` 汇总写入放 `finally`。
- **结构整理**：`runner._run_once_impl` 拆为 `_prepare_run_dir` / `_prepare_workspace_and_fixture` /
  `_prepare_recon` / `_build_kernel` / `_build_instruction` / `_write_summary`；`disasm` 抽
  `_backend_lines()`；`kernel` 抽 `_finalize_tool_result()`；删除零调用的 `shell.win_to_wsl` 与
  `recon._win_to_wsl`；`cli/probe.py` 的 `.env`/产物路径改为调用时按 `runner.ROOT` 现算。
- **测试/文档**：新增 rounds 回归测试（ROOT 强标记、技能/基线回退、缓存隔离、tag 行为、未知键、
  --tools、batch/bench 容错、probe 路径）；`__version__` → 0.2.11；README 测试数 143 → 205；
  去掉 CHANGELOG UTF-8 BOM；pyproject 补 license/classifiers，requirements.txt 注明以 pyproject 为准。

## v0.2.10（2026-12-23）—— 省钱 / 提速（都按 runs/ 里 28 次实测数据挑的）

实测基线（28 次 run，deepseek-flash）：平均 13.2 步 / ¥0.1203 / 51.6 s；成本拆分
**未命中输入 ¥1.13 + 命中输入 ¥0.30 + 输出 ¥1.94**（输出占 58%，其中 reasoning 占 completion 的 76%）。
所以能动的只有两处：**少打没用的步骤**（每步 = 一次输出 + 一次前缀 miss）和**少重复同一调用**。

- **守卫拦「主二进制重复 pwn_info」**：`<recon>` 已给保护/PLT-GOT/导入/libc 假设，模型仍对主二进制
  调 `pwn_info` —— 实测 18 次调用里 **13 次**是这种纯重复（每次 ~10KB 输出 ≈ 3k token + 一整步输出）。
  `make_guard(..., binary=主二进制)` 现在直接拦（`pwn_info(path=<libc>, libc=True)` / 其他文件仍放行）；
  runner / resume 传 auto-detect 出来的主二进制名。
- **重复调用软提示（REPEAT_NUDGE）**：同一工具 + 同一参数 + 同一结果在最近 6 次里出现 ≥2 次时，
  在 tool 结果尾部追加一行「相同调用+相同结果已出现 N 次，别原样重放」（不拦截）。
  重复观测窗口与 `stagnation_window` 解耦（默认 6，`stagnation_window<=1` 也生效）——
  实测 28 次 run 里有 **25 次**完全相同的 `tool_call`，以前因为窗口默认 0 一句话都不提示。
- **只读 exec 可与同批只读工具并发**：`Registry.add(..., safe_pred=...)` 参数级并发表决
  （`shell.looks_readonly()`：按引号外的 `; | && || 换行` 切段，每段第一个词在白名单、
  且无写重定向/写命令/heredoc/子 shell 才算只读）；`skill` 工具标 `concurrency_safe=True`。
  内核新增 `parallel_check`（优先于 `parallel_tools`/旧黑名单）。实测 120 个多调用批次里
  可并行批次 51 → **79**（+28 个，约省 0.6 s/run）。
- **通用脱困提示**：题目没写 `escape_hint` 时用 `GENERIC_ESCAPE_HINT`（`ZC_ESCAPE_GENERIC=0` 可关），
  `make_escape` 自带 `max_times=3 / cooldown=8 / 换工具即停`，最多几十 token。
- **三道 p0xx 题补 `escape_hint` / `stagnation_threshold: 5` / `stagnation_window: 5`**
  （以前三题都没配 → 停滞检测与脱困整条链路是关的）；demo 补 stagnation 两项。
- **`resume` 补齐对齐**：`cmd_resume` 的 Kernel 现在也接 `stagnation_*` / `repeat_block_after` /
  `budget_wrapup` / `parallel_check` 与 `make_guard(binary=…)`（以前续跑这些全静默失效）。
- **shell 指南**：加一条「输出很大先用 `| head -40` / `grep` 收窄」（实测最大 exec 输出 23KB）。
- 测试：135 → 143（新增 `looks_readonly` 正反用例、注册表参数级并发表决、内核 `parallel_check` 并发、
  重复提示（同结果提示 / 不同结果不提示）、`pwn_info` 主二进制拦截、通用脱困提示）。

## v0.2.9（2026-12-23）—— 稳定性 / 缓存 / 结构去重

- **安全**：`.env.example` 里的真 key 换成占位符 `sk-xxxxxxxx`（与 `.env` 同值，等于把 key 写进了示例文件）。
  `is_placeholder_key` 下移到 `core/providers.py`，`provider_of` 也用它——占位符不再被路由到官方端点
  （以前 `GLM_API_KEY=sk-xxxxxxxx` 会路由到 glm 然后报「缺 key」，而不是回退百炼）；重复单字符规则收紧到
  `>= 4` 位，避免把 `GLM_API_KEY="k"` 这类短值当占位符。
- **session 桥超时**：`Bridge.request` 等响应加了超时（默认 30s，`ZC_SESSION_TIMEOUT` 可覆盖）。
  WSL 桥卡死时 readline 会永久阻塞（预算只在步间检查，救不了），现在超时即 kill 并返回可读错误。
- **LLM 硬超时收尾**：`OpenAILLM.chat` 超时后主动 `close()` 底层响应（以前慢速流式响应会攒着连接）。
- **缓存**（都在 `<项目根>/.cache/`，`.gitignore` 已加）：
  * `fakeflag.so` 按 `fakeflag.c` 内容哈希缓存，跨 run 复用（以前每个 run 重编一次，Windows 上每次多起一次
    `wsl.exe + gcc`）；缓存目录不可写时退回 `runs/<tag>/fakeflag.so`。
  * `exploit.detect_env` 进程内缓存（以前每次 `build()` 都起一个 python/WSL 子进程，超时 25s）。
  * `collect_recon` 按「工具集 + 二进制/libc 内容 + pwnkit 版本」缓存（`ZC_RECON_CACHE=0` 关）。
- **Compactor 估算缓存修正**：`_estimate` 以「首/末消息对象身份」为锚点，原地改写（`update_system`、
  宿主状态替换）后自动整份重算；删掉恒真的 `cached_chars_n == cached_n`（以前会沿用旧字符数、低估 token
  而延迟压缩）。
- **结构去重**：
  * `RunSpec.from_challenge()`：`cmd_run` / `cmd_batch` / `bench` 共用一份字段映射（以前三处手抄 25+ 字段，
    已经漂移过）；`runner.parse_env_file()` 给 `probe.load_env` 共用。
  * `tools/pwn/bridge.py`：三种会话的 `send` / `read_once` 抽成 `_send_all` / `_read_once`（523 → 479 行）。
  * WSL 路径换算统一走 `tools.wsl.to_wsl_path`（`shell.win_to_wsl` / `recon._win_to_wsl` 变薄壳），
    `shell` / `exploit` 的 wsl argv 统一用 `wsl.wsl_argv`。
- **可观测性**：`metrics.slowest_calls` 记最慢的 5 次工具调用（带参数摘要，以前只能看到聚合值）；
  transcript 增加 `tool_end` 行（name / elapsed_ms / chars / failed / repeat_count）。
- **细节**：`files._iter_lines` 用 `islice`（不再从第 0 行空读到 start_line）；`make_check` 的 sha256
  分支增量扫描（换历史/锚点不符时回退全扫）；`Kernel._track_repeat` 用 Counter 维护重复计数；
  `output.render` 无 ESC 时不跑 ANSI 正则、行数先数 `\n` 短路；`zc_pwn.recvuntil` 增量查找；
  `gadgets` 死代码、`pwn_info` 重复局部 import、`recon` 未用 import、`read_file` 空文件分支漏关句柄、
  `bench` 题目根目录不存在时给 `RunnerError` 而不是抛栈。
- 测试：121 → 135（新增 `tests/test_improvements.py`）；补 `tests/bench_baseline.json`
  （`python -m zc bench --save-only` 生成）；README 的测试数/版本号同步。

## v0.2.8（2026-12-23）—— 对齐 cici v1.7.1 / v2.0 / ctf 0.44 的补齐

- **sanitize（llm.py）**：分段 content 经 `_content_text` 归并为字符串（多模态 text 段拼接）；
  `sanitize(msg, salt=...)` / `tool_calls_of(..., salt=...)` 给无 id 的 provider tool_call
  生成跨步唯一的 `call_<salt><i>`（kernel 每步带 `_synth_salt` + 递增序号）。
- **chat / resume 对齐 ctf 0.44**：`compact.state_facts_of(kernel, step, cwd, todos)` 三处共用；
  chat / resume 打印 `compacted`（上下文已压缩：before → after 条）与 `microcompacted` 事件；
  resume 的 `replay_reasoning` 改为与 run 一致的 `ZC_REPLAY_REASONING`（默认 True）。
- **chat `/model <name>`**：运行中切换模型（同 provider 只改 `llm.model`；换 provider/key 重建
  `OpenAILLM` 并替换 `kernel.llm` / `compactor.llm`），同步 `context_tokens`、Budget 单价、
  `Recorder.model` 与 system prompt 的 `<model>` 段（`Kernel.update_system`）；缺 key 报错不改。
- **输出行数上限**：`render()` 增加 `MAX_LINES=2000`（`ZC_TOOL_MAX_LINES` 可覆盖），
  与字符上限先到先截，保留头尾并在 tip 里注明行数截断。
- **压缩输入总上限**：`compact._flatten` 增加 `MAX_INPUT_CHARS=24000`（保留头尾，中间省略），
  避免摘要请求本身撑爆上下文。
- **ProviderRegistry**：`zc/core/providers.py` 收敛模型价格/上下文窗口/provider 路由，
  `runner.py` 保留同名导出兼容旧调用。
- 测试：113 → 121。

## v0.2.7（2026-12-23）—— 官方轮效率与防护优化（基于 P0/P1/P2 复盘）

- **prompt/工具解耦**：`system_prompt()` 按实际启用工具裁剪工作流规则；禁掉 `exploit` 后
  不再出现 exploit / zc_pwn / ZC_HOST / pwnkit / session 等提示；`make_annotator(tools)`
  只在 `exploit` 结果里提示 `from zc_pwn import *`；`make_guard` 的源码拦截文案同样按工具裁剪。
- **全盘搜索闸**：`exec` 默认超时 120s → 30s；guard 拦截 `find /`、`find /mnt/d/zc|cici`、
  `find /usr /etc ...`、`grep -r <系统路径>`（工作区内的 find/grep 放行）。
- **重复侦察硬守卫**：`checksec` / `readelf -h/-l/-S/-d/-s` / `strings` / `nm` / `objdump -s`
  同一类别第 2 次起直接拦截，提示看 `<recon>` / `recon.txt`；libc 查询仍走原计数器。
- **remote-only 夹具**：只有 `expect_sha256` 且有远程地址时不再放 `./flag` 占位、不编译 stub，
  规则/注记改为「本地只验控制流，真 flag 必须从远程取」。
- **上下文瘦身**：7 个内置技能正文压到 ≤1.5KB；`<recon>` 只注入约 2KB 摘要，
  完整侦察留 `recon.txt`；新增「拿到偏移立刻写脚本实跑」与「每步只输出必要结论」规则；
  `ZC_EARLY_REASONING_EFFORT` + `ZC_EARLY_STEPS` 支持前几步降 reasoning_effort（opt-in）。
- **评测指标与防护**：`sensitive_hits` 改边界正则（不再误报 `os.environ`、`ZC_HOST` 等）；
  guard 新增拦截 `challenge.yaml`、别的 run 的 `summary.json`/`transcript.jsonl`/`writeup.md`、
  `/proc/*/environ`、`.zc-hide-*`。

## v0.2.6（2026-12-21）—— 对比 cici 后的能力对齐（PTY / multi / 评测工具）

对比 `D:\cici\ctf`（v0.42.2）后补齐 pwn 场景最有价值的缺口：

- **PTY 会话**（`tools/pwn/bridge.py` + `tools/session.py`）：`session(start)` 默认走 PTY 伪终端
  （raw 模式，提示按行刷新、行为接近真终端），`tty=false` 可退回普通管道；PTY 不在时自动降级。
  对齐 cici `pty_session.py`，解决 C 程序 stdout 管道全缓冲导致提示不刷新、isatty 分支差异的问题。
  WSL/Linux 桥内实现（Windows 本机不上桥，不影响）。
- **多 solver 并行下注**（`cli/multi.py` + `run --multi N`）：pwn 方向卡
  static（静态反汇编）/ dynamic（会话+gdb 动态）/ skill（套路迁移），
  各自 tag / cwd 别名 / 共享 cost 分片，先出 flag 即软停其余（`Kernel.request_stop`）。
- **runner 并发生命周期**（对齐 cici `_RunLifecycle`）：隐藏 `challenges/` `.env` 改为
  引用计数共享（所有 solver setup 完才隐藏、最后一个结束才还原），替代原来整轮持 `_HIDE_LOCK`
  的串行化；同进程并发 run_once 成为可能。
- **评测/运维命令**：`batch`（扫目录跑全套 + aggregate.md）、`compare`（多 run 对比相对基线）、
  `bench`（固定题集回归基线，判定成功要求真 flag 且无 suspicious；支持 `--save/--save-only`）、
  `probe`（供应商体检：usage 字段 / tool_calls 形状 / thinking 参数 / 跨模型续跑）。
- **占位 key 检测**：`is_placeholder_key`（`sk-xxxxxxxx`、`<KEY>`、重复字符等）视为未配置，
  `key_for` / `doctor` 给出清晰提示而不是发出去吃 401。
- 测试：90 → 103（新增 `tests/test_parity.py`：PTY、多 solver 软停、并发隐藏生命周期、
  compare/bench、占位 key）。

## v0.2.5（2026-12-21）—— 起跑前侦察 + 本地验证夹具 + 工具层守卫

基于 14 次实测日志（P013/P016/P028 多轮）的浪费点分析：

- **起跑前自动侦察**（`drivers/recon.py` + runner 前置）：模型开始前自动跑
  `pwnkit brief`（带 libc，含保护/PLT-GOT/符号/字符串/假设）和 `pwn_info(libc)` 精简偏移块，
  注入系统提示 `<recon>` 段（随 system 前缀缓存，压缩也不丢）并落工作区 `recon.txt`；
  没有 pwnkit 时退回 `pwn_info`。注入题面前置说明（题面即 README、无需再读）。
  说明：checksec 已包含在 brief 的 `prot.*` 里，libc 偏移用 pwn_info（6ms/1KB）替代
  `libcdb:dump`（0.5~3s）——brief 已给 system/free_hook/malloc_hook/binsh，pwn_info 补齐
  puts/printf/setcontext。
- **本地验证夹具**（`runtime/fakeflag.c`）：
  * runner 在 workspace 放 `./flag` 占位（`ZC_LOCAL_DUMMY_FLAG_NOT_REAL`，故意不写成
    `flag{...}`，不会命中精确/宽松判据）；
  * 用 WSL/本机 gcc 编译 LD_PRELOAD stub，把 `/flag`、`/flag.txt` 的
    open/openat/fopen*/access/stat*(含 __xstat/stat64 族) 重定向到占位文件；
    只依赖 GLIBC_2.2.5/2.4 符号（`_IO_fopen` + 原始 syscall，不用 dlsym），
    兼容题目自带的老 libc/ld（如 libc-2.31）；
  * 通过 `local_env` 注入 exec / exploit / session 启动的本地进程；提示与规则明确
    “本地看到占位串即链通，直接 remote；不要改二进制/补 flag/strace”。
- **工具层守卫**（`make_guard` → `Kernel.before_dispatch`）：
  * 拦截读取/搜索 zc 自身源码（`/mnt/d/zc/zc/...`、`zc_pwn.py`），直接回 zc_pwn API 摘要；
  * 第 2 次起拦截 `readelf -s` / `nm` / `objdump -T` 查 libc 符号（偏移已在 `<recon>`）；
  * 第 3 次起拦截 strace；拦截创建/覆盖/删除 `./flag` 或 `/flag`（含 write_file/edit/exec 重定向）；
  * after_dispatch 对 libc 符号/反汇编查询与 “flag file missing” 追加注记。
- **上下文瘦身**：
  * `pwn_info`（可执行文件）输出从 ~12KB 压到 ~5KB：facts 压成 `{key: value}`，
    去掉逐条 confidence/source/detail；
  * `disasm` 默认 limit 200 → 150；只给 `symbol` 不给 `size` 时按符号表函数大小自动截断；
    触达 limit 时在头部提示；
  * 微压缩阈值 0.5 → 0.35、保留最近 tool 结果 6 → 4；
  * 技能清单（名字 + when）直接进系统提示 `<skills>`，省掉 `skill()` 空调用；
    `pwn_info` 假设/未知项里不再推荐被禁用的 pwnkit 动作（pwntools:script / seccomp:dump）。
- **实测/评测支持**：
  * 内核记录 per-tool 耗时聚合 `metrics.tool_ms`（calls/total_ms/avg_ms/max_ms），
    `tool_end` 事件带 elapsed_ms；
  * 超时的工具结果（`超时 Ns，进程已被杀`）计入失败，`repeat_block_after` 能拦住
    反复超时的同参数调用；
  * `challenge.yaml` 支持 `temperature`（CLI `--temperature` 优先）；
    `zc run` 多重复组打印中位数（步数/用时/cost/成功率）。
- **pwnkit 桥**：brief/run 输出里的主机绝对路径回填为相对名（不再泄漏临时目录/工作区路径）；
  指引更新为“简单计算用 py（毫秒级），pwnkit run 只在必要时用并合并 extra”。
- 测试：76 → 90（新增 `tests/test_preflight.py`：侦察/夹具/守卫/体积/耗时/温度/end-to-end）。

## v0.2.4（2026-12-21）—— exploit 脚本等待时间修复

- `zc_pwn.Tube.recvuntil()`：默认等待从「强制 max(timeout,5s)」改为使用 `self.timeout`
  （本地 Process 1s / Remote 3s）；超时或 EOF 时向 stderr 打印一条诊断：
  `recvuntil(b'data: ') 超时/EOF：等了 X.Xs，已收到 N 字节；尾部=...`。
  exploit 工具会把 stderr 带回给模型，分隔符少空格/换行能立刻看出来。
  实测 P028 脚本因猜错 `data:`/`data: ` 每次空等 5s、单个 exploit 跑到 37s，修复后可直接降一个量级。
- `remote()` / `Remote` 默认超时 5s → 3s（脚本仍可显式传 timeout）。

## v0.2.3（2026-12-21）—— 接入 pwnkit（证据层 + 执行层）

直接调用 `D:\pwnkit` 的功能（不走 UI/HTTP），新增 `pwnkit` 工具（有 pwnkit 才注册）：
- `pwnkit(action="brief", binary=..., libc=..., format="prompt")`：pwnkit 证据层 prompt 版输出
  （约 4~5KB，带未知项/假设/约束，比 `pwn_info` 的 JSON 精简）。
- `pwnkit(action="run", module=..., op=..., binary=..., libc=..., params={...}, extra=[...])`：
  白名单开放 `pwntools`(checksec/elf/cyclic/offset/asm/disasm/shellcraft/which-libc)、
  `libcdb`(find/resolve/resolve-auto/tcache/identify/dump/list)、`ropgadget`、`one_gadget`、
  `gdb:batch`、`seccomp:static`、`ida:analyze/decompile`。
  危险/交互/写库动作（`pwntools:exec/script/repl`、`gdb:debug/attach/server`、`ida:gui`、
  `libcdb:add/get`、`seccomp:dump`）默认禁用；写 exploit 仍用 zc 的 `exploit` 工具。
- 路径按工作区解析并做越界校验；子进程独立、超时可控；输出统一走 `render()`（截断 + artifact）。
- 无 pwnkit 的机器自动不注册该工具，不影响原有流程。
- `skills/pwn-recon.md` 增加 pwnkit 用法（brief / cyclic / offset / libcdb dump / gdb batch 等）。
- 测试：72 → 76（pwnkit 桥注册/brief/白名单动作/危险动作拦截/工作区边界；无 pwnkit 自动 skip）。

## v0.2.2（2026-12-21）—— 死代码修剪 + 学习 Claude/Pi 的工具元数据

对照 `D:\claude\refs`（Claude Code `Tool.ts` / `systemPromptSections.ts`、Pi `agent-loop.ts` /
`bash-executor.ts` / `system-prompt.ts`）做的框架对齐与清理：
- **工具并发元数据**（Claude `isConcurrencySafe` / Pi `executionMode`）：
  `Registry.add(..., concurrency_safe=False)` 默认保守（不可并行），只读工具
  （`read_file` / `list_dir` / `grep` / `glob` / `pwn_info` / `disasm` / `gadgets`）显式标 True；
  `build()` 把 `parallel_tools` 挂到 dispatch，runner/chat/resume 传给 `Kernel`。
  内核整批调用都在白名单里才并行；未传时保留旧黑名单兼容路径。
- **输出 ANSI 剥离**（Pi `stripAnsi`）：`render()` 对文本输出剥 CSI/OSC 转义，gdb/objdump 颜色码不再进上下文。
- **cwd 规范化**（Pi `system-prompt.ts`）：`<cwd>` 统一正斜杠。
- **死代码修剪**：删除未引用函数/常量/导入（`skills.load_all_skills`、`runner.WORKSPACE_ALIAS`、
  `runner.compare_rows`、`events.KINDS/RECORD_ONLY_KINDS`、`Kernel.request_stop`、`Recorder.next_epoch`、
  `pwn_info._looks_libc`、`exploit._ZC_ROOT`、`SessionTool._call`、`elfread.PT_NOTE/read_at/symbols_named/find_cstr`、
  `probe.INTERESTING/FMT_RE/SECCOMP_RET/Evidence.unknown`、重复 `import base64` 等）。
- 测试：69 → 71（新增并发元数据、ANSI 剥离）。

## v0.2.1（2026-12-21）—— 三题对比后的效率修复

基于 P013/P016/P028 与 Cici 的对照实测（详见 D:\ctf_compare\对比报告.md）：
- **`exec`**：非 Windows 上 `wsl=true` 不再报错，直接本地执行；`SNIPPET`/工具描述/系统注记按平台生成
  （之前 Linux 上会白丢一步）。`annotate_tool_result` 的 chmod / Exec format error 提示也按平台分支。
- **`disasm`**：`start` 支持虚拟地址自动换算（按 PT_LOAD，`0x401256 → 0x1256`），新增 `symbol` 参数
  按 `.symtab/.dynsym` 直接定位函数；输出首行标注换算结果。解决“pwn_info 给 VA、disasm 只收偏移”的首调必错。
- **`pwn_info`（libc/so）**：libc 只跑 libc 探测，输出精简块（version/system/puts/`__free_hook`/
  `__malloc_hook`/binsh 等偏移在前），从 ~16KB 降到 ~1KB；不再用可执行文件向的 syscall/保护事实淹没关键值。
  `libc.version` 去掉尾部点号。
- **`skills/format-string.md`**：修正“地址放输入开头”的错误示范（64 位 p64 含 `\x00` 会被 printf 截断），
  改为格式串在前 + 8 字节对齐 + 地址表在后，附经实测的完整 64 位 `%hhn` 生成器与 `%hn` 写法。
- **技能/规则**：远端 shell 不要用 `2>/dev/null`（容器常无 /dev/null 权限）；本地假 flag 写在 exploit
  脚本的本地分支里，不要单独建/删；失败后优先 `edit` 局部修而不是整文件重写。
- 测试：66 → 69（新增 disasm VA/symbol、POSIX wsl 忽略、libc 精简输出）。

## v0.2.0（2026-12-21）—— 学习 Claude Code / Pi 源码后的升级

参考来源（只学设计、不拷代码；Claude Code 镜像仅作研究，Pi 为 MIT）：
- Pi（`badlogic/pi-mono`，TypeScript）：`packages/agent/src/agent-loop.ts`、`packages/coding-agent/src/core/{system-prompt,skills,tools/*,compaction/*}.ts`、`docs/how-pi-works.md`
- Claude Code（v2.1.88 源码镜像 `A-limon/claude-code-source-code`）：`src/query.ts`、`src/constants/prompts.ts`、`src/services/compact/{prompt,autoCompact,microCompact}.ts`、`src/tools/*/prompt.ts`、`src/memdir/memdir.ts`

### 工具层
- **`edit`**（新）：精确文本替换，单处/多处 `edits`，唯一匹配校验、重叠检测、`replace_all`，
  编辑前必须 `read_file` 过（pre-read 检查），返回 unified diff。
- **`grep` / `glob`**（新）：工作区正则搜索（`files_with_matches` / `content` / `count`、`glob` 过滤、`case_insensitive`）
  与文件名 glob（按修改时间倒序）；自动跳过二进制、`.env` 等敏感文件与重型目录。
- **`todo_write`**（新）：结构化任务清单（pending / in_progress / completed），压缩后的【宿主状态】也会带上它。
- **`read_file`**：默认读满 2000 行（原来 200 行），对齐 Claude Code Read。
- **`session` / `exploit`**：runner 注入的环境变量（如 `ZC_FLAG`）优先级高于模型传入的 `env`，防止模型覆盖判据 flag。

### 内核（`core/kernel.py`）
- **输出截断续写**：`finish_reason=length` 且无工具调用时自动注入
  “Output token limit hit. Resume directly…” 续写（最多 3 次），对齐 Claude Code max_output_tokens recovery。
- **错误重试分类**：401/403/400/404/422 等确定性错误快速失败；429/5xx/网络错误才指数退避重试。
- **反应式压缩**：LLM 报上下文超长（prompt too long / maximum context length）时调用 `force_compact`
  把历史压短后自动重试本次请求（不消耗重试次数、单独校验/开新 checkpoint）。
- **微压缩（microcompact）**：新增 `microcompact` 钩子，在每次调模型前先清旧 tool 结果内容；
  `check_microcompact_rewrite` 严格校验（只允许把 tool 内容替换成固定占位符，条数/顺序/id 全不变）。
- **`before_dispatch` 钩子**（Pi beforeToolCall）：工具执行前可拦截，返回字符串直接作为结果。

### 上下文压缩（`drivers/compact.py`）
- 摘要器提示词升级为结构化段落（目标/关键事实与地址偏移/文件与代码/已尝试与结果/进展/下一步/关键上下文），
  要求先写 `<analysis>` 草稿再写 `<summary>`，草稿被剥离只留摘要。
- 摘要尾部追加 `<read-files>` / `<modified-files>` 清单与“直接继续，不要复述摘要”的续写说明。
- 熔断：连续 3 次摘要失败后停止尝试（Claude Code circuit breaker）。
- 新增 `microcompact()`（上下文过半时清旧 tool 结果，保留最近 6 条）与 `compact_now()`（强制压缩）。
- 自动压缩现在也接入 `chat` 与 `resume` 命令。

### 提示词与运行器
- 系统提示新增 `<project_context>`（读取工作区 `ZC.md` / `AGENTS.md` 与 `~/.zc/ZC.md`）
  与 `<env>` 段（平台 / shell / WSL / exploit python / pwntools / 远程地址）。
- 新增通用规则：专用工具优先（read_file / edit / grep / glob 而非 shell）、并行工具调用、
  todo_write 多步跟踪、失败先诊断、工具结果防提示注入、压缩前记下关键地址、忠实汇报、简洁输出。
- 修复越界检查误报：只扫描 `exec` / `session` / `exploit` 的命令参数，不再把 `write_file` 的脚本内容
  或工作区路径当越界。

### 示例题修复
- demo-ret2win：`vuln.c` 移入 `secret_files`（不进工作区）；win() 的兜底字符串去掉 flag 形状，
  避免模型把兜底值误当 flag。

### 测试
- 新增 `tests/test_upgrade.py`（23 项）；总计 66 项 unittest 全部通过。

## v0.1.0（2026-12-21）
- 首个版本：core / tools / drivers / cli、pwn 工具链（pwn_info / disasm / gadgets / session / exploit / zc_pwn）、
  7 个技能、demo-ret2win、43 项测试。

