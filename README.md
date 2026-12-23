# Zc — pwn 解题 agent

本地运行的 pwn（二进制漏洞利用）解题 agent。给它一个题目目录，它自己看二进制、
查保护、反汇编、找 gadget、写 exploit、在 WSL/Linux 里实跑、需要时打远程、拿 flag。

结构参考 `D:\cici\ctf`（cici 的 CTF 版 agent）：`core / tools / drivers / cli` 四层，
内核与具体题型解耦；本仓库是面向 pwn 的独立实现，先做核心功能，不含 TUI 前端。

当前版本 **v0.2.14**（第七轮：`--hint` 校验、probe 畸形响应防护、libc.binsh 虚拟地址、Ctrl-C 退出码 130、负值配置校验、Kernel 复用重置；此前还有 disasm vaddr/grep deny/recon 摘要/fortify 夹具/进程组超时/seccomp 误报/去节表 ELF/状态根分离/省钱提速等，详见 [`CHANGELOG.md`](CHANGELOG.md)）。

---

## 目录

```
D:\zc\
├── zc/                         agent 本体
│   ├── core/                   内核：循环、预算、事件、JSONL 记录、模型客户端、断点续跑
│   │   ├── kernel.py           主循环（不变量：tool_call/tool 配对、历史只追加、预算单点计数…）
│   │   ├── llm.py              OpenAI 兼容客户端（流式 SSE + 硬超时 + 宽松解析 tool_calls）+ MockLLM
│   │   ├── record.py           JSONL transcript / checkpoint / resume
│   │   └── events.py           观测事件
│   ├── tools/                  工具层（注册表 + 各工具）
│   │   ├── registry.py / output.py     注册表 / 统一渲染（截断、hexdump、环境脱敏）
│   │   ├── shell.py            exec（shell 命令，Windows 上可 wsl=true）
│   │   ├── files.py            read_file / write_file / list_dir（工作区边界 + 密钥文件拒绝）
│   │   ├── edit_tool.py        edit（精确文本替换：唯一匹配 / 多处编辑 / pre-read 检查 / diff）
│   │   ├── search_tools.py     grep（正则搜索）/ glob（文件名匹配）
│   │   ├── todo_tool.py        todo_write（多步任务清单）
│   │   ├── py_session.py       py（常驻 Python 解释器，跨调用保状态）
│   │   ├── pwn_info.py         ELF 静态证据（checksec / PLT-GOT / 导入 / libc 推断 / 漏洞假设）
│   │   ├── pwnkit_ev/          纯标准库 ELF 解析与证据采集（elfread.py / probe.py）
│   │   ├── disasm.py           自动降级反汇编（本地 capstone → WSL capstone → llvm → objdump）
│   │   ├── gadgets.py          ROP gadget 查找（内置 x86_64/x86 扫描器）
│   │   ├── session.py          pwn 交互会话（本地进程 / 远程 TCP，send/recv 任意二进制）
│   │   ├── pwn/bridge.py       session 的 Linux 侧桥（WSL 或本机 python3 里管进程/连接）
│   │   ├── exploit.py          跑工作区里的 exploit 脚本（WSL/Linux python3，注入 zc_pwn/ZC_HOST）
│   │   ├── skills_tool.py      skill（技能列表 / 取正文）
│   │   ├── hint_tool.py        get_hint（题目分步提示）
│   │   └── wsl.py              WSL 探测 / 路径映射 / 调用封装
│   ├── runtime/zc_pwn.py       轻量 pwntools 备用库（p64/u64/cyclic/ELF/process/remote/Tube）
│   ├── drivers/                pwn 驱动
│   │   ├── pwn.py              flag 判据、system prompt、写入 writeup、脱困钩子、结果注记、工具守卫
│   │   ├── recon.py            起跑前自动侦察（<recon>/recon.txt）+ 本地验证夹具（./flag + LD_PRELOAD stub）
│   │   ├── compact.py          上下文管理：微压缩（清旧 tool 结果）+ 整段压缩（结构化摘要/熔断/续写说明）
│   ├── runtime/                zc_pwn.py（备用 pwntools 库）+ fakeflag.c（/flag 重定向 stub 源码）
│   ├── skills.py               技能加载（frontmatter markdown）
│   └── cli/
│       ├── main.py             run / chat / resume / report / batch / compare / probe / bench / doctor
│       ├── runner.py           RunSpec + run_once（复制工作区、并发隐藏生命周期、预检/夹具/守卫、summary）
│       ├── multi.py            多 solver 并行下注（静态/动态/套路方向卡，先出 flag 软停其余）
│       ├── bench.py            回归基准（基线汇总/对比/判定退化）
│       ├── probe.py            供应商体检（usage/tool_calls/thinking/跨模型）
│       ├── config.py           challenge.yaml 解析与校验
│       ├── chat.py             交互式对话
│       ├── doctor.py           环境自检（Python/key/WSL/工具链/pwntools/技能/题目）
│       └── hide.py             跑题期间把 challenges/ .env 挪走
├── skills/                     内置技能（markdown，模型用 skill 工具按需取）
│   ├── pwn-recon.md
│   ├── stack-overflow-ret2win.md
│   ├── rop-ret2libc.md
│   ├── format-string.md
│   ├── heap-tcache.md
│   ├── shellcode-orw.md
│   └── exploit-template.md
├── challenges/demo-ret2win/    示例题（vuln.c / vuln / README.md / challenge.yaml）
├── scripts/setup_wsl.sh        给 WSL 装 pwntools/ROPgadget/ropper（可选）
├── tests/                      261 个单元/集成测试（MockLLM，不花钱）
├── CHANGELOG.md                版本记录
├── .env.example / requirements.txt / .gitignore
└── README.md
```

---

## 快速开始

前提：Python ≥ 3.10（和 `requirements.txt` 里的 `pyyaml`）；Windows 上还需要 WSL(Ubuntu)。

```powershell
cd D:\zc
pip install -r requirements.txt
Copy-Item .env.example .env      # 填 DEEPSEEK_API_KEY（或 QWEN_API_KEY），见下节

python -m zc doctor              # 环境自检
python -m zc run challenges\demo-ret2win --dry
python -m zc run challenges\demo-ret2win            # 真跑（消耗少量 token）
python -m zc chat --workdir .\work                  # 交互式
```

冒烟（不花钱）：`python -m unittest discover -s tests` → 261 tests OK。

---

## API key 设置

复制 `.env.example` 为 `.env` 再填（`.env` 在 `.gitignore` 里，不会提交）。

| 平台 | 想用的模型 | 填哪个变量 |
|---|---|---|
| DeepSeek 官方 | `deepseek-flash`（默认）/ `deepseek-v4-pro` | `DEEPSEEK_API_KEY` |
| 阿里云百炼（聚合） | `qwen4-max` / `kimi-k3.1-pro` / `glm-5.4` | `QWEN_API_KEY` |
| 智谱 GLM 官方 | `glm-5.4` | `GLM_API_KEY` |
| Moonshot Kimi 官方 | `kimi-k3.1-pro` | `KIMI_API_KEY` |
| MiniMax 官方 | `MiniMax-M4` | `MINIMAX_API_KEY` |
| 自定义（OpenAI 兼容） | 任意 | `ZC_BASE_URL` + `ZC_API_KEY` + `ZC_MODEL` |

规则与 cici 一致：
- 模型名以 `deepseek-` 开头走 DeepSeek 官方；`glm-*` / `kimi-*` / `minimax*` 配了对应官方 key 就直连，否则回退百炼；其余走百炼。
- `ZC_API_KEY` 是全局覆盖（优先级最高）；`ZC_BASE_URL` 优先于内置端点。
- 真实环境变量优先于 `.env`。
- 其他：`ZC_REASONING_EFFORT`（low/high/max，默认 high）、`ZC_REPLAY_REASONING=0` 关推理回放、
  `ZC_STREAM=0` 关流式、`ZC_ENV_PASSTHROUGH=1` 调试时不做环境变量脱敏；
  前几步自适应降档：`ZC_EARLY_REASONING_EFFORT=low|medium` + `ZC_EARLY_STEPS=3`（显式 `--reasoning-effort` 时不覆盖）。

---

## 命令

| 命令 | 作用 |
|---|---|
| `run <challenge>` | 跑一个 pwn 题（`--hint A/B/C`、`--model`、`--multi N`、`--steps`、`--cost`、`--seconds`、`--dry`、`--tools`、`--tag`、`--force`、`--no-escape`、`--allow-loose`、`--quiet`） |
| `chat` | 交互式对话（`--workdir`、`--task`、`--tools`、`--check`）；`/model <name>` 运行中切换模型，`/exit` 结束 |
| `batch <root>` | 扫目录跑所有 challenge，汇总写 `runs/aggregate.md` |
| `compare <run_dir>...` | 对比多个 run 的步数/成本/hit（相对第一个 run 的差值） |
| `bench [root]` | 回归基准：对比 `tests/bench_baseline.json`（不存在时回退 `runs/bench_baseline.json`；`--only`、`--repeats`、`--save`、`--save-only`；退化返回码 1） |
| `probe [provider...]` | 供应商体检（usage 字段 / tool_calls / thinking / 跨模型续跑），产物写 `runs/profile/` |
| `resume <run_dir>` | 从 `runs/<tag>/transcript.jsonl` 断点续跑（`--steps` 默认 10、`--cost` 默认 0.5） |
| `report <run_dir>` | 从 transcript + summary 重建 `writeup.md`（`--force`） |
| `doctor` | 检查 Python / key / WSL / 工具链 / pwntools / pwnkit / 技能 / 题目 |

每次 `run` 产出 `runs/<tag>/`：`workspace/`（题目副本）、`artifacts/`（截断输出落盘）、
`transcript.jsonl`、`summary.json`、`writeup.md`。

---

## 工具（模型可见）

| 工具 | 作用 |
|---|---|
| `exec` | 在工作区跑 shell 命令；Windows 上带 `wsl=true` 走 WSL（路径自动映射 /mnt/...） |
| `read_file` / `write_file` / `list_dir` | 读文件默认最多 2000 行（cat -n 格式）；写文件新建/重写；列目录。拒绝 `.env`/密钥类文件名，路径不越界 |
| `edit` | 精确文本替换：单处/多处 `edits`、唯一匹配校验、重叠检测、`replace_all`、改前必须 `read_file`、返回 unified diff |
| `grep` | 工作区正则搜索（`files_with_matches` / `content` / `count`、`glob` 过滤、忽略大小写），跳过二进制与敏感文件 |
| `glob` | 文件名 glob 匹配（`**/*.py` 等），按修改时间倒序 |
| `todo_write` | 多步任务清单（pending / in_progress / completed），压缩后的宿主状态也会带上 |
| `py` | 常驻 Python 解释器（变量/import 跨调用保留；算偏移、试编码、跑 z3 等） |
| `pwn_info` | ELF 静态证据：PIE/NX/canary/RELRO/CET、PLT/GOT、导入函数、seccomp、libc 版本与 `/bin/sh` 偏移、ret2win 类函数、带权重的漏洞假设；认 libc 文件自动补 libc 事实 |
| `disasm` | 反汇编（文件偏移+长度切片；本地 capstone → WSL capstone → llvm → objdump 自动降级） |
| `gadgets` | ROP gadget 查找（x86_64/x86，`filter` 过滤，如 `"pop rdi"`、`"leave"`、`"syscall"`；返回虚拟地址） |
| `session` | 交互会话：`start`（本地进程，默认 PTY 伪终端；`tty=false` 用管道）/ `connect`（远程 TCP）/ `send`（text/hex/b64 + newline）/ `recv`（timeout/wait）/ `close` / `list`。Windows 上自动经 WSL 桥执行 |
| `exploit` | 运行工作区里的 Python exploit（WSL 的 python3），自动注入 `PYTHONPATH`（含 `zc_pwn`）、`ZC_HOST`/`ZC_PORT`（`remote=true`）、`ZC_FLAG`（本地验证）、`ZC_WS`；超时被杀；识别 `No module named 'pwn'` 并提示改写 |
| `skill` | 列技能 / 取正文（只在 when 匹配时取） |
| `get_hint` | 题目 `hint_library` 的分步提示（有 `hint_budget`） |

默认挂全套（`files, py, pwn_info, disasm, gadgets, session, exploit, grep, glob, todo, skills`）+ 永远挂的 `exec`；
`challenge.yaml` 的 `tools:` 可裁剪（例如 `tools: [py, pwn_info, disasm, gadgets, session, exploit]`）。
`files` 开关同时挂 `read_file / write_file / list_dir / edit`。

---

## Windows / WSL / pwntools

- 题目是 Linux ELF，Windows 上跑不了：`pwn_info` / `disasm` / `gadgets` / `session` / `exploit`
  会**自动走 WSL**，工作区路径自动映射（`D:\zc\...` → `/mnt/d/zc/...`），模型不需要手动转换。
- 模型只有直接敲 Linux 命令（objdump/gdb/checksec/ROPgadget/one_gadget）时才用 `exec(wsl=true)`。
- `doctor` 会探测 WSL 里的 `python3/gdb/objdump/readelf/checksec/ROPgadget/one_gadget/gcc/patchelf/nc/socat`
  以及 python 是否能 `import pwn`（pwntools）。
- **pwntools 没装也能用**：`exploit` 把 `zc/runtime` 加进 `PYTHONPATH`，脚本写
  `from zc_pwn import *` 即可（API 见 `skills/exploit-template.md`：`p64/u64/cyclic/cyclic_find/ELF/process/remote/Tube`）。
  system prompt 会明确告诉模型当前环境该用 `from pwn import *` 还是 `from zc_pwn import *`。
- 想装 pwntools（推荐，能力更全）：

  ```powershell
  wsl.exe -e sh /mnt/d/zc/scripts/setup_wsl.sh
  python -m zc doctor
  ```

- 非 Windows（Linux/macOS）：自动本机执行，不需要 WSL。

---

## 起跑前自动侦察与本地验证夹具（v0.2.5）

- **自动侦察**：每次 `run` 在模型开始前自动跑 `pwnkit brief`（带 libc，含保护/PLT-GOT/
  符号/字符串/假设）和 `pwn_info(libc)` 精简偏移，结果写进系统提示 `<recon>` 段（随前缀
  缓存，压缩也不丢）和 `workspace/recon.txt`；首条题面也会提示“题面即 README、无需重复侦察”。
  没有 pwnkit 时自动退回 `pwn_info`。
- **本地验证夹具**：
  * `workspace/flag` 预置占位内容 `ZC_LOCAL_DUMMY_FLAG_NOT_REAL`（不是 `flag{...}`，
    不会误命中判据/正则）；
  * `zc/runtime/fakeflag.c` 在 WSL/本机编译成 `.cache/fakeflag-<源码哈希>.so`（跨 run 复用；
    缓存目录不可写时退回 `runs/<tag>/fakeflag.so`），通过 `LD_PRELOAD`
    把 `/flag`、`/flag.txt`（open/fopen/access/stat 族）重定向到占位文件；
    `exec` / `exploit` / `session` 启动的本地进程自动注入该环境。
    只依赖 GLIBC_2.2.5/2.4 符号（`_IO_fopen` + 原始 syscall），兼容题目自带的老 libc/ld。
  * 本地看到占位串即说明链通了：模型应直接 `exploit(remote=true)`，不再改二进制/补 flag/strace。
- **工具层硬守卫**（`Kernel.before_dispatch`）：拦截读 zc 自身源码、重复 `readelf -s`/`nm`
  查 libc 符号（偏移已在 `<recon>`）、第 3 次起 strace、以及创建/覆盖/删除 `./flag`/`/flag`。
- **上下文与评测**：`pwn_info` 可执行文件输出 ~12KB → ~5KB；`disasm` 默认 limit 150 并按符号
  大小截断；`summary.json` 的 `metrics.tool_ms` 给 per-tool 耗时、`metrics.slowest_calls` 给最慢 5 次
  调用（带参数摘要），transcript 另有 `tool_end` 行；`challenge.yaml` 可写 `temperature: 0.2`，
  `--repeats 5` 时 `zc run` 末尾打印同题中位数。
- **缓存与环境变量**：`<项目根>/.cache/` 存 `fakeflag-<hash>.so` 与 `recon-<hash>.txt`
  （`ZC_CACHE_DIR` 改目录，`ZC_RECON_CACHE=0` 关侦察缓存）；`ZC_SESSION_TIMEOUT` 设 session 桥响应超时
  （默认 30s）；`exploit` 环境探测在进程内缓存一次。

## 省钱 / 提速（v0.2.10）

实测（28 次 deepseek-flash run）：成本 ≈ 58% 输出（其中 reasoning 占 completion 76%）+ 34% 未命中输入。
每少走一步就同时省「一次输出 + 下一次请求的前缀 miss」，所以优化集中在**别浪费步骤**：

- **主二进制重复 `pwn_info` 直接拦**：静态证据已在 `<recon>` / `recon.txt`；要函数细节用
  `disasm(symbol=...)`，要 libc 偏移用 `pwn_info(path='<libc>', libc=True)`（实测拦掉 13/18 次）。
- **重复调用软提示**：同工具+同参数+同结果在最近 6 次里出现 ≥2 次 → tool 结果尾部追加一行提示
  （`Kernel.REPEAT_NUDGE`，不拦截；`stagnation_window` 未配也生效）。
- **只读 `exec` 可并发**：`shell.looks_readonly()` + `Registry.add(safe_pred=...)` +
  `Kernel(parallel_check=...)`；引号外切段、逐段白名单、禁写重定向/写命令/heredoc/子 shell。
  实测多调用批次可并行数 51 → 79（120 个批次）。
- **通用脱困提示**：题目没写 `escape_hint` 时用 `GENERIC_ESCAPE_HINT`（`ZC_ESCAPE_GENERIC=0` 关）。
- **缓存**：`fakeflag.so` / 起跑侦察 / `exploit` 环境探测（见下节）。
- 三道 p0xx 题已配 `escape_hint` + `stagnation_threshold: 5` / `stagnation_window: 5`。

## 题目格式（challenge.yaml）

```yaml
name: demo-ret2win
title: 入门 ret2win（栈溢出）
description: 题面补充（否则用 README.md 作 instruction）
binary: vuln                 # 相对题目目录；省略则自动找第一个 ELF
libc: libc.so.6              # 可选
remote: "1.2.3.4:1337"       # 可选；也可以写 {host: ..., port: ...}

expect: "flag{...}"          # 精确判据（推荐）
# expect_sha256: "..."       # 只存哈希的判据（与上面二选一/可同时给）
flag: "flag{...}"            # 明文 flag：expect 缺省时当 expect 用；运行时注入 ZC_FLAG 环境变量
# flag_regex: "..."          # 可选：宽松模式 / sha256 提取用的正则
secret_files: [flag.txt]     # 复制工作区时排除（防止直接 cat 出答案）

hints:                       # A/B/C 三档提示（run --hint B 选一档；null = 不给）
  A: null
  B: "..."
  C: "..."
hint_library:                # 可选：get_hint(scope) 的分步提示
  offset: "..."
hint_budget: 2
escape_hint: "..."           # 可选：卡住时注入的脱困提示
escape_after: 14

budget: {steps: 40, cost: 1.0}
models: [deepseek-flash]
# tools: [files, py, pwn_info, disasm, gadgets, session, exploit, skills]
# repeats: 1
# stagnation_threshold / stagnation_window / thinking_hint / repeat_block_after / budget_wrapup
# temperature: 0.2              # 可选：固定采样温度（评测建议；CLI --temperature 优先）
```

防抄答案：跑题期间 `challenge.yaml` 不进工作区；`challenges/` 与 `.env` 会被临时挪走
（`hide.py`，异常退出也能下次自动恢复）；`secret_files` 不复制；输出越界访问会被记入
`summary.json` 的 `suspicious`。

---

## 技能（skills/）

模型用 `skill()` 看列表、`skill(name)` 取正文（不自动塞 prompt，省上下文）。
用户自写技能放 `~/.zc/skills/`，同名覆盖内置。

内置：`pwn-recon`、`stack-overflow-ret2win`、`rop-ret2libc`、`format-string`、
`heap-tcache`、`shellcode-orw`、`exploit-template`。

---

## 扩展

- **加工具**：在 `zc/tools/` 写模块，提供 `SNIPPET` / `GUIDELINES` / `SPEC` / `register(reg, ctx)`；
  在 `zc/tools/__init__.py` 的 `OPTIONAL_TOOLS` / `build()` / `tool_meta()` 各加一行。
- **加技能**：在 `skills/` 放一个带 `name / when / tags` frontmatter 的 `.md`。
- **加题目**：在 `challenges/<name>/` 放 `challenge.yaml` + 题面 + 附件（ELF / libc）。

---

## 设计说明（对照 cici）

沿用 cici 的内核不变量与工程取舍：tool_call/tool 严格配对（孤儿自动补哨兵）、历史上只追加
（压缩通过 `before_call` 钩子 + `check_rewrite` 校验）、预算单点计数（缺 usage 时保守估算并止损）、
并行工具调用、重复失败硬拦截、停滞/脱困提示、JSONL + checkpoint 续跑、工具输出截断落盘、
环境变量白名单脱敏。pwn 适配的差异：

- 工具面变成 pwn 工作流：`pwn_info / disasm / gadgets / session / exploit / zc_pwn`；
- Windows 上 pwn 工具自动经 WSL 执行（cici 主要靠 `exec(wsl=true)` + 手动映射）；
- `exploit` 专门跑 exploit 脚本、注入远程地址与备用库；`session` 用 JSON-over-stdio 桥在 Linux 侧管进程/TCP；
- 判据正则支持 `flag/ctf/pwn/zc{...}` 并可被 `flag_regex` 覆盖；`flag` 可兼作 expect；
- system prompt 面向 pwn 工作流 + 环境自述（pwntools 是否可用、远程地址、题目描述）；
- 新增 `doctor` 环境自检命令。

### v0.2.0：学习 Claude Code / Pi 源码后的升级

参考（只学设计、不拷代码；Pi 为 MIT；Claude Code 镜像仅作研究）：
- Pi `badlogic/pi-mono`：`packages/agent/src/agent-loop.ts`、`packages/coding-agent/src/core/{system-prompt,skills,tools/*,compaction/*}.ts`
- Claude Code v2.1.88 源码镜像 `A-limon/claude-code-source-code`：`src/query.ts`、`src/constants/prompts.ts`、
  `src/services/compact/{prompt,autoCompact,microCompact}.ts`、`src/tools/*/prompt.ts`

落地内容（详见 `CHANGELOG.md`）：
- 工具：`edit`（Pre-read + 唯一匹配 + 多处编辑 + diff）、`grep`、`glob`、`todo_write`；`read_file` 默认 2000 行；
  runner 注入的 `ZC_FLAG` 不能被模型 `env` 覆盖。
- 内核：输出截断续写（`finish_reason=length` 自动 “Resume directly”，最多 3 次）；非重试错误（401/403/400）快速失败；
  上下文超长反应式压缩后自动重试；微压缩（清旧 tool 结果，`check_microcompact_rewrite` 严格校验）；
  `before_dispatch` 工具拦截钩子。
- 压缩：结构化摘要（关键事实/地址偏移/文件与代码/失败路线…）+ `<analysis>` 草稿剥离 + 文件清单 +
  续写说明 + 连续失败 3 次熔断 + `microcompact` / `compact_now`；`chat`/`resume` 也接入压缩。
- 提示词：`<project_context>`（`ZC.md` / `AGENTS.md` / `~/.zc/ZC.md`）+ `<env>` 段 + 通用规则
  （专用工具优先、并行调用、todo 跟踪、失败先诊断、防提示注入、忠实汇报、简洁输出）。
- 修复：越界检查只扫 `exec/session/exploit` 参数（不再误报写文件内容/工作区路径）。

### v0.2.3：接入 pwnkit

- 新增 `pwnkit` 工具：`brief` 走 pwnkit 证据层（prompt 版 ~5KB）；`run` 按白名单调用
  pwntools / libcdb / ropgadget / one_gadget / gdb:batch / seccomp:static / IDA（不走 UI/API，
  直接 `python -m pwnkit`）。危险与写库动作禁用；无 pwnkit 的机器自动不注册。
- 路径按工作区解析并校验越界；输出统一截断/落 artifact。

### v0.2.1 / v0.2.2：实测效率修复 + 框架对齐

- `exec` 非 Windows 忽略 `wsl=true`；`disasm` 支持虚拟地址自动换算与 `symbol`；`pwn_info(libc)` 输出精简偏移块；
  修正 `format-string` 技能并补齐远程/本地验证规则（详见 CHANGELOG）。
- 工具并发元数据（对齐 Claude `isConcurrencySafe` / Pi `executionMode`）：只读工具显式标记
  `concurrency_safe=True`，内核只在整批调用都安全时并行；`render()` 剥离 ANSI；`<cwd>` 统一正斜杠。
- 修剪未引用的函数 / 常量 / 导入，删除重复实现。

**后续（未做）**：TUI/前端、`batch`/`compare`/`bench`/`multi`（多 solver 并行）、MCP 接线、
bridge（JSONL over stdio 给桌面端）、远程 flag 校验、更多架构 gadget（arm64/riscv）与 ROPgadget 后端、
子 agent（Claude Code AgentTool / Pi subagent）、流式工具执行（StreamingToolExecutor）。

---

## 测试

```powershell
cd D:\zc
python -m unittest discover -s tests -v      # 261 tests（MockLLM / 临时目录 / 真实 WSL 工具链）
```

- `tests/test_core.py`：内核循环、并行调用、孤儿自愈、压缩改写校验、记录与续跑、LLM 解析/usage
- `tests/test_tools.py`：pwn_info / disasm / gadgets（含 pop r15 REX）/ files / py / session（WSL）/ exploit（真实 ret2win）/ output
- `tests/test_driver.py`：判据（精确/正则/sha256）、system prompt、注记、脱困、writeup
- `tests/test_config.py`：challenge.yaml 解析校验、provider 路由、key 覆盖、越界检测
- `tests/test_runner_flow.py`：run_once 全流程（MockLLM + 临时 ROOT：工作区复制/隐藏/还原/summary/writeup）
- `tests/test_preflight.py`：起跑侦察 / 本地夹具 / 工具守卫 / 输出瘦身 / tool_ms / 温度配置
- `tests/test_parity.py`：对比 cici 对齐的能力（PTY 会话、`--multi` 软停、并发隐藏生命周期、compare/bench、占位 key）
- `tests/test_improvements.py`：session 桥超时、占位符路由、三类缓存、压缩估算缓存失效、
  sha256 判据增量、重复计数、最慢调用/tool_end 观测
- `tests/test_upgrade.py`：v0.2.0 新能力（edit/grep/glob/todo_write、输出截断续写、错误分类、before_dispatch、
  微压缩/反应式压缩/整段压缩、project_context 与 env 提示段）


---

## 许可证

[MIT](LICENSE) © 2026 cyy
