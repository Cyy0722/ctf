# pwnkit

把 `D:\pwn` 里的工具封成配置驱动的模块，并提供一层**可复核的证据采集**。
四种用法：CLI / 本地 JSON API / 前端工作台（`pwnkit ui`，浏览器）/ **桌面版**（根目录 `PwnKit.exe`，WebView2 窗口）。
典型 pwn 流程：**只拿得到「附件」+「远程地址」** → 上传附件 → 采证据 → 探测远程 → 生成 exp 草稿 → 改 → 跑。

## 两层能力

| 层 | 做什么 | 依赖 |
|---|---|---|
| **证据层** `pwnkit brief` | 只读解析二进制/libc，产出「事实 / 未知 / 假设」 | 纯 Python，**不需要 WSL** |
| **执行层** `pwnkit run` | 调 GDB / pwntools / IDA / ROPgadget / one_gadget / libc-db | WSL2（IDA 为原生） |

证据层先行：先知道有什么、缺什么，再决定跑哪个工具。

## 快速开始

```bash
cd pwnkit

# 证据：一道题 + 自带 libc
python -m pwnkit brief -b ../challenges/vn2022/vn_pwn

# 给 AI 用的整段材料（含行为约束）
python -m pwnkit brief -b ./chall --format prompt -o brief.txt

# 结构化，给程序用
python -m pwnkit brief -b ./chall --format json

# 回归测试：对题库目录批量跑
python -m pwnkit brief --corpus C:\Users\cyy\ctf2_dump\out_buuctf\files -o report.json
```

## 证据层怎么设计的

三档置信度，**绝不混用**：

| 置信 | 含义 | 例子 |
|---|---|---|
| `实测` verified | 直接读出来的 | `PT_GNU_STACK` 标志、`dynsym`、`.rela.plt` 的 `r_offset`、版本串 |
| `推导` derived | 由事实推出来，附方法 | PLT 地址（若 stub 解析失败才退回重定位顺序推导） |
| `假设` hypothesis | **猜的，必须动态验证** | 漏洞类型、攻击面 |

假设分成两个轴，避免把「目标就绪、入口未知」错报成具体打法：

- **入口轴**（怎么进）：`heap` / `stack_overflow` / `fmtstr`
- **目标轴**（打到哪）：`system_direct` / `libc_leak` / `shellcode` / `syscall`
- **风险轴**：`sandbox`（`prctl` 导入，可能是 seccomp）

例：`pwnable_uaf` 里 `system@plt` 和 `/bin/sh` 都在，但没有 `malloc/free`（C++ `new`），
只报「入口=heap（菜单含 free 语义）、目标=system_direct 就绪」，不会武断说成 ret2txt。

`unknowns` 是显式产物：每条都写「卡住哪条路」和「用什么命令补」，例如

```
libc.main_arena — 通常不在 .dynsym 里
  补法：用带调试符号的 libc，或运行时从 freed chunk 的 fd/bk 反推
```

## 实测基线（BUUCTF 语料，2026-12-19 重新统计）

```
978 个文件 → 可执行 753 / 共享库 49 / 跳过 176（压缩包、源码、脚本等）
按目录取代表性样本后 747 道
弱标签 112 道（题名含 ret2libc / heap / fmt / canary …）

覆盖率 80%（90/112） / 首选命中 54%（61/112）
```

共享库按 `DT_SONAME` 识别（glibc 的 `libc.so.6` 自带 `PT_INTERP` 也算库），
不会混进"可执行题目"或弱标签统计。
口径见 `pwnkit/evidence/batch.py`，明细在 `devtools/out/brief_report.json`。
这两项分开看很重要：**「想到没」和「排对没」是两种错误**，后者靠动态证据才能修。
弱标签只是题名关键词，不等同人工标注，所以数字只用于回归对比，不当作准确率。

已知系统性偏差（静态看不出来，属设计边界）：

- `printf(buf)` 型格式化字符串：二进制里没有任何格式串，只能靠「printf 在但一条格式串都没有」猜
- 运行期 `mmap` 出可写可执行区：checksec 显示 NX，仍可能打 shellcode（`entry:shellcode` 仅字节模式，置信度最高 medium）
- 机器码常量扫描（seccomp BPF / `mov edx,7` + `mmap`）是字节启发式：普通程序（如 `/usr/bin/as`、`/usr/bin/awk`）也可能命中，
  只有静态解码出完整 BPF 程序时 `risk:seccomp_bpf` 才给 high，其余降为 medium 并注明「字节模式」
- 静态链接且已 strip：没有 `.dynsym` 也没有 `.symtab`，无法恢复函数级导入信号，会在 `unknowns` 里标 `static.symbols`；
  `prot.canary` 与 `imports.*` 标为 `derived`（detail 写「无符号表，无法判定」），不会把测不到说成实测没有；
  未 strip 的静态题用 `.symtab` 的函数符号覆盖 canary / 输入 / 堆 / 输出
- `ret2text` 类的 `system` 经 `__libc_start_main` 间接调用时，`plt.system` 不存在

## 模块（执行层）

| 模块 | 后端 | 动作 |
|---|---|---|
| `gdb` | wsl | debug / batch / attach / server / version |
| `pwntools` | wsl | checksec / elf / cyclic / offset / asm / disasm / shellcraft / exec / script / repl |
| `ropgadget` | wsl | gadgets / search / ropchain / version |
| `one_gadget` | wsl | list / raw / version |
| `libcdb` | wsl | find / resolve / resolve-auto / tcache / identify / dump / list / get* / add* |
| `ida` | native | analyze / decompile / gui / version |

`*` 会写入 `D:\pwn`，**默认禁止**，需 `--allow-write` 单次放行。

## 打包成可移动软件

```bash
python build_portable.py                  # 程序 + 嵌入式 Python（22MB，需目标机有 D://pwn）
python build_portable.py --with-runtime   # 连工具本体一起复制进 vendor/pwn（约 2.3GB）
python build_portable.py --with-runtime --zip    # 额外压一个 zip
```

产物 `dist/PwnKit/`：

```
pwnkit.cmd / pwnkit.sh      启动器（%~dp0 定位，任意盘符/U 盘可用）
python/                     嵌入式 CPython 3.13（免安装）
pwnkit/ modules/ config/    程序本体
vendor/pwn/                 工具副本（--with-runtime 时才有）
samples/vn2022/             示例题
README-PORTABLE.txt         给使用者看的说明
setup-wsl.ps1               一键启用 WSL2 + Ubuntu
```

工具目录按 `PWNKIT_ROOT > 包内 vendor/pwn > 配置值 > D://pwn` 查找，
所以带 vendor 的完整版整包搬走就能用，不需要改任何配置。

打包时会做两件容易踩坑的事：

1. **把 Linux 符号链接解引用成实体文件**。Windows 的 `lstat` 认不出 WSL 建的链接
   （复制时报 `WinError 1920`），而这些链接里有 `libz.so.1`、`libruby-3.3.so.3.3`
   这类关键库，漏掉会导致 gdb / one_gadget 直接起不来。打包器借 bash 的
   `readlink -f` 解析后复制成同名实体，同时也保证包能放在 exFAT 的 U 盘上。
2. **不删除旧产物**，只重命名归档成 `PwnKit.old-<时间戳>`，避免误删。

## 查 libc：认版本、导偏移

```bash
pwnkit run libcdb:list                                    # 本地库有哪些版本
pwnkit run libcdb:identify -p libc=./libc.so.6            # build-id 反查：id / 版本 / 发行版
pwnkit run libcdb:dump     -p libc=./libc.so.6            # 路径可以
pwnkit run libcdb:dump     -p libc=local-ed475285...      # 库内 id 也可以
```

`identify` 用 `.note.gnu.build-id` 与库内条目逐个比对（离线，不联网），输出：

```
[libc-db] 版本      2.27（Ubuntu）   Ubuntu GLIBC 2.27-3ubuntu1.6
[libc-db] build-id  f7307432a8b162377e77a182b6cc2e53d771ec4b
[libc-db] 库内 id   local-afdca9d2292763efb1dc84e3b7abc2b3b4cf46e1
```

`dump` 给 system / puts / `__free_hook` / `/bin/sh` 等偏移，并**与库里的 `.symbols` 对拍**：
对双方都有的 `KEY_SYMBOLS` 逐项比较，**只要有一项不一致就判失败**；缺符号的项（如 2.34+ 没有
`__free_hook`）会标注为「未比对」，不会拿空值充数。这条独立校验能挡住"符号表索引错位"这类自洽但错误的问题。

## 先判断这题属于哪个 libc 时代

题目不带 libc 时（很常见），`brief` 会从构建痕迹推断：

```
env.libc_era      | Ubuntu 18.04 构建 → glibc 2.27        | .comment 里的发行版标记
env.heap_features | tcache=有，tcache_key校验=有(Ubuntu 回植)，safe-linking=无
elf.comment       | GCC: (Ubuntu 7.5.0-3ubuntu1~18.04) 7.5.0
```

依据两条：`.comment` 里的发行版标记（Ubuntu/Debian + 版本 → 随附 glibc），
`.gnu.version_r` 里的 `GLIBC_x.y` 作为下限兜底。**这是推断不是实测**，所以标注了来源。

注意 Ubuntu 把 2.29 才有的 tcache key 校验回植到了 2.27——`heap_features` 会写明
`有(Ubuntu 回植)`，意味着"del 两次"这种写法在 Ubuntu 2.27 上同样会 abort。

## tcache poisoning 规划

算出"往 fd 里写什么、按什么顺序分配释放"，而不是让人背公式：

```bash
# 目标用符号 + 泄漏算
pwnkit run libcdb:tcache -p size=0x20 -- --symbol __free_hook \
    --libc ./libc-2.27.so --leak puts=0x7f2a3c480970

# 直接给地址；glibc>=2.32 还要给堆地址（安全链接需要）
pwnkit run libcdb:tcache -p size=0x20 -- --target 0x7f... --glibc 2.39 --chunk-addr 0x5555...
```

它会处理三件最容易翻车的事：

1. **safe-linking**：`fd = target ^ (chunk_addr >> 12)`；缺堆地址时直接拒绝，不猜。
2. **对齐**：`__free_hook` 常是 8 对齐，malloc 要求 16，工具自动下移并告诉你 payload 要后移几字节。
3. **顺序**：按 `uaf` / `dup` 两种原语分别给出步骤，并生成 exp 骨架。
   注意 `dup` 不是万能：2.29 起有 tcache key 校验，**Ubuntu 打包的 2.27 也回植了这个检测**
   （实测会 `double free detected in tcache 2`），只有上游原版 2.27 才允许裸双释放。

## 泄漏 → 基址 → 偏移（一条命令）

拿到任意一个 libc 函数的运行时地址，剩下全交给它：

```bash
# 只知道泄漏：本地库反查版本 → 算基址 → 给 system//bin/sh/hook
pwnkit run libcdb:resolve-auto -p leak=puts=0x7f2a3c480970

# 已有 libc：直接换算（多个泄漏会互相校验基址一致性）
pwnkit run libcdb:resolve -p libc=./libc-2.27.so \
    -p leak=puts=0x7f2a3c480970 -p leak=read=0x7f2a3c510020
```

输出包含基址、每个关键符号的**绝对地址与偏移**，以及可直接贴进 exp 的片段：

```
[libc] 基址 0x7f2a3c400000  (页对齐)
    system    0x7f2a3c44f420   (+0x4f420)
    /bin/sh   0x7f2a3c5b3d88   (+0x1b3d88)
libc = ELF('libc-2.27.so'); libc.address = 0x7f2a3c400000
```

校验机制：多个泄漏算出的基址必须一致、且必须页对齐，否则直接报错而不是给一串看着对的地址。

## 绑定目标 libc（堆题复现的前提）

本地 glibc 与远端不一致时，堆行为完全不同（tcache 的 safe-linking、bin 结构、偏移）。
把二进制钉到目标 libc 上：

```bash
# libc 与 ld 必须同源：从同一个 deb 里解出来
dpkg-deb -x libc6_2.27-3ubuntu1.6_amd64.deb dir     # dir/lib/x86_64-linux-gnu/{libc-2.27.so,ld-2.27.so}

pwnkit run pwntools:bind-libc -b ./chall -p libc=dir/.../libc-2.27.so
pwnkit run pwntools:which-libc -b work/libc-deploy/chall/chall
```

产物写到 `work/libc-deploy/<名字>/`，不会动题目目录，也不会动 `D://pwn`。
内部用自带的 `tools/bin/patchelf`（0.19.3），改 `PT_INTERP` + 设 `$ORIGIN/libc` 的 rpath。

C++ 题还要同代的 libstdc++ / libgcc / libm。用 `work/fetch-bionic-libs.sh` 一次取齐
（从 bionic 的 gcc-8 + libc6 deb 里解，放进 libc 目录即可，绑定脚本会自动带上）：

```bash
bash work/fetch-bionic-libs.sh work/libc-2.27     # 需要 WSL 里的 curl/dpkg-deb
pwnkit run pwntools:bind-libc -b ./chall -p libc=work/libc-2.27/libc-2.27.so
```

四个必须知道的坑：

1. **ld 与 libc 必须同源**。只换 libc 不换 ld，会崩在入口（`GLIBC_2.x not found`）。
2. **C++ 题还要绑定 libstdc++ / libgcc_s**。系统自带的 libstdc++ 通常要求更高的 glibc，
   绑老 libc 后会报 `version GLIBC_2.38 not found`。
3. **必须用 DT_RPATH，不能用 DT_RUNPATH**。`patchelf --set-rpath` 默认写 RUNPATH，
   而 RUNPATH **不传递给依赖库**——`libstdc++` 找 `libm` 时会绕过它拿到系统的 libm
   （要求更高 glibc，直接报 `GLIBC_ABI_DT_X86_64_PLT not found`）。
   脚本用 `--force-rpath` 并写绝对路径（传递时 `$ORIGIN` 会按加载者解析）。
4. **`LD_LIBRARY_PATH` 会盖掉 rpath**。`pwn.sh` 自己会注入它，所以跑 exp 时要清掉：
   `process([bin], env={"PATH": "/usr/bin:/bin"})`。

## WSL 不可用时

`pwnkit run` 需要能启动 `wsl.exe`。如果它被安全策略拦下（WinError 5），
`pwnkit doctor` 会直接给出处置路径，而不是报一句"没有执行权限"：

```
[FAIL] gdb.gdb    被安全策略拦截（[WinError 5] 拒绝访问。）
处置：wsl.exe 被程序黑名单拦截，任何 run 动作都会失败（不是配置问题）
      WorkBuddy → 设置 → 安全中心 → 命令安全 → 程序黑名单 → 移除 wsl.exe
      证据层不受影响：pwnkit brief -b <题目> 仍然可用
```

另外两种替代：

- 把 `config/pwnkit.toml` 的 `[backend].wsl_exe` 指向允许的入口程序；
- 整个目录拷到 Linux 机器上，`wsl` 后端会自动降级为 `local` 直接执行。

## 安全边界

- 默认**只读**：题库目录与工具目录不会被写入、不解压、不生成 `.i64`
- 会写工具目录的动作（`libcdb:get/add`）默认拒绝，只有显式 `--allow-write` 的那一次请求才放行（API 用 `allow_write: true`，且仅本次生效）
- `libcdb.sh` 的 gdb 包装脚本建在系统临时目录（退出即清理），不会在工具目录里留下 `.bin/gdb`
- IDA 相关动作把二进制复制到临时沙箱再分析，产物不落回原目录
- 危险动作（`pwntools:exec/script/repl`、`gdb:debug/attach/server`、`ida:gui`、`seccomp:dump` 等）API 默认禁止，需启动时加 `--allow-dangerous`；`pwnkit list/info` 用 `^` 标出
- `/openapi.json` 的 `dangerous_disabled` 由 `action_is_dangerous()` 遍历生成，与 API 实际 403 集合一致
- native（IDA）在 WSL 里跑时，环境变量通过 `WSLENV` 传给 Windows 进程（`IDADIR` 等）

## WSL 里直接用（Linux 侧）

在 WSL 里跑时不需要任何 WSL 包装：`root` 自动落到 `/mnt/d/pwn`，后端自动切成 `local`
（也可用 `PWNKIT_BACKEND=local` 强制）。

```bash
pwnkit list                          # 任意目录可用（/usr/local/bin/pwnkit）
pwnkit run pwntools:checksec -b ./chal
pwnkit env                           # 工具链可用性 + PATH 包装用法
pwnkit run seccomp:static -b ./chal  # 静态解码 seccomp BPF → 允许的 syscall
```

`doctor` 在 Linux/WSL 里会把 native 模块（IDA）标成 `[SKIP]`，不算失败。

工具链已在 PATH：`gdb` `pwn` `checksec` `ropgadget` `one_gadget` `libcdb` `strace`
`seccomp-tools` `gcc` `nasm` `patchelf`（也可 `source /mnt/d/pwn/env.sh`）。

## 自检

```bash
python -m pwnkit doctor                 # 逐个模块跑版本命令
python -m pwnkit doctor gdb pwntools    # 只查指定模块
python -m pwnkit doctor --verbose       # 失败项展开完整命令与 stderr
python -m pwnkit doctor --json          # 机器可读（含 reason/stderr/cmd）
```

失败项会**分类**，而不是只丢一行 stderr：

| 分类 | 含义 | 处置方向 |
|---|---|---|
| `blocked` | 被安全策略拦截 | 程序黑名单里移除对应程序 |
| `missing` | 缺可执行文件 / 缺 WSL | `wsl --install` 或检查 `wsl_exe` |
| `missing_launcher` | 模块的 launcher 文件不在 | 按模块小节把工具放到工具根目录 |
| `timeout` | 60 秒未返回 | 先手动跑一次；WSL 卡死可 `wsl --shutdown` |
| `pyerror` | 脚本自己抛异常 | 看完整 Traceback，多半是参数/依赖 |
| `exit` | 正常启动但退出码非零 | 看工具的原始报错（版本参数、cpp、license） |


## 桌面版（`PwnKit.exe`，像 LovelySpark 那样的本地窗口）

```
D:\pwnkit\PwnKit.exe     ← 双击即可（单文件，53MB，自带 .NET 运行时 + WebView2 壳）
```

- WinForms + **WebView2**（系统自带内核，和 Tauri/LovelySpark 用同一套渲染）；无浏览器地址栏/标签页
- 启动时自动用包内 `python\python.exe -m pwnkit api --port <随机空闲端口>` 拉起后端（随机 token 经环境变量传入），
  等 `/health` 就绪后把窗口指到 `http://127.0.0.1:<port>/`；**关窗时会杀掉后端进程树**
- 默认放行危险动作（exp 脚本 / gdb:batch / seccomp:dump）——窗口是给操作员本人用的；加 `--safe` 收紧，`--root <目录>` 手动指定 pwnkit 根
- 源码在 `desktop/`（`Program.cs` / `MainForm.cs` / `PwnKit.Desktop.csproj` / `app.manifest` / `PwnKit.ico`），重新构建：

```powershell
dotnet publish desktop\PwnKit.Desktop.csproj -c Release -r win-x64 --self-contained true -o desktop\publish
copy desktop\publish\PwnKit.exe PwnKit.exe
```

后端日志在 `%LOCALAPPDATA%\pwnkit-desktop\backend.log`；WebView2 数据在 `%LOCALAPPDATA%\pwnkit-desktop\webview2`。

## 前端工作台（`pwnkit ui`）

```bash
python3 -m pwnkit ui                 # 起服务（默认 127.0.0.1:8765）并自动打开浏览器；危险动作默认放行
python3 -m pwnkit ui --safe          # 收紧：禁掉 gdb:batch / pwntools:script / seccomp:dump 等
```

工作台是 `ui/` 下的纯静态单页（原生 ESM，无构建、无外链），由 `pwnkit api` 同端口提供。

**顶栏三个输入**（都记在 localStorage 里）：

| 字段 | 干什么 |
|---|---|
| 附件 + 「上传」 | 题目附件路径；也可以点「上传」选文件（POST `/upload` → 存到 `uploads/<sha8>_<名字>`，自动采证据）。**上传 .zip 会自动安全解压**（按 ELF 头/SONAME 认出 binary / libc / ld，自动填入两个输入框并采证据） |
| libc + 「上传」 | 配套 libc（可空：自动找同目录）；同样可以上传 |
| 远程 + 「探测」 | 题目给的 nc 地址（`host:port` 或 `nc host port`），POST `/probe` → TCP 连通性 + 耗时 + 读 banner |

| 页面 | 做什么 |
|---|---|
| 首页 | 从附件/远程「从这里开工」：采证据、checksec、libc 换算、tcache 规划、探测远程、生成 exp 骨架；保护措施 chip、假设数、下一步命令（一键复制）；模块卡片 |
| 证据 brief | 事实表（实测/推导徽章）、未知项（带补法）、入口/目标/风险三轴假设、下一步；可一键复制 JSON |
| **exp 草稿** | 基于「附件 + 远程地址 + evidence」自动生成 `exp.py` 骨架（HOST/PORT/ELF/LIBC、保护注释、假设列表、`start()` 模板）→ 在线编辑 → 勾「远程模式（`-- REMOTE`）」→「保存并运行」（POST `/exp` 落 `work/drafts/`，再走 `pwntools:script`）；结果显示 stdout/stderr/退出码 |
| 动作调用 | 7 个模块 41 个动作的参数表单 + 额外参数（`--` 透传）+ 运行；结果分 stdout / stderr / 命令；危险/交互/写动作有徽章与网关拦截提示 |
| 工具箱 | 19 个预置调用（libc 识别/泄漏换算/tcache 规划、checksec、cyclic、asm、ROPgadget、one_gadget、seccomp…），点开即带好参数 |
| 历史 | 最近 60 次运行（localStorage），可回看 / 复制命令 |
| 设置 | 明/暗主题（午夜 / 浅色）、显示原始 JSON、服务器信息、清缓存 |

后端新增的口子（均为 token 保护）：
- `GET /` `/ui/*`：前端页面（同浏览器本机访问免 token，仍做 Host/Origin 校验；index.html 里注入 token）
- `POST /brief`：`{binary, libc?, auto_libc?}` → 与 `pwnkit brief --format json` 同结构
- `POST /upload`：原始字节（≤64MB，头 `X-PwnKit-Filename`）→ 存 `uploads/`，返回 path/sha256（可当 binary/libc 用）
- `POST /probe`：`{address: "host:port" | "nc host port"}` → TCP 连一下，返回 `{reachable, host, port, ip, connect_ms, banner}`
- `POST /exp`：`{name, content}` → 写 `work/drafts/<name>.py`（之后用 `pwntools:script` 运行）

布局/主题参考了 LovelySpark（titlebar + 侧栏分组 + 卡片 + 底部 statusbar，`html[data-theme]` 两套 CSS 变量）。
不包含任何授权/许可功能。

## 目录

```
pwnkit/
├── config/pwnkit.toml     全局配置（根目录/WSL/超时/API）
├── modules/*.toml         6 个模块，一个工具目录一份
├── pwnkit/
│   ├── evidence/          证据层：elfread → probe → brief / batch
│   ├── config.py          配置加载与校验
│   ├── runner.py          模板渲染 + WSL/原生适配 + 安全闸门
│   ├── cli.py             list / info / run / brief / doctor / paths / api
│   └── api.py             本地 JSON API + 前端工作台服务端（/ 与 /ui/*）
├── ui/                    前端工作台（index.html / style.css / app.js，纯原生 ESM）
├── desktop/               桌面壳源码（WinForms + WebView2）
├── PwnKit.exe             桌面版（单文件，双击即用）
├── uploads/ work/drafts/  运行时：上传的附件 / exp 草稿（已 .gitignore）
├── tools/                 辅助脚本（elf_info / libc_resolve / libc_db / tcache_plan / seccomp_static …）
└── devtools/              题库扫描器与回归产物（corpus.json / brief_report.json）
```

## 工具自包含（不需要 `D:\pwn`）

`vendor/pwn/` 是工具本体的完整副本：GDB 17.1（含 pwndbg / gef / peda）+ gdbserver、IDA Professional 9.4、
pwntools 4.15、ROPgadget 7.7、one_gadget 2.1.1、libc-database（预置 5 个 libc + 已建好的 db 索引）、
seccomp-tools 1.7.1（自带 ruby 3.3 与所需 gem），外加嵌入式 Python（`python/`）。
克隆本分支后即可直接使用，不需要另装 `/mnt/d/pwn`、也不依赖系统 gem：

```bash
python3 -m pwnkit doctor
python3 -m pwnkit brief -b samples/vn2022/vn_pwn
source vendor/pwn/env.sh          # 得到 gdb / pwn / checksec / ropgadget / one_gadget / libcdb / seccomp-tools / pwnkit
export PATH="$PWD/vendor/pwn/bin:$PATH"   # 或者直接把 bin 加进 PATH
```

所有脚本都按**自身位置**相对寻址（`.sh` 用 `dirname $0`、`.bat` 用 `%~dp0` + `wslpath`），
`libc search/db/*.info` 里存的是相对库根目录的路径；`config/pwnkit.toml` 的 `root = "auto"`
会优先选中 `vendor/pwn`，`D:\pwn` 只是找不到 vendor 时的回退。
外部前提只剩：Linux 侧工具跑在 WSL2 / Linux 上（需要 bash + python3），Windows 原生 IDA 模块在 Windows 侧跑。
