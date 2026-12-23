# ctf — 项目总树

一个仓库放多个 CTF 工具/项目：**`main` 是总目录（这页），每个项目一条独立分支**，
互不干扰、各自保留完整目录树和二进制文件。

## 分支 = 项目

| 分支 | 内容 | 说明 |
|---|---|---|
| `main` | 总目录 | 只有这份索引（+ 图片等共享资源） |
| `pwnkit` | pwn 工具集 | 证据层 `brief` + 执行层 gdb / pwntools / ROPgadget / one_gadget / libc-db / IDA / seccomp + 本地 JSON API。**完全自包含**：`vendor/pwn` 自带全部工具本体（GDB 17.1 / IDA 9.4 / pwntools / ROPgadget / one_gadget / libc-database / seccomp-tools，含自带 ruby+gem）+ 嵌入式 Python；脚本全部按自身位置相对寻址，不依赖 `D:\pwn` 或系统 gem，克隆即用 |
| `zc` | pwn 解题 agent | 本地运行的 pwn 解题 agent：看二进制 / 查保护 / 反汇编 / 找 gadget / 写 exploit / WSL 实跑 / 打远程拿 flag。MIT |

## 怎么加一个新项目

```bash
# 1) 从总目录切一条孤立分支（不带 main 的历史）
git clone https://github.com/Cyy0722/ctf.git
cd ctf
git checkout --orphan <项目名>
git rm -rf --cached .

# 2) 放进新项目的文件，提交并推送
git add -A
git commit -m "<项目名>: 首次导入"
git push -u origin <项目名>

# 3) 回到总目录，把新分支登记到这张表里
git checkout main && $EDITOR README.md
git commit -am "index: 新增 <项目名>" && git push
```

## 取某个项目（只拉那一条分支，不拉别的项目）

```bash
git clone -b pwnkit --single-branch https://github.com/Cyy0722/ctf.git pwnkit
# 或者已经有仓库：
git fetch origin pwnkit:pwnkit && git checkout pwnkit
```

## pwnkit 克隆后直接可用（不依赖 D:\pwn）

```bash
git clone -b pwnkit --single-branch https://github.com/Cyy0722/ctf.git pwnkit
cd pwnkit

python3 -m pwnkit doctor                 # 10/10 通过（Linux 下 IDA 标 SKIP）
python3 -m pwnkit brief -b samples/vn2022/vn_pwn

# 让工具命令直接可用（gdb / pwn / checksec / ropgadget / one_gadget / libcdb / seccomp-tools / pwnkit）
source vendor/pwn/env.sh
# 或者把 vendor/pwn/bin 加进 PATH
```

## 约定

- 每个项目分支自带 `README.md`（项目自己的说明）和 `.gitignore`；
- 二进制 / 大文件按项目分支独立存放（单文件 < 100MB，GitHub 硬限制）；
- 分支名 = 项目名，先到先得；`main` 只放索引，不放项目代码。
