# D:\pwn  —  PWN 工具包 (WSL2 / Linux x86_64)

全部工具都是 **Linux x86_64** 版本，实际由 WSL2 运行（`/mnt/d/pwn/...`），
Windows 下可以直接用各目录里的 `.bat` 调用（内部走 `wsl bash`）。总计约 900MB。

| 工具 | 版本 | 目录 | 启动器 |
|---|---|---|---|
| GDB | 17.1 (Ubuntu) | `GDB/` | `GDB/gdb.sh` / `GDB/gdb.bat` |
| gdbserver | 17.1 | `GDB/` | `GDB/gdbserver.sh` |
| **pwndbg** | 2026.10.28 (dev) | `GDB/plugins/pwndbg/` | `GDB/gdb-pwndbg.sh` / `.bat` |
| **gef** | git main | `GDB/plugins/gef/` | `GDB/gdb-gef.sh` / `.bat` |
| **peda** | git master | `GDB/plugins/peda/` | `GDB/gdb-peda.sh` / `.bat` |
| pwntools | 4.15.1 (含 cpp 工具链) | `pwntools/` | `pwntools/pwn.sh` / `pwn.bat` |
| one_gadget | 2.1.1 (内置 ruby 3.3.8) | `one_gadget/` | `one_gadget/one_gadget.sh` |
| libc-database | git master + 5 个 libc | `libc search/` | `libc search/libcdb.sh` |
| ROPgadget | 7.7 (capstone 5.0.9) | `ROPgadget/` | `ROPgadget/ROPgadget.sh` |

## 一键自检

```bash
bash /mnt/d/pwn/check.sh          # 全绿即一切正常
```

## 常用命令

```bash
GDB/
./gdb-pwndbg.sh -q ./pwn                      # pwndbg 界面（推荐）
./gdb-gef.sh -q ./pwn                         # gef
./gdb-peda.sh -q ./pwn                        # peda
./gdb.sh -q ./pwn                             # 纯净 gdb
PWN_GDB_PLUGIN=gef ./gdb.sh -q ./pwn          # 环境变量切插件
./gdbserver.sh :1234 ./pwn                    # 远程调试

# pwntools
/mnt/d/pwn/pwntools/pwn.sh exp.py
/mnt/d/pwn/pwntools/pwn.sh -c "from pwn import *; print(hex(ELF('./pwn').plt['free']))"
source /mnt/d/pwn/pwntools/env.sh             # 注入当前 shell

# one_gadget
/mnt/d/pwn/one_gadget/one_gadget.sh libc.so.6 -l 2

# libc-database
"/mnt/d/pwn/libc search/libcdb.sh" find printf 0x64e10
"/mnt/d/pwn/libc search/libcdb.sh" identify libc.so.6
"/mnt/d/pwn/libc search/libcdb.sh" dump local-<id>       # 直接吐 pwntools 偏移

# ROPgadget
/mnt/d/pwn/ROPgadget/ROPgadget.sh --binary ./pwn --only "pop|ret"
```

## 说明

* 每个工具目录自包含（依赖用 `dpkg -x` 解包到自己的 `rootfs/` 或 `lib/`），
  拷到别的 Linux 机器上直接能用，不需要 root / apt。
  例外：pwndbg 的 python 依赖在 `plugins/pwndbg/.venv/lib/python3.14/site-packages`，
  靠 `.pwndbg_root` 机制挂载，同样无需激活。
* 离线重装用的安装包都留着：`GDB/debs/`(32M)、`GDB/plugins/`(322M)、
  `pwntools/wheels/`(46M)、`pwntools/toolchain-debs/`、`one_gadget/gems/*.gem`、
  `one_gadget/ruby-debs/`、`ROPgadget/wheels/`。
* 路径里带空格的 `libc search` 对上游 `./add` 有坑（脚本没引号），
  已在 `libcdb.sh` 里规避；手工 `./add` 时请用不含空格的路径。
* 本机 `github.com` 被解析到 127.0.0.1（走代理），直连 git clone 会失败：
  用 `curl -4 https://codeload.github.com/<owner>/<repo>/tar.gz/refs/heads/<branch>`
  或 `https://gh-proxy.com/https://raw.githubusercontent.com/...` 可以下。
