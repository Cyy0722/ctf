# pwntools 4.15.1 (portable)

`pip install --target` 到本地 `lib/`，不污染系统 Python。
自带一份 `cpp`（gcc-15 预处理器，放在 `toolchain/`），因为 `asm()` / `shellcraft`
需要它，而系统里没有 gcc。

```
pwntools/
├── pwn.sh            # 带环境的 python3 启动器
├── env.sh            # source 后当前 shell 就有 pwntools
├── pwn.bat           # Windows 调用
├── lib/              # pwntools + capstone/keystone/unicorn/elftools/paramiko... (215M)
├── toolchain/        # cpp-15 + cc1（asm() 用）
├── wheels/           # 34 个 wheel，离线重装用
└── toolchain-debs/
```

用法：
```bash
./pwn.sh exp.py
./pwn.sh -c "from pwn import *; print(hex(ELF('/bin/true').plt['free']))"

source ./env.sh          # 之后直接 python3 exp.py 也能 import pwn
```

实测通过：`ELF` / `ROP` / `asm` / `shellcraft` / `make_elf` / `cyclic` / `flat` / `p64`。
注意：pwntools 默认 `context.arch` 是 `i386`，写 x86_64 汇编前记得
`context.arch='amd64'`。

坑位记录：
* 本机 Python 是 3.14，pwntools 4.15.1 装得上也能跑；若哪天升级后炸了，
  系统里另装了 3.12 的话用 `-m venv` 隔离更稳。
* `lib/` 里 capstone 是 pwntools 依赖解析出来的 6.0.0a11（预发布版），
  `ROPgadget/` 用的是稳定的 5.0.9，两者互不影响（各自 PYTHONPATH）。
