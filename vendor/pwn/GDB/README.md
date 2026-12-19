# GDB 17.1 + 三大插件 (portable)

Ubuntu resolute 的 `gdb` / `gdbserver` 17.1-2ubuntu1，所有依赖库都解包在
`rootfs/` 里，**不需要安装、不需要 root**。插件全部本地化，无网可用。

```
GDB/
├── gdb.sh            # 原版 gdb（不带插件）
├── gdb-pwndbg.sh     # gdb + pwndbg   ← 推荐日常用这个
├── gdb-gef.sh        # gdb + gef
├── gdb-peda.sh       # gdb + peda
├── gdbserver.sh
├── gdb*.bat          # Windows 下调用（走 wsl）
├── plugins/
│   ├── pwndbg/       # pwndbg 2026.10.28（dev）+ .venv 里装好全部依赖
│   ├── gef/          # gef (git main, gef.py)
│   └── peda/         # peda (git master) + lib/six.py 升到 1.17.0 修 py3.14
├── rootfs/           # deb 解包：gdb、gdbserver、libpython3.14、libdebuginfod…
└── debs/             # 85 个原始 .deb，离线重装/换机器用
```

## 用法

```bash
./gdb-pwndbg.sh -q ./pwn                  # 默认就是 pwndbg 界面
./gdb-pwndbg.sh -q -ex "b *main+0x42" -ex r ./pwn
./gdb-gef.sh    -q ./pwn                  # gef
./gdb-peda.sh   -q ./pwn                  # peda
./gdb.sh        -q ./pwn                  # 纯净 gdb，不加载插件

PWN_GDB_PLUGIN=gef ./gdb.sh -q ./pwn      # 用环境变量切换
./gdbserver.sh :1234 ./pwn                # 远程调试
```

## 插件说明

* **pwndbg**：`source plugins/pwndbg/gdbinit.py` 加载（200 个命令）。
  依赖装在 `plugins/pwndbg/.venv/lib/python3.14/site-packages`，
  靠 `.pwndbg_root` + `PWNDBG_VENV_PATH` 机制挂进 gdb 的 python（无 venv 激活脚本也能用）。
  已写入 `uv.lock.hash`，所以启动时不会再提示 “outdated dependencies”、也不需要 uv。
  `pt`（gdb-pt-dump）是从源码装的。想禁用自动更新：`PWNDBG_NO_AUTOUPDATE=1`。
* **gef**：单文件 `gef.py`，`source plugins/gef/gef.py`（90 个命令）。
* **peda**：`source plugins/peda/peda.py`。原版带的是 2015 年的 `six`，
  在 Python 3.14 下 `six.moves` 直接报 ModuleNotFoundError（用了已删除的
  `find_module`），已把 `lib/six.py` 换成 1.17.0，原文件留作 `lib/six.py.orig-py2`。
  实测 `starti` / `pdisass` / context 正常。

三个插件都实测过 `starti` + 反汇编 + 栈回溯。
