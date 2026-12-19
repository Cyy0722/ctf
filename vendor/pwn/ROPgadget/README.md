# ROPgadget 7.7 (portable)

`pip install --target` 到本地 `lib/`，自带 capstone 5.0.9，跟 pwntools 的依赖互不干扰。

```
ROPgadget/
├── ROPgadget.sh      # 启动器
├── ROPgadget.bat
├── lib/              # ropgadget 7.7 + capstone 5.0.9 (+ lib/bin/ROPgadget 入口)
└── wheels/           # 离线重装用
```

用法：
```bash
./ROPgadget.sh --binary ./pwn
./ROPgadget.sh --binary ./pwn --only "pop|ret"
./ROPgadget.sh --binary libc.so.6 --only "pop rdi|ret" | head
./ROPgadget.sh --binary ./pwn --ropchain          # 自动生成 ROP chain
./ROPgadget.sh --binary ./pwn --multibr           # 多指令对齐 / 跨指令 gadget
./ROPgadget.sh --binary ./pwn --depth 10 --nojop
```

实测：`--binary /bin/true` 找到 1063 条 gadget；`--only "pop|ret"` 47 条。
