# one_gadget 2.1.1 (portable, 内置 ruby)

one_gadget 是 Ruby 程序，这里连 **ruby 3.3.8 运行时 + rubygems** 一起打包了，
不依赖系统 ruby。

```
one_gadget/
├── one_gadget.sh     # 启动器（设 RUBYLIB/LD_LIBRARY_PATH/GEM_HOME）
├── one_gadget.bat
├── gems/             # gem install --local 的安装目标 + bin/one_gadget
│   └── *.gem         # one_gadget-2.1.1 / elftools-2.2.0 / bindata-2.5.1 / logger-1.7.0 源包
├── ruby/             # ruby3.3.8 + libruby + rubygems（deb 解包）
└── ruby-debs/        # 37 个原始 deb
```

用法：
```bash
./one_gadget.sh /lib/x86_64-linux-gnu/libc.so.6
./one_gadget.sh ./libc-2.31.so -l 2        # -l 显示 constraints 等级
./one_gadget.sh ./libc.so.6 --raw          # 只要偏移
./one_gadget.sh ./libc.so.6 -o json
```

实测：在 WSL 自带的 glibc 2.43 上正常输出 gadget。
