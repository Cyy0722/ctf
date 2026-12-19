# libc-database (libc search) + 预置 libc

上游：https://github.com/niklasb/libc-database （git master）
已额外塞了 5 个常用 x86_64 libc，开箱即可 `find` / `identify` / `dump`。

```
libc search/
├── libcdb.sh         # 调度器：自动把 D:/pwn/GDB 的 gdb 放进 PATH（identify 要用）
├── libcdb.bat
├── find identify dump get add download   # 上游脚本
├── common/ searchengine/
├── libs_ubuntu/      # 预置 libc
│   ├── libc-2.27-3ubuntu1.6-amd64.so     (Ubuntu 18.04)
│   ├── libc-2.31-0ubuntu9-amd64.so       (Ubuntu 20.04)
│   ├── libc-2.35-0ubuntu3-amd64.so       (Ubuntu 22.04)
│   ├── libc-2.39-0ubuntu8-amd64.so       (Ubuntu 24.04)
│   └── libc-local-WSL-2.43-amd64.so      (本机 WSL glibc)
└── db/               # 已建好的索引（symbols/info/url/so）
```

用法：
```bash
./libcdb.sh find printf 0x64e10                  # 泄漏 printf 低 12 位反查
./libcdb.sh find puts 0x875a0 printf 0x64e10     # 多符号联合反查
./libcdb.sh find libc.so.6 read 0x1148a0
./libcdb.sh identify libc.so.6                   # 有文件时按 build-id 识别
./libcdb.sh dump local-ed475285-...              # 直接吐 pwntools 偏移
./libcdb.sh add /path/to/new/libc.so.6           # 加新 libc（路径别带空格）
./libcdb.sh get ubuntu                           # 抓全量 ubuntu 库（几个 GB，慎用）
```

注意：
* 上游脚本没给路径加引号，`./add` 遇到 `libc search` 里的空格会挂。
  用 `libcdb.sh add` 时请先把文件放到不含空格的路径，或者 cp 到 `/tmp` 再加。
* 想联网查（不用本地库）可以用 libc.rip / libc.blukat.me 的 API。
