pwnkit 便携版
================

这是一个可以直接拷走的 pwn 工具集：不装 pwntools、不装 gdb、不装 ruby，
只要把整个文件夹复制过去就能用。

启动
----
  pwnkit.cmd list                      模块一览
  pwnkit.cmd brief -b samples\vn2022\vn_pwn     看一道题的事实/未知/假设
  pwnkit.cmd brief -b <题目> --format prompt -o brief.txt   生成给 AI 的材料
  pwnkit.cmd run pwntools:checksec -b <题目>      跑具体工具
  pwnkit.cmd doctor                    自检

唯一的外部依赖
--------------
Linux 工具（gdb / pwntools / ROPgadget / one_gadget / libc-db）是 x86_64 程序，
必须跑在 WSL2 里。Windows 只要求：
  1) 已启用 WSL2（Windows 功能，一次性）
  2) WSL 里有一个带 bash 和 python3 的发行版（Ubuntu 默认就有）

用 setup-wsl.ps1 可以一键装。IDA 是 Windows 原生，不需要 WSL。
证据层（brief）是纯 Python，完全不需要 WSL。

目录
----
  pwnkit.cmd / pwnkit.sh   启动器
  python\                  嵌入式 Python 3.13（免安装）
  pwnkit\                  程序本体（证据层 + 执行层 + CLI + API）
  modules\                 6 个模块配置，一个工具目录一份
  config\pwnkit.toml       全局配置（工具根目录、WSL、超时、API 端口）
  vendor\pwn\              工具副本（完整版才有）
  samples\                 示例题目

工具目录怎么找
--------------
按顺序：环境变量 PWNKIT_ROOT > 包内 vendor\pwn > 配置里的固定路径 > D:\pwn
所以：带了 vendor 的完整版，整包搬走就能用；精简版则要求目标机器上有 D:\pwn。

安全
----
* 所有对工具目录的访问都是只读；会写入的动作（libc-db 的 add/get）默认拒绝，
  需要额外加 --allow-write 单次放行。
* IDA 相关动作会把二进制复制到临时目录再分析，不会在原目录留 .i64。

没有前端界面：只有 CLI 和本地 JSON API（pwnkit.cmd api --port 8765）。
