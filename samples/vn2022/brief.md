# brief · vn_pwn

`samples\vn2022\vn_pwn`
libc: `samples\vn2022\libc.so.6`

> 自动采用同目录 libc: libc.so.6

## 事实（可复核）

| 项 | 值 | 置信 | 来源 |
|---|---|---|---|
| `file.size` | 14968 | 实测 | stat · 14968 字节 |
| `elf.class` | ELF64 | 实测 | e_ident[EI_CLASS] |
| `elf.machine` | x86-64 | 实测 | e_machine · 0x3e |
| `elf.endian` | LE | 实测 | e_ident[EI_DATA] |
| `elf.type` | EXEC | 实测 | e_type · DYN+INTERP 视为 PIE；EXEC 为固定基址 |
| `elf.kind` | executable | 实测 | e_type + PT_INTERP · DYN+INTERP 且无 SONAME 视为 PIE 可执行；EXEC 为固定基址 |
| `prot.pie` | 否 | 实测 | e_type + PT_INTERP + SONAME · type=EXEC, interp=True, soname=无 |
| `prot.nx` | 是 | 实测 | PT_GNU_STACK.p_flags · flags=0x6 |
| `prot.canary` | 否 | 实测 | dynsym/.symtab · 无 __stack_chk_fail |
| `prot.relro` | partial | 实测 | PT_GNU_RELRO + DT_BIND_NOW/FLAGS |
| `prot.cet` | IBT+SHSTK | 实测 | PT_GNU_PROPERTY / NT_GNU_PROPERTY_TYPE_0 · IBT=间接跳转需落在 endbr64；SHSTK=影子栈，返回地址覆写可能失效 |
| `elf.dynamic` | 是 | 实测 | PT_DYNAMIC + PT_INTERP |
| `elf.needed` | libc.so.6 | 实测 | DT_NEEDED |
| `elf.imports` | __gmon_start__, __libc_start_main, atoi, exit, free, malloc, memcpy, memset, prctl, read, setvbuf, strcpy, strlen, write | 实测 | dynsym(UND) · 共 14 个导入符号 |
| `imports.write` | read, strcpy | 实测 | dynsym · read, strcpy |
| `imports.out` | write | 实测 | dynsym · write |
| `imports.heap` | free, malloc | 实测 | dynsym · free, malloc |
| `imports.sandbox` | prctl | 实测 | dynsym · prctl |
| `imports.syscalls` | （空） | 推导 | 机器码扫描（0f 05 + 前置 mov eax/rax 立即数） · syscall 指令 0 处 |
| `risk.runtime_rwx` | 无 | 推导 | 机器码扫描（mov edx/rdx, 7） · PROT_READ|WRITE|EXEC 立即数 |
| `risk.seccomp_bpf` | AUDIT_ARCH_X86_64, SECCOMP_RET_ALLOW, SECCOMP_RET_KILL_PROCESS | 推导 | 机器码常量扫描 · 含 seccomp BPF 特征常量 |
| `risk.seccomp_allowed` | read, write, open, close, stat, fstat, #6, #7, lseek, mmap, mprotect, munmap, brk, #13, #14, rt_sigreturn, ioctl, #17, #18, #19, writev, access, #22, #23, #24, #25, #26, #27, #28, #29, #30, #31, #32, dup2, #34, #35, #36, #37, #38, getpid, #40, socket, connect, accept, #44, #45, #46, #47, #48, #49, #50, #51, #52, #53, #54, #55, #56, #57, #58, exit, #61, kill, #63, #64, #65, #66, #67, #68, #69, #70, #71, fcntl, #73, #74, #75, #76, #77, getdents, #79, #80, #81, #82, #83, #84, #85, #86, unlink, #88, #89, #90, #91, #92, #93, #94, #95, gettimeofday, #97, #98, #99, #100, ptrace, #102, #103, #104, #105, #106, #107, #108, #109, #110, #111, #112, #113, #114, #115, #116, #117, #118, #119, #120, #121, #122, #123, #124, #125, #126, #127, #128, #129, #130, #131, #132, #133, #134, #135, #136, #137, #138, #139, #140, #141, #142, #143, #144, #145, #146, #147, #148, #149, #150, #151, #152, #153, #154, #155, #156, prctl, #158, #159, #160, #161, #162, #163, #164, #165, #166, #167, #168, #169, #170, #171, #172, #173, #174, #175, #176, #177, #178, #179, #180, #181, #182, #183, #184, #185, gettid, #187, #188, #189, #190, #191, #192, #193, #194, #195, #196, #197, #198, #199, #200, #201, futex, #203, #204, #205, #206, #207, #208, #209, #210, #211, #212, #213, #214, #215, #216, #217, #218, #219, #220, #221, #222, #223, #224, #225, #226, #227, #228, #229, #230, exit_group, #232, #233, #234, #235, #236, #237, #238, #239, #240, #241, #242, #243, #244, #245, #246, #247, #248, #249, #250, #251, #252, #253, #254, #255, #256, openat, #258, #259, #260, #261, newfstatat, #263, #264, #265, #266, #267, #268, #269, #270, #271, #272, set_robust_list, #274, #275, #276, #277, #278, #279, #280, #281, #282, #283, #284, #285, #286, #287, #288, #289, #290, #291, #292, pipe2, #294, #295, #296, #297, #298, #299, #300, #301, prlimit64, #303, #304, #305, #306, #307, #308, #309, #310, #311, #312, #313, #314, #315, #316, #317, getrandom, #319, #320, #321, execveat, #323, #324, #325, #326, #327, #328, #329, #330, #331, #332, #333, rseq, #335, #336, #337, #338, #339, #340, #341, #342, #343, #344, #345, #346, #347, #348, #349, #350, #351, #352, #353, #354, #355, #356, #357, #358, #359, #360, #361, #362, #363, #364, #365, #366, #367, #368, #369, #370, #371, #372, #373, #374, #375, #376, #377, #378, #379, #380, #381, #382, #383, #384, #385, #386, #387, #388, #389, #390, #391, #392, #393, #394, #395, #396, #397, #398, #399, #400, #401, #402, #403, #404, #405, #406, #407, #408, #409, #410, #411, #412, #413, #414, #415, #416, #417, #418, #419, #420, #421, #422, #423, #424, #425, #426, #427, #428, #429, #430, #431, #432, #433, #434, #435, #436, #437, #438, #439, #440, #441, #442, #443, #444, #445, #446, #447, #448, #449, #450, #451, #452, #453, #454, #455, #456, #457, #458, #459, #460, #461, #462, #463, #464, #465, #466, #467, #468, #469, #470, #471, #472, #473, #474, #475, #476, #477, #478, #479, #480, #481, #482, #483, #484, #485, #486, #487, #488, #489, #490, #491, #492, #493, #494, #495, #496, #497, #498, #499, #500, #501, #502, #503, #504, #505, #506, #507, #508, #509, #510, #511 | 推导 | 静态解码 seccomp BPF（stack(rbp)，8 条指令） · 允许的 syscall 集合（模拟执行得到） |
| `plt.free` | 0x4010f0 | 实测 | PLT stub 指令 (jmp *GOT) · stub 内 jmp 目标与 GOT 表反查 |
| `got.free` | 0x404018 | 实测 | .rela.plt r_offset |
| `plt.strcpy` | 0x401100 | 实测 | PLT stub 指令 (jmp *GOT) · stub 内 jmp 目标与 GOT 表反查 |
| `got.strcpy` | 0x404020 | 实测 | .rela.plt r_offset |
| `plt.write` | 0x401110 | 实测 | PLT stub 指令 (jmp *GOT) · stub 内 jmp 目标与 GOT 表反查 |
| `got.write` | 0x404028 | 实测 | .rela.plt r_offset |
| `plt.strlen` | 0x401120 | 实测 | PLT stub 指令 (jmp *GOT) · stub 内 jmp 目标与 GOT 表反查 |
| `got.strlen` | 0x404030 | 实测 | .rela.plt r_offset |
| `plt.memset` | 0x401130 | 实测 | PLT stub 指令 (jmp *GOT) · stub 内 jmp 目标与 GOT 表反查 |
| `got.memset` | 0x404038 | 实测 | .rela.plt r_offset |
| `plt.read` | 0x401140 | 实测 | PLT stub 指令 (jmp *GOT) · stub 内 jmp 目标与 GOT 表反查 |
| `got.read` | 0x404040 | 实测 | .rela.plt r_offset |
| `plt.memcpy` | 0x401150 | 实测 | PLT stub 指令 (jmp *GOT) · stub 内 jmp 目标与 GOT 表反查 |
| `got.memcpy` | 0x404048 | 实测 | .rela.plt r_offset |
| `plt.prctl` | 0x401160 | 实测 | PLT stub 指令 (jmp *GOT) · stub 内 jmp 目标与 GOT 表反查 |
| `got.prctl` | 0x404050 | 实测 | .rela.plt r_offset |
| `plt.malloc` | 0x401170 | 实测 | PLT stub 指令 (jmp *GOT) · stub 内 jmp 目标与 GOT 表反查 |
| `got.malloc` | 0x404058 | 实测 | .rela.plt r_offset |
| `plt.setvbuf` | 0x401180 | 实测 | PLT stub 指令 (jmp *GOT) · stub 内 jmp 目标与 GOT 表反查 |
| `got.setvbuf` | 0x404060 | 实测 | .rela.plt r_offset |
| `plt.atoi` | 0x401190 | 实测 | PLT stub 指令 (jmp *GOT) · stub 内 jmp 目标与 GOT 表反查 |
| `got.atoi` | 0x404068 | 实测 | .rela.plt r_offset |
| `plt.exit` | 0x4011a0 | 实测 | PLT stub 指令 (jmp *GOT) · stub 内 jmp 目标与 GOT 表反查 |
| `got.exit` | 0x404070 | 实测 | .rela.plt r_offset |
| `elf.comment` | GCC: (Ubuntu 9.3.0-17ubuntu1~20.04) 9.3.0 | 实测 | .comment 段 · 编译器与发行版痕迹 |
| `env.libc_era` | Ubuntu 20.04 构建 → glibc 2.31 | 推导 | .comment 里的发行版标记 · 题目没带 libc 时按构建痕迹推断，不是实测 |
| `env.heap_features` | tcache=有，tcache_key校验=有，safe-linking=无 | 推导 | 由推断出的 glibc 版本推出 · 决定能不能用 tcache / safe-linking / 能否裸双释放 |
| `elf.stripped` | 是 | 实测 | .symtab 存在性 · 无 .symtab，局部函数名不可得 |
| `strings.binsh` | — | 实测 | 全文搜索 · 二进制内无 /bin/sh |
| `strings.flag` | （空） | 实测 | 字符串扫描 + 文件偏移转虚拟地址 · 无 |
| `strings.menu` | 1. Your tcp message., 2. Delete the message., 3. Submit the message., 4. Quit. | 实测 | 字符串扫描 · 命中 4 条菜单样式串 |
| `strings.format` | （空） | 实测 | 字符串扫描 · 命中 0 条格式化样式串 |

## libc 偏移（实测）

| 符号 | 偏移 | 置信 |
|---|---|---|
| `system` | 0x55410 | 实测 |
| `puts` | 0x875a0 | 实测 |
| `printf` | 0x64e10 | 实测 |
| `read` | 0x111130 | 实测 |
| `__free_hook` | 0x1eeb28 | 实测 |
| `__malloc_hook` | 0x1ebb70 | 实测 |
| `__realloc_hook` | 0x1ebb68 | 实测 |
| `_IO_2_1_stdout_` | 0x1ec6a0 | 实测 |
| `_IO_list_all` | 0x1ec5a0 | 实测 |
| `setcontext` | 0x580a0 | 实测 |
| `binsh` | 0x1b75aa | 实测 |

## 未知（这些没测到，别当成没问题）

- **`dyn.crash`** — 栈偏移/寄存器控制需要真实崩溃现场  阻断: stack_overflow, ret2text, ret2libc
  - 补法: `pwnkit run pwntools:cyclic -p length=200 然后 gdb:batch -ex run -ex "info registers rip"`
- **`dyn.protocol`** — 菜单实际输出与交互序列只能运行才知道  阻断: heap
  - 补法: `pwnkit run pwntools:script -p script=drafts/probe.py`
- **`static.layout`** — 结构体字段顺序/长度需反编译  阻断: heap
  - 补法: `pwnkit run ida:analyze -b <binary>`
- **`libc.main_arena`** — main_arena 通常不在 .dynsym 里，无法静态确定偏移  阻断: heap
  - 补法: `用带调试符号的 libc（dbg 包）或按该版本已知偏移手工核对；也可运行时从 freed chunk 的 fd/bk 反推`

## 入口（怎么进）

**heap** — 置信 `medium`
- 依据: 堆函数导入: free,malloc
- 依据: 菜单样式串 4 条: 1. Your tcp message.
- 缺: chunk 尺寸与结构体（需反编译）
- 缺: edit 长度上限
- 缺: 是否存在 free 后未清指针
- 缺: 目标 glibc 版本（见 env.libc_era：决定 tcache / safe-linking / key 校验）
- 验证: `pwnkit run ida:analyze -b <binary> -- --top 60`

**stack_overflow** — 置信 `medium`
- 依据: 危险写入函数导入: read,strcpy
- 依据: canary 无（溢出可直接踩返回地址）
- 依据: 同时存在堆信号，先确认漏洞在栈还是堆
- 缺: 栈偏移（需动态）
- 缺: 是否有长度校验（需反编译）
- 验证: `pwnkit run pwntools:cyclic -p length=200 + gdb:batch -ex run -ex "info registers rip"`

## 目标（打到哪）

**libc_leak** — 置信 `medium`
- 依据: 动态链接但未导入 system
- 依据: 有输出函数: write
- 缺: 泄漏点
- 缺: libc 版本
- 验证: `pwnkit run libcdb:resolve-auto -p leak=puts=0x<泄漏地址>`

## 风险

**seccomp_bpf** — 置信 `high`
- 依据: 字节模式：seccomp BPF 特征常量 AUDIT_ARCH_X86_64, SECCOMP_RET_ALLOW, SECCOMP_RET_KILL_PROCESS
- 依据: 字节模式：prctl 立即数 0x26/0x16（PR_SET_NO_NEW_PRIVS / PR_SET_SECCOMP）
- 依据: 静态解码允许: read, write, open, close, stat, fstat, #6, #7, lseek, mmap, mprotect, munmap, brk, #13, #14, rt_sigreturn, ioctl, #17, #18, #19, writev, access, #22, #23, #24, #25, #26, #27, #28, #29, #30, #31, #32, dup2, #34, #35, #36, #37, #38, getpid, #40, socket, connect, accept, #44, #45, #46, #47, #48, #49, #50, #51, #52, #53, #54, #55, #56, #57, #58, exit, #61, kill, #63, #64, #65, #66, #67, #68, #69, #70, #71, fcntl, #73, #74, #75, #76, #77, getdents, #79, #80, #81, #82, #83, #84, #85, #86, unlink, #88, #89, #90, #91, #92, #93, #94, #95, gettimeofday, #97, #98, #99, #100, ptrace, #102, #103, #104, #105, #106, #107, #108, #109, #110, #111, #112, #113, #114, #115, #116, #117, #118, #119, #120, #121, #122, #123, #124, #125, #126, #127, #128, #129, #130, #131, #132, #133, #134, #135, #136, #137, #138, #139, #140, #141, #142, #143, #144, #145, #146, #147, #148, #149, #150, #151, #152, #153, #154, #155, #156, prctl, #158, #159, #160, #161, #162, #163, #164, #165, #166, #167, #168, #169, #170, #171, #172, #173, #174, #175, #176, #177, #178, #179, #180, #181, #182, #183, #184, #185, gettid, #187, #188, #189, #190, #191, #192, #193, #194, #195, #196, #197, #198, #199, #200, #201, futex, #203, #204, #205, #206, #207, #208, #209, #210, #211, #212, #213, #214, #215, #216, #217, #218, #219, #220, #221, #222, #223, #224, #225, #226, #227, #228, #229, #230, exit_group, #232, #233, #234, #235, #236, #237, #238, #239, #240, #241, #242, #243, #244, #245, #246, #247, #248, #249, #250, #251, #252, #253, #254, #255, #256, openat, #258, #259, #260, #261, newfstatat, #263, #264, #265, #266, #267, #268, #269, #270, #271, #272, set_robust_list, #274, #275, #276, #277, #278, #279, #280, #281, #282, #283, #284, #285, #286, #287, #288, #289, #290, #291, #292, pipe2, #294, #295, #296, #297, #298, #299, #300, #301, prlimit64, #303, #304, #305, #306, #307, #308, #309, #310, #311, #312, #313, #314, #315, #316, #317, getrandom, #319, #320, #321, execveat, #323, #324, #325, #326, #327, #328, #329, #330, #331, #332, #333, rseq, #335, #336, #337, #338, #339, #340, #341, #342, #343, #344, #345, #346, #347, #348, #349, #350, #351, #352, #353, #354, #355, #356, #357, #358, #359, #360, #361, #362, #363, #364, #365, #366, #367, #368, #369, #370, #371, #372, #373, #374, #375, #376, #377, #378, #379, #380, #381, #382, #383, #384, #385, #386, #387, #388, #389, #390, #391, #392, #393, #394, #395, #396, #397, #398, #399, #400, #401, #402, #403, #404, #405, #406, #407, #408, #409, #410, #411, #412, #413, #414, #415, #416, #417, #418, #419, #420, #421, #422, #423, #424, #425, #426, #427, #428, #429, #430, #431, #432, #433, #434, #435, #436, #437, #438, #439, #440, #441, #442, #443, #444, #445, #446, #447, #448, #449, #450, #451, #452, #453, #454, #455, #456, #457, #458, #459, #460, #461, #462, #463, #464, #465, #466, #467, #468, #469, #470, #471, #472, #473, #474, #475, #476, #477, #478, #479, #480, #481, #482, #483, #484, #485, #486, #487, #488, #489, #490, #491, #492, #493, #494, #495, #496, #497, #498, #499, #500, #501, #502, #503, #504, #505, #506, #507, #508, #509, #510, #511
- 缺: 被禁的 syscall 里哪些仍可利用（open/write 是否被封）
- 验证: `pwnkit run seccomp:dump -b ./chal  （或 seccomp:static 看静态解码）`

**shstk** — 置信 `medium`
- 依据: GNU 属性标注 SHSTK（影子栈）
- 依据: 若运行时真正启用，覆盖返回地址的 ret2* 会直接失效
- 缺: 目标环境是否真的开启（需 CPU 支持 + 内核 + glibc>=2.39）
- 验证: `先在目标环境试一次覆盖返回地址，看是否被 SHSTK 拦下`

**sandbox** — 置信 `low`
- 依据: 导入 prctl（可能是 seccomp 或仅设置线程名）
- 缺: prctl 的实参（需反编译）
- 缺: 允许的 syscall 集合
- 验证: `pwnkit run ida:decompile -b <binary> -p func=init`

## 下一步

- `pwnkit run ida:analyze -b <binary> -- --top 60`
- `pwnkit run pwntools:cyclic -p length=200 + gdb:batch -ex run -ex "info registers rip"`
- `pwnkit run libcdb:resolve-auto -p leak=puts=0x<泄漏地址>`
- `pwnkit run seccomp:dump -b ./chal  （或 seccomp:static 看静态解码）`
- `先在目标环境试一次覆盖返回地址，看是否被 SHSTK 拦下`
- `pwnkit run ida:decompile -b <binary> -p func=init`

