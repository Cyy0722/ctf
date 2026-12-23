"""gadgets：ROP gadget 查找（纯标准库，x86_64 / x86）。

不依赖 ROPgadget 也能用：扫描可执行段里的 ret 结尾短指令序列。
支持常见指令：pop reg / ret / leave / syscall / nop / add rsp, imm8。
返回的是**虚拟地址**（ET_EXEC 下即运行时地址；PIE 下是文件内偏移）。

其它架构（arm64/riscv/mips）或想要更全的 gadget：用 exec(wsl=true) 跑
`ROPgadget --binary <file>` / `ropper`，或装好 pwntools 后用 exploit 脚本里的 ROP()。
"""
from __future__ import annotations

from pathlib import Path

from . import files
from .pwnkit_ev import elfread
from .registry import BuildContext, Registry, render_text

SNIPPET = "ROP gadget 查找（pop rdi / ret / leave / syscall 等）"
GUIDELINES = [
    "找 gadget 先用 gadgets（filter 写指令片段，如 \"pop rdi\" / \"syscall\"）；"
    "找不到再去 WSL 用 ROPgadget。",
]

SPEC = {
    "type": "function",
    "function": {
        "name": "gadgets",
        "description": (
            "在 ELF 的可执行段里扫描 ROP gadgets（以 ret 结尾的短指令序列），返回虚拟地址。"
            "内置 x86_64 / x86 扫描器（pop reg / leave / syscall / nop / add rsp, imm）；"
            "filter 过滤指令片段（如 \"pop rdi\"、\"leave\"、\"syscall\"），不填列出前 limit 条。"
            "地址是 ELF 内虚拟地址：非 PIE 可直接用；PIE 需加运行时基址。"
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "工作区内的 ELF 文件（相对路径）"},
                "filter": {"type": "string",
                           "description": "只保留指令文本包含该片段的 gadget，如 \"pop rdi\" 或 \"pop rsi\"；空=全部"},
                "limit": {"type": "integer", "description": "最多返回多少条，默认 60，上限 300"},
                "depth": {"type": "integer",
                          "description": "gadget 最大字节长度（含 ret），默认 8，上限 12"},
            },
            "required": ["path"],
        },
    },
}

MAX_LIMIT = 300
MAX_DEPTH = 12

_X64_REGS = ["rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi"]
_X64_EXT_REGS = ["r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"]
_X86_REGS = ["eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi"]


def _norm(text: str) -> str:
    t = (text or "").lower().strip()
    t = t.replace(" ;", ";").replace("; ", ";")
    return " ".join(t.split())


def _decode_x86(blob: bytes, pos: int, end: int, bits: int) -> tuple[list[str], int] | None:
    """从 pos 解码到 end（end 是 ret 之后的下标），只认白名单指令。失败返回 None。"""
    out: list[str] = []
    i = pos
    regs = _X64_REGS if bits == 64 else _X86_REGS
    while i < end:
        b = blob[i]
        if 0x58 <= b <= 0x5F:
            out.append("pop " + regs[b - 0x58])
            i += 1
        elif bits == 64 and b == 0x41 and i + 1 < end and 0x58 <= blob[i + 1] <= 0x5F:
            out.append("pop " + _X64_EXT_REGS[blob[i + 1] - 0x58])
            i += 2
        elif b == 0x90:
            out.append("nop")
            i += 1
        elif b == 0xC9:
            out.append("leave")
            i += 1
        elif b == 0xC3:
            out.append("ret")
            if i != end - 1:
                return None
            return out, i + 1
        elif b == 0x0F and i + 1 < end and blob[i + 1] == 0x05:
            out.append("syscall")
            i += 2
        elif bits == 64 and b == 0x48 and i + 2 < end and blob[i + 1] == 0x83 and blob[i + 2] == 0xC4:
            if i + 4 > end:
                return None
            out.append(f"add rsp, 0x{blob[i + 3]:x}")
            i += 4
        elif bits == 32 and b == 0x83 and i + 1 < end and blob[i + 1] == 0xC4:
            if i + 3 > end:
                return None
            out.append(f"add esp, 0x{blob[i + 2]:x}")
            i += 3
        else:
            return None
    return None


def scan_gadgets(data: bytes, base_vaddr: int, seg_offset: int,
                 bits: int, depth: int) -> list[tuple[int, str]]:
    """在一段可执行字节里找 ret 结尾的 gadget。返回 [(vaddr, "pop rdi ; ret"), ...]。"""
    found: dict[int, str] = {}
    rets = [i for i in range(len(data)) if data[i] == 0xC3]
    for end_idx in rets:
        lo = max(0, end_idx + 1 - depth)
        for start_idx in range(lo, end_idx):
            decoded = _decode_x86(data, start_idx, end_idx + 1, bits)
            if not decoded:
                continue
            insns, _ = decoded
            if len(insns) < 2:          # 至少要有一条非 ret 指令
                continue
            addr = base_vaddr + (seg_offset + start_idx)
            found[addr] = " ; ".join(insns)
    return sorted(found.items())


def _exec_regions(elf: elfread.ELF) -> list[tuple[int, int, int]]:
    """返回可执行字节区间 [(file_offset, vaddr, size), ...]。"""
    regions: list[tuple[int, int, int]] = []
    for s in elf.segments:
        if s.type == 1 and (s.flags & 1) and s.filesz:      # PT_LOAD + PF_X
            regions.append((s.offset, s.vaddr, s.filesz))
    if regions:
        return regions
    for sec in elf.sections:
        if (sec.flags & 0x4) and sec.size:                   # SHF_EXECINSTR
            regions.append((sec.offset, sec.addr, sec.size))
    return regions


def find_gadgets(path: str | Path, *, flt: str = "", limit: int = 60, depth: int = 8) -> str:
    """核心实现（测试可直接调用）。返回模型可读字符串。"""
    p = Path(path)
    try:
        elf = elfread.load(p)
    except elfread.ElfError as exc:
        return f"不是可解析的 ELF：{exc}"

    bits = elf.bits
    if elf.machine == 0x3E and bits == 64:
        arch = "x86_64"
    elif elf.machine == 0x03 and bits == 32:
        arch = "x86"
    else:
        return (f"内置 gadgets 扫描器只支持 x86_64 / x86，当前是 {elf.arch}/{bits}bit。\n"
                "改用 exec(wsl=true)：ROPgadget --binary <file>，或 ropper -f <file>。")

    regions = _exec_regions(elf)
    if not regions:
        return "没有找到可执行段（PT_LOAD PF_X / SHF_EXECINSTR）"
    all_gadgets: dict[int, str] = {}
    for off, vaddr, size in regions:
        blob = elf.data[off:off + size]
        for addr, text in scan_gadgets(blob, vaddr, 0, bits, depth):
            all_gadgets.setdefault(addr, text)

    want = _norm(flt)
    rows = [(a, t) for a, t in sorted(all_gadgets.items())
            if not want or want in _norm(t)]
    total = len(rows)
    shown = rows[:limit]
    head = (f"[gadgets] {p.name} arch={arch} 共 {total} 条"
            + (f"（filter={flt!r}）" if flt else "")
            + f"，显示前 {len(shown)} 条（depth<={depth}）")
    lines = [head] + [f"0x{a:x}: {t}" for a, t in shown]
    if total > len(shown):
        lines.append(f"...[还有 {total - len(shown)} 条，加 filter 收窄或提高 limit]...")
    if not rows:
        lines.append("没有匹配的 gadget。可尝试：放宽 filter、增大 depth，或到 WSL 用 ROPgadget。")
    return "\n".join(lines)


def register(reg: Registry, ctx: BuildContext) -> None:
    def handler(args: dict) -> str:
        rel = str(args.get("path") or "").strip()
        if not rel:
            return render_text("gadgets", "缺少 path 参数", exit_code=1)
        try:
            p = files.resolve(ctx.workspace, rel)
        except files.PathError as exc:
            return render_text("gadgets", str(exc), call=rel, exit_code=1)
        if not p.is_file():
            return render_text("gadgets", f"文件不存在：{rel}", call=rel, exit_code=1)
        flt = str(args.get("filter") or "").strip()
        try:
            limit = int(args.get("limit") or 60)
            depth = int(args.get("depth") or 8)
        except (TypeError, ValueError):
            return render_text("gadgets", "limit / depth 必须是整数", call=rel, exit_code=1)
        limit = max(1, min(limit, MAX_LIMIT))
        depth = max(3, min(depth, MAX_DEPTH))
        body = find_gadgets(p, flt=flt, limit=limit, depth=depth)
        ok = not body.startswith(("不是可解析的 ELF", "内置 gadgets 扫描器只支持", "没有找到可执行段"))
        return render_text("gadgets", body, call=rel, exit_code=0 if ok else 1, art_sink=ctx.dump)

    reg.add("gadgets", SPEC, handler, concurrency_safe=True)


__all__ = ["register", "find_gadgets", "scan_gadgets", "SPEC"]
