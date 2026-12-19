#!/usr/bin/env python3
"""IDA 无头分析（must run with IDA's own python + IDADIR）。

用法:
  python3 ida_analyze.py <binary> [--top N] [--strings] [--func NAME|ADDR] [--decompile NAME|ADDR]

输出尽量是"人/模型能直接用"的事实：架构、函数表、字符串、指定函数的伪代码。
"""
import argparse
import sys
import warnings

warnings.filterwarnings("ignore", category=DeprecationWarning)

import idapro


def _fmt(ea: int) -> str:
    return f"0x{ea:x}"


def resolve_func(spec: str):
    import ida_funcs
    import idautils
    try:
        ea = int(spec, 16) if spec.lower().startswith("0x") else int(spec)
        fn = ida_funcs.get_func(ea)
        if fn:
            return fn.start_ea
    except ValueError:
        pass
    for ea in idautils.Functions():
        if ida_funcs.get_func_name(ea) == spec:
            return ea
    low = spec.lower()
    for ea in idautils.Functions():
        if low in ida_funcs.get_func_name(ea).lower():
            return ea
    return None


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("binary")
    ap.add_argument("--top", type=int, default=30, help="列出前 N 个函数")
    ap.add_argument("--strings", action="store_true", help="列出字符串")
    ap.add_argument("--func", help="只看某个函数（名字或地址）")
    ap.add_argument("--decompile", help="反编译某个函数（名字或地址）")
    ap.add_argument("--xref", help="查看对某函数的交叉引用")
    args = ap.parse_args()

    rc = idapro.open_database(args.binary, True)
    if rc != 0:
        print(f"[ida] open_database 失败，返回码 {rc}")
        return 1

    import ida_funcs
    import ida_ida
    import idautils

    try:
        proc = ida_ida.inf_get_procname()
    except Exception:  # noqa: BLE001
        proc = "?"
    filetype = "?"
    for mod_name, fn_name in (("ida_loader", "get_file_type_name"), ("ida_nalt", "get_file_type_name")):
        try:
            mod = __import__(mod_name)
            filetype = getattr(mod, fn_name)()
            break
        except Exception:  # noqa: BLE001
            continue

    funcs = list(idautils.Functions())
    print(f"[ida] file={args.binary}")
    print(f"[ida] processor={proc} filetype={filetype} imagebase={_fmt(ida_ida.inf_get_min_ea())}")
    print(f"[ida] functions={len(funcs)}")

    if args.decompile:
        import ida_hexrays
        ea = resolve_func(args.decompile)
        if ea is None:
            print(f"[ida] 找不到函数 {args.decompile}")
            return 1
        name = ida_funcs.get_func_name(ea)
        print(f"\n[ida] decompile {name} @ {_fmt(ea)}")
        if not ida_hexrays.init_hexrays_plugin():
            print("[ida] Hex-Rays 不可用（license 未含反编译器）")
            return 1
        cfunc = ida_hexrays.decompile(ea)
        if cfunc is None:
            print("[ida] 反编译失败")
            return 1
        print(str(cfunc))
        return 0

    if args.func:
        ea = resolve_func(args.func)
        if ea is None:
            print(f"[ida] 找不到函数 {args.func}")
            return 1
        fn = ida_funcs.get_func(ea)
        if fn is None:
            print(f"[ida] {_fmt(ea)} 不在任何函数内")
            return 1
        print(f"\n[ida] {ida_funcs.get_func_name(ea)} @ {_fmt(ea)}  size={fn.end_ea - fn.start_ea}")
        for xref in idautils.XrefsTo(ea, 0):
            print(f"   xref from {_fmt(xref.frm)}")
        return 0

    if args.xref:
        ea = resolve_func(args.xref)
        if ea is None:
            print(f"[ida] 找不到函数 {args.xref}")
            return 1
        print(f"\n[ida] xrefs to {ida_funcs.get_func_name(ea)}")
        for xref in idautils.XrefsTo(ea, 0):
            print(f"   {_fmt(xref.frm)}")
        return 0

    if args.strings:
        try:
            import idautils as _iu
            items = list(_iu.Strings())
            print(f"\n[ida] strings={len(items)}（前 {args.top} 条）")
            for s in items[: args.top]:
                print(f"   {_fmt(s.ea)}  {str(s)[:90]}")
        except Exception as exc:  # noqa: BLE001
            print(f"[ida] 字符串提取失败: {exc}")

    print(f"\n[ida] 函数表（前 {args.top}）")
    for ea in funcs[: args.top]:
        fn = ida_funcs.get_func(ea)
        size = (fn.end_ea - fn.start_ea) if fn else 0
        flags = " [thunk]" if (fn and fn.flags & 0x80) else ""
        print(f"   {_fmt(ea)}  {size:6d}  {ida_funcs.get_func_name(ea)}{flags}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
