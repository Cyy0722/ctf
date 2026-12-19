#!/usr/bin/env python3
"""把目标 libc 绑定到二进制上，让本地环境与远端一致（堆题复现的前提）。

做法：patchelf 改 ELF 的 PT_INTERP（换成配套 ld.so）+ 设置 RPATH（指向 libc 所在目录）。
为什么不只用 LD_PRELOAD：ld.so 与 libc 必须同源，混用会直接崩在 start。

用法:
  python3 libc_deploy.py <binary> --libc <libc.so.6> [--ld <ld-x.y.so>] [--out DIR] [--run]
  python3 libc_deploy.py <binary> --check          # 只看当前用的是哪个 libc

产物默认写到 tools/../work/libc-deploy/<二进制名>/，不污染题目目录和工具目录。
"""
import argparse
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
PATCHELF = HERE / "bin" / "patchelf"
DEFAULT_OUT = HERE.parent / "work" / "libc-deploy"


def find_ld(libc: Path, hint: str | None) -> Path | None:
    if hint:
        return Path(hint).resolve()
    for pat in ("ld-*.so", "ld-linux*.so*", "ld.so*"):
        for cand in sorted(libc.parent.glob(pat)):
            if cand.is_file() and cand.name != libc.name:
                if "ld" in cand.name:
                    return cand
    return None


def libc_version(path: Path) -> str:
    blob = path.read_bytes()
    m = re.search(rb"release version (\d+\.\d+)", blob)
    if m:
        return m.group(1).decode()
    m = re.search(rb"GNU C Library[^\x00]{0,80}", blob)
    return m.group().decode("latin1") if m else "未知"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("binary")
    ap.add_argument("--libc")
    ap.add_argument("--ld")
    ap.add_argument("--out")
    ap.add_argument("--check", action="store_true", help="只检查目标当前解析到的 libc")
    ap.add_argument("--run", action="store_true", help="绑定后试跑一次（遇到需要输入的题会超时）")
    ap.add_argument("--allow-out-anywhere", action="store_true",
                    help="允许 --out 指到当前目录/work 之外（默认拒绝，防任意路径写入）")
    args = ap.parse_args()

    binary = Path(args.binary).resolve()
    if not binary.is_file():
        print(f"[libc] 找不到二进制: {binary}")
        return 2

    # pwn.sh 会注入 LD_LIBRARY_PATH，会盖掉 rpath，验证前必须清掉
    clean_env = {k: v for k, v in os.environ.items() if k != "LD_LIBRARY_PATH"}

    if args.check:
        r = subprocess.run(["ldd", str(binary)], capture_output=True, text=True,
                           errors="replace", env=clean_env)
        print(r.stdout.strip() or r.stderr.strip())
        return 0

    if not args.libc:
        print("[libc] 需要 --libc 指定目标 libc.so.6")
        return 2
    libc = Path(args.libc).resolve()
    if not libc.is_file():
        print(f"[libc] 找不到 libc: {libc}")
        return 2
    if not PATCHELF.is_file():
        print(f"[libc] 缺少 patchelf: {PATCHELF}")
        return 2

    ld = find_ld(libc, args.ld)
    if ld is None or not ld.is_file():
        print(f"[libc] 在 {libc.parent} 里找不到配套的 ld.so。\n"
              f"       绑定必须用同源的 ld（ld 与 libc 混版本会崩在程序入口）。\n"
              f"       从同一 deb 解出来即可：dpkg-deb -x libc6_x.y_amd64.deb dir")
        return 2

    out_dir = Path(args.out).resolve() if args.out else (DEFAULT_OUT / binary.name)
    # --out 只允许落在当前目录或 pwnkit 的 work/ 下，避免被当成任意路径写入
    if args.out and not args.allow_out_anywhere:
        allowed = [Path.cwd().resolve(), (HERE.parent / "work").resolve()]
        if not any(out_dir == a or a in out_dir.parents for a in allowed):
            print(f"[libc] 拒绝：--out 只能指向当前目录或 {allowed[1]} 之下，收到 {out_dir}")
            return 2
    out_dir.mkdir(parents=True, exist_ok=True)
    target = out_dir / binary.name
    shutil.copy2(binary, target)
    os.chmod(target, 0o755)

    # libc 目录里需要叫 libc.so.6 才能被 DT_NEEDED 命中
    libdir = out_dir / "libc"
    libdir.mkdir(exist_ok=True)
    dst_libc = libdir / "libc.so.6"
    if libc.name != "libc.so.6" or libc.parent != libdir:
        shutil.copy2(libc, dst_libc)
    shutil.copy2(ld, libdir / ld.name)

    # C++ 题还要 libstdc++ / libgcc_s，而且必须是同一时代（系统版可能要求更高的 glibc）
    EXTRAS = ("libstdc++.so*", "libgcc_s.so*", "libm.so*", "libpthread.so*", "libdl.so*")
    copied_extra = []
    for pattern in EXTRAS:
        for src in sorted(libc.parent.glob(pattern)):
            if not src.is_file() or src.suffix == ".debug":
                continue
            if src.name in (libc.name, ld.name, "libc.so.6"):
                continue
            try:
                shutil.copy2(src, libdir / src.name)
                copied_extra.append(src.name)
            except OSError as exc:
                print(f"[libc] 跳过 {src.name}: {exc.__class__.__name__}")
    if copied_extra:
        print(f"[libc] 配套库      {', '.join(sorted(set(copied_extra)))}")

    # 必须用 --force-rpath（DT_RPATH）：DT_RUNPATH 不传递给依赖库，
    # libstdc++ 找 libm 时会绕过 rpath 拿到系统的 libm（要求更高 glibc）。
    # 同时给绝对路径：传递时 $ORIGIN 会按"当前加载者"解析，指向别的目录。
    rpath = f"{libdir}:$ORIGIN/libc"
    for cmd in (["--set-interpreter", str(libdir / ld.name)],
                ["--force-rpath", "--set-rpath", rpath]):
        r = subprocess.run([str(PATCHELF), *cmd, str(target)],
                           capture_output=True, text=True, errors="replace")
        if r.returncode != 0:
            print(f"[libc] patchelf {cmd[0]} 失败: {r.stderr.strip()}")
            return 1

    print(f"[libc] 二进制   {target}")
    print(f"[libc] interpreter -> {libdir / ld.name}")
    print(f"[libc] rpath       -> {rpath}（DT_RPATH，可传递）")
    print(f"[libc] libc        {libc.name}  (glibc {libc_version(libc)})")

    r = subprocess.run(["ldd", str(target)], capture_output=True, text=True,
                       errors="replace", env=clean_env)
    resolved = [ln.strip() for ln in r.stdout.splitlines() if "libc.so.6" in ln]
    print(f"[libc] ldd 解析     {resolved[0] if resolved else '未命中（检查 rpath）'}")
    print("[libc] 注意：跑 exp 时要清掉 LD_LIBRARY_PATH，否则会盖掉 rpath 加载回工具链的 libc")
    ok = resolved and str(libdir) in resolved[0]

    if args.run:
        try:
            rr = subprocess.run([str(target)], input=b"3\n", capture_output=True,
                                timeout=5, env=clean_env)
            print(f"[libc] 试跑退出码 {rr.returncode}（0=正常退出，负数=信号）")
        except subprocess.TimeoutExpired:
            print("[libc] 试跑超时（程序在等输入，属正常）")

    print("[libc] 绑定完成" if ok else "[libc] 绑定后仍未命中目标 libc，请检查 deb 版本")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
