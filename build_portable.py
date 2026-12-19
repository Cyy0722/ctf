#!/usr/bin/env python3
"""把 pwnkit 打包成一个可直接拷走的便携软件。

产物结构：
    PwnKit/
      pwnkit.cmd / pwnkit.sh        启动器（用 %~dp0 定位，任意盘符可用）
      python/                       嵌入式 CPython（免安装）
      pwnkit/ modules/ config/ tools/ devtools/    程序本体
      vendor/pwn/                   工具副本（--with-runtime 时才有）
      samples/                      一道示例题 + libc
      README-PORTABLE.txt / setup-wsl.ps1

用法：
    python build_portable.py                 # 只打程序 + Python（约 12MB + 代码）
    python build_portable.py --with-runtime  # 连 D:\\pwn 一起复制（约 1GB，慢）
    python build_portable.py --zip           # 额外压一个 zip
"""
from __future__ import annotations

import argparse
import hashlib
import os
import shutil
import stat
import subprocess
import sys
import urllib.request
import zipfile
from pathlib import Path

PY_VERSION = "3.13.1"
PY_URL = f"https://www.python.org/ftp/python/{PY_VERSION}/python-{PY_VERSION}-embed-amd64.zip"

SKIP_DIRS = {"__pycache__", ".git", ".venv", "out", "dist"}

LAUNCHER_CMD = r"""@echo off
setlocal
set "HERE=%~dp0"
cd /d "%HERE%"
if exist "%HERE%python\python.exe" (
  "%HERE%python\python.exe" -m pwnkit %*
  exit /b %ERRORLEVEL%
)
where python >nul 2>&1
if errorlevel 1 (
  echo [pwnkit] 没找到嵌入式 Python，也没有系统 Python。
  echo          换用带 runtime 的完整版，或安装 Python 3.11+ 后重试。
  exit /b 2
)
python -m pwnkit %*
exit /b %ERRORLEVEL%
"""

LAUNCHER_SH = """#!/usr/bin/env bash
cd "$(dirname "$0")" || exit 1
if [ -x ./python/bin/python3 ]; then
  exec ./python/bin/python3 -m pwnkit "$@"
fi
exec python3 -m pwnkit "$@"
"""

README = """pwnkit 便携版
================

这是一个可以直接拷走的 pwn 工具集：不装 pwntools、不装 gdb、不装 ruby，
只要把整个文件夹复制过去就能用。

启动
----
  pwnkit.cmd list                      模块一览
  pwnkit.cmd brief -b samples\\vn2022\\vn_pwn     看一道题的事实/未知/假设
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
  python\\                  嵌入式 Python 3.13（免安装）
  pwnkit\\                  程序本体（证据层 + 执行层 + CLI + API）
  modules\\                 6 个模块配置，一个工具目录一份
  config\\pwnkit.toml       全局配置（工具根目录、WSL、超时、API 端口）
  vendor\\pwn\\              工具副本（完整版才有）
  samples\\                 示例题目

工具目录怎么找
--------------
按顺序：环境变量 PWNKIT_ROOT > 包内 vendor\\pwn > 配置里的固定路径 > D:\\pwn
所以：带了 vendor 的完整版，整包搬走就能用；精简版则要求目标机器上有 D:\\pwn。

安全
----
* 所有对工具目录的访问都是只读；会写入的动作（libc-db 的 add/get）默认拒绝，
  需要额外加 --allow-write 单次放行。
* IDA 相关动作会把二进制复制到临时目录再分析，不会在原目录留 .i64。

没有前端界面：只有 CLI 和本地 JSON API（pwnkit.cmd api --port 8765）。
"""

SETUP_WSL = r"""# 启用 WSL2 并安装 Ubuntu（需要管理员权限，装完需重启）
# 用法：右键“使用 PowerShell 运行”
$ErrorActionPreference = "Stop"
Write-Host "== 检查 WSL ==" -ForegroundColor Cyan
try { wsl.exe --status } catch { Write-Host "WSL 未启用，开始安装" }

if (-not (Get-Command wsl.exe -ErrorAction SilentlyContinue)) {
    Write-Host "启用 WSL 功能..." -ForegroundColor Yellow
    dism.exe /online /enable-feature /featurename:Microsoft-Windows-Subsystem-Linux /all /norestart
    dism.exe /online /enable-feature /featurename:VirtualMachinePlatform /all /norestart
    Write-Host "需要重启后再运行本脚本。" -ForegroundColor Yellow
    exit 0
}

$dists = (wsl.exe -l -q) -split "`r?`n" | Where-Object { $_.Trim() -ne "" }
if (-not $dists) {
    Write-Host "安装 Ubuntu..." -ForegroundColor Yellow
    wsl.exe --install -d Ubuntu
    Write-Host "装完请设置用户名密码，然后重启终端。" -ForegroundColor Yellow
    exit 0
}

Write-Host "已安装的发行版： $($dists -join ', ')" -ForegroundColor Green
Write-Host "检查 bash / python3 ..."
wsl.exe bash -c "command -v bash && command -v python3 && python3 -V"
Write-Host "完成。回到 pwnkit 目录执行： pwnkit.cmd doctor" -ForegroundColor Green
"""


def log(msg: str) -> None:
    print(f"[pack] {msg}", flush=True)


def copy_tree(src: Path, dst: Path) -> None:
    def ignore(_dir: str, names: list[str]) -> set[str]:
        return {n for n in names if n in SKIP_DIRS or n.endswith(".pyc")}

    shutil.copytree(src, dst, ignore=ignore, dirs_exist_ok=True)


def fetch_python(dest: Path) -> bool:
    if (dest / "python.exe").is_file():
        log("嵌入式 Python 已存在，跳过下载")
        return True
    dest.mkdir(parents=True, exist_ok=True)
    tmp = dest.parent / "python-embed.zip"
    log(f"下载 CPython {PY_VERSION} 嵌入式包 …")
    try:
        if shutil.which("curl"):
            subprocess.run(["curl", "-sSL", "-o", str(tmp), PY_URL], check=True)
        else:
            urllib.request.urlretrieve(PY_URL, tmp)
    except Exception as exc:  # noqa: BLE001
        log(f"下载失败：{exc}")
        return False
    # 完整性：能拿到官方 sha256 就比对（PWNKIT_PY_SHA256），否则至少提示一次
    want = os.environ.get("PWNKIT_PY_SHA256", "").strip().lower()
    if want:
        got = hashlib.sha256(tmp.read_bytes()).hexdigest()
        if got != want:
            log(f"Python 包校验失败：期望 {want}，实际 {got}")
            return False
        log("Python 包 sha256 校验通过")
    else:
        log("提示：未设 PWNKIT_PY_SHA256，跳过完整性校验（从 python.org 官方 HTTPS 下载）")

    if not tmp.is_file() or tmp.stat().st_size < 5_000_000:
        log("下载文件异常")
        return False
    with zipfile.ZipFile(tmp) as z:
        # 不用 extractall：压缩包里的绝对路径/.. 能把文件写到包外（zip-slip）
        root = dest.resolve()
        for member in z.infolist():
            target = (dest / member.filename).resolve()
            if root != target and root not in target.parents:
                log(f"跳过可疑路径：{member.filename}")
                continue
            if member.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            with z.open(member) as src_file, open(target, "wb") as out_file:
                shutil.copyfileobj(src_file, out_file)
    tmp.unlink(missing_ok=True)

    # 让 python.exe 无论在哪个工作目录都能 import 到上一级的 pwnkit 包
    pth = next(dest.glob("python3*._pth"), None)
    zipname = next((p.name for p in dest.glob("python3*.zip")), "python313.zip")
    if pth:
        pth.write_text(f"{zipname}\n.\n..\n", encoding="ascii")
        log(f"已重写 {pth.name}（加入包根目录）")
    log("嵌入式 Python 就绪")
    return True


def _copy_deref(src: Path, dst: Path, stats: dict, depth: int = 0) -> None:
    """递归复制，并把符号链接解引用成实体文件。

    原因：Linux 工具目录里有大量链接（cpp -> cpp-15 -> x86_64-linux-gnu-cpp-15）。
    Windows 复制这些链接会得到无法读取的 reparse point；U 盘常是 exFAT，根本存不了链接。
    解开成实体会多占一点空间，但包拷到任何文件系统都能直接用。
    """
    if depth > 16:
        stats["skipped"].append(f"{src} (链接过深)")
        return
    try:
        st = os.lstat(src)
    except OSError as exc:
        stats["skipped"].append(f"{src} ({exc.__class__.__name__})")
        return

    if stat.S_ISLNK(st.st_mode):
        real = Path(os.path.realpath(src))
        if not os.path.exists(real):
            stats["skipped"].append(f"{src} (断链)")
            return
        stats["links"] += 1
        _copy_deref(real, dst, stats, depth + 1)
        return

    if stat.S_ISDIR(st.st_mode):
        try:
            dst.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            stats["skipped"].append(f"{dst} ({exc.__class__.__name__})")
            return
        try:
            names = os.listdir(src)
        except OSError:
            return
        for name in names:
            _copy_deref(src / name, dst / name, stats, depth)
        return

    if stat.S_ISREG(st.st_mode):
        try:
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(src, dst)
            try:
                shutil.copystat(src, dst)
            except OSError:
                pass
            stats["copied"] += 1
        except OSError as exc:
            stats["skipped"].append(f"{src} ({exc.__class__.__name__})")


REPAIR_SH = """# 修复 Windows 认不出的 Linux 符号链接：用 readlink -f 解开成实体文件
SRC="__SRC__"
DST="__DST__"
fixed=0
while IFS= read -r l; do
  rel="${l#$SRC/}"
  [ -e "$DST/$rel" ] && continue
  t=$(readlink -f "$l" 2>/dev/null)
  if [ -n "$t" ] && [ -f "$t" ]; then
    mkdir -p "$DST/$(dirname "$rel")"
    if cp -f "$t" "$DST/$rel" 2>/dev/null; then fixed=$((fixed+1)); fi
  fi
done < <(find "$SRC" -type l 2>/dev/null)
echo "$fixed"
"""


def repair_links(src: Path, dst: Path) -> int:
    """把 Linux 符号链接解引用成实体文件。

    Windows 的 lstat 认不出 WSL 建立的链接（复制时报 WinError 1920），
    这些链接里有 libz.so.1 / libruby-3.3.so.3.3 这类关键库，必须补回来。
    借 bash 的 readlink -f 解析，再把目标文件复制成同名实体。
    """
    quote = lambda v: "'" + str(v).replace("\\", "/").replace("'", "'\\''") + "'"
    # WSL 的 bash 认 /mnt/d/...，不认 D:/pwn（Git Bash 的 find 也看不到 WSL 软链）
    use_wsl = shutil.which("wsl.exe") is not None
    src_arg = _to_wsl(src) if use_wsl else str(src)
    dst_arg = _to_wsl(dst) if use_wsl else str(dst)
    script = (REPAIR_SH
              .replace('"__SRC__"', quote(src_arg))
              .replace('"__DST__"', quote(dst_arg)))
    tmp = dst.parent / "_repair_links.sh"
    tmp.write_text(script.replace("\r\n", "\n"), encoding="utf-8", newline="\n")
    if use_wsl:
        cmd = ["wsl.exe", "bash", _to_wsl(tmp)]
    elif shutil.which("bash"):
        cmd = [shutil.which("bash"), str(tmp)]
    else:
        log("未找到 bash/wsl，跳过链接修复")
        tmp.unlink(missing_ok=True)
        return 0
    try:
        r = subprocess.run(cmd, capture_output=True, text=True,
                           errors="replace", timeout=1800)
        n = int((r.stdout or "0").strip().splitlines()[-1] or 0)
    except Exception as exc:  # noqa: BLE001
        log(f"链接修复失败：{exc}")
        n = 0
    finally:
        tmp.unlink(missing_ok=True)
    log(f"链接修复：补回 {n} 个实体文件")
    return n


def copy_runtime(src: Path, dst: Path) -> None:
    if not src.is_dir():
        log(f"跳过工具复制：{src} 不存在")
        return
    if dst.is_dir() and any(dst.iterdir()):
        log(f"vendor 已存在，跳过：{dst}")
        return
    dst.parent.mkdir(parents=True, exist_ok=True)
    log(f"复制工具 {src} → {dst}（约 900MB / 5 万多个文件，几分钟）")
    stats = {"copied": 0, "links": 0, "skipped": []}
    _copy_deref(src, dst, stats)
    log(f"完成：复制 {stats['copied']} 个文件，解开 {stats['links']} 个链接")
    repair_links(src, dst)
    if stats["skipped"]:
        log(f"跳过 {len(stats['skipped'])} 项（不影响工具运行）")
        for item in stats["skipped"][:5]:
            log(f"  {item}")


def smoke_test(root: Path) -> bool:
    py = root / "python" / "python.exe"
    exe = [str(py)] if py.is_file() else ([sys.executable] if os.name == "nt" else ["python3"])
    env = dict(os.environ)
    env.pop("PWNKIT_ROOT", None)
    log("冒烟测试 1/2：paths")
    r = subprocess.run(exe + ["-m", "pwnkit", "paths"], cwd=root, capture_output=True,
                       text=True, env=env, encoding="utf-8", errors="replace")
    if r.returncode != 0:
        log(f"失败：\n{r.stdout}\n{r.stderr}")
        return False
    print("   " + (r.stdout.splitlines()[1] if len(r.stdout.splitlines()) > 1 else ""))

    sample = root / "samples" / "vn2022" / "vn_pwn"
    if sample.is_file():
        log("冒烟测试 2/2：brief")
        r = subprocess.run(exe + ["-m", "pwnkit", "brief", "-b", str(sample), "--format", "json"],
                           cwd=root, capture_output=True, text=True, env=env,
                           encoding="utf-8", errors="replace")
        if r.returncode != 0:
            log(f"失败：\n{r.stderr[:800]}")
            return False
        d = json.loads(r.stdout)
        print(f"    facts={len(d['facts'])} hypotheses={len(d['hypotheses'])} "
              f"unknowns={len(d['unknowns'])}")
    log("冒烟测试通过")
    return True


def _to_wsl(path: Path) -> str:
    text = str(path).replace("\\", "/")
    if len(text) > 1 and text[1] == ":":
        return "/mnt/" + text[0].lower() + text[2:]
    return text


def sanitize_tree(root: Path) -> bool:
    """打包前实体化软链 + 统一文件名（':' 在 Windows 上是非法字符）。

    Windows 的 Python 看不到 WSL 建的软链（is_symlink() 为 False，读会失败），
    shutil.make_archive 会**静默跳过**——包里就少了 work/libc-2.27/libc.so.6。
    """
    script = Path(__file__).resolve().parent / "work" / "sanitize-tree.sh"
    if not script.is_file() or shutil.which("wsl.exe") is None:
        log("跳过 sanitize（没有脚本或没有 WSL）")
        return False
    r = subprocess.run(["wsl.exe", "bash", _to_wsl(script), _to_wsl(root)],
                       capture_output=True, text=True, errors="replace")
    if r.returncode != 0:
        log(f"sanitize 失败：{(r.stderr or r.stdout)[-300:]}")
        return False
    log((r.stdout or "sanitize 完成").strip())
    return True


def build(args: argparse.Namespace) -> int:
    src = Path(__file__).resolve().parent
    out = Path(args.out).resolve()
    if out.exists():
        if not args.force:
            log(f"{out} 已存在，加 --force 覆盖")
            return 2
        # 不删除旧产物：重命名归档，避免误删（也便于回退）
        import time
        stamp = time.strftime("%Y%m%d-%H%M%S")
        old = out.with_name(f"{out.name}.old-{stamp}")
        out.rename(old)
        log(f"旧产物已归档到 {old.name}（确认新版可用后自行删除）")
    out.mkdir(parents=True)

    log(f"程序源 {src}")
    log(f"输出   {out}")

    for name in ("pwnkit", "modules", "config", "tools", "devtools"):
        s = src / name
        if s.is_dir():
            copy_tree(s, out / name)
            log(f"复制 {name}/")
    for name in ("README.md",):
        if (src / name).is_file():
            shutil.copy2(src / name, out / name)

    samples_src = next((c for c in (src / "samples" / "vn2022",
                                    src.parent / "challenges" / "vn2022") if c.is_dir()),
                       src / "samples" / "vn2022")
    if samples_src.is_dir():
        copy_tree(samples_src, out / "samples" / "vn2022")
        log("复制 samples/vn2022")

    (out / "pwnkit.cmd").write_text(LAUNCHER_CMD, encoding="utf-8", newline="\r\n")
    sh = out / "pwnkit.sh"
    sh.write_text(LAUNCHER_SH, encoding="utf-8", newline="\n")
    try:
        sh.chmod(0o755)
    except OSError:
        pass
    (out / "README-PORTABLE.txt").write_text(README, encoding="utf-8-sig", newline="\r\n")
    (out / "setup-wsl.ps1").write_text(SETUP_WSL, encoding="utf-8-sig", newline="\r\n")
    log("写入启动器与说明")

    if args.with_python:
        fetch_python(out / "python")
    if args.with_runtime:
        copy_runtime(Path(args.runtime), out / "vendor" / "pwn")

    ok = smoke_test(out)
    total = files = 0
    for f in out.rglob("*"):
        try:
            st = os.lstat(f)
        except OSError:
            continue
        if stat.S_ISREG(st.st_mode):
            total += st.st_size
            files += 1
    log(f"体积 {total / 1024 / 1024:.1f} MB / {files} 个文件")

    sanitize_tree(out)

    if args.zip:
        log("压缩 …")
        archive = shutil.make_archive(str(out), "zip", root_dir=out.parent, base_dir=out.name)
        log(f"zip: {archive} ({Path(archive).stat().st_size / 1024 / 1024:.1f} MB)")

    return 0 if ok else 1


def main() -> int:
    ap = argparse.ArgumentParser(description="打包 pwnkit 便携版")
    ap.add_argument("--out", default=str(Path(__file__).resolve().parent.parent / "dist" / "PwnKit"))
    ap.add_argument("--with-python", action="store_true", default=True,
                    help="下载嵌入式 Python（默认开启）")
    ap.add_argument("--no-python", dest="with_python", action="store_false")
    ap.add_argument("--with-runtime", action="store_true", help="把工具本体一起复制进 vendor/pwn")
    ap.add_argument("--runtime", default=r"D:\pwn", help="工具源目录")
    ap.add_argument("--zip", action="store_true")
    ap.add_argument("--force", action="store_true")
    return build(ap.parse_args())


if __name__ == "__main__":
    raise SystemExit(main())
