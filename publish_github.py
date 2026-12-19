#!/usr/bin/env python3
"""把 D:\\pwnkit 发布到 GitHub（默认 Gist；也可以建仓库）。

为什么不用 `gh` / `git push`：
  * 这台机器没有装 gh，也没有 git 凭据
  * WSL 里 DNS/hosts 把 github.com 指到了 127.0.0.1（Steam++ 代理），
    WSL 的 curl 不认代理的自签 CA；Windows 的 curl.exe 认，所以这里用
    /mnt/c/Windows/System32/curl.exe --ssl-no-revoke 走 API。

用法:
  python3 publish_github.py --dry-run              # 看看会传哪些文件
  GITHUB_TOKEN=ghp_xxx python3 publish_github.py    # 建 Gist（对齐 gist.github.com/Cyy0722）
  GITHUB_TOKEN=ghp_xxx python3 publish_github.py --mode repo   # 建 github.com/Cyy0722/pwnkit

令牌来源优先级：--token > 环境变量 GITHUB_TOKEN / GH_TOKEN > ~/.github_token
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import subprocess
import sys
import urllib.parse
from pathlib import Path

ROOT = Path(__file__).resolve().parent
API = "https://api.github.com"
GIST_TEXT_EXT = {".py", ".toml", ".md", ".txt", ".sh", ".ps1", ".cmd", ".json", ".yml", ".yaml"}
GIST_MAX_FILE = 400_000            # 单文件上限（gist 的 json 太大也难看）
GIST_MAX_TOTAL = 1_200_000         # 一个 gist 的总字符数上限，超了拆成多个
GIST_MAX_FILES = 250               # GitHub 限制 300，留点余量


# --------------------------------------------------------------------------- #
# HTTP：优先用 Windows 的 curl.exe（能过 Steam++ 的本地代理 CA）
# --------------------------------------------------------------------------- #
def _curl() -> list[str]:
    win = Path("/mnt/c/Windows/System32/curl.exe")
    if os.name == "nt":
        return ["curl.exe", "--ssl-no-revoke"]
    if win.is_file():
        return [str(win), "--ssl-no-revoke"]
    return ["curl", "-sS"]


def api(method: str, path: str, token: str | None = None,
        payload: dict | None = None, timeout: int = 120) -> tuple[int, dict | list | str]:
    cmd = _curl() + ["-sS", "-m", str(timeout), "-X", method,
                     "-H", "Accept: application/vnd.github+json",
                     "-H", "X-GitHub-Api-Version: 2022-11-28",
                     "-w", "\n%{http_code}"]
    if token:
        cmd += ["-H", f"Authorization: Bearer {token}"]
    if payload is not None:
        cmd += ["-H", "Content-Type: application/json", "--data-binary", "@-"]
    cmd += [API + path]
    data = json.dumps(payload).encode("utf-8") if payload is not None else b""
    r = subprocess.run(cmd, input=data, capture_output=True)
    out = r.stdout.decode("utf-8", "replace")
    err = r.stderr.decode("utf-8", "replace").strip()
    body, _, code = out.rpartition("\n")
    try:
        status = int(code.strip() or 0)
    except ValueError:
        status = 0
    if status == 0:
        return 0, err or out
    try:
        parsed = json.loads(body) if body.strip() else {}
    except json.JSONDecodeError:
        parsed = body
    return status, parsed


def _token(args) -> str | None:
    for cand in (args.token, os.environ.get("GITHUB_TOKEN"), os.environ.get("GH_TOKEN")):
        if cand and cand.strip():
            return cand.strip()
    f = Path.home() / ".github_token"
    if f.is_file():
        t = f.read_text(encoding="utf-8").strip()
        if t:
            return t
    return None


# --------------------------------------------------------------------------- #
# 收集要上传的文件
# --------------------------------------------------------------------------- #
def _git_files() -> list[str]:
    r = subprocess.run(["git", "-C", str(ROOT), "ls-files"], capture_output=True, text=True)
    if r.returncode != 0:
        return []
    return [x for x in r.stdout.splitlines() if x.strip()]


def gist_files() -> list[tuple[str, str]]:
    """（原路径, 内容）——只收文本文件；gist 不支持子目录，名字压平成 a__b.py"""
    out: list[tuple[str, str]] = []
    for rel in _git_files():
        p = ROOT / rel
        if not p.is_file():
            continue
        if p.suffix.lower() not in GIST_TEXT_EXT:
            continue
        raw = p.read_bytes()
        if len(raw) > GIST_MAX_FILE or b"\x00" in raw:
            continue
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            continue
        out.append((rel, text))
    return out


def repo_files() -> list[str]:
    return [x for x in _git_files() if (ROOT / x).is_file()]


# --------------------------------------------------------------------------- #
# Gist
# --------------------------------------------------------------------------- #
def publish_gists(token: str, dry_run: bool = False) -> int:
    files = gist_files()
    if not files:
        print("没有可上传的文本文件（先确认在 pwnkit 目录、且 git 已跟踪文件）")
        return 2

    chunks: list[list[tuple[str, str]]] = []
    cur: list[tuple[str, str]] = []
    total = 0
    for rel, text in files:
        if cur and (len(cur) >= GIST_MAX_FILES or total + len(text) > GIST_MAX_TOTAL):
            chunks.append(cur)
            cur, total = [], 0
        cur.append((rel, text))
        total += len(text)
    if cur:
        chunks.append(cur)

    print(f"将上传 {len(files)} 个文本文件（{sum(len(t) for _, t in files)} 字节），拆成 {len(chunks)} 个 gist")
    if dry_run:
        for rel, text in files:
            print(f"  {len(text):7d}  {rel}")
        return 0

    urls = []
    for i, group in enumerate(chunks, 1):
        payload_files = {}
        manifest = ["# pwnkit 文件清单（gist 不支持子目录，文件名为原名把 / 换成 __）", ""]
        for rel, text in group:
            name = rel.replace("/", "__")
            payload_files[name] = {"content": text}
            manifest.append(f"- `{name}`  ←  `{rel}`")
        payload_files[f"_MANIFEST_DIR{i}.md" if len(chunks) > 1 else "MANIFEST.md"] = {
            "content": "\n".join(manifest) + "\n"}
        payload = {
            "description": ("pwnkit — pwn 工具集（证据层 brief + 执行层 gdb/pwntools/ROPgadget/"
                            "one_gadget/libc-db/IDA/seccomp），含本地 JSON API"
                            + (f" [{i}/{len(chunks)}]" if len(chunks) > 1 else "")),
            "public": True,
            "files": payload_files,
        }
        status, resp = api("POST", "/gists", token, payload, timeout=180)
        if status not in (200, 201):
            msg = resp.get("message") if isinstance(resp, dict) else resp
            print(f"[gist] 创建失败 HTTP {status}: {msg}")
            if status == 401:
                print("       令牌无效或没有 gist 权限（创建 gist 需要 gist scope："
                      "https://github.com/settings/tokens/new?scopes=gist）")
            return 1
        url = resp.get("html_url", "?")
        urls.append(url)
        print(f"[gist] 已创建：{url}")
    print("\n完成：")
    for u in urls:
        print("  " + u)
    print("\n主页：https://gist.github.com/Cyy0722")
    return 0


# --------------------------------------------------------------------------- #
# 建仓库并逐个文件走 contents API（不依赖 git 凭据 / WSL 网络）
# --------------------------------------------------------------------------- #
def publish_repo(token: str, owner: str, name: str, dry_run: bool = False,
                 private: bool = False) -> int:
    files = repo_files()
    print(f"将上传 {len(files)} 个文件到 github.com/{owner}/{name}")
    if dry_run:
        for rel in files:
            print(f"  {rel}")
        return 0

    status, resp = api("POST", "/user/repos", token, {
        "name": name, "description": "pwnkit — pwn 工具集（证据层 + 执行层 + 本地 JSON API）",
        "private": private, "auto_init": False,
    })
    if status not in (200, 201):
        if status == 422 and isinstance(resp, dict) and "already exists" in str(resp.get("errors", "")):
            print(f"[repo] {owner}/{name} 已存在，继续上传文件")
        else:
            msg = resp.get("message") if isinstance(resp, dict) else resp
            print(f"[repo] 创建仓库失败 HTTP {status}: {msg}")
            if status == 401:
                print("       令牌无效或缺 repo scope（https://github.com/settings/tokens/new?scopes=repo）")
            return 1
    else:
        print(f"[repo] 已创建：{resp.get('html_url')}")

    for rel in files:
        raw = (ROOT / rel).read_bytes()
        payload = {
            "message": f"add {rel}",
            "content": base64.b64encode(raw).decode("ascii"),
            "branch": "main",
        }
        status, resp = api("PUT", f"/repos/{owner}/{name}/contents/{urllib.parse.quote(rel)}",
                           token, payload, timeout=120)
        if status not in (200, 201):
            msg = resp.get("message") if isinstance(resp, dict) else resp
            print(f"[repo] 上传失败 {rel} HTTP {status}: {msg}")
            return 1
        print(f"  ok  {rel}")
    print(f"\n完成：https://github.com/{owner}/{name}")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="把 pwnkit 发布到 GitHub（gist 或 repo）")
    ap.add_argument("--mode", choices=["gist", "repo"], default="gist")
    ap.add_argument("--token", help="GitHub token（默认读 GITHUB_TOKEN / GH_TOKEN / ~/.github_token）")
    ap.add_argument("--owner", default="Cyy0722")
    ap.add_argument("--repo", default="pwnkit")
    ap.add_argument("--private", action="store_true", help="repo 模式建私有仓库")
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()

    # 先看一眼连通性（匿名 rate_limit，无需令牌）
    if not args.dry_run:
        st, body = api("GET", "/rate_limit", timeout=30)
        if st != 200:
            print(f"连不上 api.github.com（HTTP {st}）：{body}")
            print("  检查：Windows 侧代理/网络是否在跑；本机 hosts 是否把 github 指到了 127.0.0.1")
            return 1

    token = _token(args)
    if not token:
        if args.dry_run:
            print("（dry-run：没找到令牌，跳过真实上传）")
        else:
            print("缺少 GitHub 令牌：设置 GITHUB_TOKEN 环境变量，或 --token，"
                  "或把 token 写进 ~/.github_token\n"
                  "  需要 scope：gist 模式 = gist；repo 模式 = repo\n"
                  "  新建：https://github.com/settings/tokens/new?scopes=gist,repo")
            return 2

    if args.mode == "gist":
        return publish_gists(token, args.dry_run)
    return publish_repo(token, args.owner, args.repo, args.dry_run, args.private)


if __name__ == "__main__":
    raise SystemExit(main())
