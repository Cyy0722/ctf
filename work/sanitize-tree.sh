#!/bin/bash
# 打包前清理：把 WSL 建的软链实体化，并把文件名里的 ':' 换成 '_'。
#
# 为什么必须在 WSL 里做：
#   Windows 的 Python 看不到这种软链（is_symlink() 返回 False，读会失败），
#   shutil.make_archive 会**静默跳过**它们——包里就少了 work/libc-2.27/libc.so.6。
#   含 ':' 的文件名在 Windows 上是非法字符，同样会被静默丢掉。
#
# 用法: bash sanitize-tree.sh <目录>
set -eu

ROOT="${1:?用法: bash sanitize-tree.sh <目录>}"
[ -d "$ROOT" ] || { echo "目录不存在: $ROOT" >&2; exit 1; }
cd "$ROOT"

links=0
while IFS= read -r -d '' l; do
  target="$(readlink -f "$l" || true)"
  if [ -n "$target" ] && [ -f "$target" ]; then
    rm -f "$l"
    cp -p "$target" "$l"
    links=$((links + 1))
  else
    echo "[sanitize] 跳过坏软链: $l" >&2
    rm -f "$l"
  fi
done < <(find . -type l -print0)

renamed=0
while IFS= read -r -d '' f; do
  dir="$(dirname "$f")"
  base="$(basename "$f")"
  new="${base//:/_}"
  mv -n "$f" "$dir/$new"
  renamed=$((renamed + 1))
done < <(find . -name '*:*' -print0)

echo "[sanitize] 实体化软链 $links 个，重命名含冒号文件 $renamed 个"
