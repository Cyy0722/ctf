#!/bin/bash
# 取 bionic（gcc-8）时代的 libstdc++ / libgcc_s / libm 等，放进 libc 目录，
# 让绑定了 glibc 2.27 的 C++ 题目能跑起来。
#
# 安全：全走 HTTPS，且每份 deb 都校验 sha256（哈希钉在下面）。校验不过直接退出，
#       不会把来路不明的 libc/ld 绑到题目二进制上——那种东西一跑就是 RCE。
#
# 用法: bash fetch-bionic-libs.sh <目标目录>
set -e

DST="${1:?用法: bash fetch-bionic-libs.sh <目标目录>}"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
cd "$WORK"

BASE=https://archive.ubuntu.com/ubuntu/pool/main
STD=libstdc++6_8.4.0-1ubuntu1~18.04_amd64.deb
GCC=libgcc1_8.4.0-1ubuntu1~18.04_amd64.deb
LIBC6=libc6_2.27-3ubuntu1.6_amd64.deb

SHA_STD=4dbd1ffa20011329608f584ff329a10507cfa78c3f76fa34e6f479f9680b64f4
SHA_GCC=116dadf4ceaba7150eb46a6598dd3defa62b1b2a6578fb494f4c932878634994
SHA_LIBC6=5b813d4512491cd8fb30b2eb9192349ee75ffe3c9f21ae136cc7b2429f70c3b2

fetch() {   # fetch <url> <文件名> <期望 sha256>
  local url="$1" name="$2" want="$3" got
  echo "[fetch] 下载 $name"
  curl -fsSL -o "$name" "$url"
  got="$(sha256sum "$name" | cut -d' ' -f1)"
  if [ "$got" != "$want" ]; then
    echo "[fetch] 校验失败：$name"
    echo "        期望 $want"
    echo "        实际 $got"
    echo "        可能被篡改或镜像更新；确认来源后手动更新脚本里的哈希再重试。"
    exit 1
  fi
  echo "[fetch] $name 校验通过"
}

fetch "$BASE/g/gcc-8/$STD"   "$STD"   "$SHA_STD"
fetch "$BASE/g/gcc-8/$GCC"   "$GCC"   "$SHA_GCC"
fetch "$BASE/g/glibc/$LIBC6" "$LIBC6" "$SHA_LIBC6"

mkdir -p x y
dpkg-deb -x "$STD" x
dpkg-deb -x "$GCC" x
dpkg-deb -x "$LIBC6" y

STD_SO=x/usr/lib/x86_64-linux-gnu/libstdc++.so.6.0.25
GCC_SO=x/lib/x86_64-linux-gnu/libgcc_s.so.1
for f in "$STD_SO" "$GCC_SO"; do
  [ -f "$f" ] || { echo "[fetch] 缺少 $f"; exit 1; }
done

mkdir -p "$DST"
cp "$STD_SO" "$DST/libstdc++.so.6"
cp "$GCC_SO" "$DST/libgcc_s.so.1"

# libstdc++ 依赖 libm/libpthread/libdl/librt，必须同源（系统版要求更高 glibc）
L=y/lib/x86_64-linux-gnu
for pair in "libm-2.27.so:libm.so.6" "libpthread-2.27.so:libpthread.so.0" \
            "libdl-2.27.so:libdl.so.2" "librt-2.27.so:librt.so.1"; do
  src="${pair%%:*}"; dst="${pair##*:}"
  if [ -f "$L/$src" ]; then cp "$L/$src" "$DST/$dst"; echo "[fetch] $dst"; fi
done
[ -f "$L/libc-2.27.so" ] && cp "$L/libc-2.27.so" "$DST/libc-2.27.so"
[ -f "$L/ld-2.27.so" ] && cp "$L/ld-2.27.so" "$DST/ld-2.27.so"

echo "[fetch] 结果:"
ls -la "$DST/libstdc++.so.6" "$DST/libgcc_s.so.1"
echo "[fetch] libstdc++ 所需 GLIBC 版本上限:"
strings "$STD_SO" | grep -o 'GLIBC_2\.[0-9]*' | sort -u -V | tail -3
