#!/bin/bash
# 取三份 deb（HTTPS）并打印 sha256，用于把哈希钉进 fetch-bionic-libs.sh
set -e
DST=/tmp/debtmp
mkdir -p "$DST"
cd "$DST"
BASE=https://archive.ubuntu.com/ubuntu/pool/main
for p in g/gcc-8/libstdc++6_8.4.0-1ubuntu1~18.04_amd64.deb \
         g/gcc-8/libgcc1_8.4.0-1ubuntu1~18.04_amd64.deb \
         g/glibc/libc6_2.27-3ubuntu1.6_amd64.deb; do
  n=$(basename "$p")
  curl -sSL -o "$n" "$BASE/$p"
  printf '%s  %s\n' "$(sha256sum "$n" | cut -d' ' -f1)" "$n"
done
