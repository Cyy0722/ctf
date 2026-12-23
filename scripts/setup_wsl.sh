#!/bin/sh
# 给 WSL(Ubuntu) 安装 pwn 常用工具（可选：不装也能用 zc 内置工具 + zc_pwn 备用库）。
# 用法（在 Windows 终端）：wsl.exe -e sh /mnt/d/zc/scripts/setup_wsl.sh
set -e

echo "[*] Python: $(python3 --version 2>&1)"

if python3 -c "import pwn" >/dev/null 2>&1; then
  echo "[=] pwntools 已安装"
else
  echo "[*] 安装 pwntools / ROPgadget / ropper ..."
  if ! python3 -m pip install --user --break-system-packages "pwntools==4.15.1" "ROPgadget==7.7" "ropper==1.13.13" 2>/dev/null; then
    if ! python3 -m pip install --user "pwntools==4.15.1" "ROPgadget==7.7" "ropper==1.13.13"; then
      echo "[!] pip 安装失败：可以只依赖 zc 内置工具与 zc_pwn 备用库"
      exit 1
    fi
  fi
fi

python3 - <<'PY'
for mod in ("pwn", "capstone", "elftools"):
    try:
        __import__(mod)
        print("[OK] import", mod)
    except Exception as e:
        print("[!!] import", mod, "failed:", e)
PY

echo "[*] 检查系统工具:"
for t in gdb objdump readelf checksec one_gadget gcc patchelf nc; do
  if command -v "$t" >/dev/null 2>&1; then echo "  OK   $t"; else echo "  MISS $t"; fi
done
echo "[*] 完成。回到 Windows 跑: python -m zc doctor"
