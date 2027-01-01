#!/bin/bash
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
LOCAL_BIN="$ROOT/bin/macos"
RAMDISK_DIR="${RAMDISK_DIR:-$ROOT/resources/ramdisk/dist}"

GASTER_BIN="$LOCAL_BIN/gaster"
IRECOVERY_BIN="$LOCAL_BIN/irecovery"

CHECK_ONLY=0
usage() {
    cat <<'EOF'
用法: ./shs/boot-ramdisk.sh [选项]

使用本项目内置 bin/macos/{gaster,irecovery} 与 resources/ramdisk/*.img4
直接引导本地 12.3.1 SSH Ramdisk（不依赖外部 SSHRD_Script_arm64）。

选项:
  --ramdisk-dir DIR   覆盖本地 ramdisk 镜像目录（默认 resources/ramdisk/dist）
  --check             仅检查工具与本地 ramdisk 镜像完整性，不执行引导
  -h, --help          显示本帮助
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --ramdisk-dir)
            RAMDISK_DIR="${2:-}"
            shift 2
            ;;
        --check)
            CHECK_ONLY=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "[ERR] 未知参数: $1" >&2
            usage
            exit 1
            ;;
    esac
done

for tool in "$GASTER_BIN" "$IRECOVERY_BIN"; do
    if [[ ! -x "$tool" ]]; then
        echo "[ERR] 缺少本地工具: $tool" >&2
        exit 1
    fi
done

for img in iBSS.img4 iBEC.img4 ramdisk.img4 devicetree.img4 trustcache.img4 kernelcache.img4; do
    if [[ ! -f "$RAMDISK_DIR/$img" ]]; then
        echo "[ERR] 缺少本地 ramdisk 镜像: $RAMDISK_DIR/$img" >&2
        exit 1
    fi
done

VER="$(cat "$RAMDISK_DIR/version" 2>/dev/null || echo unknown)"
echo "[OK] 本地 ramdisk 镜像就绪 (version=$VER, dir=$RAMDISK_DIR)"

if [[ "$CHECK_ONLY" -eq 1 ]]; then
    "$IRECOVERY_BIN" -q 2>/dev/null || echo "[INFO] 当前未检测到处于 DFU/Recovery 模式的设备。"
    exit 0
fi

wait_mode() {
    local want="$1"
    local label="$2"
    local tries=0
    while ! ("$IRECOVERY_BIN" -q 2>/dev/null | grep -q "MODE: $want"); do
        tries=$((tries + 1))
        if [[ "$tries" -eq 1 ]]; then
            echo "[INFO] 等待设备进入 $want 模式 ($label)..."
        elif [[ "$tries" -eq 15 ]]; then
            echo "[WARN] 长时间未检测到 $want 模式，如卡住请重插数据线或重新进入 DFU。"
        fi
        sleep 1
    done
}

# 1) 等待 DFU 并执行本地 gaster pwn + reset (A10 必需)
wait_mode "DFU" "请先手动将 iPod touch 7 进入 DFU 模式"
Q_OUT="$("$IRECOVERY_BIN" -q 2>/dev/null || true)"
CPID="$(echo "$Q_OUT" | awk '/^CPID:/ {print $2}')"
MODEL="$(echo "$Q_OUT" | awk '/^MODEL:/ {print $2}')"
PWND="$(echo "$Q_OUT" | awk '/^PWND:/ {print $2}')"
echo "[OK] 检测到设备: CPID=$CPID MODEL=$MODEL PWND=${PWND:-none}"

if [[ -z "$PWND" ]]; then
    echo "[1/8] 执行本地 gaster pwn..."
    "$GASTER_BIN" pwn
else
    echo "[1/8] 设备已处于 pwnDFU ($PWND)，跳过 gaster pwn"
fi
echo "[2/8] 执行本地 gaster reset (A10 USB 复位)..."
"$GASTER_BIN" reset

# 2) iBSS -> Recovery
echo "[3/8] 发送本地 iBSS.img4..."
"$IRECOVERY_BIN" -f "$RAMDISK_DIR/iBSS.img4"
sleep 2
wait_mode "Recovery" "iBSS 启动后"

# 3) iBEC + go -> Recovery
echo "[4/8] 发送本地 iBEC.img4 并执行 go..."
"$IRECOVERY_BIN" -f "$RAMDISK_DIR/iBEC.img4"
"$IRECOVERY_BIN" -c "go"
sleep 2
wait_mode "Recovery" "iBEC 启动后"

# 4) Logo (可选)
if [[ -f "$RAMDISK_DIR/logo.img4" ]]; then
    echo "[5/8] 发送本地 logo.img4..."
    "$IRECOVERY_BIN" -f "$RAMDISK_DIR/logo.img4"
    "$IRECOVERY_BIN" -c "setpicture 0x1"
else
    echo "[5/8] 跳过 logo.img4（不存在）"
fi

# 5) Ramdisk
echo "[6/8] 发送本地 ramdisk.img4..."
"$IRECOVERY_BIN" -f "$RAMDISK_DIR/ramdisk.img4"
"$IRECOVERY_BIN" -c "ramdisk"

# 6) DeviceTree + TrustCache
echo "[7/8] 发送本地 devicetree.img4 与 trustcache.img4..."
"$IRECOVERY_BIN" -f "$RAMDISK_DIR/devicetree.img4"
"$IRECOVERY_BIN" -c "devicetree"
"$IRECOVERY_BIN" -f "$RAMDISK_DIR/trustcache.img4"
"$IRECOVERY_BIN" -c "firmware"

# 7) KernelCache + bootx
echo "[8/8] 发送本地 kernelcache.img4 并执行 bootx..."
"$IRECOVERY_BIN" -f "$RAMDISK_DIR/kernelcache.img4"
"$IRECOVERY_BIN" -c "bootx"

echo "[DONE] 本地 SSH Ramdisk 引导已发送！等待约 10-15 秒即可运行 ./ipod7-ios10.sh inject"
