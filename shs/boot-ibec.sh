#!/bin/bash
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
LOCAL_BIN="$ROOT/bin/macos"
WORK="$ROOT/.work/ibec-14G60"

GASTER_BIN="$LOCAL_BIN/gaster"
IRECOVERY_BIN="$LOCAL_BIN/irecovery"

DO_BUILD=0
CHECK_ONLY=0
CUSTOM_BOOT_ARGS=""

usage() {
    cat <<'EOF'
用法: ./boot-ibec.sh [选项]

使用 gaster + 12.3.1 iBSS + 12.3.1 iBEC 直接引导 N112AP iOS 10.3.3 (SEPless 模式)。

选项:
  --build             引导前先重新生成 iBSS / iBEC / DeviceTree / KernelCache img4
  --boot-args STR     覆盖 iBEC 内置启动参数（自动触发重新打包）
  --check             仅检查依赖工具、镜像完整性与设备模式，不执行引导
  -h, --help          显示本帮助

示例:
  ./boot-ibec.sh --build
  ./boot-ibec.sh
  ./boot-ibec.sh --boot-args "rd=disk0s1s1 -v keepsyms=1 debug=0x2014e wdt=-1"
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --build)
            DO_BUILD=1
            shift
            ;;
        --check)
            CHECK_ONLY=1
            shift
            ;;
        --boot-args)
            CUSTOM_BOOT_ARGS="${2:-}"
            DO_BUILD=1
            shift 2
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

if [[ "$DO_BUILD" -eq 1 || ! -f "$WORK/BootManifest.json" ]]; then
    echo "[INFO] 正在构建 12.3.1 iBSS/iBEC + 10.3.3 SEPless 引导镜像..."
    if [[ -n "$CUSTOM_BOOT_ARGS" ]]; then
        python3 "$ROOT/resources/py/build_ibec_boot.py" --work-dir "$WORK" --boot-args "$CUSTOM_BOOT_ARGS" >/dev/null
    else
        python3 "$ROOT/resources/py/build_ibec_boot.py" --work-dir "$WORK" >/dev/null
    fi
fi

if [[ "$CHECK_ONLY" -eq 1 ]]; then
    python3 "$ROOT/resources/py/build_ibec_boot.py" --work-dir "$WORK" --check
    "$IRECOVERY_BIN" -q 2>/dev/null || echo "[INFO] 当前未检测到处于 DFU/Recovery 模式的设备。"
    exit 0
fi

python3 "$ROOT/resources/py/build_ibec_boot.py" --work-dir "$WORK" --check >/dev/null
echo "[OK] 引导镜像校验通过 ($WORK)"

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

# 1) 确认 DFU 状态并执行 gaster pwn + gaster reset (A10 必需)
wait_mode "DFU" "请先手动将 iPod touch 7 进入 DFU 模式"
Q_OUT="$("$IRECOVERY_BIN" -q 2>/dev/null || true)"
CPID="$(echo "$Q_OUT" | awk '/^CPID:/ {print $2}')"
MODEL="$(echo "$Q_OUT" | awk '/^MODEL:/ {print $2}')"
PWND="$(echo "$Q_OUT" | awk '/^PWND:/ {print $2}')"
echo "[OK] 检测到设备: CPID=$CPID MODEL=$MODEL PWND=${PWND:-none}"

if [[ -z "$PWND" ]]; then
    echo "[1/6] 执行 gaster pwn..."
    "$GASTER_BIN" pwn
else
    echo "[1/6] 设备已处于 pwnDFU ($PWND)，跳过 gaster pwn"
fi
echo "[2/6] 执行 gaster reset (A10 USB 复位)..."
"$GASTER_BIN" reset

# 2) 发送 12.3.1 iBSS -> A10 上会进入 Recovery 模式
echo "[3/6] 发送 12.3.1 iBSS..."
"$IRECOVERY_BIN" -f "$WORK/iBSS.n112.img4"
sleep 2
wait_mode "Recovery" "iBSS 启动后"

# 3) 发送 12.3.1 iBEC 并执行 go (A10 必需)
echo "[4/6] 发送 12.3.1 iBEC 并执行 go..."
"$IRECOVERY_BIN" -f "$WORK/iBEC.n112.14G60.img4"
"$IRECOVERY_BIN" -c "go"
sleep 2
wait_mode "Recovery" "iBEC 启动后"

# 4) 加载 10.3.3 N112AP DeviceTree
echo "[5/6] 发送 N112AP 10.3.3 DeviceTree..."
"$IRECOVERY_BIN" -f "$WORK/DeviceTree.n112ap.14G60.img4"
"$IRECOVERY_BIN" -c "devicetree"

# 5) 加载 10.3.3 SEPless KernelCache 并执行 bootx
echo "[6/6] 发送 10.3.3 SEPless KernelCache 并执行 bootx..."
"$IRECOVERY_BIN" -f "$WORK/kernelcache.n112.14G60.ibec.img4"
"$IRECOVERY_BIN" -c "bootx"

echo "[DONE] bootx 已发送，请观察设备屏幕 verbose 输出。"
