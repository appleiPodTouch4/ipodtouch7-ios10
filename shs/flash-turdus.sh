#!/bin/bash
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
IPSW="$ROOT/dist/iPod9,1_10.3.3_14G60_turdus.ipsw"
BASE_12_IPSW="$ROOT/ipsw/iPodtouch_12.3.1_16F8202_Restore.ipsw"
TURDUS_DIR="${TURDUS_DIR:-}"
MODE=""
EXTRA_ARGS=()

usage() {
    cat <<'EOF'
用法: ./flash-turdus.sh [模式] [选项]

模式 (必选其一):
  --check          检查定制 IPSW、turdus_merula 路径与设备 DFU 状态
  --download       从官方 sep.lol 下载并解压最新版 turdus_merula 到 turdus_merula/
  --pwn            使用 turdusra1n -D 让设备进入恢复用 pwned DFU 模式
  --restore        使用 turdus_merula 刷写 dist/iPod9,1_10.3.3_14G60_turdus.ipsw
  --boot           使用 turdusra1n 引导已刷入的定制系统 (每次重启需执行)
  --boot-verbose   使用 turdusra1n -V -e "keepsyms=1" 直接执行 verbose 引导
  --baseline-12    使用官方 12.3.1 IPSW 验证 turdus_merula 在本机上的基线通路

选项:
  --turdus-dir DIR 指定 turdus_merula 解压目录 (也可通过环境变量 TURDUS_DIR 传入)
  --ipsw PATH      覆盖要刷写的 IPSW 路径
  --skip-pwn       跳过 --restore 前的自动 turdusra1n -D 检查
  --delay SEC      --boot-verbose 进入 pongoOS 后等待秒数 (默认 2)
  -h, --help       显示本帮助

示例:
  TURDUS_DIR=~/Downloads/turdus_merula ./flash-turdus.sh --check
  ./flash-turdus.sh --pwn
  ./flash-turdus.sh --restore
  ./flash-turdus.sh --boot -V
  ./flash-turdus.sh --boot-verbose
EOF
}

SKIP_PWN=0
BOOT_DELAY="${BOOT_DELAY:-2}"
PONGOTERM_BIN="${PONGOTERM_BIN:-/Users/mry0000/Desktop/a11-lineageOS/bin/pongoterm}"
while [[ $# -gt 0 ]]; do
    case "$1" in
        --check|--download|--pwn|--restore|--boot|--boot-verbose|--baseline-12)
            MODE="$1"
            shift
            ;;
        --skip-pwn)
            SKIP_PWN=1
            shift
            ;;
        --delay)
            BOOT_DELAY="${2:-2}"
            shift 2
            ;;
        --turdus-dir)
            TURDUS_DIR="${2:-}"
            shift 2
            ;;
        --ipsw)
            IPSW="${2:-}"
            shift 2
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            EXTRA_ARGS+=("$1")
            shift
            ;;
    esac
done

if [[ -z "$MODE" ]]; then
    usage
    exit 1
fi

TURDUS_DEFAULT_DIR="$ROOT/turdus_merula"
TURDUS_FALLBACK_URL="https://sep.lol/files/releases/v1.3r3/721382e5b616c761ecf15ae315aa812def9fc9d6c91d05d75d0322f4606fd8d4cfff8144d33a7e7e703b50096a7c411a/turdus_m3rula_v1.3_1fc7203b_macosx.tar.gz"

download_turdus() {
    local dst="$TURDUS_DEFAULT_DIR"
    echo "[INFO] 本地未找到 turdus_merula，正在从 https://sep.lol 自动下载 macOS 版本..." >&2
    local url=""
    url="$(curl -fsSL --max-time 15 https://sep.lol 2>/dev/null | grep -oE 'https://sep\.lol/files/releases/[^"'\'' ]*_macosx\.tar\.gz' | head -n 1 || true)"
    if [[ -z "$url" ]]; then
        url="$TURDUS_FALLBACK_URL"
    fi
    echo "[INFO] 下载地址: $url" >&2
    local tmp_dir
    tmp_dir="$(mktemp -d /tmp/turdus_dl.XXXXXX)"
    local tgz="$tmp_dir/turdus_merula.tar.gz"
    if ! curl -fL --progress-bar "$url" -o "$tgz"; then
        rm -rf "$tmp_dir"
        echo "[ERR] 下载 turdus_merula 失败，请检查网络或手动从 https://sep.lol 下载。" >&2
        return 1
    fi
    mkdir -p "$tmp_dir/extract"
    tar -xzf "$tgz" -C "$tmp_dir/extract"
    # 找到包含 bin/turdus_merula 或 turdus_merula 的实际目录，避免套壳或目录名带 .tar
    local src_root=""
    src_root="$(find "$tmp_dir/extract" -maxdepth 3 -name "turdus_merula" -type f | head -n 1 | xargs -I{} dirname "{}")"
    if [[ "$(basename "$src_root")" == "bin" ]]; then
        src_root="$(dirname "$src_root")"
    fi
    if [[ -z "$src_root" || ! -d "$src_root" ]]; then
        rm -rf "$tmp_dir"
        echo "[ERR] 解压后未找到 turdus_merula 可执行文件。" >&2
        return 1
    fi
    rm -rf "$dst"
    mv "$src_root" "$dst"
    rm -rf "$tmp_dir"
    chmod +x "$dst"/bin/turdus* "$dst"/turdus* 2>/dev/null || true
    xattr -dr com.apple.quarantine "$dst" 2>/dev/null || true
    echo "[OK] 已下载并解压到: $dst" >&2
}

find_turdus_bin() {
    local name="$1"
    local allow_download="${2:-1}"
    if [[ -n "$TURDUS_DIR" ]]; then
        for cand in "$TURDUS_DIR/$name" "$TURDUS_DIR/bin/$name"; do
            if [[ -x "$cand" ]]; then
                echo "$cand"
                return 0
            fi
        done
    fi
    # 仅优先使用当前项目目录内的 turdus_merula，不再误捡桌面上的旧目录
    for cand in \
        "$TURDUS_DEFAULT_DIR/$name" \
        "$TURDUS_DEFAULT_DIR/bin/$name" \
        "$ROOT"/turdus*/"$name" \
        "$ROOT"/turdus*/bin/"$name"; do
        if [[ -x "$cand" ]]; then
            echo "$cand"
            return 0
        fi
    done
    if command -v "$name" >/dev/null 2>&1; then
        command -v "$name"
        return 0
    fi
    if [[ "$allow_download" -eq 1 ]]; then
        download_turdus || return 1
        for cand in "$TURDUS_DEFAULT_DIR/$name" "$TURDUS_DEFAULT_DIR/bin/$name"; do
            if [[ -x "$cand" ]]; then
                echo "$cand"
                return 0
            fi
        done
    fi
    return 1
}

check_dfu() {
    local require_clean="${1:-0}"
    if system_profiler SPUSBDataType 2>/dev/null | grep -q "DFU Mode"; then
        local irec="$ROOT/bin/macos/irecovery"
        if [[ "$require_clean" -eq 1 && -x "$irec" ]]; then
            local pwnd
            pwnd="$("$irec" -q 2>/dev/null | awk '/^PWND:/ {print $2}' || true)"
            if [[ -n "$pwnd" ]]; then
                echo "[WARN] 检测到设备当前处于已被 pwn 的 DFU 模式 (PWND: ${pwnd}，例如刚执行过 gaster / decrypt-iboot)。" >&2
                echo "[WARN] turdusra1n 需要干净的原生 DFU 模式，否则会报 ERROR_CODE: 15 (unknown pwned DFU)。" >&2
                echo "[INFO] 请手动重新进入干净的 DFU 模式（长按电源键 + 音量减键约 8 秒黑屏后，松开电源键继续按住音量减键约 8 秒），" >&2
                echo "       然后再重新执行 ./ipod7-ios10.sh flash。" >&2
                return 2
            fi
        fi
        echo "[OK] 检测到设备已处于 DFU 模式"
        return 0
    else
        echo "[WARN] 未检测到处于 DFU 模式的设备。请先将 iPod touch 7 手动进入 DFU 模式。"
        return 1
    fi
}

check_boot_mode() {
    local usb
    usb=$(system_profiler SPUSBDataType 2>/dev/null || true)
    if echo "$usb" | grep -q "DFU Mode"; then
        echo "[OK] 检测到设备处于 DFU 模式"
        return 0
    elif echo "$usb" | grep -q "Recovery Mode"; then
        echo "[OK] 检测到设备处于恢复模式 (turdusra1n 将引导进入 DFU helper)"
        return 0
    else
        echo "[WARN] 未检测到处于 DFU 或恢复模式的设备。"
        return 1
    fi
}

check_ipsw_meta() {
    local target="$1"
    if [[ ! -f "$target" ]]; then
        echo "[ERR] 找不到 IPSW: $target" >&2
        return 1
    fi
    if [[ ! -r "$target" ]]; then
        echo "[INFO] 检测到 $target 仅 root 可读，正在尝试放开读权限..."
        sudo chmod 644 "$target"
    fi
    if [[ "$target" == "$IPSW" ]]; then
        python3 "$ROOT/resources/py/build_turdus_ipsw.py" --out "$target" --check
        local root_fixed
        root_fixed=$(python3 -c '
import json, sys, zipfile
with zipfile.ZipFile(sys.argv[1]) as z:
    info = json.loads(z.read("TurdusBuildInfo.json"))
print("true" if info.get("rootfs", {}).get("ownership_fixed_with_root") else "false")
' "$target")
        if [[ "$root_fixed" != "true" ]]; then
            echo "[WARN] 当前定制 IPSW 的 RootFS 新增文件属主尚未以 root (0:0) 修复。"
            echo "       正式刷机前建议先执行: sudo python3 resources/py/build_turdus_ipsw.py --sudo"
        else
            echo "[OK] RootFS 新增文件属主已按 root (0:0) 修复"
        fi
    else
        echo "[OK] 基线 IPSW 就绪: $target"
    fi
}

if [[ "$MODE" == "--download" ]]; then
    download_turdus
    exit 0
fi

if [[ "$MODE" == "--check" ]]; then
    check_ipsw_meta "$IPSW"
    if TM_BIN=$(find_turdus_bin turdus_merula 0); then
        echo "[OK] 找到 turdus_merula: $TM_BIN"
    else
        echo "[WARN] 未找到 turdus_merula（执行 ./ipod7-ios10.sh flash 或 ./shs/flash-turdus.sh --download 将自动下载）"
    fi
    if TR_BIN=$(find_turdus_bin turdusra1n 0); then
        echo "[OK] 找到 turdusra1n: $TR_BIN"
    else
        echo "[WARN] 未找到 turdusra1n"
    fi
    check_dfu || true
    exit 0
fi

if [[ "$MODE" == "--pwn" ]]; then
    TR_BIN=$(find_turdus_bin turdusra1n) || {
        echo "[ERR] 未找到 turdusra1n。" >&2
        exit 1
    }
    check_dfu 1 || exit 1
    echo "[INFO] 正在执行: $TR_BIN -D"
    exec "$TR_BIN" -D ${EXTRA_ARGS[@]+"${EXTRA_ARGS[@]}"}
fi

if [[ "$MODE" == "--restore" || "$MODE" == "--baseline-12" ]]; then
    TARGET_IPSW="$IPSW"
    EXTRA_FLAG=""
    if [[ "$MODE" == "--baseline-12" ]]; then
        TARGET_IPSW="$BASE_12_IPSW"
    fi

    check_ipsw_meta "$TARGET_IPSW"
    TM_BIN=$(find_turdus_bin turdus_merula) || {
        echo "[ERR] 未找到 turdus_merula。请从 https://sep.lol 下载，然后用 --turdus-dir 指定目录。" >&2
        exit 1
    }
    TR_BIN=$(find_turdus_bin turdusra1n) || {
        echo "[ERR] 未找到 turdusra1n。" >&2
        exit 1
    }
    if [[ "$SKIP_PWN" -eq 0 ]]; then
        check_dfu 1 || exit 1
    else
        check_dfu 0 || exit 1
    fi

    TM_WORK="$(cd -- "$(dirname -- "$TM_BIN")" && pwd)"
    # 若二进制位于 bin/ 子目录，切换到其上层目录以便生成 image4/
    if [[ "$(basename "$TM_WORK")" == "bin" ]]; then
        TM_WORK="$(dirname "$TM_WORK")"
    fi

    echo "[INFO] 工作目录: $TM_WORK"
    cd "$TM_WORK"
    if [[ "$SKIP_PWN" -eq 0 ]]; then
        echo "[INFO] 正在使用 turdusra1n -D 进入恢复用 pwned DFU..."
        "$TR_BIN" -D
        sleep 2
    fi
    echo "[INFO] 即将执行: $TM_BIN -o $EXTRA_FLAG $TARGET_IPSW ${EXTRA_ARGS[*]:-}"
    if [[ -n "$EXTRA_FLAG" ]]; then
        exec "$TM_BIN" -o "$EXTRA_FLAG" "$TARGET_IPSW" ${EXTRA_ARGS[@]+"${EXTRA_ARGS[@]}"}
    else
        exec "$TM_BIN" -o "$TARGET_IPSW" ${EXTRA_ARGS[@]+"${EXTRA_ARGS[@]}"}
    fi
fi

if [[ "$MODE" == "--boot" || "$MODE" == "--boot-verbose" ]]; then
    TR_BIN=$(find_turdus_bin turdusra1n) || {
        echo "[ERR] 未找到 turdusra1n。请先安装 turdus_merula 工具包并用 --turdus-dir 指定目录。" >&2
        exit 1
    }
    check_boot_mode || exit 1

    TM_WORK="$(cd -- "$(dirname -- "$TR_BIN")" && pwd)"
    if [[ "$(basename "$TM_WORK")" == "bin" ]]; then
        TM_WORK="$(dirname "$TM_WORK")"
    fi
    IMG4_DIR="$TM_WORK/image4"
    if [[ ! -d "$IMG4_DIR" ]]; then
        echo "[ERR] 未找到 $IMG4_DIR，请先完成一次 --restore。" >&2
        exit 1
    fi

    IBOOT_IMG4=$(ls -t "$IMG4_DIR"/*iBoot*.img4 2>/dev/null | head -n 1 || true)
    SIGNED_SEP=$(ls -t "$IMG4_DIR"/*signed-SEP*.img4 2>/dev/null | head -n 1 || true)
    TARGET_SEP=$(ls -t "$IMG4_DIR"/*SEP*.im4p 2>/dev/null | head -n 1 || true)

    if [[ -z "$IBOOT_IMG4" || -z "$SIGNED_SEP" || -z "$TARGET_SEP" ]]; then
        echo "[ERR] 在 $IMG4_DIR 中未找到完整的 iBoot.img4 / signed-SEP.img4 / SEP.im4p" >&2
        ls -la "$IMG4_DIR" >&2 || true
        exit 1
    fi

    echo "[INFO] 使用镜像:"
    echo "  iBoot:      $IBOOT_IMG4"
    echo "  signed-SEP: $SIGNED_SEP"
    echo "  target-SEP: $TARGET_SEP"
    TR_ARGS=()
    if [[ "$MODE" == "--boot-verbose" ]]; then
        TR_ARGS+=(-V -e "keepsyms=1 debug=0x14e wdt=-1")
    fi
    set +e
    "$TR_BIN" -t "$IBOOT_IMG4" -i "$SIGNED_SEP" -p "$TARGET_SEP" ${TR_ARGS[@]+"${TR_ARGS[@]}"} ${EXTRA_ARGS[@]+"${EXTRA_ARGS[@]}"}
    rc=$?
    set -e
    if [[ "$rc" -ne 0 ]]; then
        echo "[WARN] turdusra1n 退出码为 $rc。若刚通过 DFU helper 进入 DFU 后触发 ERROR_CODE: 29，" >&2
        echo "       请直接重新执行 ./flash-turdus.sh --boot-verbose（从当前恢复模式或重新手动进入 DFU）。" >&2
        exit "$rc"
    fi
fi
