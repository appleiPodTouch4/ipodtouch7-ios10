#!/bin/bash
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
LOCAL_BIN="$ROOT/bin/macos"
ASSET_DIR="$ROOT/resources/ramdisk"
OUT_DIR="${RAMDISK_OUT_DIR:-$ASSET_DIR/dist}"
IPSW_12="${IPSW_12:-$ROOT/ipsw/iPodtouch_12.3.1_16F8202_Restore.ipsw}"

GASTER="$LOCAL_BIN/gaster"
IMG4="$LOCAL_BIN/img4"
IMG4TOOL="$LOCAL_BIN/img4tool"
IBOOT_PATCHER="$LOCAL_BIN/iBoot64Patcher"
KPF="$LOCAL_BIN/KPlooshFinder"
KDIFF="$LOCAL_BIN/kerneldiff"
GTAR="$LOCAL_BIN/gtar"

SHSH="$ASSET_DIR/0x8010.shsh2"
BOOTLOGO="$ASSET_DIR/bootlogo.im4p"
SSHTAR="$ASSET_DIR/ssh.tar.gz"

usage() {
    cat <<'EOF'
用法: ./shs/build-ramdisk.sh [选项]

使用本项目内置工具与资源（ipsw/12.3.1 + resources/ramdisk/{0x8010.shsh2,bootlogo.im4p,ssh.tar.gz}），
自动构建 N112AP 12.3.1 SSH Ramdisk 全部产物到 resources/ramdisk/dist/。

注意:
  解密 12.3.1 iBSS / iBEC 需要设备处于 DFU 模式（若 resources/ramdisk/dist/{iBSS,iBEC}.img4 已存在，
  可通过 --skip-iboot 跳过硬件解密，纯离线构建其余 ramdisk/kernel/devicetree/trustcache/logo 镜像）。

选项:
  --skip-iboot        复用已存在的 resources/ramdisk/dist/{iBSS,iBEC}.img4，不连设备解密
  --out-dir DIR       指定输出目录（默认 resources/ramdisk/dist）
  -h, --help          显示本帮助
EOF
}

SKIP_IBOOT=0
while [[ $# -gt 0 ]]; do
    case "$1" in
        --skip-iboot) SKIP_IBOOT=1; shift ;;
        --out-dir) OUT_DIR="${2:-}"; shift 2 ;;
        -h|--help) usage; exit 0 ;;
        *) echo "[ERR] 未知参数: $1" >&2; usage; exit 1 ;;
    esac
done

[[ -f "$IPSW_12" ]] || { echo "[ERR] 缺少 12.3.1 IPSW: $IPSW_12" >&2; exit 1; }
for tool in "$GASTER" "$IMG4" "$IMG4TOOL" "$IBOOT_PATCHER" "$KPF" "$KDIFF" "$GTAR"; do
    [[ -x "$tool" ]] || { echo "[ERR] 缺少本地工具: $tool" >&2; exit 1; }
done
for asset in "$SHSH" "$BOOTLOGO" "$SSHTAR"; do
    [[ -f "$asset" ]] || { echo "[ERR] 缺少本地 Ramdisk 素材: $asset" >&2; exit 1; }
done

TMP_DIR="$(mktemp -d /tmp/ipod7_build_rd.XXXXXX)"
MNT_DIR="$TMP_DIR/mnt_rd"
cleanup() {
    if [[ -d "$MNT_DIR" ]] && mount | grep -q " on $MNT_DIR "; then
        hdiutil detach -force "$MNT_DIR" >/dev/null 2>&1 || true
    fi
    rm -rf "$TMP_DIR"
}
trap cleanup EXIT

mkdir -p "$OUT_DIR" "$MNT_DIR"

echo "[1/7] 从 resources/ramdisk/0x8010.shsh2 提取 IM4M..."
"$IMG4TOOL" -e -s "$SHSH" -m "$TMP_DIR/IM4M" >/dev/null

echo "[2/7] 解析 12.3.1 IPSW 清单并提取组件..."
unzip -p "$IPSW_12" BuildManifest.plist > "$TMP_DIR/BuildManifest.plist"
RD_DMG_PATH="$(/usr/bin/plutil -extract "BuildIdentities.0.Manifest.RestoreRamDisk.Info.Path" raw -o - "$TMP_DIR/BuildManifest.plist")"
TC_PATH="Firmware/${RD_DMG_PATH}.trustcache"
echo "  RestoreRamDisk: $RD_DMG_PATH"
echo "  TrustCache:     $TC_PATH"

unzip -p "$IPSW_12" Firmware/dfu/iBSS.n112.RELEASE.im4p > "$TMP_DIR/iBSS.im4p"
unzip -p "$IPSW_12" Firmware/dfu/iBEC.n112.RELEASE.im4p > "$TMP_DIR/iBEC.im4p"
unzip -p "$IPSW_12" kernelcache.release.n112 > "$TMP_DIR/kernelcache.im4p"
unzip -p "$IPSW_12" Firmware/all_flash/DeviceTree.n112ap.im4p > "$TMP_DIR/devicetree.im4p"
unzip -p "$IPSW_12" "$RD_DMG_PATH" > "$TMP_DIR/ramdisk.im4p"
unzip -p "$IPSW_12" "$TC_PATH" > "$TMP_DIR/trustcache.im4p"

if [[ "$SKIP_IBOOT" -eq 1 && -f "$OUT_DIR/iBSS.img4" && -f "$OUT_DIR/iBEC.img4" ]]; then
    echo "[3/7] 复用已存在的 iBSS.img4 / iBEC.img4 (--skip-iboot)"
else
    echo "[3/7] 使用本地 gaster pwn + decrypt 解密 iBSS / iBEC 并打补丁（请确保设备处于 DFU 模式）..."
    "$GASTER" pwn || true
    "$GASTER" decrypt "$TMP_DIR/iBSS.im4p" "$TMP_DIR/iBSS.dec"
    "$GASTER" decrypt "$TMP_DIR/iBEC.im4p" "$TMP_DIR/iBEC.dec"
    "$IBOOT_PATCHER" "$TMP_DIR/iBSS.dec" "$TMP_DIR/iBSS.patched"
    "$IBOOT_PATCHER" "$TMP_DIR/iBEC.dec" "$TMP_DIR/iBEC.patched" -b "rd=md0 debug=0x2014e -v wdt=-1" -n
    "$IMG4" -i "$TMP_DIR/iBSS.patched" -o "$OUT_DIR/iBSS.img4" -M "$TMP_DIR/IM4M" -A -T ibss
    "$IMG4" -i "$TMP_DIR/iBEC.patched" -o "$OUT_DIR/iBEC.img4" -M "$TMP_DIR/IM4M" -A -T ibec
fi

echo "[4/7] 使用 KPlooshFinder + kerneldiff 修补 12.3.1 Ramdisk KernelCache..."
"$IMG4" -i "$TMP_DIR/kernelcache.im4p" -o "$TMP_DIR/kcache.raw"
"$KPF" "$TMP_DIR/kcache.raw" "$TMP_DIR/kcache.patched"
"$KDIFF" "$TMP_DIR/kcache.raw" "$TMP_DIR/kcache.patched" "$TMP_DIR/kc.bpatch"
"$IMG4" -i "$TMP_DIR/kernelcache.im4p" -o "$OUT_DIR/kernelcache.img4" -M "$TMP_DIR/IM4M" -T rkrn -P "$TMP_DIR/kc.bpatch"

echo "[5/7] 封装 DeviceTree / TrustCache / BootLogo..."
"$IMG4" -i "$TMP_DIR/devicetree.im4p" -o "$OUT_DIR/devicetree.img4" -M "$TMP_DIR/IM4M" -T rdtr
"$IMG4" -i "$TMP_DIR/trustcache.im4p" -o "$OUT_DIR/trustcache.img4" -M "$TMP_DIR/IM4M" -T rtsc
"$IMG4" -i "$BOOTLOGO" -o "$OUT_DIR/logo.img4" -M "$TMP_DIR/IM4M" -A -T logo

echo "[6/7] 解包 RestoreRamDisk 并注入 ssh.tar.gz..."
"$IMG4" -i "$TMP_DIR/ramdisk.im4p" -o "$TMP_DIR/ramdisk.dmg"
hdiutil resize -size 200MB "$TMP_DIR/ramdisk.dmg" >/dev/null
hdiutil attach -mountpoint "$MNT_DIR" "$TMP_DIR/ramdisk.dmg" -owners off -nobrowse -noautoopen >/dev/null
"$GTAR" -x --no-overwrite-dir -f "$SSHTAR" -C "$MNT_DIR/"
hdiutil detach -force "$MNT_DIR" >/dev/null
hdiutil resize -sectors min "$TMP_DIR/ramdisk.dmg" >/dev/null
"$IMG4" -i "$TMP_DIR/ramdisk.dmg" -o "$OUT_DIR/ramdisk.img4" -M "$TMP_DIR/IM4M" -A -T rdsk

echo "[7/7] 写入版本标记并核对产物..."
echo "12.3.1" > "$OUT_DIR/version"
ls -lh "$OUT_DIR"
echo "[OK] 本地 12.3.1 SSH Ramdisk 已构建完成: $OUT_DIR"
