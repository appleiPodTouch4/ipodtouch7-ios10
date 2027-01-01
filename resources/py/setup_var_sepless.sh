#!/bin/bash
set -euo pipefail

HOST="${SSHRD_HOST:-127.0.0.1}"
PORT="${SSHRD_PORT:-2222}"
PASS="${SSHRD_PASS:-alpine}"
SSHPASS_BIN="/Users/mry0000/Desktop/SSHRD_Script_arm64/Darwin/x86_64/sshpass"

MODE=""
CONFIRM_YES=0
PARK_KEYBAGD=0

usage() {
    cat <<'EOF'
用法: ./tools/setup_var_sepless.sh [模式] [选项]

通过已连接的 14.4.1 SSHRD (127.0.0.1:2222) 检查或重建非加密的 /private/var (disk0s1s2)，
用于 iBSS+iBEC SEPless 模式引导 iOS 10.3.3。

模式 (必选其一):
  --inspect        只读检查当前 APFS 容器卷、/mnt1/etc/fstab 与可用工具
  --apply --yes    删除加密的 disk0s1s2 卷，重建为非加密 APFS 卷，复制 /mnt1/private/var，
                   并移除 /mnt1/etc/fstab 中的 protect 挂载项

选项:
  --park-keybagd   与 --apply 联用：将 com.apple.mobile.keybagd.plist 移至 .disabled 备份
  --port PORT      覆盖 SSH 端口 (默认 2222)
  -h, --help       显示本帮助
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --inspect|--apply)
            MODE="$1"
            shift
            ;;
        --yes)
            CONFIRM_YES=1
            shift
            ;;
        --park-keybagd)
            PARK_KEYBAGD=1
            shift
            ;;
        --port)
            PORT="${2:-2222}"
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

if [[ -z "$MODE" ]]; then
    usage
    exit 1
fi

run_ssh() {
    "$SSHPASS_BIN" -p "$PASS" ssh \
        -o StrictHostKeyChecking=no \
        -o UserKnownHostsFile=/dev/null \
        -o ConnectTimeout=5 \
        -p "$PORT" "root@$HOST" "$@"
}

if [[ "$MODE" == "--inspect" ]]; then
    run_ssh /bin/sh -s <<'EOF'
set -e
echo "=== sw_vers ==="
sw_vers || true
echo "=== /dev/disk0s1* ==="
ls -la /dev/disk0s1* || true
echo "=== apfs tools ==="
ls -la /sbin/*apfs* /usr/sbin/*apfs* /usr/local/bin/*apfs* /usr/bin/*apfs* 2>/dev/null || true
echo "=== newfs_apfs usage ==="
/sbin/newfs_apfs -h 2>&1 || true
echo "=== mount ==="
/sbin/mount
mkdir -p /mnt1
if ! /sbin/mount | grep -q ' on /mnt1 '; then
    /sbin/mount_apfs -o rdonly /dev/disk0s1s1 /mnt1
fi
echo "=== /mnt1/etc/fstab ==="
cat /mnt1/etc/fstab || true
echo "=== /mnt1/private/var ==="
ls -la /mnt1/private/var || true
echo "=== keybagd plist ==="
ls -la /mnt1/System/Library/LaunchDaemons/com.apple.mobile.keybagd.plist* 2>/dev/null || true
/sbin/umount /mnt1
EOF
    exit 0
fi

if [[ "$CONFIRM_YES" -ne 1 ]]; then
    echo "[ERR] --apply 会清空并重建 /dev/disk0s1s2 (Data)，必须同时传入 --yes 确认。" >&2
    exit 1
fi

run_ssh /bin/sh -s "$PARK_KEYBAGD" <<'EOF'
set -e
PARK="$1"
echo "[1/5] 校验环境与挂载 /dev/disk0s1s1 -> /mnt1 ..."
sw_vers
if /sbin/mount | grep -q 'disk0s1s2'; then
    /sbin/umount /mnt2 || true
fi
mkdir -p /mnt1 /mnt2
if ! /sbin/mount | grep -q ' on /mnt1 '; then
    /sbin/mount_apfs /dev/disk0s1s1 /mnt1
fi

echo "[2/5] 删除加密的 /dev/disk0s1s2 并重建为非加密 Data APFS 卷..."
if command -v apfs_deletefs >/dev/null 2>&1; then
    apfs_deletefs /dev/disk0s1s2
else
    echo "[ERR] ramdisk 缺少 apfs_deletefs，请先执行 --inspect 查看可用 APFS 工具。" >&2
    exit 1
fi
# -A -i -v Data: 在现有 APFS 容器 /dev/disk0s1 中追加大小写不敏感的非加密卷（不带 -e / 数据保护，与 10.3.3 哈希规则一致）
/sbin/newfs_apfs -A -i -v Data /dev/disk0s1
sleep 1
/sbin/mount_apfs /dev/disk0s1s2 /mnt2
/sbin/mount | grep mnt2

echo "[3/5] 复制 /mnt1/private/var 模板到 /mnt2 ..."
(cd /mnt1/private/var && tar cf - .) | (cd /mnt2 && tar xpf -)
mkdir -p /mnt2/keybags /mnt2/run /mnt2/tmp /mnt2/logs
chmod 1777 /mnt2/tmp

echo "[4/5] 更新 /mnt1/etc/fstab，移除 /private/var 的 protect 标记..."
cp -n /mnt1/etc/fstab /mnt1/etc/fstab.orig 2>/dev/null || true
cat > /mnt1/etc/fstab <<'FSTAB'
/dev/disk0s1s1 / apfs ro 0 1
/dev/disk0s1s2 /private/var apfs rw,nosuid,nodev 0 2
FSTAB
cat /mnt1/etc/fstab

if [ "$PARK" = "1" ]; then
    echo "[4b/5] 暂存 com.apple.mobile.keybagd.plist -> .disabled ..."
    P=/mnt1/System/Library/LaunchDaemons/com.apple.mobile.keybagd.plist
    if [ -f "$P" ]; then
        mv "$P" "$P.disabled"
    fi
fi

echo "[5/5] 同步并卸载分区..."
sync
/sbin/umount /mnt2
/sbin/umount /mnt1
echo "[DONE] 非加密 /private/var 重建完成，请执行 /sbin/reboot 后进 DFU 运行 ./boot-ibec.sh。"
EOF
