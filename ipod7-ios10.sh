#!/bin/bash
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
WORK="$ROOT/.work/ibec-14G60"
DATA_DEV="${DATA_DEV:-/dev/disk0s1s3}"
ROOTFS_DEV="${ROOTFS_DEV:-/dev/disk0s1s1}"
VENV_DIR="${VENV_DIR:-$ROOT/.venv}"
PYTHON_BIN=""

ensure_python() {
    local sys_py=""
    if command -v python3 >/dev/null 2>&1; then
        sys_py="$(command -v python3)"
    else
        echo "[ERR] 未检测到 python3，请先安装 Python 3（如: brew install python 或 xcode-select --install）。" >&2
        exit 1
    fi

    if [[ ! -x "$VENV_DIR/bin/python" ]]; then
        echo "[INFO] 未检测到本地虚拟环境，正在创建 $VENV_DIR ..."
        "$sys_py" -m venv "$VENV_DIR"
    fi

    PYTHON_BIN="$VENV_DIR/bin/python"
    export VIRTUAL_ENV="$VENV_DIR"
    export PATH="$VENV_DIR/bin:$PATH"

    if [[ -f "$ROOT/requirements.txt" ]]; then
        if ! "$PYTHON_BIN" -c "import lzss" >/dev/null 2>&1; then
            echo "[INFO] 正在虚拟环境中安装 Python 依赖 (requirements.txt)..."
            "$VENV_DIR/bin/pip" install --disable-pip-version-check -r "$ROOT/requirements.txt"
        fi
    fi
}

find_sshpass() {
    local cand
    local arch
    arch="$(uname -m)"
    local cands=()
    if [[ "$arch" == "arm64" ]]; then
        cands+=("$ROOT/bin/macos/arm64/sshpass" "$ROOT/bin/macos/sshpass")
    else
        cands+=("$ROOT/bin/macos/sshpass")
    fi
    cands+=(
        "$(command -v sshpass 2>/dev/null || true)"
        /opt/homebrew/bin/sshpass
        /usr/local/bin/sshpass
    )
    for cand in "${cands[@]}"; do
        if [[ -n "$cand" && -x "$cand" ]] && "$cand" -V >/dev/null 2>&1; then
            echo "$cand"
            return 0
        fi
    done
    return 1
}

usage() {
    cat <<'EOF'
iPod touch 7 (N112AP) · iOS 10.3.3 (14G60) 一站式构建 / 刷入 / 驱动注入 / 引导脚本

用法:
  ./ipod7-ios10.sh <子命令> [选项]

子命令:
  check                   检查依赖工具、源 IPSW、本地引导包与注入驱动资产完整性
  build-ramdisk [选项]    (需先手动进 DFU) 自动构建完整 12.3.1 本地 SSH Ramdisk 到 resources/ramdisk/dist/
    --skip-iboot          复用已存在的 iBSS.img4/iBEC.img4，离线重建其余 Ramdisk 镜像
  decrypt-iboot           (需先手动进 DFU) 仅解密生成 resources/ramdisk/dist/{iBSS,iBEC}.img4
  build-drivers           从 ipsw/ 官方固件自动提取并修补全部 N112 用户态驱动（Wi-Fi / 双摄 / 蓝牙）
  build [选项]            制作引导固件包（可选同时构建可刷入的定制 IPSW）
    --ipsw                额外构建 dist/iPod9,1_10.3.3_14G60_turdus.ipsw
    --reuse-rootfs        构建 IPSW 时复用已有 rootfs DMG（加快二次打包）
    --boot-args STR       自定义 iBEC 启动参数
  flash [选项]            使用 turdus_merula 刷入定制 IPSW（需先手动进 DFU）
    --skip-pwn            跳过自动 turdusra1n -D
    --ipsw PATH           指定自定义 IPSW 路径
  ramdisk [选项]          使用本地 resources/ramdisk/dist/ 引导 SSH Ramdisk（需先手动进 DFU，不依赖外部 SSHRD）
    --check               仅检查本地 ramdisk 镜像与工具
  inject [选项]           通过已进入的本地 SSH Ramdisk 注入全部 N112 用户态驱动并清理缓存
    --data-dev DEV        指定 Data 分区设备节点（默认 /dev/disk0s1s3，不存在时自动新建并改 fstab）
    --no-clean            仅注入 Wi-Fi/相机/蓝牙驱动，不禁用 biometrickitd 或移除 iPhone App
  boot [选项]             使用 12.3.1 iBSS + iBEC 引导已刷入的 iOS 10.3.3（需先手动进 DFU）
    --build               引导前重新构建引导包
    --boot-args STR       覆盖 iBEC 启动参数
  clean-tmp               清理 /tmp 下临时日志与代理文件
  -h, --help              显示本帮助

典型完整流程:
  1. ./ipod7-ios10.sh build-ramdisk    # 首次克隆：手动进 DFU 一键生成本地 12.3.1 Ramdisk (含 iBSS/iBEC)
  2. ./ipod7-ios10.sh build --ipsw     # 制作定制 IPSW 与 SEPless 引导包
  3. ./ipod7-ios10.sh flash            # 手动进 DFU 后刷入定制 IPSW
  4. ./ipod7-ios10.sh ramdisk          # 手动进 DFU 后引导本地 resources/ramdisk/dist
  5. ./ipod7-ios10.sh inject           # 注入 Wi-Fi / 双摄 / 蓝牙驱动并清理弹窗与残留图标
  6. ./ipod7-ios10.sh boot             # 手动进 DFU 后引导进入 iOS 10.3.3 桌面
EOF
}

ensure_proxy() {
    local proxy_py="$1"
    cat <<'PYEOF' > "$proxy_py"
import os, plistlib, select, socket, struct, sys

def rpc(s, req):
    b = plistlib.dumps(req)
    s.sendall(struct.pack('<IIII', 16 + len(b), 1, 8, 1) + b)
    h = b''
    while len(h) < 16:
        c = s.recv(16 - len(h))
        if not c:
            break
        h += c
    n = struct.unpack('<I', h[:4])[0]
    d = b''
    while len(d) < n - 16:
        c = s.recv(n - 16 - len(d))
        if not c:
            break
        d += c
    return plistlib.loads(d)

s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.connect('/var/run/usbmuxd')
devs = rpc(s, {'MessageType': 'ListDevices'})['DeviceList']
cands = [d for d in devs if d['Properties'].get('ProductID') in (0x12aa, 0x12a8, 0x1291)]
s.close()
if not cands:
    sys.stderr.write('[ERR] 未通过 usbmuxd 检测到处于 SSHRD 模式的设备。\n')
    sys.exit(1)

s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.connect('/var/run/usbmuxd')
r = rpc(s, {'MessageType': 'Connect', 'DeviceID': cands[0]['DeviceID'], 'PortNumber': socket.htons(22)})
if r.get('Number', 1) != 0:
    sys.stderr.write(f'[ERR] 连接设备 SSH 端口 22 失败: {r}\n')
    sys.exit(1)

stdin_fd = sys.stdin.buffer.fileno()
stdout_fd = sys.stdout.buffer.fileno()
while True:
    rd, _, _ = select.select([s, stdin_fd], [], [])
    if s in rd:
        data = s.recv(65536)
        if not data:
            break
        os.write(stdout_fd, data)
    if stdin_fd in rd:
        data = os.read(stdin_fd, 65536)
        if not data:
            break
        s.sendall(data)
PYEOF
}

check_driver_assets() {
    local ok=1
    local assets=(
        "$WORK/wifi_n112/C-43452__s-A3"
        "$WORK/wifi_n112/baccus-2-PlatformConfig.plist"
        "$WORK/adc-dionysus.12.bin.gz"
        "$WORK/CameraSetup.n112.plist"
        "$WORK/BlueTool.10compat"
        "$WORK/BTServer.10patched"
        "$WORK/N112_MT/CameraSetup.plist"
        "$WORK/N112_MT/AVCaptureSession.plist"
        "$WORK/var_14g60.tar"
        "$WORK/N112.mtprops"
        "$WORK/AudioTunings_N112"
    )
    for p in "${assets[@]}"; do
        if [[ -e "$p" ]]; then
            echo "  [OK] ${p#$ROOT/}"
        else
            echo "  [MISS] ${p#$ROOT/}"
            ok=0
        fi
    done
    return $((1 - ok))
}

cmd_check() {
    echo "=== 1. 检查源 IPSW (ipsw/) ==="
    for f in \
        "$ROOT/ipsw/iPhone_7_10.3.3_14G60_Restore.ipsw" \
        "$ROOT/ipsw/iPodtouch_10.3.3_14G60_Restore.ipsw" \
        "$ROOT/ipsw/iPodtouch_12.3.1_16F8202_Restore.ipsw" \
        "$ROOT/ipsw/iPodtouch_7_15.8.8_19H422_Restore.ipsw"; do
        if [[ -f "$f" ]]; then
            echo "  [OK] ipsw/$(basename "$f")"
        else
            echo "  [WARN] 缺少 ipsw/$(basename "$f")"
        fi
    done

    echo "=== 2. 检查引导镜像 (.work/ibec-14G60) ==="
    if [[ -f "$WORK/BootManifest.json" ]]; then
        python3 "$ROOT/resources/py/build_ibec_boot.py" --work-dir "$WORK" --check
    else
        echo "  [INFO] 尚未构建引导镜像（请先运行 ./ipod7-ios10.sh build）"
    fi

    echo "=== 3. 检查用户态驱动注入资产 ==="
    check_driver_assets || echo "  [INFO] 部分用户态驱动资产尚未生成（可运行 ./ipod7-ios10.sh build-drivers，或在 inject 时自动生成）"

    echo "=== 4. 检查本地 Ramdisk (resources/ramdisk/dist) ==="
    "$ROOT/shs/boot-ramdisk.sh" --check || echo "  [INFO] 缺少本地 ramdisk 产物；请先手动进 DFU 运行 ./ipod7-ios10.sh build-ramdisk"

    echo "=== 5. 检查定制 IPSW ==="
    if [[ -f "$ROOT/dist/iPod9,1_10.3.3_14G60_turdus.ipsw" ]]; then
        echo "  [OK] dist/iPod9,1_10.3.3_14G60_turdus.ipsw"
    else
        echo "  [INFO] 尚未生成 dist/iPod9,1_10.3.3_14G60_turdus.ipsw（可运行 ./ipod7-ios10.sh build --ipsw）"
    fi
}

cmd_build_ramdisk() {
    echo "[INFO] 调用 shs/build-ramdisk.sh 构建本地 12.3.1 SSH Ramdisk..."
    exec "$ROOT/shs/build-ramdisk.sh" "$@"
}

cmd_build_drivers() {
    echo "[INFO] 正在从 ipsw/ 中的官方固件提取并构建 N112AP 全部用户态驱动..."
    python3 "$ROOT/resources/py/build_drivers.py" --work-dir "$WORK" "$@"
}

cmd_decrypt_iboot() {
    local ipsw_12="$ROOT/ipsw/iPodtouch_12.3.1_16F8202_Restore.ipsw"
    local out_dir="$ROOT/resources/ramdisk/dist"
    local gaster="$ROOT/bin/macos/gaster"
    local img4="$ROOT/bin/macos/img4"
    local img4tool="$ROOT/bin/macos/img4tool"
    local iboot_patcher="$ROOT/bin/macos/iBoot64Patcher"
    local shsh="$ROOT/resources/ramdisk/0x8010.shsh2"

    [[ -f "$ipsw_12" ]] || { echo "[ERR] 缺少 12.3.1 IPSW: $ipsw_12" >&2; exit 1; }
    for t in "$gaster" "$img4" "$img4tool" "$iboot_patcher"; do
        [[ -x "$t" ]] || { echo "[ERR] 缺少本地工具: $t" >&2; exit 1; }
    done
    [[ -f "$shsh" ]] || { echo "[ERR] 缺少 SHSH: $shsh" >&2; exit 1; }

    local tmp_dir
    tmp_dir="$(mktemp -d /tmp/ipod7_iboot.XXXXXX)"
    trap "rm -rf '$tmp_dir'" EXIT

    echo "[1/4] 从 12.3.1 IPSW 提取 iBSS / iBEC..."
    unzip -p "$ipsw_12" Firmware/dfu/iBSS.n112.RELEASE.im4p > "$tmp_dir/iBSS.im4p"
    unzip -p "$ipsw_12" Firmware/dfu/iBEC.n112.RELEASE.im4p > "$tmp_dir/iBEC.im4p"
    "$img4tool" -e -s "$shsh" -m "$tmp_dir/IM4M" >/dev/null

    echo "[2/4] 使用本地 gaster pwn + decrypt 解密 iBSS / iBEC（请确保设备处于 DFU 模式）..."
    "$gaster" pwn || true
    "$gaster" decrypt "$tmp_dir/iBSS.im4p" "$tmp_dir/iBSS.raw"
    "$gaster" decrypt "$tmp_dir/iBEC.im4p" "$tmp_dir/iBEC.raw"

    echo "[3/4] 使用 iBoot64Patcher 打补丁并封装为 img4..."
    "$iboot_patcher" "$tmp_dir/iBSS.raw" "$tmp_dir/iBSS.patched"
    "$iboot_patcher" "$tmp_dir/iBEC.raw" "$tmp_dir/iBEC.patched" -b "rd=md0 debug=0x2014e -v wdt=-1" -n
    mkdir -p "$out_dir"
    "$img4" -i "$tmp_dir/iBSS.patched" -o "$out_dir/iBSS.img4" -M "$tmp_dir/IM4M" -A -T ibss
    "$img4" -i "$tmp_dir/iBEC.patched" -o "$out_dir/iBEC.img4" -M "$tmp_dir/IM4M" -A -T ibec
    echo "12.3.1" > "$out_dir/version"

    echo "[4/4] 已生成:"
    ls -lh "$out_dir/iBSS.img4" "$out_dir/iBEC.img4"
    echo "[OK] 现在可以运行 ./ipod7-ios10.sh build"
}

cmd_build() {
    local build_ipsw=0
    local reuse_rootfs=0
    local custom_boot_args=""

    while [[ $# -gt 0 ]]; do
        case "$1" in
            --ipsw) build_ipsw=1; shift ;;
            --reuse-rootfs) reuse_rootfs=1; shift ;;
            --boot-args) custom_boot_args="${2:-}"; shift 2 ;;
            *) echo "[ERR] build 未知参数: $1" >&2; exit 1 ;;
        esac
    done

    if [[ ! -f "$ROOT/resources/ramdisk/dist/iBSS.img4" || ! -f "$ROOT/resources/ramdisk/dist/iBEC.img4" ]] && \
       [[ ! -f "$WORK/iBSS.n112.img4" || ! -f "$WORK/iBEC.n112.14G60.img4" ]]; then
        echo "[ERR] 缺少已解密的 12.3.1 iBSS.img4 / iBEC.img4（resources/ramdisk/dist/）。" >&2
        echo "      请将设备手动进入 DFU 模式并执行: ./ipod7-ios10.sh build-ramdisk" >&2
        echo "      （如仅需解密 iBSS/iBEC，也可执行: ./ipod7-ios10.sh decrypt-iboot）" >&2
        exit 1
    fi

    echo "[1/2] 构建并校验 12.3.1 iBSS/iBEC + N112AP DeviceTree + SEPless 10.3.3 KernelCache..."
    if [[ -n "$custom_boot_args" ]]; then
        python3 "$ROOT/resources/py/build_ibec_boot.py" --work-dir "$WORK" --boot-args "$custom_boot_args"
    else
        python3 "$ROOT/resources/py/build_ibec_boot.py" --work-dir "$WORK"
    fi

    if [[ "$build_ipsw" -eq 1 ]]; then
        echo "[2/2] 构建可刷入定制 IPSW (dist/iPod9,1_10.3.3_14G60_turdus.ipsw)..."
        local extra=()
        if [[ "$reuse_rootfs" -eq 1 ]]; then
            extra+=(--reuse-rootfs)
        fi
        python3 "$ROOT/resources/py/build_turdus_ipsw.py" ${extra[@]+"${extra[@]}"}
    else
        echo "[2/2] 跳过完整 IPSW 打包（如需同时生成 IPSW 请追加 --ipsw）。"
    fi

    echo "[OK] 固件构建与校验完成。"
}

cmd_flash() {
    echo "[INFO] 调用 shs/flash-turdus.sh 执行定制 IPSW 刷入..."
    exec "$ROOT/shs/flash-turdus.sh" --restore "$@"
}

cmd_ramdisk() {
    echo "[INFO] 调用 shs/boot-ramdisk.sh 引导本地 SSH Ramdisk..."
    exec "$ROOT/shs/boot-ramdisk.sh" "$@"
}

cmd_inject() {
    local do_clean=1
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --data-dev) DATA_DEV="${2:-/dev/disk0s1s3}"; shift 2 ;;
            --no-clean) do_clean=0; shift ;;
            *) echo "[ERR] inject 未知参数: $1" >&2; exit 1 ;;
        esac
    done

    echo "[INFO] 检查本地用户态驱动资产..."
    if ! check_driver_assets; then
        echo "[INFO] 检测到用户态驱动资产尚未生成，正在自动调用 build_drivers.py 生成..."
        cmd_build_drivers
        check_driver_assets || {
            echo "[ERR] 自动生成后仍缺少必要驱动资产，请检查 ipsw/ 中的三份官方 IPSW 是否齐全。" >&2
            exit 1
        }
    fi

    local sshpass_bin
    sshpass_bin="$(find_sshpass)" || {
        echo "[ERR] 未找到兼容当前架构 ($(uname -m)) 的 sshpass（请确认 $ROOT/bin/macos/sshpass 存在）。" >&2
        exit 1
    }

    local tmp_dir
    tmp_dir="$(mktemp -d /tmp/ipod7_inject.XXXXXX)"
    trap "rm -rf '$tmp_dir'" EXIT

    local proxy_py="$tmp_dir/sshrd_proxy.py"
    ensure_proxy "$proxy_py"

    local ssh_cmd=(
        "$sshpass_bin" -p alpine ssh
        -o StrictHostKeyChecking=no
        -o UserKnownHostsFile=/dev/null
        -o ProxyCommand="python3 $proxy_py"
        root@localhost
    )

    local scp_cmd=(
        "$sshpass_bin" -p alpine scp
    )
    if scp -O 2>&1 | grep -qv 'illegal option'; then
        scp_cmd+=(-O)
    fi
    scp_cmd+=(
        -o StrictHostKeyChecking=no
        -o UserKnownHostsFile=/dev/null
        -o ProxyCommand="python3 $proxy_py"
    )

    echo "[1/5] 连接 SSHRD，挂载 $ROOTFS_DEV (/mnt1) 并准备非加密 SEPless Data 分区 ($DATA_DEV -> /mnt2)..."
    local need_var_init=0
    local mount_out
    mount_out="$("${ssh_cmd[@]}" "
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
set -e
mkdir -p /mnt1 /mnt2
if ! /sbin/mount | grep -q ' on /mnt1 '; then
    /sbin/mount_apfs $ROOTFS_DEV /mnt1
fi
if [ ! -e '$DATA_DEV' ]; then
    if [ '$DATA_DEV' = '/dev/disk0s1s3' ]; then
        echo '[INFO] 未检测到 /dev/disk0s1s3，正在新建非加密 APFS Data 卷...'
        /sbin/newfs_apfs -A -i -v Data /dev/disk0s1
        sleep 1
        echo '__NEED_VAR_INIT__'
    else
        echo '[ERR] 指定的 Data 分区不存在: $DATA_DEV' >&2
        exit 1
    fi
fi
if ! /sbin/mount | grep -q ' on /mnt2 '; then
    /sbin/mount_apfs '$DATA_DEV' /mnt2
fi
if [ ! -d /mnt2/mobile ]; then
    echo '__NEED_VAR_INIT__'
fi
if ! grep -Fq '$DATA_DEV /private/var' /mnt1/etc/fstab 2>/dev/null; then
    echo '[INFO] 更新 /mnt1/etc/fstab，将 /private/var 指向 ${DATA_DEV}（无 protect 加密标记）...'
    cp -n /mnt1/etc/fstab /mnt1/etc/fstab.orig 2>/dev/null || true
    printf '%s / apfs ro 0 1\n%s /private/var apfs rw,nosuid,nodev 0 2\n' '$ROOTFS_DEV' '$DATA_DEV' > /mnt1/etc/fstab
fi
echo '[OK] 分区已挂载:'
/sbin/mount | grep /mnt
echo '[OK] 当前 /mnt1/etc/fstab:'
cat /mnt1/etc/fstab
")"
    echo "$mount_out" | grep -v '^__NEED_VAR_INIT__$' || true
    if echo "$mount_out" | grep -q '^__NEED_VAR_INIT__$'; then
        need_var_init=1
    fi

    if [[ "$need_var_init" -eq 1 ]]; then
        echo "[1b/5] 正在初始化新建的 $DATA_DEV (/mnt2) 目录骨架 (var_14g60.tar)..."
        cat "$WORK/var_14g60.tar" | \
            "${ssh_cmd[@]}" '
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
set -e
tar -C /mnt2 -xpf -
mkdir -p /mnt2/keybags /mnt2/run /mnt2/tmp /mnt2/logs
chmod 1777 /mnt2/tmp
echo "[OK] /mnt2 初始 /private/var 目录结构已写入。"
'
    fi

    echo "[2/5] 注入 Wi-Fi 固件、多点触控固件 (N112.mtprops) 与音频调音配置..."
    tar -C "$WORK/wifi_n112" -cf - C-43452__s-A3 baccus-2-PlatformConfig.plist | \
        "${ssh_cmd[@]}" '
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
set -e
mkdir -p /mnt1/usr/share/firmware/wifi
tar -C /mnt1/usr/share/firmware/wifi -xf -
chmod -R a+rX /mnt1/usr/share/firmware/wifi/C-43452__s-A3
chmod 0644 /mnt1/usr/share/firmware/wifi/baccus-2-PlatformConfig.plist
'
    cat "$WORK/N112.mtprops" | \
        "${ssh_cmd[@]}" '
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
set -e
mkdir -p /mnt1/usr/share/firmware/multitouch
cat > /mnt1/usr/share/firmware/multitouch/N112.mtprops
chmod 0644 /mnt1/usr/share/firmware/multitouch/N112.mtprops
'
    tar -C "$WORK/AudioTunings_N112" -cf - . | \
        "${ssh_cmd[@]}" '
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
set -e
mkdir -p /mnt1/Library/Audio/Tunings/N112
tar -C /mnt1/Library/Audio/Tunings/N112 -xf -
chmod -R a+rX /mnt1/Library/Audio/Tunings/N112
'
    if [[ -d "$WORK/ACTFramework_N112" ]]; then
        tar -C "$WORK/ACTFramework_N112" -cf - . | \
            "${ssh_cmd[@]}" '
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
set -e
mkdir -p /mnt1/System/Library/PrivateFrameworks/ACTFramework.framework/N112
tar -C /mnt1/System/Library/PrivateFrameworks/ACTFramework.framework/N112 -xf -
chmod -R a+rX /mnt1/System/Library/PrivateFrameworks/ACTFramework.framework/N112
'
    fi

    echo "[3/5] 注入双摄 MediaToolbox 配置与 12.3.1 H9ISP 固件 (adc-dionysus.bin.gz)..."
    tar -C "$WORK/N112_MT" -cf - . | \
        "${ssh_cmd[@]}" '
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
set -e
mkdir -p /mnt1/System/Library/Frameworks/MediaToolbox.framework/N112
tar -C /mnt1/System/Library/Frameworks/MediaToolbox.framework/N112 -xf -
chmod 0644 /mnt1/System/Library/Frameworks/MediaToolbox.framework/N112/*.plist
'
    cat "$WORK/adc-dionysus.12.bin.gz" | \
        "${ssh_cmd[@]}" '
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
set -e
FW_DIR=/mnt1/System/Library/PrivateFrameworks/H9ISPServices.framework
if [ ! -f "$FW_DIR/adc-dionysus.bin.gz.10.bak" ]; then
    cp -p "$FW_DIR/adc-dionysus.bin.gz" "$FW_DIR/adc-dionysus.bin.gz.10.bak"
fi
cat > "$FW_DIR/adc-dionysus.bin.gz"
chmod 0644 "$FW_DIR/adc-dionysus.bin.gz"
'

    echo "[4/5] 注入蓝牙 BlueTool (12.3.1 适配版) 与 BTServer (N112AP 修补版)..."
    cat "$WORK/BlueTool.10compat" | \
        "${ssh_cmd[@]}" '
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
set -e
if [ ! -f /mnt1/usr/sbin/BlueTool.10.bak ]; then
    cp -p /mnt1/usr/sbin/BlueTool /mnt1/usr/sbin/BlueTool.10.bak
fi
cat > /mnt1/usr/sbin/BlueTool
chmod 0755 /mnt1/usr/sbin/BlueTool
'
    cat "$WORK/BTServer.10patched" | \
        "${ssh_cmd[@]}" '
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
set -e
if [ ! -f /mnt1/usr/sbin/BTServer.10.bak ]; then
    cp -p /mnt1/usr/sbin/BTServer /mnt1/usr/sbin/BTServer.10.bak
fi
cat > /mnt1/usr/sbin/BTServer
chmod 0755 /mnt1/usr/sbin/BTServer
'

    if [[ "$do_clean" -eq 1 ]]; then
        echo "[5/5] 禁用 biometrickitd 弹窗、移除 iPhone 专属 App（保留 iMessage）并清理图标缓存..."
        "${ssh_cmd[@]}" '
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
set -e
# 1) 禁用 biometrickitd 二进制，彻底消除开机“无法激活 Touch ID”弹窗
if [ -f /mnt1/usr/libexec/biometrickitd ]; then
    mv -f /mnt1/usr/libexec/biometrickitd /mnt1/usr/libexec/biometrickitd.disabled
fi

# 2) 移除 iPod 无关的 iPhone 专属 App（备份至 /Applications.disabled，保留 MobileSMS.app/iMessage）
mkdir -p /mnt1/Applications.disabled
for app in MobilePhone.app Compass.app Bridge.app Fitness.app Passbook.app FieldTest.app DataActivation.app; do
    if [ -d "/mnt1/Applications/$app" ]; then
        mv -f "/mnt1/Applications/$app" /mnt1/Applications.disabled/
    fi
done

# 3) 清理 iOS 10.3.3 真正的 LaunchServices 数据库与图标缓存（绝不触碰 MobileGestalt.plist）
rm -f /mnt2/containers/Data/System/*/Library/Caches/com.apple.LaunchServices-*.csstore
rm -rf /mnt2/containers/Shared/SystemGroup/systemgroup.com.apple.lsd.iconscache/Library/Caches/com.apple.IconsCache/*
rm -f /mnt2/containers/Shared/SystemGroup/*/Library/Caches/com.apple.lsdidentifiers.plist
rm -f /mnt2/installd/Library/MobileInstallation/LastBuildInfo.plist
rm -f /mnt2/mobile/Library/SpringBoard/IconState.plist /mnt2/mobile/Library/SpringBoard/DesiredIconState.plist /mnt2/mobile/Library/FrontBoard/applicationState.db*

sync
/sbin/umount /mnt2
/sbin/umount /mnt1
echo "[OK] 全部驱动注入与清理完成，/mnt1 与 /mnt2 已安全卸载！"
'
    else
        echo "[5/5] 跳过系统清理 (--no-clean)，同步并卸载分区..."
        "${ssh_cmd[@]}" '
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
set -e
sync
/sbin/umount /mnt2
/sbin/umount /mnt1
echo "[OK] 驱动注入完成，/mnt1 与 /mnt2 已安全卸载！"
'
    fi
}

init_sshrd_conn() {
    local sshpass_bin
    sshpass_bin="$(find_sshpass)" || {
        echo "[ERR] 未找到兼容当前架构 ($(uname -m)) 的 sshpass（请确认 $ROOT/bin/macos/sshpass 存在）。" >&2
        return 1
    }

    SSHRD_TMP_DIR="$(mktemp -d /tmp/ipod7_sshrd.XXXXXX)"
    local proxy_py="$SSHRD_TMP_DIR/sshrd_proxy.py"
    ensure_proxy "$proxy_py"

    SSH_CMD=(
        "$sshpass_bin" -p alpine ssh
        -o StrictHostKeyChecking=no
        -o UserKnownHostsFile=/dev/null
        -o ProxyCommand="python3 $proxy_py"
        root@localhost
    )

    SCP_CMD=("$sshpass_bin" -p alpine scp)
    if scp -O 2>&1 | grep -qv 'illegal option'; then
        SCP_CMD+=(-O)
    fi
    SCP_CMD+=(
        -o StrictHostKeyChecking=no
        -o UserKnownHostsFile=/dev/null
        -o ProxyCommand="python3 $proxy_py"
    )
}

cmd_hacktivate() {
    local rootfs_dev="${ROOTFS_DEV:-/dev/disk0s1s1}"
    local data_dev="${DATA_DEV:-/dev/disk0s1s3}"
    local mg_rel="containers/Shared/SystemGroup/systemgroup.com.apple.mobilegestaltcache/Library/Caches/com.apple.MobileGestalt.plist"
    local local_plist="/tmp/com.apple.MobileGestalt.plist"

    local -a SSH_CMD=()
    local -a SCP_CMD=()
    local SSHRD_TMP_DIR=""
    init_sshrd_conn
    trap '[[ -n "${SSHRD_TMP_DIR:-}" ]] && rm -rf "$SSHRD_TMP_DIR"' EXIT

    echo "[1/6] 挂载磁盘"
    "${SSH_CMD[@]}" "
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
set -e
mkdir -p /mnt1 /mnt2
/sbin/mount | grep -q ' on /mnt1 ' || /sbin/mount_apfs '$rootfs_dev' /mnt1
/sbin/mount | grep -q ' on /mnt2 ' || /sbin/mount_apfs '$data_dev' /mnt2
"

    echo "[2/6] 备份并提取 com.apple.MobileGestalt.plist"
    "${SSH_CMD[@]}" "cp '/mnt2/$mg_rel' '/mnt2/$mg_rel.bak'"
    rm -f "$local_plist"
    "${SCP_CMD[@]}" "root@localhost:/mnt2/$mg_rel" "$local_plist"
    if [[ ! -f "$local_plist" ]]; then
        echo "[ERR] 提取 com.apple.MobileGestalt.plist 失败" >&2
        return 1
    fi

    echo "[3/6] 添加键值"
    /usr/libexec/PlistBuddy -c "Print :CacheExtra" "$local_plist" >/dev/null 2>&1 || \
        /usr/libexec/PlistBuddy -c "Add :CacheExtra dict" "$local_plist"
    /usr/libexec/PlistBuddy -c "Add :CacheExtra:a6vjPkzcRjrsXmniFsm0dg bool true" "$local_plist" 2>/dev/null || \
        /usr/libexec/PlistBuddy -c "Set :CacheExtra:a6vjPkzcRjrsXmniFsm0dg true" "$local_plist"

    echo "[4/6] 写到 /mnt1/com.apple.MobileGestalt.plist"
    "${SCP_CMD[@]}" "$local_plist" "root@localhost:/mnt1/com.apple.MobileGestalt.plist"

    echo "[5/6] 同步到 /mnt2"
    "${SSH_CMD[@]}" "rm -f '/mnt2/$mg_rel' && cp /mnt1/com.apple.MobileGestalt.plist '/mnt2/$mg_rel'"

    echo "[6/6] 取消挂载"
    "${SSH_CMD[@]}" "/sbin/umount /mnt2; /sbin/umount /mnt1"
}

cmd_boot() {
    exec "$ROOT/shs/boot-ibec.sh" "$@"
}

cmd_clean_tmp() {
    rm -f /tmp/sshrd_proxy.py /tmp/kdis.py /tmp/cam_syslog*.txt /tmp/cam_bt_syslog.txt \
          /tmp/frontcam*_syslog.txt /tmp/bt_touchid_syslog.txt /tmp/check_now_syslog.txt \
          /tmp/h9isp_strings.txt /tmp/mg_*.plist /tmp/AVCaptureSession.n112.plist
    echo "[OK] 已清理 /tmp 下的临时调试文件。"
}

SUBCMD="${1:-}"
if [[ -z "$SUBCMD" || "$SUBCMD" == "-h" || "$SUBCMD" == "--help" ]]; then
    usage
    exit 0
fi
shift

case "$SUBCMD" in
    check) ensure_python; cmd_check "$@" ;;
    build-ramdisk) cmd_build_ramdisk "$@" ;;
    decrypt-iboot) cmd_decrypt_iboot "$@" ;;
    build-drivers) ensure_python; cmd_build_drivers "$@" ;;
    build) ensure_python; cmd_build "$@" ;;
    flash) ensure_python; cmd_flash "$@" ;;
    ramdisk) cmd_ramdisk "$@" ;;
    inject) ensure_python; cmd_inject "$@" ;;
    hacktivate) cmd_hacktivate "$@" ;;
    boot) ensure_python; cmd_boot "$@" ;;
    clean-tmp) cmd_clean_tmp "$@" ;;
    *)
        echo "[ERR] 未知子命令: $SUBCMD" >&2
        usage
        exit 1
        ;;
esac
