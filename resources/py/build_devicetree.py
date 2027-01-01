"""Build and verify N112AP DeviceTree IM4P for the 14G60 custom IPSW."""
import argparse
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
import zipfile

import sys
sys.path.insert(0, str(Path(__file__).resolve().parent))
import firmware  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
SSHRD_BIN = Path('/Users/mry0000/Desktop/SSHRD_Script_arm64/Darwin/x86_64')
N112_12_IPSW = ROOT / 'ipsw/iPodtouch_12.3.1_16F8202_Restore.ipsw'
LIVE_DT = ROOT / '.work/device-live/dt_live.txt'


def _der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, 'big')
    return bytes([0x80 | len(b)]) + b


def _der_tlv(tag: int, val: bytes) -> bytes:
    return bytes([tag]) + _der_len(len(val)) + val


def _der_read_tlv(buf: bytes, off: int) -> tuple[int, bytes, int]:
    tag = buf[off]
    lb = buf[off + 1]
    if lb < 0x80:
        length, hdr = lb, 2
    else:
        n = lb & 0x7f
        length = int.from_bytes(buf[off + 2:off + 2 + n], 'big')
        hdr = 2 + n
    val = buf[off + hdr:off + hdr + length]
    return tag, val, off + hdr + length


def repack_dtre_im4p(orig_im4p: bytes, new_raw: bytes) -> bytes:
    """保留原始 IM4P 的 fourcc 与描述字符串，替换其中的二进制设备树载荷。"""
    outer_tag, outer_val, end = _der_read_tlv(orig_im4p, 0)
    firmware.require(outer_tag == 0x30 and end == len(orig_im4p), 'unexpected IM4P outer DER')
    items = []
    cur = 0
    while cur < len(outer_val):
        t, v, cur = _der_read_tlv(outer_val, cur)
        items.append((t, v))
    firmware.require(len(items) == 4 and items[0] == (0x16, b'IM4P') and items[1] == (0x16, b'dtre'), 'unexpected dtre IM4P items')
    body = _der_tlv(0x16, b'IM4P') + _der_tlv(0x16, b'dtre') + _der_tlv(items[2][0], items[2][1]) + _der_tlv(0x04, new_raw)
    return _der_tlv(0x30, body)


def parse_dt(buf: bytes, off: int = 0) -> tuple[tuple[list[tuple[bytes, int, bytes]], list], int]:
    """解析 Apple 二进制 DeviceTree 为可精确往返序列化的结构。"""
    nprops, nchildren = struct.unpack_from('<II', buf, off)
    cur = off + 8
    props = []
    for _ in range(nprops):
        raw_name = buf[cur:cur + 32]
        sz_raw = struct.unpack_from('<I', buf, cur + 32)[0]
        sz = sz_raw & 0x7fffffff
        val = buf[cur + 36:cur + 36 + sz]
        props.append((raw_name, sz_raw, val))
        cur += 36 + ((sz + 3) & ~3)
    children = []
    for _ in range(nchildren):
        child, cur = parse_dt(buf, cur)
        children.append(child)
    return (props, children), cur


def serialize_dt(node: tuple[list[tuple[bytes, int, bytes]], list]) -> bytes:
    """将 parse_dt 结果序列化回 4 字节对齐的二进制 DeviceTree。"""
    props, children = node
    out = bytearray(struct.pack('<II', len(props), len(children)))
    for raw_name, sz_raw, val in props:
        flag = sz_raw & 0x80000000
        sz = len(val)
        pad = ((sz + 3) & ~3) - sz
        out.extend(raw_name)
        out.extend(struct.pack('<I', flag | sz))
        out.extend(val)
        out.extend(b'\x00' * pad)
    for child in children:
        out.extend(serialize_dt(child))
    return bytes(out)


def _find_dt_node(node, path: list[str]):
    cur = node
    for part in path:
        nxt = None
        for ch in cur[1]:
            nm = next((v.rstrip(b'\x00').decode('latin1') for rn, _, v in ch[0] if rn.split(b'\x00', 1)[0] == b'name'), '')
            if nm == part:
                nxt = ch
                break
        firmware.require(nxt is not None, f'DeviceTree node not found: {part}')
        cur = nxt
    return cur


def patch_pmgr_for_ios10(raw_dt: bytes) -> tuple[bytes, dict]:
    """将 12.3.1 N112 /arm-io/pmgr 的结构差异转换为 iOS 10.3.3 ApplePMGR 期望格式。"""
    tree, end = parse_dt(raw_dt)
    firmware.require(end == len(raw_dt), f'DeviceTree trailing bytes: {len(raw_dt) - end}')
    firmware.require(serialize_dt(tree) == raw_dt, 'DeviceTree round-trip mismatch before patching')

    pmgr_props = _find_dt_node(tree, ['arm-io', 'pmgr'])[0]
    summary = {}
    new_props = []
    found = set()
    for raw_name, sz_raw, val in pmgr_props:
        key = raw_name.split(b'\x00', 1)[0].decode('latin1')
        if key == 'power-domains':
            # 12.3.1 在每项前 4 字节后插入了 4 字节零填充（24B 步长），10.3.3 期望 20B 步长
            firmware.require(len(val) == 264 and len(val) % 24 == 0, f'unexpected pmgr.power-domains size: {len(val)}')
            converted = bytearray()
            for i in range(0, len(val), 24):
                firmware.require(val[i + 4:i + 8] == b'\x00\x00\x00\x00', f'non-zero pad in power-domains[{i // 24}]')
                converted.extend(val[i:i + 4])
                converted.extend(val[i + 8:i + 24])
            val = bytes(converted)
            summary['power_domains_bytes'] = len(val)
            found.add(key)
        elif key == 'reg':
            # 12.3.1 在索引 9 插入了 0x0e308000+0x1000，导致后续 MMIO 槽位整体后移一位
            firmware.require(len(val) == 384 and len(val) % 16 == 0, f'unexpected pmgr.reg size: {len(val)}')
            entry9 = struct.unpack_from('<QQ', val, 9 * 16)
            firmware.require(entry9 == (0x0e308000, 0x1000), f'unexpected pmgr.reg[9]: {entry9}')
            val = val[:9 * 16] + val[10 * 16:]
            summary['reg_bytes'] = len(val)
            found.add(key)
        elif key == 'bridge-reg-index':
            idx = struct.unpack('<I', val)[0]
            firmware.require(idx == 10, f'unexpected pmgr.bridge-reg-index: {idx}')
            val = struct.pack('<I', 9)
            summary['bridge_reg_index'] = 9
            found.add(key)
        new_props.append((raw_name, sz_raw, val))

    firmware.require(found == {'power-domains', 'reg', 'bridge-reg-index'}, f'missing pmgr keys: {found}')
    pmgr_props[:] = new_props

    # 12.3.1 将所有 dart-* 节点的 dart-version / smmu-version 重命名为 dart-options / smmu-options
    # （且 dart-options 相比 10.3.3 的 dart-version 多了 1），10.3.3 AppleS5L8960XDART 仅识别旧名。
    arm_io = _find_dt_node(tree, ['arm-io'])
    dart_patched = {}
    for ch in arm_io[1]:
        ch_props = ch[0]
        ch_name = next((v.rstrip(b'\x00').decode('latin1') for rn, _, v in ch_props if rn.split(b'\x00', 1)[0] == b'name'), '')
        if not ch_name.startswith('dart-'):
            continue
        existing = {rn.split(b'\x00', 1)[0].decode('latin1') for rn, _, _ in ch_props}
        additions = []
        info = {}
        new_ch_props = []
        for rn, sz_raw, val in ch_props:
            k = rn.split(b'\x00', 1)[0].decode('latin1')
            if k == 'dart-options' and 'dart-version' not in existing:
                opt = struct.unpack('<I', val)[0]
                firmware.require(opt in (5, 7), f'unexpected {ch_name}.dart-options: {opt}')
                dv = opt - 1
                additions.append((b'dart-version'.ljust(32, b'\x00'), 4, struct.pack('<I', dv)))
                info['dart-version'] = dv
            elif k == 'smmu-options' and 'smmu-version' not in existing:
                opt = struct.unpack('<I', val)[0]
                firmware.require(opt in (2, 3), f'unexpected {ch_name}.smmu-options: {opt}')
                additions.append((b'smmu-version'.ljust(32, b'\x00'), 4, struct.pack('<I', opt)))
                info['smmu-version'] = opt
            elif k == 'vm-offset' and len(val) == 8:
                # 12.3.1 将 dart-apcie0/3 的 vm-offset 扩为 8 字节 (0x0800000080000000)，
                # 10.3.3 AppleS5L8960XDART.cpp:150 强制要求长度为 4 字节 (0x80000000)。
                vm_off = struct.unpack('<Q', val)[0]
                firmware.require(vm_off == 0x0800000080000000, f'unexpected {ch_name}.vm-offset: {vm_off:#x}')
                val = struct.pack('<I', 0x80000000)
                info['vm-offset'] = '0x80000000'
            elif k == 'manual-availability' and ch_name == 'dart-isp':
                # 12.3.1 给 dart-isp 新增了 manual-availability=1，而 10.3.3 AppleH9CamIn
                # 假定 dart-isp 在 start() 后已自动启用，否则触发 AppleS5L8960XDART.cpp:2158 断言。
                info['manual-availability-removed'] = True
                continue
            new_ch_props.append((rn, sz_raw, val))
        ch_props[:] = new_ch_props
        if additions or 'vm-offset' in info or 'manual-availability-removed' in info:
            ch_props.extend(additions)
            dart_patched[ch_name] = info
    firmware.require(len(dart_patched) == 8, f'expected 8 dart-* nodes patched, got {len(dart_patched)}: {dart_patched}')
    vm_off_fixed = [n for n, v in dart_patched.items() if 'vm-offset' in v]
    firmware.require(sorted(vm_off_fixed) == ['dart-apcie0', 'dart-apcie3'], f'unexpected vm-offset fix list: {vm_off_fixed}')
    summary['dart_nodes_patched'] = len(dart_patched)
    summary['dart_vm_offset_fixed'] = sorted(vm_off_fixed)
    summary['dart_patch'] = dart_patched

    # 10.3.3 AppleT8010PCIe::configure 强制要求 /arm-io/apcie 存在 phy-params 属性；
    # 12.3.1 iBoot 已将其重命名为 apcie-phy-tunables（且实机上为空 <>）。
    # _applyPhyTunables 在长度为 0 时直接返回，因此写入空 OSData 即可通过校验。
    apcie_props = _find_dt_node(tree, ['arm-io', 'apcie'])[0]
    apcie_keys = {rn.split(b'\x00', 1)[0].decode('latin1') for rn, _, _ in apcie_props}
    if 'phy-params' not in apcie_keys:
        apcie_props.append((b'phy-params'.ljust(32, b'\x00'), 0, b''))
        summary['apcie_phy_params_added'] = True
    else:
        summary['apcie_phy_params_added'] = False

    # 10.3.3 d10 /defaults 包含 ap-nonce-in-nvram=1；12.3.1 移除该属性后，
    # AppleMobileApNonce::probe 会走 effaceable 路径并触发 :96: REQUIRE failed。
    defaults_props = _find_dt_node(tree, ['defaults'])[0]
    defaults_keys = {rn.split(b'\x00', 1)[0].decode('latin1') for rn, _, _ in defaults_props}
    if 'ap-nonce-in-nvram' not in defaults_keys:
        defaults_props.append((b'ap-nonce-in-nvram'.ljust(32, b'\x00'), 4, struct.pack('<I', 1)))
        summary['ap_nonce_in_nvram_added'] = True
    else:
        summary['ap_nonce_in_nvram_added'] = False

    # 10.3.3 用户态 H9ISP.mediacapture 内置的 PlatformInfo 表不含 N112AP (0x2b)，
    # 会回退到默认槽位 0 (D10: chan 0=rear, chan 2=frnt)，导致忽略 chan 1 的前摄 0x0190。
    # 将 DeviceTree /arm-io/isp 的 sensor-type 设为 0xb0（10.3.3 内置表中 chan 0=rear, chan 1=frnt），
    # 同时内核 AppleH9CamIn::start 强制覆盖 fISPVersion=0x2b 以匹配 N112AP 硬件与 12.3.1 ISP 固件。
    isp_props = _find_dt_node(tree, ['arm-io', 'isp'])[0]
    isp_sensor_patched = False
    new_isp_props = []
    for rn, sz_raw, val in isp_props:
        if rn.split(b'\x00', 1)[0] == b'sensor-type':
            cur_st = struct.unpack('<I', val)[0]
            firmware.require(cur_st == 0x2b, f'unexpected /arm-io/isp sensor-type: {cur_st:#x}')
            val = struct.pack('<I', 0xb0)
            isp_sensor_patched = True
        new_isp_props.append((rn, sz_raw, val))
    firmware.require(isp_sensor_patched, 'sensor-type not found on /arm-io/isp')
    isp_props[:] = new_isp_props
    summary['isp_sensor_type_userland_override'] = '0xb0'

    # 10.3.3 IOAccessoryManager (/dock) 与 AppleSynopsysOTGDevice (/arm-io/usb-complex/usb-device)
    # 依赖 /charger 的 function-usb_dock_control ("USBd") 与 function-usb_500_100 ("CHRG") 完成 USB 枚举；
    # 12.3.1 移除了 function-usb_dock_control 并把 function-usb_500_100 指向了 /dock，导致 10.3.3 USB 无法枚举。
    charger_props = _find_dt_node(tree, ['charger'])[0]
    charger_ph = next(v for rn, _, v in charger_props if rn.split(b'\x00', 1)[0] == b'AAPL,phandle')
    firmware.require(len(charger_ph) == 4, 'unexpected /charger AAPL,phandle size')

    usb_dev_props = _find_dt_node(tree, ['arm-io', 'usb-complex', 'usb-device'])[0]
    usb_500_fixed = False
    new_usb_dev_props = []
    for rn, sz_raw, val in usb_dev_props:
        if rn.split(b'\x00', 1)[0] == b'function-usb_500_100' and len(val) == 12 and val[4:8] == b'GRHC':
            val = charger_ph + val[4:]
            usb_500_fixed = True
        new_usb_dev_props.append((rn, sz_raw, val))
    firmware.require(usb_500_fixed, 'function-usb_500_100 not found on usb-device')
    usb_dev_props[:] = new_usb_dev_props

    dock_props = _find_dt_node(tree, ['dock'])[0]
    dock_ph = next(v for rn, _, v in dock_props if rn.split(b'\x00', 1)[0] == b'AAPL,phandle')
    firmware.require(len(dock_ph) == 4, 'unexpected /dock AAPL,phandle size')
    # 10.3.3 AppleTriStarBuiltIn::start 强制校验 /dock 上的
    # {function-acc_ext_buck_en, function-acc_ext_buck_vsel, function-acc_pwr_quiesce}
    # 必须"全有或全无" ("invalid acc ext power function configuration - all or none must be present")；
    # 12.3.1 N112 /dock 仅保留了 function-acc_pwr_quiesce 而无外置 buck，导致 TriStar2::start 直接失败，
    # 连带阻断了整个 Lightning 充电检测与 USB D+/D- 切换。移除该冗余属性即可满足“全无”条件。
    new_dock_props = []
    quiesce_removed = False
    for rn, sz_raw, val in dock_props:
        if rn.split(b'\x00', 1)[0] == b'function-acc_pwr_quiesce':
            quiesce_removed = True
            continue
        new_dock_props.append((rn, sz_raw, val))
    dock_props[:] = new_dock_props
    summary['dock_acc_pwr_quiesce_removed'] = quiesce_removed

    dock_keys = {rn.split(b'\x00', 1)[0].decode('latin1') for rn, _, _ in dock_props}
    if 'function-usb_dock_control' not in dock_keys:
        dock_props.append((b'function-usb_dock_control'.ljust(32, b'\x00'), 12, charger_ph + b'dBSU\x00\x00\x00\x00'))
        summary['usb_dock_control_added'] = True
    else:
        summary['usb_dock_control_added'] = False
    summary['usb_500_100_charger_fixed'] = True

    # 10.3.3 /charger 还需要 function-usb_dmonitor ("DMON" -> /arm-io/i2c0/tristar)
    # 与 function-acc_reverify ("accR" -> /dock) 通知 TriStar2 切换 Lightning D+/D- 到 USB PHY。
    tristar_props = _find_dt_node(tree, ['arm-io', 'i2c0', 'tristar'])[0]
    tristar_ph = next(v for rn, _, v in tristar_props if rn.split(b'\x00', 1)[0] == b'AAPL,phandle')
    firmware.require(len(tristar_ph) == 4, 'unexpected /arm-io/i2c0/tristar AAPL,phandle size')
    charger_keys = {rn.split(b'\x00', 1)[0].decode('latin1') for rn, _, _ in charger_props}
    if 'function-usb_dmonitor' not in charger_keys:
        charger_props.append((b'function-usb_dmonitor'.ljust(32, b'\x00'), 12, tristar_ph + b'NOMD\x00\x00\x00\x00'))
        summary['charger_usb_dmonitor_added'] = True
    else:
        summary['charger_usb_dmonitor_added'] = False
    if 'function-acc_reverify' not in charger_keys:
        charger_props.append((b'function-acc_reverify'.ljust(32, b'\x00'), 8, dock_ph + b'Rcca'))
        summary['charger_acc_reverify_added'] = True
    else:
        summary['charger_acc_reverify_added'] = False

    patched = serialize_dt(tree)
    # 二次解析校验
    tree2, end2 = parse_dt(patched)
    firmware.require(end2 == len(patched) and serialize_dt(tree2) == patched, 'patched DeviceTree failed re-parse')
    return patched, summary


def build_devicetree(out_im4p: Path) -> dict:
    """Extract N112AP 12.3.1 DeviceTree, adapt /arm-io/pmgr for 10.3.3, and package IM4P."""
    firmware.require(N112_12_IPSW.is_file(), f'missing {N112_12_IPSW}')
    firmware.require((SSHRD_BIN / 'img4').is_file(), 'missing img4 tool')
    out_im4p.parent.mkdir(parents=True, exist_ok=True)

    with zipfile.ZipFile(N112_12_IPSW) as z, tempfile.TemporaryDirectory() as td:
        tdir = Path(td)
        src_im4p = tdir / 'DeviceTree.n112ap.im4p'
        raw_dt = tdir / 'dt.raw'
        src_bytes = z.read('Firmware/all_flash/DeviceTree.n112ap.im4p')
        src_im4p.write_bytes(src_bytes)

        subprocess.run([str(SSHRD_BIN / 'img4'), '-i', str(src_im4p), '-o', str(raw_dt)], check=True)
        raw_bytes = raw_dt.read_bytes()

        # Verify expected N112 hardware strings exist in the binary DeviceTree
        required_tokens = [
            b'N112AP',
            b'multi-touch,n102',
            b'backlight,lm3534',
            b'audio-control,cs35l19',
            b'audio-data,cs42l81',
            b'disp0,t8010',
        ]
        missing = [tok.decode() for tok in required_tokens if tok not in raw_bytes]
        firmware.require(not missing, f'DeviceTree missing expected N112 tokens: {missing}')

        patched_raw, pmgr_summary = patch_pmgr_for_ios10(raw_bytes)
        out_bytes = repack_dtre_im4p(src_bytes, patched_raw)
        firmware.require(firmware.payload(out_bytes, b'dtre') == patched_raw, 'dtre IM4P payload roundtrip mismatch')

        out_im4p.write_bytes(out_bytes)
        verify_raw = tdir / 'verify.raw'
        subprocess.run([str(SSHRD_BIN / 'img4'), '-i', str(out_im4p), '-o', str(verify_raw)], check=True)
        firmware.require(verify_raw.read_bytes() == patched_raw, 'img4 dtre roundtrip mismatch')

        return {
            'output': str(out_im4p),
            'bytes': out_im4p.stat().st_size,
            'sha256': firmware.sha(out_bytes),
            'live_dt_present': LIVE_DT.is_file(),
            'verified_tokens': [t.decode() for t in required_tokens],
            'pmgr_ios10_patched': True,
            'pmgr_patch': pmgr_summary,
        }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--out', type=Path, default=ROOT / '.work/turdus-14G60/DeviceTree.n112ap.im4p')
    args = ap.parse_args()
    res = build_devicetree(args.out)
    print('DeviceTree ready:', res)


if __name__ == '__main__':
    main()
