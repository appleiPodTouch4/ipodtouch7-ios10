"""Build and verify the 12.3.1 iBSS + iBEC direct-boot bundle for N112AP iOS 10.3.3 (14G60)."""
import argparse
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import firmware  # noqa: E402
from build_devicetree import build_devicetree  # noqa: E402
from kernel_port.kext_port import build_kernelcache  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
SSHRD_BIN = ROOT / 'bin/macos'
LOCAL_RAMDISK = ROOT / 'resources/ramdisk/dist'
LOCAL_SHSH = ROOT / 'resources/ramdisk/0x8010.shsh2'
WORK_DIR = ROOT / '.work/ibec-14G60'

DEFAULT_BOOT_ARGS = (
    'rd=disk0s1s1 -v keepsyms=1 debug=0x2014e wdt=-1 '
    'amfi_allow_any_signature=1 amfi_get_out_of_my_way=1 cs_enforcement_disable=1'
)
IBEC_BOOTARGS_OFF = 0x68EE5
IBEC_BOOTARGS_MAX = 255  # 256-byte zero-padded buffer at 0x68ee5..0x68fe5


def _ensure_im4m(dst: Path) -> Path:
    if dst.is_file() and dst.stat().st_size > 0:
        return dst
    legacy_im4m = ROOT / '.work/boot-14G60/IM4M'
    if legacy_im4m.is_file() and legacy_im4m.stat().st_size > 0:
        shutil.copy2(legacy_im4m, dst)
        return dst
    shsh = LOCAL_SHSH
    firmware.require(shsh.is_file(), f'missing IM4M source: {shsh}')
    subprocess.run([str(SSHRD_BIN / 'img4tool'), '-e', '-s', str(shsh), '-m', str(dst)], check=True)
    return dst


def _patch_ibec_bootargs(src_img4: Path, dst_img4: Path, im4m: Path, boot_args: str) -> dict:
    """从已解密的 12.3.1 iBEC 提取原始镜像，原地更新 0x68ee5 处 boot-args 并重封装为 img4。"""
    args_bytes = boot_args.encode('ascii')
    firmware.require(1 <= len(args_bytes) <= IBEC_BOOTARGS_MAX, f'boot-args length out of range: {len(args_bytes)}')

    with tempfile.TemporaryDirectory() as td:
        tdir = Path(td)
        raw_path = tdir / 'iBEC.raw'
        pat_path = tdir / 'iBEC.patched.raw'
        verify_path = tdir / 'iBEC.verify.raw'
        subprocess.run([str(SSHRD_BIN / 'img4'), '-i', str(src_img4), '-o', str(raw_path)], check=True)
        buf = bytearray(raw_path.read_bytes())

        ver = buf[0x280:0x2A0].split(b'\x00', 1)[0].decode('latin1')
        firmware.require(ver == 'iBoot-4513.260.81', f'unexpected iBEC version: {ver!r}')
        slot = bytes(buf[IBEC_BOOTARGS_OFF:IBEC_BOOTARGS_OFF + IBEC_BOOTARGS_MAX + 1])
        old_nul = slot.find(b'\x00')
        firmware.require(old_nul > 0 and slot[old_nul:] == b'\x00' * (len(slot) - old_nul), 'unexpected iBEC boot-args slot layout')
        old_args = slot[:old_nul].decode('ascii', errors='replace')
        firmware.require(old_args.startswith('rd='), f'unexpected original boot-args at {IBEC_BOOTARGS_OFF:#x}: {old_args!r}')

        new_slot = args_bytes + b'\x00' * (IBEC_BOOTARGS_MAX + 1 - len(args_bytes))
        buf[IBEC_BOOTARGS_OFF:IBEC_BOOTARGS_OFF + len(new_slot)] = new_slot
        pat_path.write_bytes(buf)

        subprocess.run([
            str(SSHRD_BIN / 'img4'),
            '-i', str(pat_path),
            '-o', str(dst_img4),
            '-M', str(im4m),
            '-A', '-T', 'ibec',
        ], check=True)
        subprocess.run([str(SSHRD_BIN / 'img4'), '-i', str(dst_img4), '-o', str(verify_path)], check=True)
        vbuf = verify_path.read_bytes()
        firmware.require(vbuf == bytes(buf), 'iBEC img4 roundtrip mismatch')
        actual_args = vbuf[IBEC_BOOTARGS_OFF:IBEC_BOOTARGS_OFF + IBEC_BOOTARGS_MAX + 1].split(b'\x00', 1)[0].decode('ascii')
        firmware.require(actual_args == boot_args, f'verified boot-args mismatch: {actual_args!r}')

        return {
            'output': str(dst_img4),
            'bytes': dst_img4.stat().st_size,
            'sha256': firmware.sha(dst_img4.read_bytes()),
            'iboot_version': ver,
            'boot_args': actual_args,
        }


def verify_bundle(work_dir: Path = WORK_DIR) -> dict:
    """回读校验 .work/ibec-14G60 下的全部引导产物与补丁状态。"""
    manifest_path = work_dir / 'BootManifest.json'
    firmware.require(manifest_path.is_file(), f'missing {manifest_path}; run build first')
    meta = json.loads(manifest_path.read_text())

    ibss_img4 = work_dir / 'iBSS.n112.img4'
    ibec_img4 = work_dir / 'iBEC.n112.14G60.img4'
    dt_img4 = work_dir / 'DeviceTree.n112ap.14G60.img4'
    kc_img4 = work_dir / 'kernelcache.n112.14G60.ibec.img4'
    for p in (ibss_img4, ibec_img4, dt_img4, kc_img4):
        firmware.require(p.is_file() and p.stat().st_size > 0, f'missing artifact: {p}')

    with tempfile.TemporaryDirectory() as td:
        tdir = Path(td)
        # 1) iBSS
        ibss_raw = tdir / 'ibss.raw'
        subprocess.run([str(SSHRD_BIN / 'img4'), '-i', str(ibss_img4), '-o', str(ibss_raw)], check=True)
        ibss_ver = ibss_raw.read_bytes()[0x280:0x2A0].split(b'\x00', 1)[0].decode('latin1')
        firmware.require(ibss_ver == 'iBoot-4513.260.81', f'unexpected iBSS version: {ibss_ver!r}')

        # 2) iBEC
        ibec_raw = tdir / 'ibec.raw'
        subprocess.run([str(SSHRD_BIN / 'img4'), '-i', str(ibec_img4), '-o', str(ibec_raw)], check=True)
        ibec_bytes = ibec_raw.read_bytes()
        ibec_ver = ibec_bytes[0x280:0x2A0].split(b'\x00', 1)[0].decode('latin1')
        boot_args = ibec_bytes[IBEC_BOOTARGS_OFF:IBEC_BOOTARGS_OFF + IBEC_BOOTARGS_MAX + 1].split(b'\x00', 1)[0].decode('ascii')
        firmware.require(ibec_ver == 'iBoot-4513.260.81', f'unexpected iBEC version: {ibec_ver!r}')
        firmware.require(boot_args == meta['ibec']['boot_args'], 'iBEC boot-args mismatch against manifest')

        # 3) DeviceTree
        dt_raw = tdir / 'dt.raw'
        subprocess.run([str(SSHRD_BIN / 'img4'), '-i', str(dt_img4), '-o', str(dt_raw)], check=True)
        dt_bytes = dt_raw.read_bytes()
        for tok in (b'N112AP', b'dart-version', b'phy-params', b'ap-nonce-in-nvram'):
            firmware.require(tok in dt_bytes, f'DeviceTree img4 missing token {tok!r}')

        # 4) KernelCache
        kc_raw = tdir / 'kc.raw'
        subprocess.run([str(SSHRD_BIN / 'img4'), '-i', str(kc_img4), '-o', str(kc_raw)], check=True)
        kc_bytes = kc_raw.read_bytes()
        firmware.require(struct.unpack_from('<I', kc_bytes, 0)[0] == 0xFEEDFACF, 'kernelcache img4 is not ARM64 Mach-O')
        # Spot-check AMFI, vfs_mountroot bdevvp skip, AppleSEPManager::start, and AKS externalMethod hook
        plk_vm = plk_fo = tx_vm = tx_fo = dc_vm = dc_fo = pt_vm = pt_fo = None
        for cmd, cursor, _ in firmware.commands(kc_bytes):
            if cmd == 25:
                sname = kc_bytes[cursor + 8:cursor + 24].rstrip(b'\0')
                if sname == b'__PLK_TEXT_EXEC':
                    plk_vm, _, plk_fo, _ = struct.unpack_from('<QQQQ', kc_bytes, cursor + 24)
                elif sname == b'__TEXT_EXEC':
                    tx_vm, _, tx_fo, _ = struct.unpack_from('<QQQQ', kc_bytes, cursor + 24)
                elif sname == b'__PLK_DATA_CONST':
                    dc_vm, _, dc_fo, _ = struct.unpack_from('<QQQQ', kc_bytes, cursor + 24)
                elif sname == b'__PRELINK_TEXT':
                    pt_vm, _, pt_fo, _ = struct.unpack_from('<QQQQ', kc_bytes, cursor + 24)
        firmware.require(plk_vm is not None and tx_vm is not None and dc_vm is not None and pt_vm is not None, 'missing __PLK_TEXT_EXEC/__TEXT_EXEC/__PLK_DATA_CONST/__PRELINK_TEXT in verified kernel')
        firmware.require(struct.unpack_from('<I', kc_bytes, plk_fo + (0xfffffff00635b38c - plk_vm))[0] == 0xd2800000, 'AMFI patch missing')
        firmware.require(struct.unpack_from('<I', kc_bytes, tx_fo + (0xfffffff0073a3b04 - tx_vm))[0] == 0x140000a2, 'skip_root_bdevvp_freeze patch missing')
        firmware.require(struct.unpack_from('<I', kc_bytes, plk_fo + (0xfffffff00650d3d4 - plk_vm))[0] == 0x52800000, 'AppleSEPManager::start patch missing')
        firmware.require(struct.unpack_from('<I', kc_bytes, plk_fo + (0xfffffff00650d3d8 - plk_vm))[0] == 0xd65f03c0, 'AppleSEPManager::start ret missing')
        firmware.require(struct.unpack_from('<I', kc_bytes, plk_fo + (0xfffffff0069efa14 - plk_vm))[0] == 0xd2800001, 'AKS sep_endpoint timeout patch missing')
        firmware.require(struct.unpack_from('<I', kc_bytes, plk_fo + (0xfffffff0069ee560 - plk_vm))[0] == 0x52800028, 'AKS init_sep patch missing')
        firmware.require(struct.unpack_from('<I', kc_bytes, plk_fo + (0xfffffff0069efcdc - plk_vm))[0] == 0xd65f03c0, 'AKS sep_endpoint_or_panic patch missing')
        firmware.require(struct.unpack_from('<I', kc_bytes, plk_fo + (0xfffffff0069ef9d4 - plk_vm))[0] == 0xd2800000, 'AKS sep_endpoint stub missing')
        firmware.require(struct.unpack_from('<I', kc_bytes, plk_fo + (0xfffffff0064cd758 - plk_vm))[0] == 0x140000d2, 'AppleFirmwareUpdateKext payload fastpath missing')
        firmware.require(struct.unpack_from('<I', kc_bytes, plk_fo + (0xfffffff0069a3900 - plk_vm))[0] == 0xd503201f, 'RTBuddy(AOP) timeout nopanic patch missing')
        firmware.require(struct.unpack_from('<I', kc_bytes, plk_fo + (0xfffffff006be42f8 - plk_vm))[0] == 0xd102c3ff, 'AppleH9CamIn::start should be enabled')
        firmware.require(struct.unpack_from('<I', kc_bytes, plk_fo + (0xfffffff006be42fc - plk_vm))[0] == 0xa9075ff8, 'AppleH9CamIn::start prologue should be intact')
        firmware.require(struct.unpack_from('<I', kc_bytes, plk_fo + (0xfffffff006be451c - plk_vm))[0] == 0x52800568, 'AppleH9CamIn kernel platform 0x2b override missing')
        firmware.require(struct.unpack_from('<I', kc_bytes, dc_fo + (0xfffffff006fb98a8 - dc_vm))[0] == 0x2b, 'AppleH9CamIn N112AP platform 0x2b missing')
        firmware.require(kc_bytes[pt_fo + (0xfffffff006271ca0 - pt_vm):pt_fo + (0xfffffff006271ca0 - pt_vm) + 32] == bytes.fromhex('30b252af9a071c31641b5172ab1552451076cc9fb1fcb4d17d1b6995c33289d6'), 'AppleH9CamIn 12.3.1 adc-dionysus SHA256 missing')
        prelink_entries = firmware.osxml(firmware.prelink_section(kc_bytes))['_PrelinkInfoDictionary']
        firmware.require(any(e.get('CFBundleIdentifier') == 'com.apple.driver.AppleCS35L19Amp' for e in prelink_entries), 'AppleCS35L19Amp missing from prelink')
        firmware.require(any(e.get('CFBundleIdentifier') == 'com.apple.driver.AppleCS42L81Audio' for e in prelink_entries), 'AppleCS42L81Audio missing from prelink')
        # Verify extra APFS superblock+0x38 hashed-drec stubs (insert_dir_rec + name_hash)
        b_insert = 0x14000000 | (((0xfffffff006b53210 - 0xfffffff006b17930) >> 2) & 0x3ffffff)
        b_hash = 0x14000000 | (((0xfffffff006b53224 - 0xfffffff006b1b638) >> 2) & 0x3ffffff)
        firmware.require(struct.unpack_from('<I', kc_bytes, plk_fo + (0xfffffff006b17930 - plk_vm))[0] == b_insert, 'APFS insert_dir_rec stub missing')
        firmware.require(struct.unpack_from('<I', kc_bytes, plk_fo + (0xfffffff006b1b638 - plk_vm))[0] == b_hash, 'APFS drec_hash stub missing')
        # Verify AKS sel 7 (6), sel 2/6 (1), sel 14 (0), and sel 17/35 DER {ss:6, sls:3}
        firmware.require(struct.unpack_from('<I', kc_bytes, plk_fo + (0xfffffff006b532e0 - plk_vm))[0] == 0xd28000c9, 'AKS sel 7 no_pin state missing')
        firmware.require(struct.unpack_from('<I', kc_bytes, plk_fo + (0xfffffff006b532e8 - plk_vm))[0] == 0xd2800029, 'AKS sel 2/6 escrow handle=1 missing')
        firmware.require(struct.unpack_from('<I', kc_bytes, plk_fo + (0xfffffff006b532f0 - plk_vm))[0] == 0xd2800009, 'AKS sel 14 system handle=0 missing')
        firmware.require(kc_bytes[plk_fo + (0xfffffff006b53448 - plk_vm):plk_fo + (0xfffffff006b53448 - plk_vm) + 21] == bytes.fromhex('311330070c02737302010630080c03736c73020103'), 'AKS sel 17/35 DER state blob missing')
        # Verify Wi-Fi baccus-2 0xfeedc0de random seed block hook, cave magic & txcapconfig skip
        b_wifi = 0x14000000 | (((0xfffffff006b53460 - 0xfffffff006d1f128) >> 2) & 0x3ffffff)
        firmware.require(struct.unpack_from('<I', kc_bytes, plk_fo + (0xfffffff006d1f128 - plk_vm))[0] == b_wifi, 'Wi-Fi 0xfeedc0de hook missing')
        firmware.require(struct.unpack_from('<I', kc_bytes, plk_fo + (0xfffffff006b53460 + 32 * 4 - plk_vm))[0] == 0x72bfdda3, 'Wi-Fi 0xfeedc0de magic insn missing')
        firmware.require(struct.unpack_from('<I', kc_bytes, plk_fo + (0xfffffff006c92ee4 - plk_vm))[0] == 0xd65f03c0, 'Wi-Fi txcapconfig skip missing')
        # Verify APFS setup_prot_class EINVAL fallback & PinotLCD/MIPIDSI wake patches
        firmware.require(struct.unpack_from('<I', kc_bytes, plk_fo + (0xfffffff006b08958 - plk_vm))[0] == 0x14000002, 'APFS setup_prot_class fallback missing')
        firmware.require(struct.unpack_from('<I', kc_bytes, plk_fo + (0xfffffff006dbb80c - plk_vm))[0] == 0xd503201f, 'PinotLCD sleepIn DCS nop missing')
        firmware.require(struct.unpack_from('<I', kc_bytes, plk_fo + (0xfffffff006dbb834 - plk_vm))[0] == 0xf942a908, 'PinotLCD sleep enableVideo(0) patch missing')
        firmware.require(struct.unpack_from('<I', kc_bytes, plk_fo + (0xfffffff00697ef04 - plk_vm))[0] == 0x52800000, 'MIPIDSI enableInterfaceGated skip missing')
        firmware.require(struct.unpack_from('<I', kc_bytes, plk_fo + (0xfffffff00697ef08 - plk_vm))[0] == 0xd65f03c0, 'MIPIDSI enableInterfaceGated ret missing')

    return {
        'verified': True,
        'work_dir': str(work_dir),
        'ibss_version': ibss_ver,
        'ibec_version': ibec_ver,
        'boot_args': boot_args,
        'manifest': meta,
    }


def build_bundle(work_dir: Path = WORK_DIR, boot_args: str = DEFAULT_BOOT_ARGS) -> dict:
    """构建完整的 12.3.1 iBSS + iBEC + DeviceTree + SEPless 10.3.3 KernelCache img4 引导包。"""
    firmware.require((SSHRD_BIN / 'img4').is_file(), f'missing {SSHRD_BIN / "img4"}')
    src_ibss = LOCAL_RAMDISK / 'iBSS.img4'
    src_ibec = LOCAL_RAMDISK / 'iBEC.img4'
    if not (src_ibss.is_file() and src_ibec.is_file()):
        fallback_ibss = work_dir / 'iBSS.n112.img4'
        fallback_ibec = work_dir / 'iBEC.n112.14G60.img4'
        if fallback_ibss.is_file() and fallback_ibec.is_file():
            src_ibss, src_ibec = fallback_ibss, fallback_ibec
    firmware.require(
        src_ibss.is_file() and src_ibec.is_file(),
        f'missing decrypted 12.3.1 iBSS.img4/iBEC.img4 in {LOCAL_RAMDISK}; '
        '请将设备进入 DFU 后运行 ./ipod7-ios10.sh build-ramdisk（或 ./ipod7-ios10.sh decrypt-iboot）'
    )

    work_dir.mkdir(parents=True, exist_ok=True)
    im4m = _ensure_im4m(work_dir / 'IM4M')

    # 1) iBSS (re-wrap decrypted 12.3.1 iBSS with local IM4M)
    ibss_img4 = work_dir / 'iBSS.n112.img4'
    with tempfile.TemporaryDirectory() as td:
        ibss_raw = Path(td) / 'iBSS.raw'
        subprocess.run([str(SSHRD_BIN / 'img4'), '-i', str(src_ibss), '-o', str(ibss_raw)], check=True)
        ibss_ver = ibss_raw.read_bytes()[0x280:0x2A0].split(b'\x00', 1)[0].decode('latin1')
        firmware.require(ibss_ver == 'iBoot-4513.260.81', f'unexpected source iBSS version: {ibss_ver!r}')
        subprocess.run([
            str(SSHRD_BIN / 'img4'),
            '-i', str(ibss_raw),
            '-o', str(ibss_img4),
            '-M', str(im4m),
            '-A', '-T', 'ibss',
        ], check=True)
    ibss_info = {
        'output': str(ibss_img4),
        'bytes': ibss_img4.stat().st_size,
        'sha256': firmware.sha(ibss_img4.read_bytes()),
        'iboot_version': ibss_ver,
    }

    # 2) iBEC with custom boot-args
    ibec_img4 = work_dir / 'iBEC.n112.14G60.img4'
    ibec_info = _patch_ibec_bootargs(src_ibec, ibec_img4, im4m, boot_args)

    # 3) Patched N112AP 10.3.3 DeviceTree -> img4 (-T rdtr)
    dt_im4p = work_dir / 'DeviceTree.n112ap.14G60.im4p'
    dt_img4 = work_dir / 'DeviceTree.n112ap.14G60.img4'
    dt_info = build_devicetree(dt_im4p)
    subprocess.run([
        str(SSHRD_BIN / 'img4'),
        '-i', str(dt_im4p),
        '-o', str(dt_img4),
        '-M', str(im4m),
        '-T', 'rdtr',
    ], check=True)
    dt_info['img4_output'] = str(dt_img4)
    dt_info['img4_bytes'] = dt_img4.stat().st_size
    dt_info['img4_sha256'] = firmware.sha(dt_img4.read_bytes())

    # 4) SEPless 10.3.3 KernelCache (mode='ibec') -> img4 (-T rkrn)
    kc_im4p = work_dir / 'kernelcache.n112.14G60.ibec.im4p'
    kc_img4 = work_dir / 'kernelcache.n112.14G60.ibec.img4'
    kc_info = build_kernelcache(kc_im4p, mode='ibec')
    subprocess.run([
        str(SSHRD_BIN / 'img4'),
        '-i', str(kc_im4p),
        '-o', str(kc_img4),
        '-M', str(im4m),
        '-T', 'rkrn',
    ], check=True)
    kc_info['img4_output'] = str(kc_img4)
    kc_info['img4_bytes'] = kc_img4.stat().st_size
    kc_info['img4_sha256'] = firmware.sha(kc_img4.read_bytes())

    manifest = {
        'target': {'product': 'iPod9,1', 'board': 'n112ap', 'version': '10.3.3', 'build': '14G60'},
        'boot_method': 'gaster + 12.3.1 iBSS + 12.3.1 iBEC (bootx, SEPless)',
        'im4m': str(im4m),
        'ibss': ibss_info,
        'ibec': ibec_info,
        'devicetree': dt_info,
        'kernelcache': kc_info,
    }
    (work_dir / 'BootManifest.json').write_text(json.dumps(manifest, indent=2, sort_keys=True) + '\n')
    return verify_bundle(work_dir)


def main():
    ap = argparse.ArgumentParser(description='Build/verify 12.3.1 iBSS+iBEC boot bundle for N112AP 10.3.3')
    ap.add_argument('--work-dir', type=Path, default=WORK_DIR)
    ap.add_argument('--boot-args', type=str, default=DEFAULT_BOOT_ARGS)
    ap.add_argument('--check', action='store_true')
    args = ap.parse_args()
    if args.check:
        res = verify_bundle(args.work_dir)
    else:
        res = build_bundle(args.work_dir, boot_args=args.boot_args)
    print(json.dumps(res, indent=2))


if __name__ == '__main__':
    main()
