"""Build all N112AP userland driver assets from local IPSWs into .work/ibec-14G60/."""
import argparse
from contextlib import contextmanager
import gzip
import hashlib
from pathlib import Path
import plistlib
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import camera  # noqa: E402
import firmware  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
WORK_DIR = ROOT / '.work/ibec-14G60'
IPSW_12 = ROOT / 'ipsw/iPodtouch_12.3.1_16F8202_Restore.ipsw'
IPSW_D10 = ROOT / 'ipsw/iPhone_7_10.3.3_14G60_Restore.ipsw'
IPSW_N102 = ROOT / 'ipsw/iPodtouch_10.3.3_14G60_Restore.ipsw'

EXPECTED_ADC_SHA256 = '30b252af9a071c31641b5172ab1552451076cc9fb1fcb4d17d1b6995c33289d6'
N102_PRODUCT_ID_HEX = b'610d7a6bff211f3c5d3abc39ffb51c930cd0d874'
N112_PRODUCT_ID_HEX = b'0fd3e04e3e8b617d8d2c17db8182fea74235f681'


def _largest_dmg_member(ipsw_path: Path) -> str:
    with zipfile.ZipFile(ipsw_path) as z:
        dmgs = [i for i in z.infolist() if i.filename.endswith('.dmg') and not Path(i.filename).name.startswith('._')]
        firmware.require(bool(dmgs), f'no rootfs DMG in {ipsw_path}')
        return max(dmgs, key=lambda i: i.file_size).filename


@contextmanager
def _mount_ipsw_rootfs(ipsw_path: Path, tmp_dir: Path, name: str):
    firmware.require(ipsw_path.is_file(), f'missing IPSW: {ipsw_path}')
    dmg_path = tmp_dir / f'{name}.dmg'
    mnt_path = tmp_dir / f'mnt_{name}'
    mnt_path.mkdir(parents=True, exist_ok=True)
    member = _largest_dmg_member(ipsw_path)
    print(f'[INFO] 提取并只读挂载 {ipsw_path.name} ({member})...')
    with zipfile.ZipFile(ipsw_path) as z, open(dmg_path, 'wb') as out_f:
        shutil.copyfileobj(z.open(member), out_f, 1024 * 1024)
    mounted = False
    try:
        subprocess.run([
            'hdiutil', 'attach', '-readonly', '-nobrowse', '-noautoopen',
            '-mountpoint', str(mnt_path), str(dmg_path)
        ], check=True, stdout=subprocess.DEVNULL)
        mounted = True
        yield mnt_path
    finally:
        if mounted:
            subprocess.run(['hdiutil', 'detach', str(mnt_path), '-force'], check=False, stdout=subprocess.DEVNULL)
        if dmg_path.exists():
            dmg_path.unlink()


def _resign_with_entitlements(src_orig: Path, dst_patched: Path, identifier: str, tmp_dir: Path) -> None:
    ent_path = tmp_dir / f'{identifier}.ent'
    ent = subprocess.check_output(
        ['codesign', '-d', '--entitlements', ':-', str(src_orig)],
        stderr=subprocess.DEVNULL,
    )
    ent_path.write_bytes(ent)
    subprocess.run([
        'codesign', '-f', '-s', '-', '-i', identifier,
        '--entitlements', str(ent_path), str(dst_patched)
    ], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def _patch_bluetool(src_12: Path, dst_compat: Path, tmp_dir: Path) -> None:
    """将 12.3.1 BlueTool 转为 iOS 10.3.3 兼容格式并重定向 __os_log_error_impl -> __os_log_impl。"""
    data = bytearray(src_12.read_bytes())
    magic, _, _, _, ncmds, sizeofcmds, _, _ = struct.unpack_from('<8I', data, 0)
    firmware.require(magic == 0xFEEDFACF, 'BlueTool is not ARM64 Mach-O')

    # 1) LC_BUILD_VERSION (0x32) -> LC_VERSION_MIN_IPHONEOS (0x25, 10.3.3)
    off = 32
    end_of_cmds = 32 + sizeofcmds
    ver_patched = False
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from('<II', data, off)
        if cmd == 0x32:
            delta = cmdsize - 16
            firmware.require(delta >= 0, f'unexpected LC_BUILD_VERSION size: {cmdsize}')
            min_ver = struct.pack('<IIII', 0x25, 16, 0x000A0303, 0x000A0303)
            tail = bytes(data[off + cmdsize:end_of_cmds])
            data[off:off + 16] = min_ver
            data[off + 16:off + 16 + len(tail)] = tail
            data[off + 16 + len(tail):end_of_cmds] = b'\x00' * delta
            struct.pack_into('<I', data, 20, sizeofcmds - delta)
            ver_patched = True
            break
        off += cmdsize
    firmware.require(ver_patched, 'LC_BUILD_VERSION not found in 12.3.1 BlueTool')

    # 2) 重定向 __os_log_error_impl -> __os_log_impl (strtab + lazy_bind 保持定长)
    off = 32
    lazy_off = lazy_sz = stroff = strsize = 0
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from('<II', data, off)
        if cmd in (0x22, 0x80000022):
            _, _, _, _, _, _, lazy_off, lazy_sz, _, _ = struct.unpack_from('<10I', data, off + 8)
        elif cmd == 0x2:
            _, _, stroff, strsize = struct.unpack_from('<4I', data, off + 8)
        off += cmdsize

    old = b'__os_log_error_impl\x00'
    new = b'__os_log_impl\x00'
    pad = len(old) - len(new)

    st = data[stroff:stroff + strsize]
    firmware.require(st.count(old) == 1, 'expected 1 __os_log_error_impl in BlueTool strtab')
    data[stroff:stroff + strsize] = st.replace(old, new + b'\x00' * pad)

    lz = data[lazy_off:lazy_off + lazy_sz]
    pat = old + b'\x90\x00'
    rep = new + b'\x90\x00' + b'\x00' * pad
    firmware.require(lz.count(pat) == 1, 'expected 1 __os_log_error_impl in BlueTool lazy_bind')
    data[lazy_off:lazy_off + lazy_sz] = lz.replace(pat, rep)

    dst_compat.write_bytes(data)
    dst_compat.chmod(0o755)
    _resign_with_entitlements(src_12, dst_compat, 'com.apple.BlueTool', tmp_dir)


def _patch_btserver(src_10: Path, dst_patched: Path, tmp_dir: Path) -> None:
    """在 10.3.3 BTServer 中将 N102AP 的 20 字节 product-id 替换为 N112AP。"""
    data = bytearray(src_10.read_bytes())
    firmware.require(data.count(N102_PRODUCT_ID_HEX) == 1, 'N102AP product-id not found in 10.3.3 BTServer')
    data = data.replace(N102_PRODUCT_ID_HEX, N112_PRODUCT_ID_HEX)
    dst_patched.write_bytes(data)
    dst_patched.chmod(0o755)
    _resign_with_entitlements(src_10, dst_patched, 'com.apple.BTServer', tmp_dir)


def _build_mediatoolbox(mt_n102: Path, mt_d10: Path, mt_n112: Path, out_mt_dir: Path) -> None:
    """合成 N112 MediaToolbox 目录（含完整 GNRParameters 的 CameraSetup.plist 与前摄 hdrSupported=True 的 AVCaptureSession.plist）。"""
    out_mt_dir.mkdir(parents=True, exist_ok=True)

    # 先拷贝 10.3.3 N102 基础 plist（保证 10.3.3 schema 兼容），再合成相机核心 plist
    for p in sorted(mt_n102.glob('*.plist')):
        shutil.copy2(p, out_mt_dir / p.name)

    doc_setup_n102 = plistlib.loads((mt_n102 / 'CameraSetup.plist').read_bytes())
    doc_setup_d10 = plistlib.loads((mt_d10 / 'CameraSetup.plist').read_bytes())
    doc_setup_n112 = plistlib.loads((mt_n112 / 'CameraSetup.plist').read_bytes())
    merged_setup = camera.setup_profile(doc_setup_n102, doc_setup_d10, doc_setup_n112)

    # 补齐 12.3.1 N112 原厂 GNRParameters 及 H9ISP 拍照降噪参数（修复拍照不入相册）
    for role, sid, keys in [
        ('PortTypeBack', '0x0229', ['GNRParameters', 'SpatialNoiseFilteringGainLevel', 'SpatialNoiseFilteringValue']),
        ('PortTypeFront', '0x0190', ['GNRParameters', 'HDRscene_ScoreVariationThresh', 'HDRscene_exptimeThresh', 'HDRscene_temporal_buffer_size_lowlight']),
    ]:
        dst = merged_setup['TuningParameters'][role][sid]
        src = doc_setup_n112['TuningParameters'][role][sid]
        for k in keys:
            dst[k] = src[k]
    (out_mt_dir / 'CameraSetup.plist').write_bytes(plistlib.dumps(merged_setup, fmt=plistlib.FMT_BINARY))

    doc_sess_n102 = plistlib.loads((mt_n102 / 'AVCaptureSession.plist').read_bytes())
    doc_sess_d10 = plistlib.loads((mt_d10 / 'AVCaptureSession.plist').read_bytes())
    doc_sess_n112 = plistlib.loads((mt_n112 / 'AVCaptureSession.plist').read_bytes())
    merged_sess = camera.session_profile(doc_sess_n102, doc_sess_d10, doc_sess_n112)
    for dev in merged_sess.get('AVCaptureDevices', []):
        if dev.get('position') == 2:
            dev['hdrSupported'] = True
    (out_mt_dir / 'AVCaptureSession.plist').write_bytes(plistlib.dumps(merged_sess, fmt=plistlib.FMT_BINARY))


def _build_var_template(src_var: Path, dst_tar: Path) -> None:
    """打包 10.3.3 /private/var 目录骨架并恢复 iOS 标准数字 UID/GID（无需 sudo）。"""
    uid_gid_map = {
        'Keychains': (64, 0),
        'Managed Preferences/mobile': (501, 501),
        'MobileDevice/ProvisioningProfiles': (501, 501),
        'db/UpdateMetrics': (501, 501),
        'db/datadetectors': (257, 257),
        'db/findmydevice': (254, 254),
        'db/lsd': (501, 501),
        'empty': (0, 3),
        'installd': (33, 33),
        'logs/mediaserverd': (501, 501),
        'networkd': (24, 0),
        'run': (0, 1),
    }

    def _owner_for(rel: str) -> tuple[int, int]:
        if rel == 'mobile' or rel.startswith('mobile/'):
            return (501, 501)
        if rel == 'wireless' or rel.startswith('wireless/'):
            return (25, 25)
        return uid_gid_map.get(rel, (0, 0))

    with tarfile.open(dst_tar, 'w') as tf:
        for p in sorted(src_var.rglob('*')):
            rel = p.relative_to(src_var).as_posix()
            ti = tf.gettarinfo(str(p), arcname=rel)
            ti.uid, ti.gid = _owner_for(rel)
            ti.uname = ''
            ti.gname = ''
            if ti.isfile():
                with open(p, 'rb') as f:
                    tf.addfile(ti, f)
            else:
                tf.addfile(ti)


def build_drivers(work_dir: Path = WORK_DIR) -> dict:
    """从本地三份官方 IPSW 自动生成全部 N112AP 用户态驱动资产。"""
    work_dir.mkdir(parents=True, exist_ok=True)
    wifi_dir = work_dir / 'wifi_n112'
    adc_dst = work_dir / 'adc-dionysus.12.bin.gz'
    bluetool_dst = work_dir / 'BlueTool.10compat'
    btserver_dst = work_dir / 'BTServer.10patched'
    mt_dst = work_dir / 'N112_MT'
    var_tar_dst = work_dir / 'var_14g60.tar'
    mtprops_dst = work_dir / 'N112.mtprops'
    audio_tunings_dst = work_dir / 'AudioTunings_N112'
    act_dst = work_dir / 'ACTFramework_N112'

    with tempfile.TemporaryDirectory(prefix='ipod7_drv_') as td:
        tdir = Path(td)
        mt_cache_12 = tdir / 'mt_12'
        mt_cache_d10 = tdir / 'mt_d10'
        mt_cache_n102 = tdir / 'mt_n102'

        # 1) 12.3.1 N112 IPSW: Wi-Fi 固件、ISP 固件、BlueTool、N112 MediaToolbox
        with _mount_ipsw_rootfs(IPSW_12, tdir, 'n112_12') as m12:
            src_wifi = m12 / 'usr/share/firmware/wifi/C-43452__s-A3'
            firmware.require(src_wifi.is_dir(), f'missing Wi-Fi firmware in 12.3.1: {src_wifi}')
            wifi_dir.mkdir(parents=True, exist_ok=True)
            dst_wifi = wifi_dir / 'C-43452__s-A3'
            if dst_wifi.exists():
                shutil.rmtree(dst_wifi)
            shutil.copytree(src_wifi, dst_wifi)
            # 生成 baccus-2-PlatformConfig.plist
            plat_cfg = {
                'wlan.rx.ring.size': 256,
                'wlan.tx.ring.size': 256,
                'wlan.tx-power-cap-ctrl': b'\x01\x00\x00\x00\x00\x00',
            }
            (wifi_dir / 'baccus-2-PlatformConfig.plist').write_bytes(
                plistlib.dumps(plat_cfg, fmt=plistlib.FMT_BINARY)
            )
            print('[OK] 已提取 Wi-Fi 固件 (C-43452__s-A3 + baccus-2-PlatformConfig.plist)')

            src_adc = m12 / 'System/Library/PrivateFrameworks/H9ISPServices.framework/adc-dionysus.bin.gz'
            firmware.require(src_adc.is_file(), f'missing ISP firmware: {src_adc}')
            shutil.copy2(src_adc, adc_dst)
            adc_sha = hashlib.sha256(gzip.open(adc_dst, 'rb').read()).hexdigest()
            firmware.require(adc_sha == EXPECTED_ADC_SHA256, f'unexpected adc-dionysus sha256: {adc_sha}')
            print('[OK] 已提取并校验 12.3.1 H9ISP 固件 (adc-dionysus.12.bin.gz)')

            src_bt = m12 / 'usr/sbin/BlueTool'
            firmware.require(src_bt.is_file(), f'missing 12.3.1 BlueTool: {src_bt}')
            _patch_bluetool(src_bt, bluetool_dst, tdir)
            print('[OK] 已生成 10.3.3 兼容版 BlueTool (BlueTool.10compat)')

            shutil.copytree(m12 / 'System/Library/Frameworks/MediaToolbox.framework/N112', mt_cache_12)

            src_mtprops = m12 / 'usr/share/firmware/multitouch/N112.mtprops'
            firmware.require(src_mtprops.is_file(), f'missing 12.3.1 touch firmware: {src_mtprops}')
            shutil.copy2(src_mtprops, mtprops_dst)
            print('[OK] 已提取多点触控固件 (N112.mtprops)')

            src_audio_tunings = m12 / 'Library/Audio/Tunings/N112'
            firmware.require(src_audio_tunings.is_dir(), f'missing 12.3.1 audio tunings: {src_audio_tunings}')
            if audio_tunings_dst.exists():
                shutil.rmtree(audio_tunings_dst)
            shutil.copytree(src_audio_tunings, audio_tunings_dst)
            print('[OK] 已提取 N112 音频调音配置 (AudioTunings_N112)')

            src_act = m12 / 'System/Library/PrivateFrameworks/ACTFramework.framework/N112'
            if src_act.is_dir():
                if act_dst.exists():
                    shutil.rmtree(act_dst)
                shutil.copytree(src_act, act_dst)
                print('[OK] 已提取 N112 ACTFramework 配置 (ACTFramework_N112)')

        # 2) 10.3.3 D10 IPSW: BTServer + D10 MediaToolbox
        with _mount_ipsw_rootfs(IPSW_D10, tdir, 'd10_10') as m10:
            src_bts = m10 / 'usr/sbin/BTServer'
            firmware.require(src_bts.is_file(), f'missing 10.3.3 BTServer: {src_bts}')
            _patch_btserver(src_bts, btserver_dst, tdir)
            print('[OK] 已生成 N112AP 修补版 BTServer (BTServer.10patched)')

            shutil.copytree(m10 / 'System/Library/Frameworks/MediaToolbox.framework/D10', mt_cache_d10)

            src_var = m10 / 'private/var'
            firmware.require(src_var.is_dir(), f'missing 10.3.3 private/var: {src_var}')
            _build_var_template(src_var, var_tar_dst)
            print('[OK] 已打包 10.3.3 /private/var 模板 (var_14g60.tar)')

        # 3) 10.3.3 N102 IPSW: N102 MediaToolbox
        with _mount_ipsw_rootfs(IPSW_N102, tdir, 'n102_10') as mn102:
            shutil.copytree(mn102 / 'System/Library/Frameworks/MediaToolbox.framework/N102', mt_cache_n102)

        # 4) 合成 N112 MediaToolbox 完整目录 + 兼容 CameraSetup.n112.plist
        if mt_dst.exists():
            shutil.rmtree(mt_dst)
        _build_mediatoolbox(mt_cache_n102, mt_cache_d10, mt_cache_12, mt_dst)
        shutil.copy2(mt_dst / 'CameraSetup.plist', work_dir / 'CameraSetup.n112.plist')
        print(f'[OK] 已合成 N112 MediaToolbox 相机配置 ({len(list(mt_dst.glob("*.plist")))} 个 plist)')

    return {
        'work_dir': str(work_dir),
        'wifi_dir': str(wifi_dir),
        'adc_firmware': str(adc_dst),
        'bluetool': str(bluetool_dst),
        'btserver': str(btserver_dst),
        'mediatoolbox_dir': str(mt_dst),
        'var_template': str(var_tar_dst),
        'mtprops': str(mtprops_dst),
        'audio_tunings_dir': str(audio_tunings_dst),
        'act_dir': str(act_dst),
    }


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--work-dir', type=Path, default=WORK_DIR)
    args = ap.parse_args()
    res = build_drivers(args.work_dir)
    print('[DONE] 全部用户态驱动资产构建完成:', res['work_dir'])


if __name__ == '__main__':
    main()
