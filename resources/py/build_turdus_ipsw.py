"""Assemble a custom N112AP 10.3.3 (14G60) IPSW based on 12.3.1 shell for turdus merula."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import plistlib
import tempfile
import zipfile

import sys
sys.path.insert(0, str(Path(__file__).resolve().parent))
import firmware  # noqa: E402
from kernel_port.kext_port import build_kernelcache  # noqa: E402
from build_devicetree import build_devicetree  # noqa: E402
from build_rootfs_14g60 import build_rootfs  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
BASE_IPSW = ROOT / 'ipsw/iPodtouch_12.3.1_16F8202_Restore.ipsw'
WORK_DIR = ROOT / '.work/turdus-14G60'
OUT_IPSW = ROOT / 'dist/iPod9,1_10.3.3_14G60_turdus.ipsw'


def sha1_and_sha384(data: bytes) -> tuple[bytes, bytes]:
    return hashlib.sha1(data).digest(), hashlib.sha384(data).digest()


def build_ipsw(out_path: Path = OUT_IPSW, reuse_rootfs: bool = False, use_sudo: bool = False, check_only: bool = False) -> dict:
    """Build or verify the N112AP 14G60 custom IPSW using 12.3.1 as shell."""
    firmware.require(BASE_IPSW.is_file(), f'missing {BASE_IPSW}')
    WORK_DIR.mkdir(parents=True, exist_ok=True)

    kcache_path = WORK_DIR / 'kernelcache.n112.14G60'
    dt_path = WORK_DIR / 'DeviceTree.n112ap.14G60.im4p'
    rootfs_path = WORK_DIR / '048-56025-072.dmg'

    if check_only:
        firmware.require(out_path.is_file(), f'missing output IPSW: {out_path}')
        with zipfile.ZipFile(out_path) as z:
            firmware.require(z.testzip() is None, 'output IPSW ZIP integrity check failed')
            bm = plistlib.loads(z.read('BuildManifest.plist'))
            rb = plistlib.loads(z.read('Restore.plist'))
            info = json.loads(z.read('TurdusBuildInfo.json'))
            firmware.require(bm['ProductVersion'] == '12.3.1' and bm['ProductBuildVersion'] == '16F8202', 'unexpected BuildManifest shell version')
            firmware.require(rb['ProductVersion'] == '12.3.1' and rb['ProductBuildVersion'] == '16F8202', 'unexpected Restore.plist shell version')
            mf0 = bm['BuildIdentities'][0]['Manifest']
            firmware.require(mf0['KernelCache']['Info']['Path'] == 'kernelcache.n112.14G60', 'KernelCache path mismatch')
            firmware.require(mf0['RestoreKernelCache']['Info']['Path'] == 'kernelcache.release.n112', 'RestoreKernelCache must stay stock')
            firmware.require(mf0['DeviceTree']['Info']['Path'] == 'Firmware/all_flash/DeviceTree.n112ap.14G60.im4p', 'DeviceTree path mismatch')
            firmware.require(mf0['RestoreDeviceTree']['Info']['Path'] == 'Firmware/all_flash/DeviceTree.n112ap.im4p', 'RestoreDeviceTree must stay stock')
            firmware.require('kernelcache.n112.14G60' in z.namelist() and 'kernelcache.release.n112' in z.namelist(), 'missing separated kernelcaches')
            firmware.require(
                'Firmware/all_flash/DeviceTree.n112ap.14G60.im4p' in z.namelist()
                and 'Firmware/all_flash/DeviceTree.n112ap.im4p' in z.namelist(),
                'missing separated devicetrees',
            )
            firmware.require(info.get('kernelcache', {}).get('trustcache_reserve_patched') is True, 'missing TrustCache reserve patch')
            firmware.require(info.get('devicetree', {}).get('pmgr_ios10_patched') is True, 'missing pmgr iOS 10 DT patch')
            firmware.require(info.get('devicetree', {}).get('pmgr_patch', {}).get('dart_nodes_patched') == 8, 'missing dart-* iOS 10 DT patch')
            firmware.require(
                info.get('devicetree', {}).get('pmgr_patch', {}).get('dart_vm_offset_fixed') == ['dart-apcie0', 'dart-apcie3'],
                'missing dart-apcie0/3 vm-offset 4B fix',
            )
            kcache_bytes = z.read('kernelcache.n112.14G60')
            firmware.require(b'complzss' in kcache_bytes[:128] and len(kcache_bytes) < 20_000_000, 'kernelcache.n112.14G60 must be complzss-compressed')
            firmware.payload(kcache_bytes, b'krnl')
            firmware.payload(z.read('Firmware/all_flash/DeviceTree.n112ap.14G60.im4p'), b'dtre')
            return {
                'output': str(out_path),
                'bytes': out_path.stat().st_size,
                'entries': len(z.namelist()),
                'info': info,
            }

    k_info = build_kernelcache(kcache_path, with_audio_diag=True)
    dt_info = build_devicetree(dt_path)
    if reuse_rootfs and rootfs_path.is_file():
        r_sha = firmware.sha(rootfs_path.read_bytes())
        prev_root_fixed = False
        if out_path.is_file():
            try:
                with zipfile.ZipFile(out_path) as zp:
                    prev_info = json.loads(zp.read('TurdusBuildInfo.json'))
                    if prev_info.get('rootfs', {}).get('sha256') == r_sha:
                        prev_root_fixed = bool(prev_info['rootfs'].get('ownership_fixed_with_root'))
            except Exception:
                pass
        r_info = {
            'output': str(rootfs_path),
            'bytes': rootfs_path.stat().st_size,
            'sha256': r_sha,
            'ownership_fixed_with_root': prev_root_fixed,
            'reused': True,
        }
    else:
        r_info = build_rootfs(rootfs_path, use_sudo=use_sudo)

    k_bytes = kcache_path.read_bytes()
    dt_bytes = dt_path.read_bytes()
    r_bytes = rootfs_path.read_bytes()

    with zipfile.ZipFile(BASE_IPSW) as zbase:
        bm = plistlib.loads(zbase.read('BuildManifest.plist'))
        rb = plistlib.loads(zbase.read('Restore.plist'))

        # Keep stock 12.3.1/16F8202 BuildManifest & Restore.plist version so turdus_merula
        # matches and executes stock 12.3.1 restore ramdisk/kernel, while flashing our
        # custom 10.3.3 KernelCache & RootFS (same strategy as Skeuse).
        replacements = {
            'KernelCache': ('kernelcache.n112.14G60', k_bytes),
            'DeviceTree': ('Firmware/all_flash/DeviceTree.n112ap.14G60.im4p', dt_bytes),
            'OS': ('048-56025-072.dmg', r_bytes),
        }
        for ident in bm['BuildIdentities']:
            manifest = ident['Manifest']
            for key, (path, payload) in replacements.items():
                if key in manifest:
                    manifest[key]['Info']['Path'] = path
                    s1, s384 = sha1_and_sha384(payload)
                    if 'Digest' in manifest[key]:
                        old_len = len(manifest[key]['Digest'])
                        manifest[key]['Digest'] = s1 if old_len == 20 else s384

        build_info = {
            'target': {'product': 'iPod9,1', 'board': 'n112ap', 'version': '10.3.3', 'build': '14G60'},
            'shell_base': BASE_IPSW.name,
            'kernelcache': k_info,
            'devicetree': dt_info,
            'rootfs': r_info,
            'notes': [
                'Built for turdus_merula using Skeuse-style KernelCache/RestoreKernelCache separation.',
                'RestoreKernelCache, RestoreRamDisk, RestoreTrustCache, and RestoreDeviceTree stay stock 12.3.1.',
                'KernelCache (kernelcache.n112.14G60) is complzss-compressed with AppleMultitouchSPIN102 personality and 1 MB TrustCache reserve cave; runtime patches are handled by turdusra1n kpf_tethered.',
                'DeviceTree (DeviceTree.n112ap.14G60.im4p) converts /arm-io/pmgr power-domains from 24B to 20B stride, removes reg[9] (0x0e308000+0x1000), sets bridge-reg-index=9, restores dart-version/smmu-version on all 8 dart-* nodes, and shrinks dart-apcie0/3 vm-offset from 8B to 4B while keeping RestoreDeviceTree stock 12.3.1.',
                'N102 audio KEXTs (AppleCS42L81Audio/AppleCS35L19Amp) are diagnosed but not cross-SoC injected in this build.',
            ],
        }

        out_path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(prefix='.turdus-', dir=out_path.parent)
        os.close(fd)
        try:
            with zipfile.ZipFile(tmp, 'w', compression=zipfile.ZIP_STORED, allowZip64=True) as zout:
                override_map = {
                    'BuildManifest.plist': plistlib.dumps(bm, sort_keys=True),
                    'Restore.plist': plistlib.dumps(rb, sort_keys=True),
                    'kernelcache.n112.14G60': k_bytes,
                    'Firmware/all_flash/DeviceTree.n112ap.14G60.im4p': dt_bytes,
                    '048-56025-072.dmg': r_bytes,
                    'TurdusBuildInfo.json': (json.dumps(build_info, indent=2, sort_keys=True) + '\n').encode(),
                }
                for name in zbase.namelist():
                    if name.endswith('/'):
                        continue
                    payload = override_map.pop(name, None)
                    if payload is None:
                        payload = zbase.read(name)
                    info = zipfile.ZipInfo(name, date_time=(2026, 12, 18, 0, 0, 0))
                    info.compress_type = zipfile.ZIP_STORED
                    zout.writestr(info, payload)
                for name, payload in sorted(override_map.items()):
                    info = zipfile.ZipInfo(name, date_time=(2026, 12, 18, 0, 0, 0))
                    info.compress_type = zipfile.ZIP_STORED
                    zout.writestr(info, payload)
            os.chmod(tmp, 0o644)
            if os.geteuid() == 0 and 'SUDO_UID' in os.environ and 'SUDO_GID' in os.environ:
                os.chown(tmp, int(os.environ['SUDO_UID']), int(os.environ['SUDO_GID']))
            os.replace(tmp, out_path)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)

    return build_ipsw(out_path=out_path, check_only=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--out', type=Path, default=OUT_IPSW)
    ap.add_argument('--reuse-rootfs', action='store_true')
    ap.add_argument('--sudo', action='store_true')
    ap.add_argument('--check', action='store_true')
    args = ap.parse_args()
    res = build_ipsw(out_path=args.out, reuse_rootfs=args.reuse_rootfs, use_sudo=args.sudo, check_only=args.check)
    print('Turdus custom IPSW verified:', json.dumps(res, indent=2))


if __name__ == '__main__':
    main()
