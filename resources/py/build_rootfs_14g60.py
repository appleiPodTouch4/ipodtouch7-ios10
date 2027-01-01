"""Build an ownership-fixed, asr-scanned 14G60 RootFS DMG for N112AP custom IPSW."""
import argparse
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import zipfile

import sys
sys.path.insert(0, str(Path(__file__).resolve().parent))
import firmware  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
LAB_DMG = ROOT / 'port/system-lab-01/N112-14G60-rootfs-only.dmg'
STAGE_ROOTFS = ROOT / 'port/N112AP/rootfs'
JETSAM_SRC = ROOT / 'port/N112AP/review/System/Library/LaunchDaemons/com.apple.jetsamproperties.N112.plist'
D10_IPSW = ROOT / 'ipsw/iPhone_7_10.3.3_14G60_Restore.ipsw'
N112_12_IPSW = ROOT / 'ipsw/iPodtouch_12.3.1_16F8202_Restore.ipsw'


def _largest_dmg_member(ipsw_path: Path) -> str:
    with zipfile.ZipFile(ipsw_path) as z:
        dmgs = [i for i in z.infolist() if i.filename.endswith('.dmg') and not Path(i.filename).name.startswith('._')]
        firmware.require(bool(dmgs), f'no rootfs DMG in {ipsw_path}')
        return max(dmgs, key=lambda i: i.file_size).filename


def build_rootfs(out_dmg: Path, use_sudo: bool = False) -> dict:
    """Create a compressed, asr-scanned RootFS DMG with N112AP staged configs and 0:0 ownership."""
    out_dmg.parent.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory() as td:
        tdir = Path(td)
        rw_dmg = tdir / 'rootfs.rw.dmg'
        mnt = tdir / 'mnt'
        mnt.mkdir()

        if LAB_DMG.is_file():
            src_dmg = LAB_DMG
        else:
            firmware.require(D10_IPSW.is_file(), f'missing {LAB_DMG} and fallback {D10_IPSW}')
            member = _largest_dmg_member(D10_IPSW)
            src_dmg = tdir / 'd10_base.dmg'
            with zipfile.ZipFile(D10_IPSW) as z, open(src_dmg, 'wb') as out_f:
                shutil.copyfileobj(z.open(member), out_f, 1024 * 1024)

        # Convert base DMG to read-write UDRW
        subprocess.run([
            'hdiutil', 'convert', str(src_dmg),
            '-format', 'UDRW', '-o', str(rw_dmg)
        ], check=True)

        mounted = False
        is_priv = (os.geteuid() == 0 or use_sudo)
        attach_cmd = [
            'hdiutil', 'attach', str(rw_dmg),
            '-mountpoint', str(mnt),
            '-nobrowse'
        ]
        if is_priv:
            attach_cmd.extend(['-owners', 'on'])

        def priv_mkdir_copy(src: Path, dst: Path):
            if os.geteuid() == 0:
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(src, dst)
                os.chmod(dst, 0o644)
                os.chown(dst, 0, 0)
            elif use_sudo:
                subprocess.run(['sudo', 'mkdir', '-p', str(dst.parent)], check=True)
                subprocess.run(['sudo', 'cp', '-f', str(src), str(dst)], check=True)
                subprocess.run(['sudo', 'chmod', '644', str(dst)], check=True)
                subprocess.run(['sudo', 'chown', '0:0', str(dst)], check=True)
            else:
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(src, dst)
                os.chmod(dst, 0o644)

        try:
            subprocess.run(attach_cmd, check=True)
            mounted = True

            copied = []
            # Copy all staged N112AP rootfs files if available
            if STAGE_ROOTFS.is_dir():
                for src in sorted(STAGE_ROOTFS.rglob('*')):
                    if not src.is_file():
                        continue
                    rel = src.relative_to(STAGE_ROOTFS)
                    priv_mkdir_copy(src, mnt / rel)
                    copied.append(str(rel))

            # Copy N112 jetsamproperties (from staged review or extracted directly from 12.3.1 IPSW)
            jetsam_rel = 'System/Library/LaunchDaemons/com.apple.jetsamproperties.N112.plist'
            if JETSAM_SRC.is_file():
                priv_mkdir_copy(JETSAM_SRC, mnt / jetsam_rel)
                copied.append(jetsam_rel)
            elif N112_12_IPSW.is_file():
                n12_dmg = tdir / 'n12_base.dmg'
                n12_mnt = tdir / 'mnt_n12'
                n12_mnt.mkdir()
                member12 = _largest_dmg_member(N112_12_IPSW)
                with zipfile.ZipFile(N112_12_IPSW) as z12, open(n12_dmg, 'wb') as out12:
                    shutil.copyfileobj(z12.open(member12), out12, 1024 * 1024)
                n12_mounted = False
                try:
                    subprocess.run([
                        'hdiutil', 'attach', '-readonly', '-nobrowse', '-noautoopen',
                        '-mountpoint', str(n12_mnt), str(n12_dmg)
                    ], check=True)
                    n12_mounted = True
                    if (n12_mnt / jetsam_rel).is_file():
                        priv_mkdir_copy(n12_mnt / jetsam_rel, mnt / jetsam_rel)
                        copied.append(jetsam_rel)
                    mtprops_rel = 'usr/share/firmware/multitouch/N112.mtprops'
                    if (n12_mnt / mtprops_rel).is_file():
                        priv_mkdir_copy(n12_mnt / mtprops_rel, mnt / mtprops_rel)
                        copied.append(mtprops_rel)
                    tunings_root = n12_mnt / 'Library/Audio/Tunings/N112'
                    if tunings_root.is_dir():
                        for src_t in sorted(tunings_root.rglob('*')):
                            if src_t.is_file():
                                rel_t = src_t.relative_to(n12_mnt)
                                priv_mkdir_copy(src_t, mnt / rel_t)
                                copied.append(str(rel_t))
                finally:
                    if n12_mounted:
                        subprocess.run(['hdiutil', 'detach', str(n12_mnt), '-force'], check=False)
        finally:
            if mounted:
                subprocess.run(['hdiutil', 'detach', str(mnt), '-force'], check=False)

        tmp_out = tdir / 'rootfs.udzo.dmg'
        subprocess.run([
            'hdiutil', 'convert', str(rw_dmg),
            '-format', 'UDZO', '-o', str(tmp_out)
        ], check=True)

        # Scan image for asr restore compatibility
        subprocess.run(['asr', 'imagescan', '--source', str(tmp_out)], check=True)
        shutil.copy2(tmp_out, out_dmg)

    return {
        'output': str(out_dmg),
        'bytes': out_dmg.stat().st_size,
        'sha256': firmware.sha(out_dmg.read_bytes()),
        'staged_files_count': len(copied),
        'ownership_fixed_with_root': (os.geteuid() == 0 or use_sudo),
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--out', type=Path, default=ROOT / '.work/turdus-14G60/048-56025-072.dmg')
    ap.add_argument('--sudo', action='store_true', help='Use sudo chown 0:0 inside mounted DMG')
    args = ap.parse_args()
    res = build_rootfs(args.out, use_sudo=args.sudo)
    print('RootFS DMG built:', res)


if __name__ == '__main__':
    main()
