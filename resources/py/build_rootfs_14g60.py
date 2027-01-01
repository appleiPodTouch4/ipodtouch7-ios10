"""Build an ownership-fixed, asr-scanned 14G60 RootFS DMG for N112AP custom IPSW."""
import argparse
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

import sys
sys.path.insert(0, str(Path(__file__).resolve().parent))
import firmware  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
LAB_DMG = ROOT / 'port/system-lab-01/N112-14G60-rootfs-only.dmg'
STAGE_ROOTFS = ROOT / 'port/N112AP/rootfs'
JETSAM_SRC = ROOT / 'port/N112AP/review/System/Library/LaunchDaemons/com.apple.jetsamproperties.N112.plist'


def build_rootfs(out_dmg: Path, use_sudo: bool = False) -> dict:
    """Create a compressed, asr-scanned RootFS DMG with N112AP staged configs and 0:0 ownership."""
    firmware.require(LAB_DMG.is_file(), f'missing {LAB_DMG}')
    firmware.require(STAGE_ROOTFS.is_dir(), f'missing {STAGE_ROOTFS}')
    firmware.require(JETSAM_SRC.is_file(), f'missing {JETSAM_SRC}')
    out_dmg.parent.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory() as td:
        tdir = Path(td)
        rw_dmg = tdir / 'rootfs.rw.dmg'
        mnt = tdir / 'mnt'
        mnt.mkdir()

        # Convert lab DMG to read-write UDRW
        subprocess.run([
            'hdiutil', 'convert', str(LAB_DMG),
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
            # Copy all staged N112AP rootfs files
            for src in sorted(STAGE_ROOTFS.rglob('*')):
                if not src.is_file():
                    continue
                rel = src.relative_to(STAGE_ROOTFS)
                priv_mkdir_copy(src, mnt / rel)
                copied.append(str(rel))

            # Copy N112 jetsamproperties
            jetsam_rel = 'System/Library/LaunchDaemons/com.apple.jetsamproperties.N112.plist'
            priv_mkdir_copy(JETSAM_SRC, mnt / jetsam_rel)
            copied.append(jetsam_rel)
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
