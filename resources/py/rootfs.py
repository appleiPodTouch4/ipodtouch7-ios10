"""Collect only the small board profiles needed for an offline comparison."""
import argparse
import gzip
import os
import shutil
import struct
import subprocess
import zipfile
import zlib
from pathlib import Path
import plistlib

from graphics import capture_graphics
from thermal_source import capture_thermal
from peripheral_source import capture_peripherals
from firmware import WORK, REPORT, SOURCES, load, save, sha, require

BOARDS = {'pod10': 'N102', 'phone10': 'D10', 'pod12': 'N112'}
PATHS = {
    'audio': 'Library/Audio/Tunings/{board}',
    'media': 'System/Library/Frameworks/MediaToolbox.framework/{board}',
    'panorama': 'System/Library/PrivateFrameworks/ACTFramework.framework/{board}',
    'memory': 'System/Library/LaunchDaemons/com.apple.jetsamproperties.{board}.plist',
    'touch': 'usr/share/firmware/multitouch/{board}.mtprops',
}
PLUGIN = 'System/Library/Extensions/AppleMultitouchSPI.kext/PlugIns/MultitouchHID.plugin'
CACHE = 'System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64'
WIFI = 'usr/share/firmware/wifi'


def catalog(f, arch='arm64'):
    # These iOS 10 / 12 caches have a single legacy images array.
    magic, _, _, offset, count = struct.unpack('<16s4I', f.read(32))
    require(magic.startswith(b'dyld_v1') and arch.encode() in magic and 0 < count < 20000, 'unexpected cache header')
    f.seek(offset)
    entries = f.read(32*count)
    require(len(entries) == 32*count, 'short cache image table')
    names = []
    for _, _, _, pos, _ in struct.iter_unpack('<QQQII', entries):
        f.seek(pos)
        name, end, _ = f.read(1024).partition(b'\0')
        require(end and name.startswith(b'/'), 'invalid install name')
        names.append(name.decode())
    return sorted(names)


def files_at(root, rel):
    src = root/rel
    require(src.resolve().is_relative_to(root.resolve()) and src.exists(), str(src))
    for path in sorted(src.rglob('*')) if src.is_dir() else [src]:
        require(not path.is_symlink(), str(path))
        if path.is_file():
            yield path


def capture_isp(root, label):
    """Hash both the compressed resources and their payloads; do not stage firmware."""
    require(root.is_mount() and os.statvfs(root).f_flag & os.ST_RDONLY, 'expected read-only source')
    version = plistlib.loads((root/'System/Library/CoreServices/SystemVersion.plist').read_bytes())
    require(version['ProductBuildVersion'] == SOURCES[label][0], 'wrong ISP source')
    family = 'H6' if label == 'pod10' else 'H9'
    rel = 'System/Library/PrivateFrameworks/'+family+'ISPServices.framework'
    entries = {}
    for path in files_at(root, rel):
        if not (path.name.startswith('adc-') and path.name.endswith('.bin.gz')):
            continue
        require(path.name not in entries, 'duplicate ADC resource')
        with gzip.open(path, 'rb') as f:
            data = f.read(16*1024*1024+1)
        require(0 < len(data) <= 16*1024*1024, 'unexpected ISP payload size')
        entries[path.name] = {'gzip_sha256': sha(path.read_bytes()), 'sha256': sha(data), 'bytes': len(data)}
    require(entries, 'missing ISP resources')
    save(REPORT/label/'isp.json', {'build': SOURCES[label][0], 'framework': rel, 'resources': entries})


def capture(label):
    root = WORK/label
    board = BOARDS[label]
    require(root.is_mount() and (os.statvfs(root).f_flag & os.ST_RDONLY), 'expected read-only mounted volume: '+str(root))
    build = plistlib.loads((root/'System/Library/CoreServices/SystemVersion.plist').read_bytes())['ProductBuildVersion']
    require(build == SOURCES[label][0], 'wrong build: '+label)
    dest = WORK/'profiles'/label
    metadata = {'build': build, 'board': board, 'files': {}, 'wifi': {}, 'touch_plugin': {}}
    for group, template in PATHS.items():
        if label == 'phone10' and group == 'audio':  # unrelated iPhone speaker chains
            continue
        rel = template.format(board=board)
        for f in files_at(root, rel):
            name = f.relative_to(root).as_posix()
            require(f.suffix in {'.austrip', '.plist', '.mtprops'}, name)
            data = f.read_bytes()
            plistlib.loads(data)
            (dest/name).parent.mkdir(parents=True, exist_ok=True)
            (dest/name).write_bytes(data)
            metadata['files'][name] = {'sha256': sha(data), 'size': len(data), 'group': group}
    for key, path in [('wifi', WIFI), ('touch_plugin', PLUGIN)]:
        for f in files_at(root, path):
            metadata[key][str(f.relative_to(root))] = sha(f.read_bytes())
    with (root/CACHE).open('rb') as f:
        images = catalog(f)
    thermal = 'System/Library/Watchdog/ThermalMonitor.bundle/'+board+'AP.bundle'
    metadata['thermal'] = {str(f.relative_to(root)): sha(f.read_bytes()) for f in files_at(root, thermal)}
    if label in ('phone10', 'pod10'):
        with (root/CACHE.replace('arm64', 'armv7s')).open('rb') as f:
            save(REPORT/label/'dyld-armv7s.json', catalog(f, 'armv7s'))
    metadata['cache_count'] = len(images)
    metadata['graphics_images'] = [p for p in images if 'AGX' in p or 'AppleMetalGL' in p]
    save(REPORT/label/'rootfs.json', metadata)
    save(REPORT/label/'dyld-images.json', images)
    capture_graphics(root,label,CACHE)
    capture_isp(root,label)
    capture_thermal(root,label)
    capture_peripherals(root,label)
    print(label, len(metadata['files']), 'profiles;', len(images), 'cache paths')


def prepare(label):
    info = load(REPORT/'images.json')[label]
    require(Path(info['os']).name == info['os'] and Path(info['file']).name == info['file'], 'invalid input path')
    image = WORK/info['os']
    WORK.mkdir(exist_ok=True)
    if not image.exists():
        tmp = image.with_suffix('.partial')
        with zipfile.ZipFile(WORK.parent/info['file']) as z, z.open(info['os']) as inp, tmp.open('xb') as out:
            shutil.copyfileobj(inp, out, 4*1024*1024)
        tmp.rename(image)
    crc = 0
    with image.open('rb') as f:
        while chunk := f.read(4*1024*1024):
            crc = zlib.crc32(chunk, crc)
    require(image.stat().st_size == info['os_size'] and f'{crc:08x}' == info['os_crc32'], 'image CRC/size mismatch')
    return image


def collect(label):
    image = prepare(label)
    point = WORK/label
    point.mkdir(exist_ok=True)
    require(not point.is_mount() and not point.is_symlink() and not any(point.iterdir()), 'mountpoint in use')
    subprocess.run(['hdiutil', 'attach', '-readonly', '-nobrowse', '-noautoopen', '-mountpoint', str(point), str(image)], check=True)
    try:
        capture(label)
    finally:
        subprocess.run(['hdiutil', 'detach', str(point)], check=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command', choices=['collect', 'capture', 'prepare'])
    args = parser.parse_args()
    for key in BOARDS:
        {'collect': collect, 'capture': capture, 'prepare': prepare}[args.command](key)
