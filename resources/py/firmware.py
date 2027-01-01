"""Read-only inventory of local Apple restore images. No device access."""
import base64
import hashlib
import json
import plistlib
import re
import struct
import subprocess
import xml.etree.ElementTree as ET
import uuid
import zipfile
import zlib
from pathlib import Path

import lzss

ROOT = Path(__file__).resolve().parents[2]
REPORT = ROOT / 'reports'
WORK = ROOT / '.work'
SOURCES = {
    'pod10': ('14G60', 'n102ap', 'iPod7,1'),
    'phone10': ('14G60', 'd10ap', 'iPhone9,1'),
    'phone10b': ('14G60', 'd101ap', 'iPhone9,3'),
    'pod12': ('16F8202', 'n112ap', 'iPod9,1'),
    'pod15': ('19H422', 'n112ap', 'iPod9,1'),
}


def require(ok, msg):
    if not ok:
        raise ValueError(msg)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def save(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2, sort_keys=True) + '\n')


def load(path):
    return json.loads(path.read_text())


def payload(data, kind):
    """Read only the first four fields of a definite-length DER IM4P."""
    def field(buf, offset, tag):
        require(offset+2 <= len(buf) and buf[offset] == tag, 'IM4P tag')
        length = buf[offset+1]
        offset += 2
        if length >= 128:
            n = length & 127
            require(1 <= n <= 8 and offset+n <= len(buf), 'IM4P length')
            length = int.from_bytes(buf[offset:offset+n], 'big')
            offset += n
        require(offset+length <= len(buf), 'truncated IM4P')
        return buf[offset:offset+length], offset+length
    seq, end = field(data, 0, 0x30)
    require(end == len(data), 'trailing IM4P content')
    magic, p = field(seq, 0, 0x16)
    tag, p = field(seq, p, 0x16)
    require((magic, tag) == (b'IM4P', kind), 'wrong component')
    _, p = field(seq, p, 0x16)
    raw, _ = field(seq, p, 4)
    if raw.startswith(b'complzss'):
        check, size, compressed = struct.unpack_from('>III', raw, 8)
        require(compressed+384 <= len(raw), 'truncated LZSS')
        out = lzss.decompress(raw[384:384+compressed])
        require(len(out) == size and zlib.adler32(out) == check, 'LZSS integrity')
        return out
    if raw.startswith((b'bvx2', b'bvx1', b'bvxn', b'bvx-')):
        return subprocess.run(['lzfse', '-decode'], input=raw, stdout=subprocess.PIPE, check=True).stdout
    return raw


def device_tree(data):
    nodes = {}
    pos = 0

    def read(parent):
        nonlocal pos
        n, children = struct.unpack_from('<II', data, pos)
        pos += 8
        props = {}
        for _ in range(n):
            key, length = struct.unpack_from('<32sI', data, pos)
            length &= 0xffffff
            pos += 36
            key = key.split(b'\0')[0].decode('ascii')
            require(key not in props and pos+length <= len(data), 'invalid device property: '+key)
            props[key] = data[pos:pos+length]
            pos += (length+3) & ~3
        name = props['name'].rstrip(b'\0').decode('ascii')
        path = parent+'/'+name
        require(path not in nodes, 'duplicate DT path: '+path)
        compatible = [x.decode('ascii') for x in props.get('compatible', b'').split(b'\0') if x]
        # Keep bytewise evidence for all properties, including non-text bus values.
        nodes[path] = {'compatible': compatible,
                       'properties': {k: v.hex() for k, v in props.items()}}
        for _ in range(children):
            read(path)
    read('')
    require(pos == len(data), 'unparsed DT bytes')
    return nodes


def arm64_slice(data):
    if data[:4] == b'\xca\xfe\xba\xbe':
        n = struct.unpack_from('>I', data, 4)[0]
        slices = [struct.unpack_from('>IIIII', data, 8+20*i) for i in range(n)]
        [(cpu, _, off, size, _)] = [s for s in slices if s[0] == 0x100000c]
        require(off+size <= len(data), 'truncated ARM64 slice')
        data = data[off:off+size]
    return data


def commands(data, start=0):
    magic, cpu, _, _, n, cmd_size = struct.unpack_from('<6I', data, start)
    require((magic, cpu) == (0xfeedfacf, 0x100000c), 'expected ARM64 Mach-O')
    cursor = start+32
    for _ in range(n):
        cmd, size = struct.unpack_from('<II', data, cursor)
        require(size >= 8 and cursor+size <= min(len(data), start+32+cmd_size), 'bad load command')
        yield cmd, cursor, size
        cursor += size


def prelink_section(data):
    data = arm64_slice(data)
    for cmd, cursor, size in commands(data):
        if cmd == 25 and data[cursor+8:cursor+24].rstrip(b'\0') == b'__PRELINK_INFO':
            nsect = struct.unpack_from('<I', data, cursor+64)[0]
            require(72+80*nsect <= size, 'bad section count')
            for i in range(nsect):
                name, _, _, length, off = struct.unpack_from('<16s16sQQI', data, cursor+72+80*i)
                if name.rstrip(b'\0') == b'__info':
                    require(off+length <= len(data), 'truncated prelink section')
                    return data[off:off+length].rstrip(b'\0')
    raise ValueError('missing __PRELINK_INFO,__info')


def osxml(xml):
    """The kernel serializes shared objects with ID/IDREF, unlike a standard plist."""
    root = ET.fromstring(xml)
    ids = {e.attrib['ID']: e for e in root.iter() if 'ID' in e.attrib}

    def read(e):
        if 'IDREF' in e.attrib:
            return read(ids[e.attrib['IDREF']])
        if e.tag == 'dict':
            require(len(e) % 2 == 0 and all(k.tag == 'key' for k in e[::2]), 'malformed dict')
            return {read(k): read(v) for k, v in zip(e[::2], e[1::2])}
        if e.tag == 'array':
            return [read(x) for x in e]
        if e.tag in ('string', 'key'):
            return e.text or ''
        if e.tag == 'integer':
            return int(e.text, 0)
        if e.tag in ('true', 'false'):
            return e.tag == 'true'
        if e.tag == 'data':
            return {'bytes_hex': base64.b64decode(e.text or '').hex()}
        raise ValueError(e.tag)
    return read(root)


def build_uuids(data, records):
    # Match build identity, not post-link byte equality. Some entries are pseudoextensions.
    data = arm64_slice(data)
    ids = {}
    for cmd, cursor, _ in commands(data):
        if cmd != 25 or data[cursor+8:cursor+24].rstrip(b'\0') != b'__PRELINK_TEXT':
            continue
        va, _, fileoff, length = struct.unpack_from('<4Q', data, cursor+24)
        for rec in records:
            if rec['CFBundleIdentifier'].startswith('com.apple.kpi.'):
                continue  # KPI pseudoextensions have no driver build to compare
            delta = rec.get('_PrelinkExecutableLoadAddr', 0) - va
            if not 0 <= delta < length or not rec.get('_PrelinkExecutableSize'):
                continue
            pos = fileoff+delta
            if data[pos:pos+4] != b'\xcf\xfa\xed\xfe':
                continue
            for tag, at, size in commands(data, pos):
                if tag == 27 and size == 24:
                    ids[rec['CFBundleIdentifier']] = str(uuid.UUID(bytes=data[at+8:at+24]))
                    break
    return ids


def kexts(data):
    records = osxml(prelink_section(data))['_PrelinkInfoDictionary']
    uuids = build_uuids(data, records)
    result = {}
    for d in records:
        bid = d['CFBundleIdentifier']
        require(bid not in result, 'duplicate bundle '+bid)
        result[bid] = {k: v for k, v in d.items() if k.startswith(('IOKitPersonalities', 'OSBundleLibraries'))
                       or k in ('CFBundleVersion', 'CFBundleName', 'OSBundleCompatibleVersion', 'CFBundleExecutable',
                                'CFBundlePackageType', '_PrelinkExecutableSize')}
    for bid, value in uuids.items():
        result[bid]['build_uuid'] = value
    return result


def read_component(z, identity, key, tag):
    item = identity['Manifest'][key]
    path = item['Info']['Path']
    raw = z.read(path)
    digest = item['Digest']
    algorithm = {20: 'sha1', 32: 'sha256', 48: 'sha384'}[len(digest)]
    require(hashlib.new(algorithm, raw).digest() == digest, 'manifest digest: '+path)
    return payload(raw, tag), {'path': path, 'sha256': sha(raw), 'manifest_digest': algorithm+':'+digest.hex()}


def inventory():
    summary = {}
    for file in sorted((ROOT / 'ipsw').glob('*.ipsw')) or sorted(ROOT.glob('*.ipsw')):
        with zipfile.ZipFile(file) as z:
            m = plistlib.loads(z.read('BuildManifest.plist'))
            build = m['ProductBuildVersion']
            for i in m['BuildIdentities']:
                board = i['Info']['DeviceClass']
                if i['Info']['RestoreBehavior'] != 'Erase':
                    continue
                for label, (expected, model, prod) in SOURCES.items():
                    if (expected, model) != (build, board):
                        continue
                    require(label not in summary and prod in m['SupportedProductTypes'], 'ambiguous source '+label)
                    dt, dt_ref = read_component(z, i, 'DeviceTree', b'dtre')
                    kc, kc_ref = read_component(z, i, 'KernelCache', b'krnl')
                    tree, bundles = device_tree(dt), kexts(kc)
                    compat = tree['/device-tree']['compatible']
                    require(board.upper() in compat and prod in compat, 'wrong DT root')
                    version = re.search(rb'Darwin Kernel Version [^\x00]+', kc).group().decode()
                    save(REPORT / label / 'devices.json', tree)
                    save(REPORT / label / 'bundles.json', bundles)
                    os_image = i['Manifest']['OS']['Info']['Path']
                    info = {'file': file.name, 'build': build, 'version': m['ProductVersion'],
                            'board': board, 'product': prod, 'cpid': i['ApChipID'], 'bdid': i['ApBoardID'],
                            'kernel': version, 'kernelcache': kc_ref, 'device_tree': dt_ref,
                            'os': os_image, 'os_crc32': f'{z.getinfo(os_image).CRC:08x}',
                            'os_size': z.getinfo(os_image).file_size, 'nodes': len(tree), 'bundles': len(bundles),
                            'personalities': sum(len(d.get('IOKitPersonalities', {})) for d in bundles.values())}
                    summary[label] = info
                    print(label, info['nodes'], 'nodes,', len(bundles), 'entries,', info['personalities'], 'personalities')
    require(set(summary) == set(SOURCES), 'missing source: '+str(set(SOURCES)-set(summary)))
    save(REPORT/'images.json', summary)


if __name__ == '__main__':
    inventory()
