"""Inspect load commands in the single-file dyld caches shipped with these IPSWs."""
import mmap
import struct
import uuid
from collections import Counter

from firmware import require

ARCH = {'arm64': (0xfeedfacf, 0x100000c, 32), 'armv7s': (0xfeedface, 12, 28)}
LOADS = {0xc: 'load', 0x80000018: 'weak', 0x8000001f: 'reexport', 0x80000023: 'upward', 0x20: 'lazy'}


def cstring(raw, start, stop):
    require(0 <= start < stop <= len(raw), 'string outside cache')
    end = raw.find(b'\0', start, stop)
    require(end > start, 'missing or unterminated image name')
    return raw[start:end].decode('utf-8')


def image_info(raw, start, limit, arch):
    magic, cpu, header_size = ARCH[arch]
    require(0 <= start <= limit-header_size and limit <= len(raw), 'truncated image header')
    m, c, sub, kind, count, length = struct.unpack_from('<6I', raw, start)
    require((m,c) == (magic,cpu), 'wrong Mach-O architecture')
    pos = start+header_size
    stop = pos+length
    require(stop <= limit and count <= length//8, 'truncated load commands')
    links, paths, identity, build = [], [], None, None
    for _ in range(count):
        require(pos+8 <= stop, 'truncated load command')
        cmd, size = struct.unpack_from('<II',raw,pos)
        require(8 <= size <= stop-pos and size%4 == 0, 'invalid load command size')
        if cmd in LOADS or cmd == 13:
            require(size >= 24, 'truncated dylib record')
            off, _, current, minimum = struct.unpack_from('<4I', raw, pos+8)
            require(24 <= off < size, 'invalid dylib name location')
            name = cstring(raw,pos+off,pos+size)
            if cmd == 13:
                require(identity is None, 'multiple install names')
                identity = {'path':name, 'current':current, 'compatibility':minimum}
            else:
                links.append({'path':name,'kind':LOADS[cmd],'compatibility':minimum})
        elif cmd == 0x8000001c:  # LC_RPATH
            require(size >= 12, 'truncated run path')
            off = struct.unpack_from('<I',raw,pos+8)[0]
            require(12 <= off < size, 'invalid run path')
            paths.append(cstring(raw,pos+off,pos+size))
        elif cmd == 27:
            require(size == 24 and build is None, 'invalid LC_UUID')
            build = str(uuid.UUID(bytes=raw[pos+8:pos+24]))
        pos += size
    require(pos == stop, 'load command total mismatch')
    return {'id':identity, 'uuid':build, 'filetype':kind, 'subtype':sub,'links':links,'rpaths':paths}


def read_cache(path, arch):
    with path.open('rb') as f, mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ) as raw:
        require(len(raw)>=32,'truncated cache')
        magic, m_off, m_count, offset, count = struct.unpack_from('<16s4I',raw,0)
        require(magic.rstrip(b'\0').split() == [b'dyld_v1',arch.encode()], 'wrong cache architecture')
        require(0 < m_count <= 16 and m_off+32*m_count<=len(raw), 'bad cache mappings')
        require(0 < count <= 20000 and offset+32*count<=len(raw), 'bad cache directory')
        maps = []
        for i in range(m_count):
            vm, size, location, _, _ = struct.unpack_from('<3Q2I',raw,m_off+i*32)
            require(location+size<=len(raw), 'mapping outside file')
            maps.append((vm,vm+size,location))
        records, images = {}, {}
        for i in range(count):
            address, _, _, pos, _ = struct.unpack_from('<3Q2I',raw,offset+i*32)
            name = cstring(raw, pos, min(pos+4096,len(raw)))
            require(name.startswith('/') and name not in images, 'invalid/duplicate cache path')
            if address not in records:
                spans = [(loc+address-base,loc+end-base) for base,end,loc in maps if base<=address<end]
                require(len(spans)==1,'image outside cache mappings')
                records[address] = image_info(raw,*spans[0],arch)
            images[name] = records[address]
        return images


def closure(db, roots):
    """Compare declared compatibility fields, not current_version or runtime ABI."""
    seen, missing, optional, mismatch = set(), set(), set(), set()
    pending = list(roots)
    edge_types = Counter()
    while pending:
        path = pending.pop()
        if path in seen:
            continue
        if path not in db:
            missing.add(path)
            continue
        seen.add(path)
        for edge in db[path]['links']:
            edge_types[edge['kind']] += 1
            dest = edge['path']
            if edge['kind'] in ('weak','lazy'):
                if dest not in db:
                    optional.add(dest)
                continue
            pending.append(dest)
            provider = db.get(dest,{}).get('id')
            if provider and edge['compatibility']>provider['compatibility']:
                mismatch.add((path,dest))
    return {'paths':sorted(seen), 'required_not_in_cache':sorted(missing),
            'optional_not_in_cache':sorted(optional), 'edges':dict(edge_types),
            'compatibility_field_shortfalls':[list(pair) for pair in sorted(mismatch)]}
