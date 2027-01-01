"""Build N112AP board profiles from 14G60, not a restore image or kernel patch."""
import argparse
from collections import Counter
import copy
from pathlib import Path
import plistlib
import re
import zipfile

from firmware import ROOT, REPORT, WORK, load, save, sha, require, osxml, prelink_section, read_component
from rootfs import BOARDS, PATHS, PLUGIN
from compare import name_index, dependency_comparison, files
from camera import setup_profile, session_profile
from audio import audio_evidence, strip_projection

OUT = ROOT/'port/N112AP'
TOUCH = 'com.apple.driver.AppleMultitouchSPIN102'
SPI = 'com.apple.driver.AppleMultitouchSPI'
TOUCH_NODE = '/device-tree/arm-io/spi2/multi-touch'
CATALOG = 'catalog/AppleMultitouchSPIN102.kext/Info.plist'
TARGET = 'N112'


def map_board(path, board):
    return path.replace('N102', board).replace('n102', board.lower())


def get_profile(meta, label, path):
    require(not Path(path).is_absolute() and '..' not in Path(path).parts, 'bad profile path')
    data = (WORK/'profiles'/label/path).read_bytes()
    require(sha(data) == meta[label]['files'][path]['sha256'], 'input profile changed: '+path)
    return data


def audio_labels(v, preserve_preset=()):
    # Only strings are board labels. In particular, never replace bytes in DSP data.
    if isinstance(v, list):
        return [audio_labels(i, preserve_preset) for i in v]
    if isinstance(v, dict):
        return {k: audio_labels(i, preserve_preset) for k, i in v.items()}
    if isinstance(v, str):
        if v in preserve_preset:
            return v
        return re.sub(r'(?<![A-Za-z0-9])[Nn]102(?![A-Za-z0-9])', lambda m: m[0][0]+'112', v)
    return v


def audio_data(data, ref):
    src = plistlib.loads(data)
    # N112 files intentionally keep several N102 AudioUnit preset identifiers.
    # Preserve them only when the exact same preset label occurs in both boards.
    def preset_names(doc):
        return {e['aupreset'].get('name') for strip in doc.get('strips',[]) for e in strip['effects']}
    preserve = {name for name in preset_names(src) & preset_names(plistlib.loads(ref))
                if name and 'N102' in name}
    expected = audio_labels(src, preserve)
    if src == expected:
        return data
    require(data.startswith(b'<?xml'), 'unexpected audio format')
    # Preserve XML layout when only labels differ; validate against the typed transform.
    result = re.sub(rb'<string>([^<]*)</string>',
                    lambda m: b'<string>'+audio_labels(m[1].decode(), preserve).encode()+b'</string>', data)
    require(plistlib.loads(result) == expected, 'unexpected string substitution')
    return result


def memory_profile(source, d10, target):
    # Preserve the legacy iPod process list. Only port the 2 GB system-wide settings.
    doc = copy.deepcopy(source)
    pod = doc['Version4']
    phone = d10['Version4']
    hardware = target['Version4']['PListDevice']
    for key in ('WordSize', 'ScreenSize', 'ProductType'):
        require(pod['PListDevice'][key] == hardware[key], 'memory profile identity: '+key)
    require(phone['PListDevice']['MemoryCapacity'] == hardware['MemoryCapacity'] == '2048', 'unexpected RAM')
    pod['PListDevice']['MemoryCapacity'] = hardware['MemoryCapacity']
    old = pod['System']['Override']['Global']
    new = phone['System']['Override']['Global']
    require(old.keys() == new.keys(), 'incompatible global memory schema')
    old.update(new)
    return doc


def legacy_profile(group, rel, src, phone, ref):
    if group == 'audio':
        data = audio_data(src, ref)
        if Path(rel).name == 'n112-paps-pmbi-vo24-ulnk.austrip':
            # One stock N102 strip labels itself as pspk although its key is paps.
            old = b'<string>n112-pspk-pmbi-vo24-ulnk</string>'
            new = b'<string>n112-paps-pmbi-vo24-ulnk</string>'
            require(data.count(old) == 1 and plistlib.loads(ref)['displayname'] == Path(rel).stem, 'ambiguous audio alias')
            return data.replace(old,new), 'N102/14G60 audio: N112 labels + paps displayname from reference'
        return data, 'N102/14G60 audio: board labels only'
    if group == 'memory':
        obj = memory_profile(*(plistlib.loads(v) for v in (src, phone, ref)))
        return plistlib.dumps(obj, fmt=plistlib.FMT_BINARY), 'N102/14G60 services + D10/14G60 global limits, N112 RAM'
    if group == 'panorama':
        a,b,c = [plistlib.loads(v) for v in (src,phone,ref)]
        key = 'ACTPanoramaBPNRMode'
        require(b[key] == c[key] and a['ACTFrameWidth'] == c['ACTFrameWidth'] and a['ACTFrameHeight'] == c['ACTFrameHeight'], 'panorama conflict')
        a[key] = b[key]
        return plistlib.dumps(a, fmt=plistlib.FMT_BINARY), 'N102/14G60 geometry + D10/14G60 BPNR mode'
    if group == 'media' and Path(rel).name in ('CameraSetup.plist','AVCaptureSession.plist'):
        transform = setup_profile if rel.endswith('/CameraSetup.plist') else session_profile
        obj = transform(*(plistlib.loads(v) for v in (src,phone,ref)))
        return plistlib.dumps(obj, fmt=plistlib.FMT_BINARY), 'N102 sensors + D10/14G60 and N112 consensus; see camera manifest'
    if group == 'media' and rel.endswith('/AVCProfileAndLevel.plist'):
        require(plistlib.loads(phone) == plistlib.loads(ref), 'A10 AVC profile mismatch')
        return phone, 'D10/14G60 AVC profile'
    if group == 'touch':
        require(src == ref, 'touch properties differ')
    return src, 'N102/14G60 unchanged data'


def touch_catalog():
    item = load(REPORT/'images.json')['pod10']
    with zipfile.ZipFile(ROOT/item['file']) as z:
        m = plistlib.loads(z.read('BuildManifest.plist'))
        [identity] = [i for i in m['BuildIdentities'] if i['Info']['DeviceClass']=='n102ap' and i['Info']['RestoreBehavior']=='Erase']
        raw, info = read_component(z, identity, 'KernelCache', b'krnl')
        require(info == item['kernelcache'] and m['ProductBuildVersion']=='14G60', 'incorrect kernel source')
        [entry] = [d for d in osxml(prelink_section(raw))['_PrelinkInfoDictionary'] if d['CFBundleIdentifier']==TOUCH]
    require('CFBundleExecutable' not in entry and '_PrelinkExecutableSize' not in entry, 'not a metadata-only entry')
    return {k: v for k,v in entry.items() if not k.startswith('_')}


def hits(db, tree):
    idx = name_index(db)
    return {path for path,node in tree.items() if any(idx.get(c) for c in node['compatible'])}


def validate_touch(entry, props, meta):
    s,p,t,u = (files(k, 'bundles') for k in ('pod10','phone10','pod12','pod15'))
    tree = files('pod12','devices')
    require(entry.get('CFBundleIdentifier') == TOUCH and 'CFBundleExecutable' not in entry, 'expected codeless touch profile')
    require(TOUCH not in p and SPI in p, 'unexpected iPhone SPI configuration')
    for db in (s,t,u):
        require(entry['IOKitPersonalities'] == db[TOUCH]['IOKitPersonalities'], 'touch declaration differs')
    deps = dependency_comparison(s,p,t,u)
    require(not deps[TOUCH]['differences'], 'touch dependency version mismatch')
    for bid in [SPI, 'com.apple.driver.AppleSamsungSPI']:
        require(p[bid].get('build_uuid') and p[bid]['build_uuid'] == s[bid]['build_uuid'], 'SPI build mismatch')
    [personality] = entry['IOKitPersonalities'].values()
    require(personality['CFBundleIdentifier'] == SPI and entry['CFBundleVersion'] == p[SPI]['CFBundleVersion'], 'SPI owner/version mismatch')
    require(set(plistlib.loads(props)) == {personality['mt-merge-personality']}, 'mtprops lookup mismatch')
    require(PLUGIN.split('Extensions/')[1] in personality['IOCFPlugInTypes'].values(), 'HID path mismatch')
    require(meta['pod10']['touch_plugin'] == meta['phone10']['touch_plugin'] and PLUGIN+'/MultitouchHID' in meta['phone10']['touch_plugin'], 'HID plugin files differ')
    require(tree[TOUCH_NODE]['compatible'] == personality['IONameMatch'], 'touch DT mismatch')
    base = hits(p, tree)
    after = hits({**p, TOUCH: entry}, tree)
    require(after-base == {TOUCH_NODE}, 'unexpected name match delta')
    parent = TOUCH_NODE.rsplit('/',1)[0]
    require(parent in base, 'SPI controller name not matched')
    require(TOUCH_NODE in hits({**p,TOUCH:entry},files('pod15','devices')), 'late DT mismatch')
    return {'before':len(base), 'after':len(after), 'added':sorted(after-base), 'owner':SPI,
            'spi_build_uuid':p[SPI]['build_uuid'], 'merge_key':personality['mt-merge-personality'], 'provider':personality['IOProviderClass'],
            'class':personality['IOClass'], 'not_integrated':sorted(hits(t,tree)-after)}


def build():
    images = load(REPORT/'images.json')
    require(images['phone10']['build'] == images['pod10']['build'] == '14G60' and images['phone10']['cpid']==images['pod12']['cpid']=='0x8010', 'incorrect platform')
    meta = {label:files(label,'rootfs') for label in BOARDS}
    for k,board in BOARDS.items():
        require(meta[k]['build']==images[k]['build'] and meta[k]['board']==board, 'rootfs identity mismatch')
    for arch in ['images','armv7s']:
        paths = files('phone10','dyld-'+arch)
        require('/System/Library/Extensions/AGXMetalA10.bundle/AGXMetalA10' in paths, 'A10 graphics image missing')
    entries, blobs, destinations = {}, {}, set()
    topology = audio_evidence()
    for src_name, info in sorted(meta['pod10']['files'].items()):
        dest = map_board(src_name, TARGET)
        phone_name = map_board(src_name, 'D10')
        a = get_profile(meta,'pod10',src_name)
        b = get_profile(meta,'phone10',phone_name) if phone_name in meta['phone10']['files'] else None
        c = get_profile(meta,'pod12',dest)
        data, policy = legacy_profile(info['group'],dest,a,b,c)
        doc = plistlib.loads(data)
        if dest.endswith('.austrip'):
            require(doc['name'] == doc['displayname'] == Path(dest).stem, 'audio name: '+dest)
        stage = 'rootfs' if data == c else 'review'
        rel = stage+'/'+dest
        require(dest not in destinations, 'duplicate destination')
        destinations.add(dest)
        blobs[rel] = data
        entries[rel] = {'group':info['group'], 'policy':policy, 'base_path':src_name,
                        'n102_sha256':sha(a), 'n112_reference_sha256':sha(c), 'sha256':sha(data)}
        if info['group'] == 'audio':
            entries[rel]['comparison'] = strip_projection(data,c)
        if b is not None and 'D10' in policy:
            entries[rel].update(d10_path=phone_name, d10_sha256=sha(b))
    cat = touch_catalog()
    blobs[CATALOG] = plistlib.dumps(cat)
    entries[CATALOG] = {'group':'touch-catalog', 'policy':'14G60 metadata, no executable or prelink fields',
                        'source_kernelcache_sha256':images['pod10']['kernelcache']['sha256'], 'sha256':sha(blobs[CATALOG])}
    result = validate_touch(cat,blobs['rootfs/'+PATHS['touch'].format(board=TARGET)],meta)
    topology['profile_comparison'] = dict(Counter(v['comparison'] for v in entries.values() if v['group']=='audio'))
    manifest = {'audio':topology,'target':'iPod9,1 / N112AP', 'base':'D10AP / 14G60 / T8010', 'state':'offline profile staging only',
                'files':entries, 'name_match_simulation':result,
                'reference_only':sorted(set(meta['pod12']['files'])-destinations),
                'counts':dict(Counter(r.split('/')[0] for r in blobs))}
    return blobs, manifest


def write(out, blobs, manifest):
    for rel, data in blobs.items():
        path = out/rel
        require(not path.is_symlink() and path.resolve().is_relative_to(out.resolve()), 'invalid output: '+rel)
        path.parent.mkdir(parents=True,exist_ok=True)
        path.write_bytes(data)
    save(out/'manifest.json',manifest)


def verify(out, blobs, manifest):
    require(load(out/'manifest.json') == manifest, 'stale or changed manifest')
    seen = {f.relative_to(out).as_posix() for f in out.rglob('*') if f.is_file() and f != out/'manifest.json' and f.name != '.DS_Store'}
    require(seen == set(blobs), 'unexpected/missing files: '+str(seen ^ set(blobs)))
    for rel, data in blobs.items():
        path = out/rel
        require(not path.is_symlink() and path.resolve().is_relative_to(out.resolve()), 'invalid path')
        actual = path.read_bytes()
        require(actual == data and sha(actual) == manifest['files'][rel]['sha256'], 'unexpected output: '+rel)
        plistlib.loads(actual)
    print('Verified:', manifest['counts'], 'name-match delta:', manifest['name_match_simulation'])


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check',action='store_true',help='compare staged artifacts to freshly computed output without writing')
    args = parser.parse_args()
    data, manifest = build()
    if not args.check:
        write(OUT, data, manifest)
    verify(OUT, data, manifest)
