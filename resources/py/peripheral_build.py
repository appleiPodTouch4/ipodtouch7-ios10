"""Collect unmodified iOS 10 peripheral userland bundles with verified N112 counterparts."""
import argparse
import json
from pathlib import Path
import plistlib
import stat

from cache_graph import closure
from compare import files
from firmware import ROOT, SOURCES, require, sha
from graphics import get_graph
from peripheral_source import CACHE, BASE
from system_lab import fat_slice, dependency_check

OUT=ROOT/'port/peripherals-14G60'
BUNDLES=set('USBDeviceConfiguration AppleHDQGasGaugeHID MultitouchHID AppleSPULib IOHIDLib IOStreamLib IOUSBDeviceLib IOUSBLib AppleSPUHIDStatistics ColourSensorFilterPlugin CompassBacklightCompensation CompassPlugIn IOHIDEventProcessorFilter IOHIDEventSystemStatistics IOHIDKeyboardFilter-Embedded AppleHDQGasGauge com.apple.ExternalAccessory.matching com.apple.iokit.matching'.split())
CACHED={'AppleHDQGasGaugeHID','IOHIDLib','AppleHDQGasGauge'}


def path_at(base,rel):
    p=base/rel
    require(p.is_relative_to(base) and Path(rel).as_posix()==rel and p.resolve()==p and '..' not in Path(rel).parts,
            'unsafe output or source: '+str(p))
    return p


def install(base,products,check):
    """Never overwrite unrelated files. Validate on-disk bytes and modes on both paths."""
    require(base.resolve()==base and base.is_relative_to(ROOT/'port'),'unsafe destination')
    for rel,(raw,mode) in products.items():
        p=path_at(base,rel)
        if not check and not p.exists():
            p.parent.mkdir(parents=True,exist_ok=True)
            with p.open('xb') as f: f.write(raw)
            p.chmod(mode)
        require(p.is_file() and p.stat().st_nlink==1 and stat.S_IMODE(p.stat().st_mode)==mode
                and p.read_bytes()==raw,'stale or invalid product: '+rel)
    for p in base.rglob('*'):
        require(not p.is_symlink() and (p.is_dir() or p.relative_to(base).as_posix() in products or p.name=='.DS_Store'),
                'unexpected file: '+str(p))


def encode(d):
    return (json.dumps(d,sort_keys=True,ensure_ascii=False,indent=2)+'\n').encode()


def metadata(label):
    data=files(label,'peripherals')
    require((data['build'],data['board'])==SOURCES[label][:2],'wrong plugin source '+label)
    return data['plugins']


def validate_group(path,row,native):
    exe=row['executable']
    require(path.startswith(BASE) and Path(path).stem==exe and exe in BUNDLES and '/' not in exe,'unlisted plugin: '+path)
    require(path in native and all(row[k]==native[path][k] for k in ('id','executable')),'wrong N112 bundle identity')
    require(row['minimum_plist']=='10.3' and row.get('minimum_arm64')==(None if exe in CACHED else [10,3,0]),'unsupported deployment')
    payload={}
    for rel,meta in row['files'].items():
        name=path+'/'+rel
        p=path_at(CACHE,name)
        require(p.is_file() and meta['mode']==(0o755 if rel==exe else 0o644),'wrong plugin mode')
        data=p.read_bytes()
        require(len(data)==meta['bytes'] and sha(data)==meta['sha256'],'changed cached plugin: '+name)
        payload[rel]=data
    doc=plistlib.loads(payload['Info.plist'])
    require(doc['CFBundleIdentifier']==row['id'] and doc['CFBundleExecutable']==exe and
            (exe in payload)==(exe not in CACHED),'wrong executable placement')
    return payload


def build(check):
    old,phone,native=map(metadata,('pod10','phone10','pod12'))
    require(len(phone)==len(BUNDLES) and {r['executable'] for r in phone.values()}==BUNDLES,'wrong plugin inventory')
    graphs={a:get_graph('phone10',a) for a in ('arm64','armv7s')}
    products={}
    result={}
    for path,row in sorted(phone.items()):
        contents=validate_group(path,row,native)
        exe=row['executable']
        key=path+'/'+exe
        arches={}
        for arch,graph in graphs.items():
            if exe in CACHED:
                meta=graph['/'+key]
                deps=closure(graph,['/'+key])
                require(meta['filetype']==6 and meta['uuid'] and not deps['required_not_in_cache']
                        and not deps['compatibility_field_shortfalls'],'missing cached dependency: '+key)
                arches[arch]={'uuid':meta['uuid'],'required_including_self':len(deps['paths']),
                              'missing_optional':deps['optional_not_in_cache']}
            else:
                arches[arch]=dependency_check(graph,key,fat_slice(contents[exe],arch))
        for name,raw in contents.items():
            products['rootfs/'+path+'/'+name]=(raw,row['files'][name]['mode'])
        result[path]={**row,'architectures':arches,'code':'D10 shared cache' if exe in CACHED else 'bundle',
                      'identical_in_N102':old.get(path)==row,'N112_reference_id':native[path]['id']}
    excluded={p:native[p]['minimum_arm64'] for p in sorted(native.keys()-phone.keys())}
    require(all(v>[10,3,3] for v in excluded.values()),'review new compatible plugin')
    report={'target':'N112AP','build':'14G60','source':'D10AP','plugins':result,'hardware_verified':False,
            'not_in_14G60_minimum_arm64':excluded,'requires_base_caches':sorted(CACHED),
            'scope':'Original userland plug-ins; not standalone kernel extensions. No changes to the system image.'}
    products['manifest.json']=(encode(report),0o644)
    install(OUT,products,check)
    print(f'Peripheral layer: {len(result)} bundles, {len(products)-1} files, {len(CACHED)} require original dyld caches.')


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check',action='store_true')
    build(parser.parse_args().check)
