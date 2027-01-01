"""A10 graphics resource staging and dependency accounting, without modifying a dyld cache."""
import argparse
import json
import os
import plistlib
from pathlib import PurePosixPath

from cache_graph import closure, read_cache, image_info
from compare import files, name_index
from firmware import ROOT, WORK, REPORT, SOURCES, require, load, save, sha

STORE = WORK/'graphics'
OUT = ROOT/'port/graphics-14G60'
EXT = 'System/Library/Extensions/'
METAL = EXT+'AGXMetalA10.bundle/'
GL = EXT+'AppleMetalGLRenderer.bundle/'
PLUGINS = ['/'+METAL+'AGXMetalA10', '/'+GL+'AppleMetalGLRenderer']
BINS = {METAL+f'{i}_{j}.bin' for i in range(8) for j in range(4)}
ASSETS = BINS | {METAL+'Info.plist',METAL+'AGXMetalPerfCounters.plist',GL+'default.metallib'}
FRAMEWORKS = ('System/Library/Frameworks/Metal.framework',
              'System/Library/Frameworks/OpenGLES.framework',
              'System/Library/PrivateFrameworks/AGXCompilerCore.framework')
ARCHES = {'pod10':('arm64','armv7s'), 'phone10':('arm64','armv7s'), 'pod12':('arm64',)}
CLIENTS = ('System/Library/CoreServices/SpringBoard.app/SpringBoard',
           'usr/libexec/backboardd','usr/sbin/mediaserverd',
           'System/Library/Frameworks/Metal.framework/XPCServices/MTLCompilerService.xpc/MTLCompilerService',
           'Applications/Music.app/Music','Applications/Camera.app/Camera',
           'Applications/MobileSlideShow.app/MobileSlideShow')
MUSIC = 'Applications/Music.app/Music'
CPP = 'Applications/Music.app/Frameworks/MusicCPPABI.framework/MusicCPPABI'
IO = '/device-tree/arm-io/'
DISPLAY = ('disp0','mipi-dsim','mipi-dsim/lcd','i2c0/display-pmu','i2c0/lm3534')


def capture_graphics(root, label, cache_rel):
    """Only cache public load metadata, resource data and checksums for offline reuse."""
    require(root.is_mount() and os.statvfs(root).f_flag & os.ST_RDONLY, 'expected read-only mount')
    version = plistlib.loads((root/'System/Library/CoreServices/SystemVersion.plist').read_bytes())
    require(version['ProductBuildVersion']==SOURCES[label][0], 'unexpected graphics source build')
    folder = STORE/label
    folder.mkdir(parents=True,exist_ok=True)
    summary = {'build':SOURCES[label][0], 'graphs':{}, 'resources':{}, 'frameworks':{}}
    for arch in ARCHES[label]:
        path = root/cache_rel.replace('arm64',arch)
        require(path.resolve().is_relative_to(root.resolve()), 'invalid cache path')
        graph = read_cache(path,arch)
        require(sorted(graph)==files(label,'dyld-images' if arch=='arm64' else 'dyld-armv7s'), 'cache paths changed')
        raw = json.dumps(graph,sort_keys=True,separators=(',',':')).encode()
        (folder/(arch+'.json')).write_bytes(raw)
        summary['graphs'][arch] = {'count':len(graph), 'metadata_sha256':sha(raw)}
    for rel in sorted(ASSETS):
        src = root/rel
        if not src.exists():
            continue
        require(not src.is_symlink() and src.resolve().is_relative_to(root.resolve()) and src.is_file(), 'invalid graphics resource')
        raw = src.read_bytes()
        summary['resources'][rel] = {'sha256':sha(raw), 'bytes':len(raw)}
        if label=='phone10':
            dest=folder/rel
            dest.parent.mkdir(parents=True,exist_ok=True)
            dest.write_bytes(raw)
    for framework in FRAMEWORKS:
        base = root/framework
        require(base.is_dir() and base.resolve().is_relative_to(root.resolve()), 'missing graphics framework')
        for f in sorted(base.rglob('*')):
            if not f.is_symlink() and f.is_file():
                require(f.resolve().is_relative_to(root.resolve()), 'resource outside root')
                summary['frameworks'][f.relative_to(root).as_posix()] = sha(f.read_bytes())
    if label in ('pod10','phone10'):
        summary['clients']={}
        for rel in (*CLIENTS, CPP):
            path=root/rel
            require(path.resolve().is_relative_to(root.resolve()) and not path.is_symlink(), 'client outside volume')
            data=path.read_bytes()
            meta=image_info(data,0,len(data),'arm64')
            require(meta['uuid'] and meta['filetype']==(6 if rel==CPP else 2), 'unexpected client type')
            summary['clients'][rel]={'sha256':sha(data),'image':meta}
    save(REPORT/label/'graphics.json',summary)
    print(label, 'cached load graphs:',list(summary['graphs']), 'matching resource paths:',len(summary['resources']))


def get_graph(label,arch):
    manifest = files(label,'graphics')
    require(manifest['build']==SOURCES[label][0], 'incorrect source build')
    record=manifest['graphs'][arch]
    raw=(STORE/label/(arch+'.json')).read_bytes()
    require(sha(raw)==record['metadata_sha256'], 'graphics metadata digest mismatch')
    graph=json.loads(raw)
    require(len(graph)==record['count'], 'image count mismatch')
    return graph


def acceleration(db, tree):
    gpu = tree[IO+'sgx']['compatible']
    require(gpu == ['gpu,t8010'], 'target is not T8010')
    classes = {}
    for bid, name, provider, cls in sorted(name_index(db)[gpu[0]]):
        d = db[bid]['IOKitPersonalities'][name]
        require(provider=='AppleARMIODevice' and cls not in classes,'unexpected AGX provider or duplicate class')
        require(d['MetalPluginName']=='AGXMetalA10' and d['IOGLESBundleName']=='AppleMetalGLRenderer', 'wrong GPU plugin pair')
        classes[cls] = {'owner':bid,'metal':d['MetalPluginName'],'gles':d['IOGLESBundleName'],'version':d['IOSourceVersion']}
    require(set(classes)=={'AGXAcceleratorG9P_A0','AGXAcceleratorG9P_B0'}, 'incomplete G9P declarations')
    return classes


def display_bindings(db, tree):
    idx = name_index(db)
    out = {}
    for rel in DISPLAY:
        matches = {(bid,provider,cls) for key in tree[IO+rel]['compatible'] for bid,_,provider,cls in idx.get(key,())}
        require(len(matches)==1,'missing or ambiguous display binding: '+rel)
        bid, provider, cls = next(iter(matches))
        out[rel] = {'bundle':bid,'provider':provider,'class':cls}
    return out


def display_links(tree):
    # Compare references as opaque bytes within each tree: their encoding changes by build.
    handles={}
    for path,node in tree.items():
        handle=node['properties'].get('AAPL,phandle')
        if handle:
            handles.setdefault(handle,[]).append(path)
    refs={}
    for key in ('disp0','mipi-dsim','mipi-dsim/lcd'):
        for prop,raw in tree[IO+key]['properties'].items():
            if not prop.startswith('function-'):
                continue
            dst=handles.get(raw[:8],[])
            require(len(raw)>=16 and len(dst)==1,'unresolved display reference: '+key+'/'+prop)
            refs[key+'/'+prop]={'to':dst[0],'arguments_sha256':sha(bytes.fromhex(raw[8:]))}
    return refs


def compare_panel(phone, early, late):
    base, reference, recent = (display_links(t) for t in (phone,early,late))
    require(reference==recent and len(reference)==6, 'N112 display references disagree')
    require(all(base.get(k)==v for k,v in reference.items()), 'display connection mismatch')
    deltas={}
    for name in ('sgx','disp0','mipi-dsim','mipi-dsim/lcd','i2c0/display-pmu'):
        left,right=(tree[IO+name]['properties'] for tree in (phone,early))
        keys={k for k in left.keys()|right.keys() if k not in ('AAPL,phandle','interrupt-parent','iommu-parent') and not k.startswith('function-')}
        deltas[name]={'D10_only':sorted(keys-right.keys()), 'N112_only':sorted(keys-left.keys()),
                      'different':sorted(k for k in keys & left.keys() & right.keys() if left[k]!=right[k])}
    return {'resolved':reference, 'D10_only_links':sorted(base.keys()-reference.keys()),'property_deltas':deltas}


def platform():
    target = files('pod12','devices')
    base = files('phone10','bundles')
    legacy = files('pod10','bundles')
    bindings = display_bindings(base,target)
    classes = {'phone10':acceleration(base,target)}
    for label in ('pod12','pod15'):
        db,tree = files(label,'bundles'), files(label,'devices')
        classes[label] = acceleration(db,tree)
        require(display_bindings(db,tree)==bindings,'native display class mismatch')
    require(base['com.apple.AGX']['build_uuid']==legacy['com.apple.AGX']['build_uuid'], 'AGX builds differ')
    a10only = sorted(bid for bid in base.keys()-legacy.keys() if bid.startswith('com.apple.AGXFirmware'))
    require('com.apple.AGXFirmwareKextG9PRTBuddy' in a10only, 'missing G9P firmware declaration')
    panel=compare_panel(files('phone10','devices'),target,files('pod15','devices'))
    return {'gpu':classes,'display':bindings,'panel':panel,'agx_uuid_14G60':base['com.apple.AGX']['build_uuid'],
            'extra_firmware_ids_in_phone10':a10only}


def compare_arch(donor, legacy, arch):
    for path in PLUGINS:
        require(path in donor and path not in legacy,'unexpected A10 plugin location: '+path)
        info=donor[path]
        require(info['id'] and info['id']['path']==path and info['filetype']==6 and info['uuid'], 'invalid plugin image')
        require(info['subtype']=={'arm64':0,'armv7s':11}[arch], 'unexpected plugin architecture')
    result = closure(donor,PLUGINS)
    require(not result['required_not_in_cache'], 'missing required GPU dependencies')
    require(not result['compatibility_field_shortfalls'], 'graphics compatibility declaration mismatch')
    common = sorted(set(result['paths'])-set(PLUGINS))
    require(all(k in legacy and donor[k]['uuid'] and donor[k]==legacy[k] for k in common), '14G60 graphics dependency differs')
    require(all(donor[p]['id'] for p in common),'no provider ID')
    result['shared_metadata_count']=len(common)
    result['plugins']={p:donor[p] for p in PLUGINS}
    result['dependency_uuids']={p:donor[p]['uuid'] for p in common}
    result['all_shared_cache_uuid_matches']=sum(donor[k]['uuid']==legacy[k]['uuid'] for k in donor.keys() & legacy.keys())
    return result


def resources(phone, target):
    require(set(phone['resources'])==ASSETS,'unexpected graphics resource set')
    bins = {}
    for name in sorted(ASSETS):
        data=(STORE/'phone10'/name).read_bytes()
        require(phone['resources'][name]=={'bytes':len(data),'sha256':sha(data)} and data, 'incorrect 14G60 asset: '+name)
        if name in BINS:
            require(phone['resources'][name]==target['resources'].get(name),'A10 binary differs from N112: '+name)
        elif name.endswith('.plist'):
            require(isinstance(plistlib.loads(data),dict),'not a graphics dictionary')
        elif name.endswith('.metallib'):
            require(data[:4]==b'MTLB','not a Metal library')
        bins[name]=data
    info=plistlib.loads(bins[METAL+'Info.plist'])
    require(info['CFBundleExecutable']=='AGXMetalA10' and info['MinimumOSVersion']=='10.3','wrong Metal target')
    return bins


def client_compatibility(phone,old,donor,legacy):
    require(phone['clients']==old['clients'], '14G60 executable mismatch')
    results={}
    for rel in CLIENTS:
        executable=old['clients'][rel]['image']
        graph={**donor, '/'+rel:executable}
        local={}
        if rel==MUSIC:
            # One Music dependency is app-local, not present in either cache.
            library=old['clients'][CPP]['image']
            install=library['id']['path']
            require(install.startswith('@rpath/') and '@executable_path/Frameworks' in executable['rpaths'], 'unexpected Music framework location')
            actual=PurePosixPath(rel).parent/'Frameworks'/install[len('@rpath/'):]
            require(str(actual)==CPP and install in [e['path'] for e in executable['links']], 'missing Music dependency')
            graph[install]=library
            local[install]=CPP
        result=closure(graph,['/'+rel])
        require(not result['required_not_in_cache'] and not result['compatibility_field_shortfalls'], 'unresolved client: '+rel)
        used=set(result['paths'])-{'/'+rel}-local.keys()
        require(all(k in legacy and donor[k]==legacy[k] for k in used), 'client dependency differs: '+rel)
        results[rel]={'sha256':old['clients'][rel]['sha256'],'direct':len(executable['links']),
                      'required_cached':len(used),'local':local, 'weak_or_lazy_missing':result['optional_not_in_cache']}
    return results


def generate():
    meta={k:files(k,'graphics') for k in ARCHES}
    phone,old,target=meta['phone10'],meta['pod10'],meta['pod12']
    require(old['frameworks']==phone['frameworks'] and all(any(k.startswith(f+'/') for k in old['frameworks']) for f in FRAMEWORKS), '14G60 on-disk framework difference')
    data=resources(phone,target)
    graph={a:compare_arch(get_graph('phone10',a),get_graph('pod10',a),a) for a in ARCHES['phone10']}
    native=get_graph('pod12','arm64')
    require(all(p in native and native[p]['id']['path']==p for p in PLUGINS), 'N112 plugin names differ')
    clients=client_compatibility(phone,old,get_graph('phone10','arm64'),get_graph('pod10','arm64'))
    record={'clients':clients,'hardware':platform(),'graphs':graph,'framework_files_equal':len(old['frameworks']),
            'source':'D10AP 14G60','target':'N112AP','resources':{},
            'scope':'offline graphics resources only; cached plugin code, kernel, signatures and restore mechanisms not supplied'}
    for name,details in phone['resources'].items():
        record['resources'][name]={**details,'identical_to_16F8202':details==target['resources'].get(name)}
    return data,record


def verify(out,data,record):
    require(load(out/'manifest.json')==record,'stale graphics manifest')
    base=out/'assets'
    require(not base.is_symlink() and base.is_dir(),'invalid assets directory')
    actual=set()
    for path in base.rglob('*'):
        require(not path.is_symlink(),'link in resources')
        if path.is_file() and path.name!='.DS_Store':
            rel=path.relative_to(base).as_posix()
            require(rel in data and path.read_bytes()==data[rel],'unexpected or changed graphics asset: '+rel)
            actual.add(rel)
    require(actual==set(data),'missing graphics asset')
    print('A10:',len(actual),'resources,',len(BINS),'N112 byte matches;',
          {arch: g['shared_metadata_count'] for arch,g in record['graphs'].items()},'shared 14G60 dependencies')


def build(check):
    data,record=generate()
    if not check:
        require(not OUT.is_symlink(),'invalid output location')
        for name,raw in data.items():
            f=OUT/'assets'/name
            require(f.resolve().is_relative_to(OUT.resolve()) and not f.is_symlink(),'invalid output resource')
            f.parent.mkdir(parents=True,exist_ok=True)
            f.write_bytes(raw)
        save(OUT/'manifest.json',record)
    verify(OUT,data,record)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check',action='store_true')
    build(parser.parse_args().check)
