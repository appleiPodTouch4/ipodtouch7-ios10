"""Build an offline N112 capture mode resolver from the staged review profiles."""
import argparse
import json
from pathlib import Path
import plistlib
import subprocess
import tempfile

from audio_build import validate_object
from cache_graph import closure
from camera import IDS, gnr_diff, modes, tuning, setup_profile, session_profile
from compare import files
from firmware import ROOT, SOURCES, WORK, load, require, sha
from graphics import get_graph
from port import OUT as BOARD_OUT, get_profile
from rootfs import BOARDS, PATHS

OUT = ROOT/'port/camera-14G60'
SRC = ROOT/'drivers/camera'
INC = 'n112_camera_modes.inc'
OBJ = 'n112_camera.arm64.o'
ISP = '/device-tree/arm-io/isp'
ROOTS = ['/System/Library/MediaCapture/H9ISP.mediacapture',
         '/System/Library/PrivateFrameworks/H9ISPServices.framework/H9ISPServices']


def u32(raw):
    require(len(raw)==8, 'expected 32-bit property')
    return int.from_bytes(bytes.fromhex(raw),'little')


def platform(label, tree, bundles):
    board = SOURCES[label][1].upper()
    require(tree['/device-tree']['compatible'][:2]==[board,SOURCES[label][2]], 'wrong board')
    family = 'H6' if label=='pod10' else 'H9'
    compat = 'isp,t7000' if family=='H6' else 'isp,t8010'
    props = tree[ISP]['properties']
    klass = 'Apple'+family+'CamIn'
    bid = 'com.apple.driver.Apple'+family+'CameraInterface'
    driver = bundles[bid]
    require(tree[ISP]['compatible']==[compat,'isp,s5l8960x'] and
            driver['IOKitPersonalities']['s5l8960x']=={'IOClass':klass,'IOProviderClass':'AppleARMIODevice',
                                                     'IONameMatch':'isp,s5l8960x'}, 'wrong ISP binding')
    kind = u32(props['sensor-type'])
    require(kind=={'pod10':0x25,'phone10':0x90,'pod12':0x2b,'pod15':0x2b}[label], 'wrong ISP sensor type')
    require(u32(props['camera-front'])==u32(props['camera-rear'])==1, 'missing camera port')
    handles = {}
    for path,node in tree.items():
        handle = node['properties'].get('AAPL,phandle')
        if handle is not None:
            require(handle not in handles, 'ambiguous phandle')
            handles[handle] = path
    for key,tail in [('iommu-parent','dart-isp/mapper-isp'),('interrupt-parent','aic')]:
        require(handles.get(props[key])=='/device-tree/arm-io/'+tail, 'wrong '+key)
    result = dict(board=board, isp=compat, io_class=klass, sensor_type=kind, driver=bid,
                  version=driver['CFBundleVersion'], functions=sorted(k for k in props if k.startswith('function-')))
    if board=='N112AP':
        controls = {}
        for key in result['functions']:
            raw = props[key]
            require(len(raw)>=16 and raw[:8] in handles, 'dangling ISP control: '+key)
            controls[key] = [handles[raw[:8]], raw[8:]]
        require('function-focus_ldo' in controls and 'has-sphere' not in props, 'unexpected lens controls')
        camera = tree['/device-tree/product/camera']['properties']
        caps = {k:u32(v) for k,v in camera.items() if k not in ('name','AAPL,phandle','camera-hdr-version')}
        require(caps['front-hdr']==caps['front-hdr-on']==0 and caps['auto-focus']==1,'camera capability mismatch')
        result.update(controls=controls, caps=caps, bus={k:props[k] for k in ('reg','interrupts','clock-ids')})
    return result


def graphs():
    result = {}
    for arch in ('arm64','armv7s'):
        base = get_graph('phone10',arch)
        legacy = get_graph('pod10',arch)
        graph = closure(base, ROOTS)
        require(not any(graph[k] for k in ('required_not_in_cache','optional_not_in_cache',
                                           'compatibility_field_shortfalls')), 'incomplete H9 dependencies')
        for path in ROOTS:
            info = base[path]
            require(path not in legacy and info['uuid'] and info['filetype']==6 and
                    info['id']['path']==path and info['subtype']=={'arm64':0,'armv7s':11}[arch], 'unexpected H9 plugin')
        common = set(graph['paths'])-set(ROOTS)
        require(all(base[k]['uuid'] and base[k]==legacy.get(k) for k in common), 'H9 dependency metadata differs')
        result[arch] = dict(graph, shared_metadata_count=len(common), roots={k:base[k]['uuid'] for k in ROOTS})
    return result


def resources():
    catalogs = {label:files(label,'isp') for label in BOARDS}
    for label,catalog in catalogs.items():
        family = 'H6' if label=='pod10' else 'H9'
        require(catalog['build']==SOURCES[label][0] and catalog['framework'].endswith('/'+family+'ISPServices.framework'),
                'wrong ISP catalog')
    base, ref = (catalogs[l]['resources'] for l in ('phone10','pod12'))
    shared = base.keys() & ref.keys()
    return dict(catalogs=catalogs, only_in_reference=sorted(ref.keys()-base.keys()),
                same_name_different_payload=sorted(k for k in shared if base[k]['sha256']!=ref[k]['sha256']),
                selected_payload=None, validated_on_device=False)


def evidence():
    platforms = {l:platform(l,files(l,'devices'),files(l,'bundles')) for l in (*BOARDS,'pod15')}
    a,b = platforms['pod12'], platforms['pod15']
    require(all(a[k]==b[k] for k in ('controls','caps','bus')), 'N112 ISP reference disagreement')
    manifest = load(BOARD_OUT/'manifest.json')['files']
    meta = {l:files(l,'rootfs') for l in BOARDS}
    profiles, digests, deferred = {}, {}, {}
    for filename, convert in [('CameraSetup.plist',setup_profile), ('AVCaptureSession.plist',session_profile)]:
        source = {l:get_profile(meta,l,PATHS['media'].format(board=board)+'/'+filename) for l,board in BOARDS.items()}
        docs = {l:plistlib.loads(blob) for l,blob in source.items()}
        rel = 'review/'+PATHS['media'].format(board='N112')+'/'+filename
        raw = (BOARD_OUT/rel).read_bytes()
        expected = convert(docs['pod10'],docs['phone10'],docs['pod12'])
        require(sha(raw)==manifest[rel]['sha256'] and raw==plistlib.dumps(expected,fmt=plistlib.FMT_BINARY),
                'stale review configuration: '+rel)
        profiles[filename] = plistlib.loads(raw)
        digests[rel] = dict(output=sha(raw), inputs={l:sha(blob) for l,blob in source.items()})
        if filename=='CameraSetup.plist':
            for role in IDS:
                deferred[role] = gnr_diff(*(tuning(docs[l],role)['GNRParameters'] for l in ('phone10','pod12')))
    table = modes(profiles['CameraSetup.plist'],profiles['AVCaptureSession.plist'],a['caps'])
    return dict(platforms=platforms, resources=resources(), graphs=graphs(), profiles=digests, modes=table,
                deferred_gnr_band_shape_differences=deferred,
                consensus_fields={'rear':['UseFocusNow','highDynamicRangeSceneDetectionSupported',
                    'stillImageCaptureNowAfterAutofocusTimeout','stillImageContrastBasedAutofocusTimeout',
                    'stillImagePhaseDetectionAutofocusTimeout','Common.AEMaxGain'],
                    'front':['StillImageStabilization'], 'both':['Common.StillImageNoiseReductionAndStabilizationScheme']},
                omitted=['rear.1080p30-Cinemascope','front.hdrSupported','GNRParameters'])


def render(info):
    target = info['platforms']['pod12']
    lines = ['/* Generated from N112 review profiles; not an ISP command table. */']
    for key, field in [('board','board'),('isp','isp'),('class','io_class')]:
        lines.append('static const char expected_'+key+'[] = '+json.dumps(target[field])+';')
    lines += ['static const unsigned expected_type = '+str(target['sensor_type'])+';',
              'static const struct Entry entries[] = {']
    for row in info['modes']:
        columns = ('position','sensor','name','format','stream','width','height','sensor_width','sensor_height',
                   'crop_width','crop_height','fps_min','fps_max')
        lines.append('    {'+', '.join(json.dumps(row[k]) for k in columns)+'},')
    return ('\n'.join(lines)+'\n};\n').encode()


def build(check):
    info = evidence()
    inc = render(info)
    with tempfile.TemporaryDirectory(dir=WORK) as tmp:
        d = Path(tmp)
        (d/INC).write_bytes(inc)
        subprocess.run(['xcrun','--sdk','iphoneos','clang','-target','arm64-apple-ios10.3.3','-std=c11',
                        '-O2','-Wall','-Wextra','-Werror','-ffreestanding','-I',tmp,'-c',str(SRC/'n112_camera.c'),
                        '-o',str(d/OBJ)], check=True)
        obj = (d/OBJ).read_bytes()
    validate_object(obj,'n112_camera_select')
    outputs = {INC:inc,OBJ:obj}
    info['outputs'] = {k:sha(v) for k,v in outputs.items()}
    outputs['manifest.json'] = (json.dumps(info,indent=2,sort_keys=True)+'\n').encode()
    if not check:
        require(not OUT.is_symlink() and OUT.resolve().parent==ROOT/'port','invalid camera destination')
        OUT.mkdir(exist_ok=True,parents=True)
        for name,data in outputs.items():
            require(not (OUT/name).is_symlink(),'invalid camera destination')
            (OUT/name).write_bytes(data)
    for name,data in outputs.items():
        require((OUT/name).read_bytes()==data, 'stale camera output: '+name)
    print('ARM64/iOS 10.3.3 camera resolver:',len(info['modes']),'selections;',sha(obj))


if __name__=='__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check',action='store_true')
    build(parser.parse_args().check)
