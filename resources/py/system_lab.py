"""Integrate N112 desktop data in an isolated D10 OS volume copy; no restore operations."""
import argparse
import hashlib
import os
from pathlib import Path
import plistlib
import struct
import subprocess

from board_input import build as board_data, inputs, TOUCH_PATH, MEMORY_PATH, OUT as INPUT_OUT
from cache_graph import closure, image_info, read_cache
from compare import files
from desktop_check import PROGRAMS
from firmware import ROOT, WORK, require, load, save, sha
from graphics import ASSETS, get_graph
from identity import inspect_inputs
from rootfs import CACHE, PLUGIN, prepare

MOUNT = WORK/'lab01'
COPY = WORK/'N112-14G60-lab-01.dmg'
DEST = ROOT/'port/system-lab-01'
IMAGE = DEST/'N112-14G60-rootfs-only.dmg'
MANIFEST = DEST/'readback.json'
HID = PLUGIN+'/MultitouchHID'
DAEMONS = 'System/Library/LaunchDaemons/'
TARGETS = {TOUCH_PATH:'rootfs/'+TOUCH_PATH, MEMORY_PATH:'review/'+MEMORY_PATH}


def digest(path):
    with path.open('rb') as f:
        return hashlib.file_digest(f,'sha256').hexdigest()


def volume(image, readonly):
    require(MOUNT.is_mount() and not MOUNT.is_symlink() and image.is_file() and not image.is_symlink(), 'invalid volume')
    require(bool(os.statvfs(MOUNT).f_flag & os.ST_RDONLY)==readonly, 'unexpected mount mode')
    info = plistlib.loads(subprocess.check_output(['hdiutil','info','-plist']))
    sources = [i['image-path'] for i in info['images'] for part in i['system-entities']
               if part.get('mount-point')==str(MOUNT)]
    require(sources==[str(image)], 'not the isolated lab image')
    version = plistlib.loads(read('System/Library/CoreServices/SystemVersion.plist'))
    require((version['ProductBuildVersion'],version['ProductVersion'])==('14G60','10.3.3'), 'wrong base build')
    return version


def local(rel):
    path = MOUNT/rel
    require(not Path(rel).is_absolute() and '..' not in Path(rel).parts and path.resolve()==path and
            path.parent.is_dir() and os.stat(path.parent).st_dev==os.stat(MOUNT).st_dev, 'invalid volume path: '+rel)
    return path


def read(rel):
    path = local(rel)
    require(path.is_file(),'missing: '+rel)
    return path.read_bytes()


def fat_slice(raw,arch):
    require(len(raw)>=8,'short plugin')
    magic,count=struct.unpack_from('>II',raw)
    require(magic==0xcafebabe and count==2 and len(raw)>=8+count*20,'invalid HID FAT header')
    slices={}
    for i in range(count):
        cpu,sub,start,size,align=struct.unpack_from('>5I',raw,8+20*i)
        require(cpu not in slices and start>=8+count*20 and size>=28 and start+size<=len(raw)
                and align<=30 and start%(1<<align)==0,'invalid HID slice')
        require(all(start>=end or start+size<=begin for begin,end,_ in slices.values()),'overlapping slices')
        slices[cpu]=(start,start+size,sub)
    require(set(slices)=={12,0x100000c},'wrong HID architecture pair')
    start,end,sub=slices[{'armv7s':12,'arm64':0x100000c}[arch]]
    info=image_info(raw,start,end,arch)
    require(info['subtype']==sub and info['filetype']==8 and info['uuid'],'wrong plugin type')
    return info


def dependency_check(graph,path,meta):
    key='/'+path
    require(key not in graph,'ambiguous image path')
    result=closure({**graph,key:meta},[key])
    require(not result['required_not_in_cache'] and not result['compatibility_field_shortfalls'],
            'unresolved required dependency: '+path)
    return {'uuid':meta['uuid'],'required_including_self':len(result['paths']),
            'missing_optional':result['optional_not_in_cache']}


def check_desktop(board):
    # Read both caches from the *mounted copy*, not just the existing graph inventory.
    for rel,expected in files('phone10','rootfs')['touch_plugin'].items():
        require(sha(read(rel))==expected,'changed HID file: '+rel)
    hid_info=plistlib.loads(read(PLUGIN+'/Info.plist'))
    require(hid_info['CFBundleExecutable']=='MultitouchHID' and
            set(hid_info['CFPlugInTypes'])==set(board['personality']['IOCFPlugInTypes']), 'wrong HID type')
    gmeta=files('phone10','graphics')
    for rel in sorted(ASSETS):
        require(sha(read(rel))==gmeta['resources'][rel]['sha256'],'changed graphics resource: '+rel)
    for name,exe in [('SpringBoard',PROGRAMS[2]),('backboardd',PROGRAMS[1])]:
        job=plistlib.loads(read(DAEMONS+'com.apple.'+name+'.plist'))
        require(job['Label']=='com.apple.'+name and not job.get('Disabled') and
                job['ProgramArguments'][0]=='/'+exe and job.get('Program','/'+exe)=='/'+exe,'unexpected launch job')
    result={}
    for arch in ('arm64','armv7s'):
        cache=local(CACHE.replace('arm64',arch))
        graph=read_cache(cache,arch)
        require(graph==get_graph('phone10',arch),'cache graph differs from base')
        checks={HID:dependency_check(graph,HID,fat_slice(read(HID),arch))}
        if arch=='arm64':
            for rel in PROGRAMS[:3]:
                raw=read(rel)
                require(local(rel).stat().st_mode & 0o111,'missing executable bit')
                meta=image_info(raw,0,len(raw),arch)
                require(meta['filetype']==2 and meta['uuid'],'wrong executable')
                if rel!='sbin/launchd':
                    require(sha(raw)==gmeta['clients'][rel]['sha256'],'unexpected client')
                checks[rel]={**dependency_check(graph,rel,meta),'sha256':sha(raw)}
        result[arch]={'cache_sha256':digest(cache),'checks':checks}
    return result


def stage():
    volume(COPY,False)
    board=board_data()
    require(load(INPUT_OUT/'board.json')==board,'stale board data')
    blobs=inputs()
    before=check_desktop(board)
    # The lab never replaces the donor's profiles and never writes into a code bundle.
    for rel,source in TARGETS.items():
        path=local(rel)
        require(not path.exists() or read(rel)==blobs[source], 'conflicting file: '+rel)
        donor=rel.replace('N112','D10')
        require(sha(read(donor))==files('phone10','rootfs')['files'][donor]['sha256'],'wrong donor profile')
    for rel,source in TARGETS.items():
        path=local(rel)
        if not path.exists():
            with path.open('xb') as f:
                f.write(blobs[source])
                f.flush()
                os.fsync(f.fileno())
        require(read(rel)==blobs[source], 'failed to write profile')
    save(WORK/'lab01-before.json',before)
    print('Staged two additive N112 profiles; D10 executables and caches unchanged.')


def inspect_volume():
    version=volume(IMAGE,True)
    board=board_data()
    require(load(INPUT_OUT/'board.json')==board, 'stale board data')
    blobs=inputs()
    for rel,source in TARGETS.items():
        require(read(rel)==blobs[source], 'readback differs: '+rel)
        donor=rel.replace('N112','D10')
        require(sha(read(donor))==files('phone10','rootfs')['files'][donor]['sha256'],'donor changed')
    mt=plistlib.loads(read(TOUCH_PATH))
    require(list(mt)==[board['touch_merge']],'unmatched controller configuration')
    ram=plistlib.loads(read(MEMORY_PATH))['Version4']['PListDevice']['MemoryCapacity']
    require(ram=='2048','wrong memory profile')
    checked=check_desktop(board)
    return {'artifact':IMAGE.name,'sha256':digest(IMAGE),'bytes':IMAGE.stat().st_size,'source':'D10AP',
            'build':version['ProductBuildVersion'],'target_profiles':'N112AP','memory_capacity':ram,
            'added':{rel:sha(read(rel)) for rel in TARGETS},'readback':checked,'graphics_resource_matches':len(ASSETS),
            'factory_inputs':inspect_inputs()['matching_factory_inputs'], 'touch_merge':board['touch_merge'],
            'n112_thermal_bundle_present':(MOUNT/'System/Library/Watchdog/ThermalMonitor.bundle/N112AP.bundle').is_dir(),
            'touch_personality_in_kernel':False,'is_restore_package':False,'hardware_verified':False}


def mount(image,readonly,action):
    MOUNT.mkdir(exist_ok=True)
    require(not MOUNT.is_mount() and not MOUNT.is_symlink() and not any(MOUNT.iterdir()),'lab mountpoint in use')
    flags=['-readonly'] if readonly else []
    subprocess.run(['hdiutil','attach','-noautoopen','-nobrowse','-owners','on' if readonly else 'off',*flags,
                    '-mountpoint',str(MOUNT),str(image)],check=True)
    try:
        return action()
    finally:
        subprocess.run(['hdiutil','detach',str(MOUNT)],check=True)


def finish():
    require(not MOUNT.is_mount() and COPY.is_file() and not COPY.is_symlink(), 'expected detached lab copy')
    DEST.mkdir(exist_ok=True,parents=True)
    require(DEST.resolve()==DEST and not IMAGE.exists() and not IMAGE.is_symlink() and not MANIFEST.exists()
            and not MANIFEST.is_symlink(), 'output already exists or unsafe destination')
    subprocess.run(['hdiutil','convert',str(COPY),'-format','UDZO','-o',str(IMAGE)],check=True)
    subprocess.run(['hdiutil','verify',str(IMAGE)],check=True)
    report=mount(IMAGE,True,inspect_volume)
    require(report['readback']==load(WORK/'lab01-before.json'),'desktop changed after staging')
    save(MANIFEST,report)
    print('Read-only volume verified. OS volume only, not an IPSW:',report['sha256'])


def create():
    require(not COPY.exists() and not COPY.is_symlink() and not IMAGE.exists() and not MOUNT.is_mount(),
            'lab already exists, refusing to overwrite')
    source=prepare('phone10')
    subprocess.run(['hdiutil','convert',str(source),'-format','UDRW','-o',str(COPY)],check=True)
    mount(COPY,False,stage)
    finish()


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('operation',choices=['create','stage','finish','check'])
    mode=parser.parse_args().operation
    if mode=='check':
        expected=load(MANIFEST)
        require(IMAGE.is_file() and not IMAGE.is_symlink() and digest(IMAGE)==expected['sha256'],'image changed')
        require(expected==mount(IMAGE,True,inspect_volume),'lab readback mismatch')
        print('Read-only check passed; this is NOT a restore package.')
    else:
        {'create':create,'stage':stage,'finish':finish}[mode]()
