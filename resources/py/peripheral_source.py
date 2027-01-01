"""Read 14G60 peripheral plug-ins and the N112 reference declarations. No installation."""
import os
import plistlib
import stat
from struct import unpack_from
from firmware import REPORT, WORK, SOURCES, sha, require, save, arm64_slice, commands

CACHE = WORK/'peripherals'
BASE = 'System/Library/'
EXTRAS = ('AppleHDQGasGauge','com.apple.ExternalAccessory.matching','com.apple.iokit.matching')


def directories(root):
    ext = root/(BASE+'Extensions')
    groups = list(ext.glob('*.kext/PlugIns/*.plugin')) + list(ext.glob('*.kext/PlugIns/*.bundle'))
    groups += list((root/(BASE+'HIDPlugins')).glob('*.plugin'))
    groups += [root/(BASE+'UserEventPlugins/'+name+'.plugin') for name in EXTRAS]
    groups.append(root/(BASE+'SystemConfiguration/USBDeviceConfiguration.bundle'))
    return sorted(p for p in groups if p.is_dir() and 'AppleBiometricSensor.kext' not in p.parts)


def capture_peripherals(root,label):
    require(root==WORK/label and root.is_mount() and os.statvfs(root).f_flag & os.ST_RDONLY,'not a read-only source')
    version=plistlib.loads((root/'System/Library/CoreServices/SystemVersion.plist').read_bytes())
    require(version['ProductBuildVersion']==SOURCES[label][0],'wrong peripheral source')
    result = {}
    for folder in directories(root):
        require(folder.resolve()==folder,'plugin symlink')
        path=folder.relative_to(root).as_posix()
        plist=folder/'Info.plist'
        require(plist.is_file() and plist.resolve()==plist,'missing plugin metadata: '+path)
        doc=plistlib.loads(plist.read_bytes())
        group={'id':doc['CFBundleIdentifier'],'executable':doc['CFBundleExecutable'],'files':{}}
        for f in sorted(folder.rglob('*')):
            require(f.resolve()==f,'unexpected plugin symlink')
            if f.is_dir(): continue
            require(f.is_file(),'irregular plugin member')
            raw=f.read_bytes()
            rel=f.relative_to(folder).as_posix()
            group['files'][rel]={'sha256':sha(raw),'mode':stat.S_IMODE(f.stat().st_mode),'bytes':len(raw)}
            if label=='phone10':
                out=CACHE/path/rel
                require(out.resolve()==out and out.is_relative_to(CACHE),'bad plugin cache path')
                out.parent.mkdir(parents=True,exist_ok=True)
                if out.exists():
                    require(out.is_file() and out.read_bytes()==raw,'changed cache: '+path+'/'+rel)
                else:
                    with out.open('xb') as dst: dst.write(raw)
        exe=folder/group['executable']
        require(exe.parent==folder and exe.resolve()==exe,'unexpected executable path')
        if exe.is_file():
            image=arm64_slice(exe.read_bytes())
            versions=[unpack_from('<I',image,off+(8 if cmd==0x25 else 12))[0]
                      for cmd,off,_ in commands(image) if cmd in (0x25,0x32)]
            require(len(versions)==1,'missing ARM64 target: '+path)
            group['minimum_arm64']=[versions[0]>>16,(versions[0]>>8)&255,versions[0]&255]
        group['minimum_plist']=doc.get('MinimumOSVersion')
        result[path]=group
    require(result,'empty plugin source')
    save(REPORT/label/'peripherals.json',{'build':SOURCES[label][0],'board':SOURCES[label][1],'plugins':result})
    print(label,len(result),'peripheral bundles',flush=True)


def collect():
    import subprocess
    from rootfs import prepare, BOARDS
    for label in BOARDS:
        image=prepare(label)
        root=WORK/label
        root.mkdir(exist_ok=True)
        require(image.resolve()==image and root.resolve()==root and not root.is_mount() and not any(root.iterdir()),'unsafe source')
        subprocess.run(['hdiutil','attach','-readonly','-nobrowse','-noautoopen','-mountpoint',str(root),str(image)],check=True)
        try: capture_peripherals(root,label)
        finally: subprocess.run(['hdiutil','detach',str(root)],check=True)


if __name__=='__main__': collect()
