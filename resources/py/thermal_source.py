"""Capture stock board policy and deployment requirements from the read-only OS images."""
import os
import plistlib
import struct

from cache_graph import image_info
from firmware import REPORT, WORK, SOURCES, arm64_slice, commands, require, save, sha

BASE = 'System/Library/Watchdog/ThermalMonitor.bundle'
TERMS = ('shadowSensor','syntheticSOCType','lowTempMitigationLimits','thermalMitigationLimits','lifetimeServoParams')


def metadata(raw):
    binary = arm64_slice(raw)
    meta = image_info(binary,0,len(binary),'arm64')
    require(meta['filetype']==8 and meta['uuid'], 'expected Mach-O bundle')
    deployment, text = [], []
    for kind,pos,size in commands(binary):
        if kind==0x25 and size>=16:
            deployment.append(struct.unpack_from('<I',binary,pos+8)[0])
        elif kind==0x32 and size>=24:
            platform,minimum = struct.unpack_from('<II',binary,pos+8)
            require(platform==2,'expected iOS platform')
            deployment.append(minimum)
        elif kind==0x19 and size>=72:
            count=struct.unpack_from('<I',binary,pos+64)[0]
            require(72+count*80<=size,'truncated Mach-O sections')
            for i in range(count):
                name,seg,_,length=struct.unpack_from('<16s16sQQ',binary,pos+72+i*80)
                if name.rstrip(b'\0')==b'__text' and seg.rstrip(b'\0')==b'__TEXT':
                    text.append(length)
    require(len(deployment)==len(text)==1,'ambiguous bundle metadata')
    v=deployment[0]
    return {'sha256':sha(raw),'minimum':[v>>16,(v>>8)&255,v&255], 'text_bytes':text[0],
            'literal_presence':{key:key.encode() in binary for key in TERMS},'image':meta}


def capture_thermal(root,label):
    require(root.is_mount() and os.statvfs(root).f_flag & os.ST_RDONLY,'read-only mount required')
    def read(rel):
        p=root/rel
        require(p.resolve()==p and p.is_file() and p.stat().st_dev==root.stat().st_dev,'invalid thermal source')
        return p.read_bytes()
    build,device,_ = SOURCES[label]
    require(plistlib.loads(read('System/Library/CoreServices/SystemVersion.plist'))['ProductBuildVersion']==build,
            'wrong thermal source')
    board=device.upper()
    sub=BASE+'/'+board+'.bundle/'
    raw=read(sub+'Info.plist')
    doc=plistlib.loads(raw)
    require(doc['CFBundleExecutable']==board and doc['CFBundleIdentifier'].endswith('.'+board),'wrong thermal board')
    store=WORK/'thermal'/label
    store.mkdir(exist_ok=True,parents=True)
    (store/'Info.plist').write_bytes(raw)
    save(REPORT/label/'thermal.json',{'build':build,'board':board,'info_sha256':sha(raw),
         'monitor':metadata(read(BASE+'/ThermalMonitor')),'profile':metadata(read(sub+board))})
