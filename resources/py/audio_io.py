"""N112 board audio: transfer matching signal chains, derive clock paths, build target library."""
import argparse
from collections import Counter
import copy
import json
import math
import os
from pathlib import Path
import plistlib
import struct
import subprocess
import tempfile
import zipfile

from audio import AMP, CODEC, LABELS, SENS, audio_evidence, unit_id
from audio_build import OUT as OLD_OUT, SRC, OBJECT, validate_object
from compare import files
from desktop_check import IO, normalized
from firmware import ROOT, REPORT, WORK, load, sha, require, read_component, osxml, prelink_section
from peripheral_build import encode, install, path_at
from port import OUT as LAYER, get_profile, legacy_profile

OUT=ROOT/'port/audio-io-14G60'
OCNS=tuple(int.from_bytes(s,'big') for s in (b'aufx',b'ocns',b'appl'))
NAMES=('n112_mic_voice_messages.austrip','n112_mic_voice_recognition.austrip')
AUDIO='Library/Audio/Tunings/N112/'


def canonical(x):
    return plistlib.dumps(x,sort_keys=True)


def equivalent_effects(candidate,reference,extra=None):
    """Ignore one explicitly inactive Sense node only. Preserve every other key and numeric type."""
    native=copy.deepcopy(reference)
    [strip]=native['strips']
    fx=strip['effects']
    [sense]=[e for e in fx if unit_id(e['unit'])==SENS]
    require(unit_id(sense['aupreset'])==SENS and type(sense.get('bypass')) is int and sense['bypass']==1,
            'active or malformed MicSense')
    fx.remove(sense)
    output=copy.deepcopy(candidate)
    if extra is not None:
        require(unit_id(extra['unit'])==unit_id(extra['aupreset'])==OCNS and type(extra.get('bypass')) is int and extra['bypass']==0,'not active OCNS')
        [dest]=output['strips']
        require(not any(unit_id(e['unit'])==OCNS for e in dest['effects']),'duplicate OCNS')
        dest['effects'].insert(1,copy.deepcopy(extra))
    require(canonical(output)==canonical(native),'active chain differs from N112')
    return output


def profiles():
    meta={k:files(k,'rootfs') for k in ('pod10','pod12')}
    general=get_profile(meta,'pod10','Library/Audio/Tunings/N102/VAD/n102_mic_general.austrip')
    [extra]=[e for s in plistlib.loads(general)['strips'] for e in s['effects'] if unit_id(e['unit'])==OCNS]
    outputs={}; report={}
    for key,rec in sorted(load(LAYER/'manifest.json')['files'].items()):
        if rec['group']!='audio': continue
        path=key.split('/',1)[1]; name=Path(path).name
        require(path.startswith(AUDIO) and '..' not in Path(path).parts,'invalid tuning path')
        src=get_profile(meta,'pod10',rec['base_path']);ref=get_profile(meta,'pod12',path)
        raw=path_at(LAYER,key).read_bytes()
        require(raw==legacy_profile('audio',path,src,None,ref)[0] and sha(raw)==rec['sha256'],'changed 14G60 tuning')
        if raw==ref:
            status='identical'
        elif name.endswith('-ulnk.austrip') or name in NAMES:
            new=equivalent_effects(plistlib.loads(raw),plistlib.loads(ref),extra if name in NAMES else None)
            if name in NAMES:
                raw=canonical(new)
                status='reconstructed_ocns'
            else: status='inactive_sense_only'
        else: status='deferred'
        record={'source':rec['base_path'],'source_sha256':sha(src),'reference_sha256':sha(ref),'status':status}
        if status=='reconstructed_ocns':
            record.update(extra_source='N102/VAD/n102_mic_general.austrip',extra_effect_sha256=sha(canonical(extra)))
        if status!='deferred':
            outputs['tunings/'+path]=(raw,0o644);record['sha256']=sha(raw)
        report[path]=record
    require(Counter(v['status'] for v in report.values())=={'identical':22,'inactive_sense_only':14,
            'reconstructed_ocns':2,'deferred':5},'unexpected audio coverage')
    return outputs,report


def taps(data,source):
    require(len(source)==90 and source[:8]==b'v2pa  \x08\x00' and source[84:]==b'Codec\0','voice descriptor')
    require(struct.unpack_from('<HHI',source,8)==(9,9,0),'voice rate count')
    fields=struct.unpack_from('<17I',source,16)
    rates=fields[::2]
    require(not any(fields[1::2]) and tuple(sorted(set(rates)))==rates and rates[0]==8000 and rates[-1]==48000,
            'invalid voice rate table')
    require({str(r) for r in rates}==set(data),'FIR/voice rates disagree')
    result={}
    for rate in rates:
        block=data[str(rate)];require(set(block)=={'0'} and len(block['0']) in (8,12,16),'bad FIR channel')
        values=[v for v, in struct.iter_unpack('>f',block['0'])]
        require(all(math.isfinite(v) and abs(v)<=1 for v in values) and 0.95<sum(values)<1.05,'invalid FIR coefficients')
        result[rate]=values
    return result


def topology(tree,routes):
    result={};all_channels=set()
    for role,n in [('codec',0),('speaker',2),('voice',3)]:
        item=routes[role];path=IO+'mca'+str(n)
        p=normalized(tree,path)
        require(item['data'].rsplit('/',1)[0]==path and 'isVirtual' not in p,'unexpected MCA path')
        switch,route=p['function-i2s_route'];nco,clock=p['function-mclk_frequency']
        require(switch==IO+'i2s-switch' and sha(bytes.fromhex(route))==item['route_signature'] and
                nco==IO+'nco' and bytes.fromhex(clock)==struct.pack('<4sI',b'fOCN',n),'clock or switch mismatch')
        dma=bytes.fromhex(p['dma-channels'])
        require(p['dma-parent']==[IO+'sio/iop-sio-nub/sio-dma'] and len(dma)==128,'wrong DMA provider')
        entries=list(struct.iter_unpack('<8I',dma))
        require([e[0] for e in entries]==[40+2*n,41+2*n]*2 and [e[1] for e in entries]==[33,33,34,34]
                and not all_channels.intersection(e[0] for e in entries),'DMA channel conflict')
        all_channels.update(e[0] for e in entries)
        r={'mca':n,'route':route,'clock':clock,'dma':dma.hex(),'interrupt':[0,0]}
        if 'control' in item:
            ctrl=normalized(tree,item['control'])
            require(ctrl['interrupt-parent']==[IO+'gpio'],'wrong audio interrupt provider')
            r['interrupt']=list(struct.unpack('<II',bytes.fromhex(ctrl['interrupts'])))
            require(r['interrupt']==[171 if role=='codec' else 170,1],'wrong audio interrupt')
            if role=='speaker':
                for key in ('speaker-config','speaker-calib','speaker-rdc'): r[key]=ctrl[key]
                require(len(bytes.fromhex(r['speaker-config']))==20,'speaker configuration')
            else:
                require(ctrl['function-xsp_master']==[routes['voice']['data'],'3144554176327061'] and
                        ctrl['function-xsp_active']==[switch,'41733269336e6970'],'incorrect voice pin')
        result[role]=r
    return result


def render(ports,coeff):
    data=['/* Generated from 14G60 tuning and both N112 references. */']
    def array(name,raw):
        data.append('static const unsigned char '+name+'[] = {'+','.join(str(b) for b in bytes.fromhex(raw))+'};')
    amp=ports['speaker']
    array('speaker_config',amp['speaker-config'])
    for role,port in ports.items():
        for name in ('route','clock','dma'):array(role+'_'+name,port[name])
    data.append('static const struct N112AudioPort ports[N112_ROLE_COUNT] = {')
    for role,port in ports.items():
        key='N112_'+role.upper()
        fields=[key,str(port['mca']),*map(str,port['interrupt']),*(role+'_'+k for k in ('route','clock','dma'))]
        if role=='speaker':
            fields.append('speaker_config')
            for k in ('speaker-calib','speaker-rdc'):
                ref=bytes.fromhex(amp[k]).decode('ascii')
                require(ref.startswith('syscfg/') and ref.count('\0')==1 and ref.endswith('\0'),'invalid calibration key')
                fields.append(json.dumps(ref[:-1]))
        else: fields+=['0','0','0']
        data.append('    ['+key+'] = {'+', '.join(fields)+'},')
    data+=['};','static const struct Filter filters[] = {']
    for rate,values in coeff.items():
        data.append('    {%d,%d,{'%(rate,len(values))+','.join(v.hex()+'f' for v in values)+'}},')
    return ('\n'.join(data+['};',''])).encode()


def declarations():
    src=load(REPORT/'images.json')['pod10'];path=path_at(ROOT,src['file'])
    with zipfile.ZipFile(path) as z:
        m=plistlib.loads(z.read('BuildManifest.plist'))
        [entry]=[i for i in m['BuildIdentities'] if i['Info']['DeviceClass']=='n102ap' and i['Info']['RestoreBehavior']=='Erase']
        kc,ref=read_component(z,entry,'KernelCache',b'krnl')
        require(m['ProductBuildVersion']=='14G60' and ref==src['kernelcache'],'wrong audio donor')
    records=osxml(prelink_section(kc))['_PrelinkInfoDictionary']
    out={}
    for bid in (CODEC,AMP):
        [doc]=[item for item in records if item['CFBundleIdentifier']==bid]
        require(doc['MinimumOSVersion']=='10.3' and doc['CFBundleExecutable']==bid.split('.')[-1] and
                all(doc['IOKitPersonalities']==files(k,'bundles')[bid]['IOKitPersonalities'] for k in LABELS if k!='phone10'),
                'incompatible audio personality')
        out['declarations/'+doc['CFBundleExecutable']+'.plist']=(canonical({k:v for k,v in doc.items() if not k.startswith('_')}),0o644)
    return out


def compile_io(inc):
    result={'generated/n112_audio_ports.inc':(inc,0o644)}
    with tempfile.TemporaryDirectory(dir=WORK) as tmp:
        d=Path(tmp); (d/'n112_audio_ports.inc').write_bytes(inc)
        objs=[]
        for name,sym in [('n112_audio','n112_bind_audio'),('n112_audio_io','n112_audio_open')]:
            obj=d/(name+'.arm64.o');objs.append(obj)
            subprocess.run(['xcrun','--sdk','iphoneos','clang','-target','arm64-apple-ios10.3.3','-std=c11','-O2',
                            '-Wall','-Wextra','-Werror','-ffreestanding','-I',str(d),'-I',str(OLD_OUT),'-c',str(SRC/(name+'.c')),'-o',str(obj)],check=True)
            raw=obj.read_bytes();validate_object(raw,sym)
            if name=='n112_audio': require(raw==(OLD_OUT/OBJECT).read_bytes(),'changed binding object')
            else: result[obj.name]=(raw,0o644)
            result['include/'+name+'.h']=((SRC/(name+'.h')).read_bytes(),0o644)
        lib=d/'libN112AudioIO.a'
        subprocess.run(['xcrun','--sdk','iphoneos','libtool','-static','-o',str(lib),*map(str,objs)],
                        env={**os.environ,'ZERO_AR_DATE':'1'},check=True)
        test=d/'test.dylib'
        subprocess.run(['xcrun','--sdk','iphoneos','clang','-target','arm64-apple-ios10.3.3','-dynamiclib',
                        '-Wl,-all_load',str(lib),'-o',str(test)],check=True)
        symbols=subprocess.check_output(['xcrun','nm','-gU',str(test)],text=True)
        for symbol in ('n112_mic_filter','n112_audio_open','n112_audio_close','n112_bind_audio'):
            require(' _'+symbol+'\n' in symbols,'missing target symbol: '+symbol)
        # Board already contains the binding object. Force only the new I/O member here.
        board = ROOT/'port/board-14G60/libN112Board.a'
        subprocess.run(['xcrun','--sdk','iphoneos','clang','-target','arm64-apple-ios10.3.3','-dynamiclib',
                        '-Wl,-u,_n112_audio_open','-Wl,-u,_n112_bus_endpoint',str(board),str(lib),'-o',str(test)],check=True)
        merged=subprocess.check_output(['xcrun','nm','-gU',str(test)],text=True)
        for symbol in ('n112_bus_endpoint','n112_bind_audio','n112_audio_open','n112_mic_filter'):
            require(merged.count(' _'+symbol+'\n')==1,'inconsistent board link: '+symbol)
        result[lib.name]=(lib.read_bytes(),0o644)
    return result


def build(check):
    routes=audio_evidence()['routes']
    products,profiles_info=profiles()
    first,last=[topology(files(k,'devices'),routes) for k in ('pod12','pod15')]
    require(first==last,'N112 audio revisions disagree')
    old=normalized(files('pod10','devices'),routes['speaker']['legacy_control'])
    require(all(first['speaker'][k]==old[k] for k in ('speaker-config','speaker-calib','speaker-rdc')),'wrong speaker reference')
    voice=normalized(files('pod12','devices'),routes['voice']['data'])
    fir=products['tunings/'+AUDIO+'AU/n112-aufx-firf-appl.plist'][0]
    coeff=taps(plistlib.loads(fir),bytes.fromhex(voice['data-sources']))
    products.update(compile_io(render(first,coeff)));products.update(declarations())
    doc={'source':'14G60','target':'N112AP','hardware_verified':False,'installed':False,'paths':first,
         'rates':list(coeff),'profiles':profiles_info,'missing_chip_backends':[CODEC,AMP],
         'scope':'Board transport callbacks and inferred FIR, not register-level chip drivers. Tuning candidates only.',
         'outputs':{k:sha(v[0]) for k,v in products.items()}}
    products['manifest.json']=(encode(doc),0o644)
    install(OUT,products,check)
    print('ARM64 audio: 3 MCA ports, 9 FIR rates, 38 staged tunings, 5 deferred; no chip backend installed.')


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check',action='store_true')
    build(parser.parse_args().check)
