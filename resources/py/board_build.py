"""Generate N112 physical peripheral bindings and a freestanding iOS 10 board library."""
import argparse
from collections import Counter
import json
import os
from pathlib import Path
import plistlib
import struct
import subprocess
import tempfile

from audio_build import validate_object
from board_input import build as input_board, BL, LM, TOUCH_NODE
from compare import TRANSFER, closure, dependency_comparison, files, name_index
from desktop_check import normalized, IO
from firmware import ROOT, REPORT, WORK, SOURCES, require, sha, load, read_component, device_tree, kexts
from peripheral_build import encode, install
import zipfile

OUT=ROOT/'port/board-14G60'
SRC=ROOT/'drivers/board'
LABELS=('pod10','phone10','pod12','pod15')
KEYS=('menu','hold','volup','voldown')
BUTTONS='/device-tree/buttons'
DOCK='/device-tree/dock'
ENDPOINTS=('i2c0/display-pmu','i2c0/lm3534','i2c0/tristar','i2c1/pmu','i2c1/tigris','i2c2/audio-speaker',
           'spi1/audio-codec','spi2/multi-touch')
SENSORS={'accel':3,'gyro':3,'compass':3,'pressure':1,'prox':1}
SPU='aop/iop-aop-nub/'
GROUPS={
    'motion':[SPU+n for n in (*SENSORS,'aop-button','spherecontrol')],
    'accessories':[DOCK,'uart6/iap','/device-tree/sacm','sio/iop-sio-nub/sio-dma'],
    'wireless':['uart4/wlan','apcie/pci-bridge3/wlan'],
    'input':[BUTTONS,'gpio','spi2','spi2/multi-touch'],
    'display':[BL,'disp0','mipi-dsim','mipi-dsim/lcd','i2c0/display-pmu','i2c0/lm3534','dwi'],
    'audio':['spi1','spi1/audio-codec','i2c2/audio-speaker','mca0','mca2','mca3','mca0/audio-codec',
             'mca2/audio-speaker','mca3/audio-codec-voice','i2s-switch','aop-i2s-switch'],
    'power':['i2c1/pmu','i2c1/tigris','uart5','uart5/gas-gauge','dietempctl0','vtempctl0',
             'sochot0','sochot1','amc']+['tempsensor'+str(i) for i in range(6)],
    'io':['i2c0','i2c1','i2c2','i2c0/tristar','uart1','uart1/bluetooth','uart4','uart6',
          'otgphyctrl','usb-complex','usb-complex/usb-device','usb-complex/usb-ehci0','usb-complex/usb-ohci0'],
    'imaging':['isp','jpeg0','jpeg1','scaler0','vxd'],
    'storage':['apcie','apcie/pci-bridge0/s3e','nvme-mmu0'],
}


def checked_inputs():
    images=load(REPORT/'images.json')
    trees={};db={}
    for label in LABELS:
        row=images[label];build,board,product=SOURCES[label]
        src=ROOT/row['file']
        require(src.parent==ROOT and src.resolve()==src and src.is_file(),'bad firmware path')
        with zipfile.ZipFile(src) as z:
            m=plistlib.loads(z.read('BuildManifest.plist'))
            require(m['ProductBuildVersion']==build and product in m['SupportedProductTypes'],'wrong source')
            [ident]=[i for i in m['BuildIdentities'] if i['Info']['DeviceClass']==board and i['Info']['RestoreBehavior']=='Erase']
            dt,dref=read_component(z,ident,'DeviceTree',b'dtre')
            kc,kref=read_component(z,ident,'KernelCache',b'krnl')
            require((dref,kref)==(row['device_tree'],row['kernelcache']),'source component changed')
            trees[label]=device_tree(dt);db[label]=kexts(kc)
            require(trees[label]==files(label,'devices') and db[label]==files(label,'bundles') and
                    trees[label]['/device-tree']['compatible'][:2]==[board.upper(),product],'stale board data: '+label)
    return trees,db


def resolve(tree,path):
    """Resolve numeric references in their own source tree, including the second dock call."""
    p=normalized(tree,path)
    for key,node in [('dock',DOCK),('msi-parent-controller',IO+'aic')]:
        if key in p:
            require(p[key]==tree[node]['properties']['AAPL,phandle'],'wrong reference: '+key)
            p[key]=[node]
    key='function-mbus_dock_parent'
    if key in p:
        target,data=p[key]
        require(target==DOCK and data in ('50636361','50636361'+tree[DOCK]['properties']['AAPL,phandle']+'50636361'),
                'unrecognized dock sequence')
        p[key]=[DOCK,'50636361']*(1 if len(data)==8 else 2)
    return p


def board_properties(trees):
    old,phone,first,last=(trees[k] for k in LABELS)
    groups={}; sources={}
    for group,paths in GROUPS.items():
        nodes={}
        for name in paths:
            path=name if name.startswith('/') else IO+name
            native,late=(resolve(t,path) for t in (first,last))
            base=resolve(phone,path) if path in phone else {}
            legacy=IO+'i2c1/audio-speaker' if name=='i2c2/audio-speaker' else path
            donor=resolve(old,legacy) if legacy in old else {}
            record={};origin={}
            for key,v in native.items():
                if group=='wireless' and key not in ('name','compatible','module-instance','device_type','iommu-parent','function-pcie_port_control','function-reg_on','audio-protection-driver'): continue
                if key in ('local-mac-address','device-mac-address','host-mac-address','function-boot_from_host'):
                    continue
                require(v==late.get(key) or (name in ('i2c0','i2c1','i2c2') and key in ('function-iic_sda','function-iic_scl')
                        and key not in late and v==base.get(key)) or (name=='nvme-mmu0' and key=='tags' and v==base.get(key)),
                        'unresolved N112 delta: '+name+'/'+key)
                if base.get(key)==v:
                    record[key]=base[key];origin[key]='phone10'
                elif donor.get(key)==v:
                    record[key]=donor[key];origin[key]='pod10'
                else:
                    record[key]=v;origin[key]='pod12+pod15'
            nodes[path]=record;sources[path]=origin
        groups[group]=nodes
    return groups,sources


def button_lines(props,phone):
    names=bytes.fromhex(props['button-names']).rstrip(b'\0').decode().split('\0')
    require(tuple(names)==KEYS and props['home-button-type']=='00000000' and props['interrupt-parent']==[IO+'gpio'],
            'not N112 physical buttons')
    interrupts=list(struct.iter_unpack('<II',bytes.fromhex(props['interrupts'])))
    require(len(interrupts)==len(KEYS) and len({x[0] for x in interrupts})==4,'bad button interrupts')
    lines=[]
    for name,(gpio,flags) in zip(names,interrupts):
        f='function-button_'+name
        ref=phone['function-button_ringerab' if name=='menu' else f]
        require(props[f]==ref==[IO+'gpio',struct.pack('<4sII',b'OIPG',gpio,0).hex()] and flags==5,'button pin mismatch')
        delay,priority=[int.from_bytes(bytes.fromhex(props.get('button-'+k+'_'+name,'00000000')),'little')
                        for k in ('delay','priority')]
        lines.append([gpio,flags,delay,priority])
    require(props['function-wake_button_hold']==phone['function-wake_button_hold'],'incorrect wake route')
    return lines


def catalog(trees,db):
    old,phone,first,last=(db[k] for k in LABELS)
    deps=dependency_comparison(old,phone,first,last)
    require(all(not r['differences'] and r['same_personalities'] for r in deps.values()),'incompatible 14G60 fallback')
    combined={**phone,**{k:old[k] for k in TRANSFER}}
    idx,early,late=map(name_index,(combined,first,last))
    records={}; candidates=set(); catalog={};counts=Counter()
    for path,node in sorted(trees['pod12'].items()):
        compatible=node['compatible']
        pairs={(p,c) for n in compatible for _,_,p,c in early[n]}
        later={(p,c) for n in trees['pod15'].get(path,{}).get('compatible',[]) for _,_,p,c in late[n]}
        options=[];skipped=[]
        for n in compatible:
            for bid,personality,provider,cls in sorted(idx[n]):
                if (provider,cls) not in pairs:
                    skipped.append(cls);continue
                source='phone10' if bid in phone else 'pod10'
                item=combined[bid]
                raw=item['IOKitPersonalities'][personality]
                owner=raw.get('CFBundleIdentifier',bid)
                require(owner in combined and combined[owner].get('build_uuid'),'missing code owner '+owner)
                candidates.add((path,n,provider,cls,owner))
                options.append({'match':n,'personality':personality,'bundle':bid,'owner':owner,
                                'provider':provider,'class':cls,'also_in_15':(provider,cls) in later})
                if bid not in catalog:
                    catalog[bid]={'source':source,'dependencies':closure(combined,bid),
                                  'version':item['CFBundleVersion'],'personalities':{},
                                  'code_status':('not-in-D10' if owner not in phone else 'in-D10'),
                                  'owner_uuid_14G60':combined[owner]['build_uuid']}
                catalog[bid]['personalities'][personality]=raw
        require(not pairs or options,'missing 14G60 candidate: '+path)
        status=('name_candidate' if options else 'other_matching_needed' if compatible else 'no_compatible')
        counts[status]+=1
        records[path]={'status':status,'matches':options,'excluded_classes':sorted(set(skipped))}
    require(set(catalog)-phone.keys()==set(TRANSFER),'unexpected N102 fallback set')
    return {'paths':records,'counts':dict(counts),'bundles':catalog,
            'late_only_paths':sorted(trees['pod15'].keys()-trees['pod12'].keys())},sorted(candidates)


def endpoints(trees,rows):
    out=[]
    for name in ENDPOINTS:
        path=IO+name
        donor=IO+'i2c1/audio-speaker' if name=='i2c2/audio-speaker' else path
        legacy=name in ('i2c0/lm3534','i2c2/audio-speaker','spi1/audio-codec','spi2/multi-touch')
        original=trees['pod10' if legacy else 'phone10'][donor]
        [row]=[r for r in rows if r[0]==path]
        require(original['compatible']==[row[1]],'donor chip mismatch: '+name)
        raw=bytes.fromhex(original['properties']['reg'])
        for label in ('pod12','pod15'):
            t=trees[label]
            require(t[path]['properties']['reg']==raw.hex() and t[path]['compatible']==[row[1]]
                    and 'isVirtual' not in t[path.rsplit('/',1)[0]]['properties'],'descriptor mismatch: '+path)
        require(len(raw)==(16 if name.startswith('i2c') else 32),'wrong bus descriptor')
        out.append((row,raw))
    return out


def services(trees,db):
    # IONameMatch can name the actual service rather than a compatible string.
    lookups={'uart4/wlan':'AppleBCMWLANBusInterfacePCIe','uart1/bluetooth':'BTReset',
             'uart6/iap':'IOAccessoryPortSerialSync','aop/iop-aop-nub':'AppleSPUTimesyncV2',
             '/device-tree/charger':'AppleARMPMUCharger','/device-tree/sacm':'AppleARMSlowAdaptiveClockingManager'}
    labels=('phone10','pod12','pod15')
    indices={l:name_index(db[l]) for l in labels}
    rows=[]
    for rel,cls in lookups.items():
        path=rel if rel.startswith('/') else IO+rel
        name=path.split('/')[-1]
        for label in ('pod12','pod15'):
            require(bytes.fromhex(trees[label][path]['properties']['name']).rstrip(b'\0').decode()==name,'service name mismatch')
        [(bid,personality,provider,_)]=[r for r in indices['phone10'][name] if r[3]==cls]
        common=[l for l in labels[1:] if (provider,cls) in {r[2:] for r in indices[l][name]}]
        require('pod12' in common and ('pod15' in common or name=='iap'),'service class mismatch: '+name)
        rows.append({'path':path,'name':name,'provider':provider,'class':cls,'bundle':bid,
                     'personality':personality,'also_in_15':'pod15' in common})
    return rows


def sensor_table(motion,db):
    for label in ('phone10','pod12','pod15'):
        p=db[label]['com.apple.driver.AppleSPU']['IOKitPersonalities']['AppleSPUHIDDriver']
        require((p['Transport'],p['IOProviderClass'])==('SPU','IOHIDInterface') and
                'AppleSPU.kext/PlugIns/AppleSPULib.plugin' in p['IOCFPlugInTypes'].values(),'unsupported sensor transport')
    specs=[]
    for name,width in SENSORS.items():
        node=motion[IO+SPU+name]
        page,usage=[struct.unpack('<I',bytes.fromhex(node[k]))[0] for k in ('device-usage-page','device-usage')]
        require(page and usage and not any(a==page and b==usage for a,b,_ in specs),'duplicate HID usage')
        specs.append([page,usage,width])
    return specs


def render(lines,curve,buses,rows,sensors):
    def strings(items): return ','.join(json.dumps(x) for x in items)
    data=['/* Generated N112AP board data; static matching, not probe results. */',
          'static const struct N112KeyLine keys[] = {']
    data+=['    {'+','.join(map(str,line))+'},' for line in lines]
    data+=['};','static const unsigned curve[17] = {'+','.join(map(str,curve))+'};']
    data+=['static const struct SensorSpec sensors[] = {']+['    {'+','.join(map(str,spec))+'},' for spec in sensors]+['};']
    for i,(_,raw) in enumerate(buses):
        data.append('static const unsigned char reg%d[] = {'%i+','.join(map(str,raw))+'};')
    data+=['static const struct N112BusEndpoint endpoints[] = {']
    for i,(row,_) in enumerate(buses):
        data.append('    {'+strings((*row[:3],row[4]))+',reg%d,sizeof(reg%d)},'%(i,i))
    data+=['};','static const struct N112DriverMatch matches[] = {']
    data+=['    {'+strings(row)+'},' for row in rows]
    return ('\n'.join(data+['};',''])).encode()


def library(inc):
    entries={'board':'n112_keys_poll','audio':'n112_bind_audio','camera':'n112_camera_select','thermal':'n112_thermal_route'}
    products={'generated/n112_board_data.inc':(inc,0o644)}
    env={**os.environ,'ZERO_AR_DATE':'1'}
    with tempfile.TemporaryDirectory(dir=WORK) as tmp:
        d=Path(tmp);(d/'n112_board_data.inc').write_bytes(inc)
        objs=[]
        for name,symbol in entries.items():
            base=ROOT/'drivers'/name
            source=base/f'n112_{name}.c'; header=source.with_suffix('.h')
            obj=d/f'n112_{name}.arm64.o';objs.append(obj)
            include=d if name=='board' else ROOT/'port'/(name+'-14G60')
            subprocess.run(['xcrun','--sdk','iphoneos','clang','-target','arm64-apple-ios10.3.3','-std=c11','-O2',
                            '-Wall','-Wextra','-Werror','-ffreestanding','-I',str(include),'-c',str(source),'-o',str(obj)],check=True)
            raw=obj.read_bytes();validate_object(raw,symbol)
            if name!='board': require(raw==(include/obj.name).read_bytes(),'stale module: '+name)
            else: products[obj.name]=(raw,0o644)
            products['include/'+header.name]=(header.read_bytes(),0o644)
        lib=d/'libN112Board.a'
        subprocess.run(['xcrun','--sdk','iphoneos','libtool','-static','-o',str(lib),*map(str,objs)],env=env,check=True)
        members=subprocess.check_output(['ar','-t',str(lib)],text=True).splitlines()
        require([n for n in members if n not in ('__.SYMDEF SORTED','__.SYMDEF')]==[p.name for p in objs], 'wrong archive members: '+repr(members))
        # Force every member through the target linker, not just the archive index.
        probe=d/'link-check.dylib'
        subprocess.run(['xcrun','--sdk','iphoneos','clang','-target','arm64-apple-ios10.3.3','-dynamiclib',
                        '-Wl,-all_load',str(lib),'-o',str(probe)],check=True)
        symbols=subprocess.check_output(['xcrun','nm','-gU',str(probe)],text=True)
        for symbol in [*entries.values(),'n112_sensor_sample','n112_driver_match','n112_bus_endpoint','n112_backlight_request']:
            require(' _'+symbol+'\n' in symbols,'target link missing '+symbol)
        products[lib.name]=(lib.read_bytes(),0o644)
    return products


def build(check):
    trees,db=checked_inputs()
    groups,sources=board_properties(trees)
    ref=input_board()
    for path,node in ref['nodes'].items():
        require(node==groups['display' if path in (BL,LM) else 'input'][path],'unexpected touch or backlight delta')
    lines=button_lines(groups['input'][BUTTONS],resolve(trees['phone10'],BUTTONS))
    report,rows=catalog(trees,db)
    buses=endpoints(trees,rows)
    report['service_name_candidates']=services(trees,db)
    sensors=sensor_table(groups['motion'],db)
    report['sensor_usages']=dict(zip(SENSORS,sensors))
    products=library(render(lines,ref['backlight_curve_raw'],buses,rows,sensors))
    for group,items in groups.items():
        # Values are opaque bytes; references are arrays of absolute device paths and byte payloads.
        def typed(v):
            if isinstance(v,list): return [typed(x) for x in v]
            return v if v.startswith('/') else bytes.fromhex(v)
        blob=plistlib.dumps({k:{n:typed(v) for n,v in p.items()} for k,p in items.items()},fmt=plistlib.FMT_BINARY)
        products['properties/'+group+'.plist']=(blob,0o644)
    report.update(target='N112AP',build='14G60',hardware_verified=False,installed=False,
                  scope='Board library and normalized peripheral properties; no kernel executables or loadable device tree.',
                  property_sources=sources,buttons=lines,endpoint_paths=[r[0] for r,_ in buses],
                  outputs={k:sha(data) for k,(data,_) in products.items()})
    products['manifest.json']=(encode(report),0o644)
    install(OUT,products,check)
    print('N112:',report['counts'],len(report['bundles']),'catalog entries;',len(sources),'peripheral property sets;',
          len(buses),'bus endpoints; ARM64 board library verified.')


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check', action='store_true')
    build(parser.parse_args().check)
