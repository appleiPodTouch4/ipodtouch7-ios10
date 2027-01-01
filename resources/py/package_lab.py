"""Build or check the N112 14G60 offline archive. Never performs device operations."""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import plistlib
import shutil
import tempfile
import zipfile

import board_input
import desktop_check
import profile_archive
import volume_features
from audio_build import validate_object
from firmware import ROOT, REPORT, SOURCES, require, load, sha
from identity import TARGET, inspect_inputs, number
from system_lab import IMAGE, MANIFEST, TARGETS, digest

OUTPUT = ROOT/'dist'/'iPod9,1_10.3.3_14G60_Lab01.zip'
ROLES = {
    'phone10': ('10.3.3', 0x8010, 8, '基础系统卷与 A10 软件栈'),
    'pod10': ('10.3.3', 0x7000, 16, '旧版 iPod 触控与背光参考'),
    'pod12': ('12.3.1', 0x8010, 22, '七代原生板级配置参考'),
    'pod15': ('15.8.8', 0x8010, 22, '七代硬件交叉核对'),
}
TAR = profile_archive.OUT/profile_archive.NAME
BOARD = board_input.OUT/'board.json'
AUDIT = profile_archive.OUT/'ownership.json'
APFS = REPORT/'apfs-lab01.json'
OBJECTS = {'audio':'n112_bind_audio', 'camera':'n112_camera_select', 'thermal':'n112_thermal_route'}
FILES = {
    'System/'+IMAGE.name:IMAGE, 'Overlay/'+TAR.name:TAR, 'Development/board.json':BOARD,
    'Evidence/readback.json':MANIFEST, 'Evidence/ownership.json':AUDIT, 'Evidence/apfs.json':APFS,
    'Evidence/images.json':REPORT/'images.json', 'Evidence/identities.json':REPORT/'factory-identities.json',
    'Evidence/desktop-check.json':REPORT/'desktop-check.json',
    'Evidence/profiles.json':ROOT/'port/N112AP/manifest.json',
    **{f'Evidence/{kind}.json':ROOT/f'port/{kind}-14G60/manifest.json' for kind in ('graphics','camera','thermal')},
    **{f'Development/n112_{kind}.arm64.o':ROOT/f'port/{kind}-14G60/n112_{kind}.arm64.o' for kind in OBJECTS},
}
STAMP = (1980,1,1,0,0,0)


def regular(path, base=ROOT):
    require(path.is_relative_to(base) and path.resolve()==path and path.is_file(), 'unsafe or missing input: '+str(path))
    return path


def check_role(label, row, identity, z, full):
    version, chip, bid, role = ROLES[label]
    build, board, product = SOURCES[label]
    require((row['version'],row['build'],row['board'],row['product'],number(row['cpid']),number(row['bdid']))
            ==(version,build,board,product,chip,bid), 'wrong source role: '+label)
    require((identity['version'],identity['build'])==(version,build) and product in identity['products'], 'wrong manifest')
    restore = plistlib.loads(z.read('Restore.plist'))
    require((restore['ProductVersion'],restore['ProductBuildVersion'])==(version,build)
            and product in restore['SupportedProductTypes'], 'wrong restore metadata')
    candidates = [i for i in identity['identities'] if i['board']==board and i['behavior']=='Erase']
    require(len(candidates)==1 and candidates[0]['in_restore_map'] and
            (candidates[0]['chip'],candidates[0]['board_id'])==(chip,bid), 'ambiguous or missing board: '+board)
    manifest = plistlib.loads(z.read('BuildManifest.plist'))
    [entry] = [i for i in manifest['BuildIdentities'] if i['Info']['DeviceClass'].lower()==board
               and i['Info']['RestoreBehavior']=='Erase']
    name = entry['Manifest']['OS']['Info']['Path']
    require(name==row['os'] and z.namelist().count(name)==1, 'ambiguous OS image: '+label)
    item = z.getinfo(name)
    require((item.file_size, f'{item.CRC:08x}')==(row['os_size'],row['os_crc32']), 'OS metadata mismatch: '+label)
    result = {'role':role, **{k:row[k] for k in ('file','version','build','board','product','os','os_size','os_crc32')}}
    if full:
        for key,field in [('DeviceTree','device_tree'),('KernelCache','kernelcache')]:
            component = entry['Manifest'][key]
            path = component['Info']['Path']
            ref = row[field]
            require(z.namelist().count(path)==1 and path==ref['path'] and
                    ref['manifest_digest'].split(':')[-1]==component['Digest'].hex(), 'wrong component: '+key)
            with z.open(path) as f:
                require(hashlib.file_digest(f,'sha256').hexdigest()==ref['sha256'], 'component changed: '+key)
        # Read to EOF: zipfile checks the actual OS payload against the ZIP CRC.
        with z.open(item) as f:
            result['os_sha256'] = hashlib.file_digest(f,'sha256').hexdigest()
    return result


def sources(full):
    for path in list((ROOT / 'ipsw').glob('*.ipsw')) or list(ROOT.glob('*.ipsw')):
        regular(path)
    ids = inspect_inputs()
    images = load(regular(REPORT/'images.json'))
    require(ids==load(regular(REPORT/'factory-identities.json')) and ids['matching_factory_inputs']==[], 'stale identities')
    require({images[k]['file'] for k in ROLES}==set(ids['sources']) and len(ids['sources'])==4, 'expected four IPSWs')
    result = {}
    for key in ROLES:
        row = images[key]
        print('  ',key,row['file'],flush=True)
        with zipfile.ZipFile(regular(ROOT/row['file'])) as z:
            result[key] = check_role(key,row,ids['sources'][row['file']],z,full)
    return result


def validate_lab():
    for path in FILES.values():
        regular(path)
    info, board, audit, apfs = map(load,(MANIFEST,BOARD,AUDIT,APFS))
    require((info['artifact'],info['bytes'],info['source'],info['target_profiles'],info['build'],info['factory_inputs'])
            ==(IMAGE.name,IMAGE.stat().st_size,'D10AP','N112AP','14G60',[]), 'wrong system image')
    require(all(info[k] is False for k in ('hardware_verified','is_restore_package','n112_thermal_bundle_present',
                                         'touch_personality_in_kernel')), 'unexpected lab status')
    require(board==board_input.build() and board['touch_merge']==info['touch_merge'], 'wrong board inputs')
    require(load(FILES['Evidence/desktop-check.json'])==desktop_check.inspect(), 'stale desktop audit')
    blobs = board_input.inputs()
    profile_archive.verify(TAR.read_bytes(),blobs)
    require(TAR.read_bytes()==profile_archive.package(blobs) and digest(TAR)==audit['sha256']
            and audit['image_sha256']==info['sha256'] and audit['is_restore_package'] is False, 'wrong overlay')
    require(set(audit['files'])==set(info['added'])==set(TARGETS), 'wrong installed files')
    for rel,src in TARGETS.items():
        f = audit['files'][rel]
        require(f['sha256']==info['added'][rel]==sha(blobs[src]) and f['donor']=={'uid':0,'gid':0,'mode':0o644}
                and f['matches']==(f['donor']==f['image']), 'wrong profile metadata: '+rel)
    require(audit['image_ownership_matches']==all(x['matches'] for x in audit['files'].values()), 'stale ownership')
    with IMAGE.open('rb') as f:
        require(apfs['copy']==volume_features.inspect(volume_features.Volume(f)), 'changed APFS image')
    for section in ('volume','container'):
        changes = {k:[v,apfs['copy'][section][k]] for k,v in apfs['source'][section].items() if v!=apfs['copy'][section][k]}
        require(changes==apfs['changes'][section] and apfs['ios10_mount_verified'] is False, 'stale APFS audit')
    for kind,symbol in OBJECTS.items():
        obj = FILES[f'Development/n112_{kind}.arm64.o']
        raw = obj.read_bytes()
        validate_object(raw,symbol)
        if kind!='audio':
            record = load(FILES[f'Evidence/{kind}.json'])
            require(record['outputs' if kind=='camera' else 'sha256'][obj.name]==sha(raw), 'changed object: '+kind)
    require(load(FILES['Evidence/thermal.json'])['policy']['installed'] is False, 'unexpected thermal status')
    return info,audit


def inventory(members):
    rows = {}
    for name,src in members.items():
        require(name and name.isascii() and not any(c in name for c in '\\:\x00') and
                all(part not in ('','.','..') for part in name.split('/')), 'unsafe archive name')
        if isinstance(src,bytes):
            size,checksum = len(src),sha(src)
        else:
            size,checksum = src.stat().st_size,digest(src)
        rows[name] = {'bytes':size,'sha256':checksum}
    return rows


def assemble(roles):
    info,audit = validate_lab()
    issues = ['四份原厂固件均无 iPod9,1 / 14G60 恢复身份，未提供适配的启动组件。',
              '触控匹配声明尚未并入内核，板级描述不是可加载的设备树。',
              '系统卷没有 N112 热管理组件；温度映射不执行温控。',
              '未验证七代存储、iOS 10 挂载或进入桌面。']
    if not audit['image_ownership_matches']:
        issues.append('卷内新增配置的属主与原厂不同。Overlay 中的 0:0 / 0644 归档未应用至镜像。')
    text = ('iPod touch 7 · 10.3.3 (14G60) · Lab 01\n仅供离线检查，不能用于恢复或刷机。\n\n'
            'System：iPhone 7 D10 系统卷副本，仅增加 N112 触控和内存配置。\n'
            'Overlay：这两项配置的独立归档。Development：板级参考及三个未链接的 ARM64 目标文件，不是已安装的驱动。\n'
            'Evidence：来源与检查记录。Lab.json：输入分工和逐文件 SHA-256（不含清单自身）。\n\n'
            + '\n'.join('- '+s for s in issues)+'\n')
    members = {**FILES,'README.txt':text.encode()}
    rows = inventory(members)
    require(rows['System/'+IMAGE.name]['sha256']==info['sha256'], 'system image SHA-256 mismatch')
    lab = {'format':'N112-Lab01','target':TARGET,'is_restore_package':False,'hardware_verified':False,
           'development_objects_installed':False,'overlay_applied':False,'sources':roles,'limitations':issues,
           'installed_profiles':info['added'],'files':rows}
    data = (json.dumps(lab,ensure_ascii=False,sort_keys=True,indent=2)+'\n').encode()
    members['Lab.json'] = data
    return members,{**rows,**inventory({'Lab.json':data})}


def write_zip(path,members):
    with zipfile.ZipFile(path,'x',allowZip64=True) as z:
        for name,src in sorted(members.items()):
            item = zipfile.ZipInfo(name,STAMP)
            item.create_system = 3
            item.external_attr = 0o100644 << 16
            item.compress_type = zipfile.ZIP_STORED
            item.file_size = len(src) if isinstance(src,bytes) else src.stat().st_size
            with (io.BytesIO(src) if isinstance(src,bytes) else src.open('rb')) as stream, z.open(item,'w') as dst:
                shutil.copyfileobj(stream,dst,4*1024*1024)


def verify_zip(path,expected):
    with zipfile.ZipFile(path) as z:
        require(z.namelist()==sorted(expected) and not z.comment, 'unexpected, missing or duplicate members')
        for item in z.infolist():
            row = expected[item.filename]
            require(item.compress_type==zipfile.ZIP_STORED and item.date_time==STAMP and item.create_system==3
                    and item.external_attr==0o100644 << 16 and item.file_size==item.compress_size==row['bytes'],
                    'unexpected ZIP metadata: '+item.filename)
            with z.open(item) as f:
                require(hashlib.file_digest(f,'sha256').hexdigest()==row['sha256'], 'changed member: '+item.filename)
    return digest(path)


def publish(out,members,rows,check):
    folder = out.parent
    side = out.with_suffix('.zip.sha256')
    require(folder.resolve()==folder and not out.is_symlink() and not side.is_symlink(), 'unsafe output')
    if check or out.exists() or side.exists():
        require(out.is_file() and side.is_file(), 'missing ZIP or checksum; not overwriting existing files')
        checksum = verify_zip(out,rows)
        require(side.read_bytes()==f'{checksum}  {out.name}\n'.encode(), 'archive checksum mismatch')
        return checksum
    folder.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='.lab-',dir=folder) as temp:
        staged = Path(temp)/out.name
        write_zip(staged,members)
        checksum = verify_zip(staged,rows)
        record = Path(temp)/side.name
        record.write_bytes(f'{checksum}  {out.name}\n'.encode())
        # Both files are complete before publishing. Hard links never replace an existing path.
        os.link(staged,out)
        os.link(record,side)
    return checksum


def main():
    parser = argparse.ArgumentParser(description=__doc__,epilog='Use ./build-lab.sh --from-sources only for a fresh build.')
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--plan',action='store_true',help='inspect source metadata without building')
    mode.add_argument('--check',action='store_true',help='verify an existing ZIP against local inputs')
    args = parser.parse_args()
    print('[1/3] 核对四份来源',flush=True)
    roles = sources(not args.plan)
    if args.plan:
        for row in roles.values():
            print(row['board'],row['build'],row['role'])
        print('计划输出（不可刷写）:',OUTPUT)
        return
    print('[2/3] 核对系统卷、板级配置、开发组件和回读记录',flush=True)
    members,rows = assemble(roles)
    print('[3/3] 校验已有归档' if args.check or OUTPUT.exists() else '[3/3] 分阶段封装并逐项回读',flush=True)
    checksum = publish(OUTPUT,members,rows,args.check)
    print(f'{len(rows)} 项验证通过。仅供离线检查，不可刷写。\n{OUTPUT}\nSHA-256: {checksum}')


if __name__=='__main__':
    try:
        main()
    except (ValueError,KeyError,OSError,zipfile.BadZipFile) as error:
        raise SystemExit(f'Lab 01 停止: {error}') from error
