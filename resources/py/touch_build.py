"""Assemble the original N102 touch payload and a portable N112 contact adapter."""
import argparse
import json
import os
from pathlib import Path
import plistlib
import struct
import subprocess
import tempfile
import uuid

from audio_build import validate_object
from board_input import build as input_board, inputs, MEMORY_PATH, TOUCH_PATH
from compare import files
from firmware import ROOT, WORK, require, load, sha
from peripheral_build import OUT as PLUGINS, encode, install, path_at
from port import CATALOG, TOUCH_NODE, get_profile, validate_touch
from rootfs import PLUGIN

OUT = ROOT/'port/touch-14G60'
SRC = ROOT/'drivers/touch'
BOARD = ROOT/'port/board-14G60'
OBJECT = 'n112_touch.arm64.o'
INC = 'n112_touch_data.inc'


def plugin_factory(personality, info):
    [(kind, path)] = personality['IOCFPlugInTypes'].items()
    require(PLUGIN=='System/Library/Extensions/'+path and info['CFBundleExecutable']=='MultitouchHID' and
            info['CFBundleIdentifier']=='com.apple.iokit.plugin.MultitouchHID' and
            info['CFBundleVersion']=='370.6' and info['CFPlugInDynamicRegistration']=='NO','wrong HID plugin')
    require(kind in info['CFPlugInTypes'],'unmatched plugin type')
    [factory] = info['CFPlugInTypes'][kind]
    require(str(uuid.UUID(kind)).upper()==kind and str(uuid.UUID(factory)).upper()==factory and
            info['CFPlugInFactories'].get(factory)=='IOHIDPlugInFactory','wrong HID factory')
    return dict(plugin_type=kind,factory_id=factory,factory_symbol=info['CFPlugInFactories'][factory])


def resource():
    board = input_board()
    require(load(ROOT/'port/input-14G60/board.json')==board,'stale input profile')
    raw = inputs()
    meta = {k:files(k,'rootfs') for k in ('pod10','phone10','pod12')}
    props = raw['rootfs/'+TOUCH_PATH]
    require(props==get_profile(meta,'pod10',TOUCH_PATH.replace('N112','N102'))==get_profile(meta,'pod12',TOUCH_PATH),
            'mismatched controller data')
    match = validate_touch(plistlib.loads(raw[CATALOG]),props,meta)
    p = board['personality']
    key = match['merge_key']
    profile = plistlib.loads(props)[key]
    payload = profile['Constructed Firmware']
    require(isinstance(payload,bytes) and len(payload)==61408 and profile['PreconstructedBootloadPacketType']=='Z2' and
            profile['Constructed Firmware Version']=='0x0266.bin' and profile['ResetInterval']==432000,
            'unsupported touch resource revision')
    node = board['nodes'][TOUCH_NODE]
    irq,flags = struct.unpack('<II',bytes.fromhex(node['interrupts']))
    ref = bytes.fromhex(node['multi-touch-calibration'])
    require(ref==b'syscfg/MtCl/0x400,zeroes/0x400\0' and (irq,flags)==(166,0),'wrong calibration or interrupt source')
    display = plistlib.loads(get_profile(meta,'pod12',MEMORY_PATH))['Version4']['PListDevice']
    require(display==plistlib.loads(raw['review/'+MEMORY_PATH])['Version4']['PListDevice'] and
            display['ScreenSize']=='1136x640' and display['ProductType']=='iPod','wrong panel')
    height,width = map(int,display['ScreenSize'].split('x'))
    plugin = path_at(PLUGINS/'rootfs',PLUGIN)
    hashes = meta['phone10']['touch_plugin']
    for path,digest in hashes.items():
        require(path.startswith(PLUGIN+'/') and sha(path_at(PLUGINS/'rootfs',path).read_bytes())==digest,
                'modified touch plugin: '+path)
    factory = plugin_factory(p,plistlib.loads((plugin/'Info.plist').read_bytes()))
    for arch in ('arm64','armv7s'):
        symbols = subprocess.check_output(['xcrun','nm','-arch',arch,'-gU',plugin/'MultitouchHID'],text=True)
        require(symbols.count(' T _'+factory['factory_symbol']+'\n')==1,'missing factory: '+arch)
    details = dict(path=TOUCH_NODE,owner=match['owner'],merge_key=key,service=match['class'],
                   irq=irq,flags=flags,version=profile['Constructed Firmware Version'],width=width,height=height,
                   packet_type=profile['PreconstructedBootloadPacketType'],reset_interval=profile['ResetInterval'],
                   calibration_ref=ref[:-1].decode('ascii'),payload_bytes=len(payload),payload_sha256=sha(payload),
                   mtprops_sha256=sha(props),plugin_files=hashes,**factory)
    return details,payload


def render(d,payload):
    require(len(payload)==d['payload_bytes'] and sha(payload)==d['payload_sha256'],'payload mismatch')
    lines = ['/* Generated. Firmware bytes are data, never host instructions. */']
    for name,key in [('touch_path','path'),('merge_key','merge_key'),('owner','owner')]:
        lines.append('static const char '+name+'[] = '+json.dumps(d[key])+';')
    lines.append('static const unsigned touch_irq=%d, touch_flags=%d;'%(d['irq'],d['flags']))
    lines.append('static const unsigned char payload[] = {')
    for pos in range(0,len(payload),32):
        lines.append(','.join(map(str,payload[pos:pos+32]))+',')
    lines += ['};','static const struct N112TouchResource resource = {', '    payload,sizeof(payload),']
    for k in ('version','packet_type','calibration_ref','service','plugin_type','factory_id','factory_symbol',
              'reset_interval','width','height'):
        lines.append('    '+json.dumps(d[k])+',')
    return ('\n'.join(lines+['};',''])).encode()


def compile_target(inc,payload):
    with tempfile.TemporaryDirectory(dir=WORK) as tmp:
        tmp = Path(tmp)
        (tmp/INC).write_bytes(inc)
        obj = tmp/OBJECT
        archive = tmp/'libN112Touch.a'
        target = ['xcrun','--sdk','iphoneos','clang','-target','arm64-apple-ios10.3.3']
        subprocess.run([*target,'-std=c11','-O2','-Wall','-Wextra','-Werror','-ffreestanding','-I',tmp,
                        '-I',BOARD/'include','-c',SRC/'n112_touch.c','-o',obj],check=True)
        code = obj.read_bytes()
        validate_object(code,'n112_touch_bind')
        require(code.count(payload)==1,'embedded resource differs')
        subprocess.run(['xcrun','--sdk','iphoneos','libtool','-static','-o',archive,obj],
                       env={**os.environ,'ZERO_AR_DATE':'1'},check=True)
        probe = tmp/'touch.dylib'
        subprocess.run([*target,'-dynamiclib','-Wl,-all_load',archive,BOARD/'libN112Board.a','-o',probe],check=True)
        symbols = subprocess.check_output(['xcrun','nm','-gU',probe],text=True)
        for entry in ('touch_bind','touch_frame','touch_disconnect','driver_match','bus_endpoint'):
            require(' _n112_'+entry+'\n' in symbols,'missing target entry: '+entry)
        return {OBJECT:(code,0o644),archive.name:(archive.read_bytes(),0o644),
                'include/n112_touch.h':((SRC/'n112_touch.h').read_bytes(),0o644)}


def build(check):
    details,payload = resource()
    products = compile_target(render(details,payload),payload)
    doc = dict(target='N112AP',source='14G60',resource=details,hardware_verified=False,installed=False,
               requires=['libN112Board.a','calibrated complete frames from a functioning HID service'],
               scope='Read-only resource selection and decoded contacts; no bus, upload, parser or kernel registration.',
               outputs={p:sha(raw) for p,(raw,mode) in products.items()})
    products['manifest.json'] = encode(doc),0o644
    install(OUT,products,check)
    print('N112 touch: 61408 verified bytes, two HID factory exports, ARM64 contact adapter. No device I/O.')


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check',action='store_true')
    build(parser.parse_args().check)
