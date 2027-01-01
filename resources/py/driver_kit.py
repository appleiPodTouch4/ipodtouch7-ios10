"""Link-check a single 14G60 ARM64 library without duplicate board/audio objects."""
import argparse
import os
from pathlib import Path
import subprocess
import tempfile

from audio_build import validate_object
from firmware import ROOT, WORK, load, require, sha
from peripheral_build import encode, install, path_at

OUT = ROOT/'port/drivers-14G60'
LIB = 'libN112Drivers.a'
MODULES = {
    'board':'key_line keys_poll backlight_request bus_endpoint driver_match sensor_sample',
    'audio':'bind_audio', 'camera':'camera_select', 'thermal':'thermal_count thermal_route',
    'audio_io':'audio_open audio_close mic_filter', 'touch':'touch_bind touch_frame touch_disconnect'
}
SYMBOLS = sorted('n112_'+symbol for group in MODULES.values() for symbol in group.split())
TARGET = ['xcrun','--sdk','iphoneos','clang','-target','arm64-apple-ios10.3.3']


def component(folder,rel):
    root = ROOT/'port'/(folder+'-14G60')
    doc = load(path_at(root,'manifest.json'))
    raw = path_at(root,rel).read_bytes()
    require(doc['target']=='N112AP' and doc.get('source',doc.get('build'))=='14G60' and
            sha(raw)==doc['outputs'][rel],'unexpected kit input: '+rel)
    return raw


def umbrella():
    headers = ['#include "n112_'+name+'.h"' for name in MODULES]
    return '\n'.join(['#ifndef N112_DRIVERS_H','#define N112_DRIVERS_H','#ifdef __cplusplus',
                      'extern "C" {','#endif',*headers,'#ifdef __cplusplus','}','#endif','#endif','']).encode()


def check_exports(text):
    got = sorted(row.split()[-1][1:] for row in text.splitlines() if row.strip() and row.split()[-1].startswith('_n112_'))
    require(got==SYMBOLS,'wrong driver exports: '+str(got))


def build(check):
    products = {'include/n112_drivers.h':(umbrella(),0o644)}
    board = component('board','libN112Board.a')
    objects = []
    with tempfile.TemporaryDirectory(dir=WORK) as folder:
        d = Path(folder)
        base = d/'libN112Board.a'
        base.write_bytes(board)
        for name,entries in MODULES.items():
            provider = {'audio_io':'audio-io','touch':'touch'}.get(name,'board')
            header = 'include/n112_'+name+'.h'
            products[header] = component(provider,header),0o644
            (d/Path(header).name).write_bytes(products[header][0])
            obj = d/('n112_'+name+'.arm64.o')
            if provider=='board':
                raw = subprocess.check_output(['ar','-p',base,obj.name])
                ref = path_at(ROOT/'port'/(name+'-14G60'),obj.name)
                require(raw==ref.read_bytes(),'board member mismatch: '+name)
            else:
                raw = component(provider,obj.name)
            validate_object(raw,'n112_'+entries.split()[0])
            obj.write_bytes(raw)
            objects.append(obj)
        require(component('audio-io','include/n112_audio.h')==products['include/n112_audio.h'][0],
                'different route definitions')
        (d/'n112_drivers.h').write_bytes(umbrella())
        lib = d/LIB
        subprocess.run(['xcrun','--sdk','iphoneos','libtool','-static','-o',lib,*objects],check=True,
                       env={**os.environ,'ZERO_AR_DATE':'1'})
        members = subprocess.check_output(['ar','-t',lib],text=True).splitlines()
        require([m for m in members if not m.startswith('__.SYMDEF')]==[o.name for o in objects],'duplicate kit members')
        # Exercise normal archive resolution through both C and C++ consumers.
        code = '#include "n112_drivers.h"\n'+'\n'.join(
            '__typeof__(&%s) use_%s = &%s;'%(s,s,s) for s in SYMBOLS)+'\n'
        for suffix,std in [('c','c11'),('cpp','c++11')]:
            src = d/('probe.'+suffix)
            src.write_text(code)
            probe = d/'probe.dylib'
            subprocess.run([*TARGET,'-std='+std,'-Wall','-Wextra','-Werror','-dynamiclib',src,lib,'-o',probe],check=True)
            check_exports(subprocess.check_output(['xcrun','nm','-gU',probe],text=True))
            undefined = subprocess.check_output(['xcrun','nm','-u',probe],text=True)
            require('_n112_' not in undefined,'unresolved N112 imports')
        products[LIB] = lib.read_bytes(),0o644
        doc = dict(target='N112AP',source='14G60',minimum_os='10.3.3',arch='arm64',hardware_verified=False,
                   installed=False,api=SYMBOLS,members={o.name:sha(o.read_bytes()) for o in objects},
                   scope='Static board logic and original touch resource; not a kernel extension or a restore image.',
                   outputs={k:sha(v[0]) for k,v in products.items()})
        products['manifest.json'] = encode(doc),0o644
    install(OUT,products,check)
    print('Driver kit:',len(objects),'objects;',len(SYMBOLS),'ARM64 exports; C and C++ link passed.')


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check',action='store_true')
    build(parser.parse_args().check)
