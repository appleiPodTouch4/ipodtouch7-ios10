"""Build an explicitly non-restorable N112/14G60 research IPSW container.

This does not sign, personalize, patch, or bypass restore validation. It only
combines local payloads and records every source and known identity mismatch.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import plistlib
import tempfile
import zipfile

from firmware import ROOT, SOURCES, require, sha

OUT=ROOT/'dist/iPod9,1_10.3.3_14G60_experimental.ipsw'
BASE=ROOT/'ipsw/iPodtouch_12.3.1_16F8202_Restore.ipsw'
D10=ROOT/'ipsw/iPhone_7_10.3.3_14G60_Restore.ipsw'
LAB=ROOT/'port/system-lab-01/N112-14G60-rootfs-only.dmg'
KIT=ROOT/'port/drivers-14G60/libN112Drivers.a'
DOC=ROOT/'驱动移植情况.md'


def entry(manifest, board):
    xs=[x for x in manifest['BuildIdentities'] if x['Info']['DeviceClass'].lower()==board and x['Info']['RestoreBehavior']=='Erase']
    require(len(xs)==1,'missing source identity')
    return xs[0]


def pbytes(raw):
    return hashlib.sha256(raw).hexdigest()


def build(check=False):
    require(BASE.is_file() and D10.is_file() and LAB.is_file() and KIT.is_file() and DOC.is_file(),'missing local source')
    with zipfile.ZipFile(BASE) as zbase, zipfile.ZipFile(D10) as zd10:
        bm=plistlib.loads(zbase.read('BuildManifest.plist')); rb=plistlib.loads(zbase.read('Restore.plist'))
        d10m=plistlib.loads(zd10.read('BuildManifest.plist'))
        n112=entry(bm,'n112ap'); d10=entry(d10m,'d10ap')
        out_manifest=plistlib.loads(zbase.read('BuildManifest.plist'))
        # Make the metadata honestly describe the laboratory target; do not alter
        # signed payloads or claim that these values satisfy Apple's restore rules.
        out_restore=dict(rb)
        out_restore['ProductVersion']='10.3.3'; out_restore['ProductBuildVersion']='14G60'
        out_restore['SupportedProductTypes']=['iPod9,1']
        out_restore['ExperimentalNonRestoreable']=True
        out_restore['ExperimentalSourceIdentities']={'base':'N112AP/16F8202','os_wrapper':'D10/14G60'}
        out_manifest['ProductVersion']='10.3.3'; out_manifest['ProductBuildVersion']='14G60'
        out_manifest['ExperimentalNonRestoreable']=True
        out_manifest['ExperimentalNotes']='Research container; no Apple restore identity, signatures, or personalization.'
        # Keep N112 identity paths and payload references, but do not replace the
        # N112 kernel/device tree with an unverified 14G60 kernel.
        members={n:zbase.read(n) for n in zbase.namelist() if not n.endswith('/')}
        members['BuildManifest.plist']=plistlib.dumps(out_manifest,sort_keys=True)
        members['Restore.plist']=plistlib.dumps(out_restore,sort_keys=True)
        members['Experimental/Lab01/N112-14G60-rootfs-only.dmg']=LAB.read_bytes()
        members['Experimental/Development/libN112Drivers.a']=KIT.read_bytes()
        members['Experimental/Development/driver-status.md']=DOC.read_bytes()
        # A compact provenance record is added as a plain file, not a restore field.
        rec={'kind':'experimental research container','restorable':False,'personalized':False,
             'target':{'product':'iPod9,1','board':'n112ap','version':'10.3.3','build':'14G60'},
             'base_ipsw':{'file':BASE.name,'sha256':sha(BASE.read_bytes()),'identity':'n112ap/16F8202/Erase'},
             'os_wrapper':{'file':D10.name,'sha256':sha(D10.read_bytes()),'identity':'d10ap/14G60/Erase'},
             'payloads_kept_from_base':'all N112 16F8202 restore payloads and paths',
             'added':{k:{'bytes':len(v),'sha256':pbytes(v)} for k,v in members.items() if k.startswith('Experimental/')},
             'known_mismatches':['No N112AP/14G60 BuildIdentity exists in local sources',
                                'BuildManifest payload digests are not recomputed for the modified metadata',
                                'Apple signatures and restore personalization are not generated'],
             'tool':'tools/build_experimental_ipsw.py'}
        members['Experimental/BUILD-INFO.json']=(json.dumps(rec,indent=2,sort_keys=True)+'\n').encode()
        if check:
            require(OUT.is_file(),'missing output')
        else:
            OUT.parent.mkdir(exist_ok=True)
            fd,tmp=tempfile.mkstemp(prefix='.experimental-',dir=OUT.parent);os.close(fd)
            try:
                with zipfile.ZipFile(tmp,'w',compression=zipfile.ZIP_STORED,allowZip64=True) as zout:
                    for name in sorted(members):
                        info=zipfile.ZipInfo(name,date_time=(1980,1,1,0,0,0));info.compress_type=zipfile.ZIP_STORED
                        zout.writestr(info,members[name])
                os.replace(tmp,OUT)
            finally:
                if os.path.exists(tmp):os.unlink(tmp)
        with zipfile.ZipFile(OUT) as z:
            require(z.testzip() is None,'output ZIP integrity')
            info=json.loads(z.read('Experimental/BUILD-INFO.json'))
            require(info['restorable'] is False and z.read('Experimental/Development/libN112Drivers.a')==KIT.read_bytes(), 'output metadata')
            print('Experimental IPSW container:',OUT)
            print('bytes:',OUT.stat().st_size,'sha256:',sha(OUT.read_bytes()),'entries:',len(z.namelist()))
            print('restorable: false; Apple signing/personalization: absent')

if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('--check',action='store_true');build(ap.parse_args().check)
