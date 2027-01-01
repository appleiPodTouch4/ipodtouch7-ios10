"""Verify which 14G60 plug-ins already exist in the read-only lab copy."""
import argparse
import stat
from firmware import REPORT, load, save, require, sha
from peripheral_build import OUT,build
from system_lab import IMAGE, MANIFEST, digest, mount, volume, local, read
from rootfs import CACHE


def inspect():
    volume(IMAGE,True)
    configs=load(OUT/'manifest.json')
    rows={}
    for path,group in configs['plugins'].items():
        folder=local(path)
        require(folder.is_dir(),'not a directory: '+path)
        seen={f.relative_to(folder).as_posix() for f in folder.rglob('*') if not f.is_dir()}
        require(seen==set(group['files']),'different lab plugin contents: '+path)
        for name,ref in group['files'].items():
            rel=path+'/'+name
            st=local(rel).stat()
            require((st.st_uid,st.st_gid)==(0,0) and stat.S_IMODE(st.st_mode)==ref['mode'] and
                    sha(read(rel))==ref['sha256'],'lab file mismatch: '+rel)
        rows[path]={'id':group['id'],'files_verified':len(seen),'code':group['code']}
    image=load(MANIFEST)
    caches={}
    for arch in ('arm64','armv7s'):
        caches[arch]=digest(local(CACHE.replace('arm64',arch)))
        require(caches[arch]==image['readback'][arch]['cache_sha256'],'wrong shared cache')
    return {'image_sha256':image['sha256'],'peripherals_sha256':digest(OUT/'manifest.json'),
            'plugins':rows,'cache_sha256':caches,'hardware_verified':False,
            'scope':'Unmodified files already in D10 lab volume, not a device test or new installation.'}


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check',action='store_true')
    args=parser.parse_args()
    build(True)
    require(IMAGE.resolve()==IMAGE and digest(IMAGE)==load(MANIFEST)['sha256'],'unexpected lab image')
    data=mount(IMAGE,True,inspect)
    path=REPORT/'peripheral-readback.json'
    require(path.resolve()==path,'invalid report destination')
    if not args.check: save(path,data)
    require(load(path)==data,'changed peripheral readback')
    print('Verified',len(data['plugins']),'existing userland bundles and both shared caches in lab image.')
