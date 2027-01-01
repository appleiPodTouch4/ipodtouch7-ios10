"""Package only the two lab profiles with donor file metadata. Not a restore package."""
import argparse
import io
import json
import stat
import tarfile

from board_input import inputs
from firmware import ROOT, load, require, sha
from system_lab import IMAGE, MANIFEST, TARGETS, digest, local, mount, read, volume

OUT=ROOT/'port/desktop-profiles-14G60'
NAME='N112-desktop-profiles.tar'


def attributes(path):
    st=path.stat()
    require(stat.S_ISREG(st.st_mode) and st.st_nlink==1,'expected regular profile')
    return {'uid':st.st_uid,'gid':st.st_gid,'mode':stat.S_IMODE(st.st_mode)}


def compare_attributes():
    volume(IMAGE,True)
    blobs=inputs()
    result={}
    for rel,key in TARGETS.items():
        original=rel.replace('N112','D10')
        donor=attributes(local(original))
        require(donor=={'uid':0,'gid':0,'mode':0o644},'unexpected donor metadata or ownership disabled')
        require(read(rel)==blobs[key],'changed profile')
        current=attributes(local(rel))
        result[rel]={'donor':donor,'image':current,'matches':current==donor,'sha256':sha(blobs[key])}
    return result


def package(blobs):
    data=io.BytesIO()
    with tarfile.open(fileobj=data,mode='w',format=tarfile.USTAR_FORMAT) as archive:
        for rel,source in sorted(TARGETS.items()):
            raw=blobs[source]
            item=tarfile.TarInfo(rel)
            item.size=len(raw)
            item.uid=item.gid=item.mtime=0
            item.mode=0o644
            item.uname='root'
            item.gname='wheel'
            archive.addfile(item,io.BytesIO(raw))
    return data.getvalue()


def verify(data,blobs):
    with tarfile.open(fileobj=io.BytesIO(data),mode='r:') as archive:
        require(archive.getnames()==sorted(TARGETS),'wrong or duplicate profile path')
        for item in archive:
            require(item.isreg() and (item.uid,item.gid,item.mode)==(0,0,0o644),'wrong profile attributes')
            require(archive.extractfile(item).read()==blobs[TARGETS[item.name]], 'profile archive payload changed')


def build(check,audit):
    blobs=inputs()
    data=package(blobs)
    verify(data,blobs)
    require(OUT.resolve()==OUT, 'unexpected archive directory')
    if not check:
        OUT.mkdir(parents=True,exist_ok=True)
    path=OUT/NAME
    require(not path.is_symlink(),'unexpected archive destination')
    if not check:
        path.write_bytes(data)
    require(path.read_bytes()==data,'changed profile archive')
    verify(path.read_bytes(),blobs)
    if audit:
        require(IMAGE.is_file() and not IMAGE.is_symlink() and digest(IMAGE)==load(MANIFEST)['sha256'],'unexpected lab image')
        info=mount(IMAGE,True,compare_attributes)
        report={'sha256':sha(data),'files':info,'image_sha256':load(MANIFEST)['sha256'],
                'image_ownership_matches':all(x['matches'] for x in info.values()),'is_restore_package':False}
        record=OUT/'ownership.json'
        require(not record.is_symlink(),'unexpected metadata path')
        raw=(json.dumps(report,indent=2,sort_keys=True)+'\n').encode()
        if not check:
            record.write_bytes(raw)
        require(record.read_bytes()==raw,'stale lab ownership audit')
        print('Existing image ownership matches donor:',report['image_ownership_matches'])
    print('Verified archive metadata: 2 profiles, 0:0, 0644. No installed changes.')


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check',action='store_true')
    parser.add_argument('--audit-image',action='store_true')
    args=parser.parse_args()
    build(args.check,args.audit_image)
