"""Read the live APFS object map of the two single-volume UDZO images. Never edit blocks."""
import argparse
import plistlib
from struct import iter_unpack, unpack_from
import zlib

from firmware import REPORT, load, require, save
from system_lab import IMAGE, MANIFEST, digest
from rootfs import prepare


def checked(block,kind):
    require(len(block)==4096,'invalid metadata size')
    mod=0xffffffff
    a,b=0,0
    for value, in iter_unpack('<I',block[8:]):
        a=(a+value)%mod
        b=(b+a)%mod
    first=mod-(a+b)%mod
    second=mod-(a+first)%mod
    require(unpack_from('<II',block)==(first,second),'APFS metadata checksum mismatch')
    oid,xid,t=unpack_from('<QQI',block,8)
    require(t&0xffff==kind,'wrong APFS object type')
    return oid,xid


class Volume:
    def __init__(self,f):
        self.f=f
        size=f.seek(0,2)
        f.seek(-512,2)
        trailer=f.read(512)
        offset,length=unpack_from('>QQ',trailer,216)
        require(trailer[:4]==b'koly' and 0<length<=8*1024*1024 and offset+length<=size-512,'invalid UDIF trailer')
        f.seek(offset)
        tables=plistlib.loads(f.read(length))['resource-fork']['blkx']
        candidates=[b['Data'] for b in tables if 'Apple_APFS' in b['Name'] or '7C3457EF-0000-11AA-AA11-00306543ECAC' in b['Name']]
        require(len(candidates)==1,'expected single APFS partition')
        data=candidates[0]
        _,sectors,base=unpack_from('>QQQ',data,8)
        require(data[:4]==b'mish' and base==0 and sectors%8==0 and unpack_from('>I',data,200)[0]*40+204==len(data),
                'unexpected UDIF chunk table')
        self.blocks=sectors//8
        self.runs=list(iter_unpack('>II4Q',data[204:]))
        self.limit=offset

    def block(self,num):
        require(0<=num<self.blocks,'invalid block number')
        sector=num*8
        ranges=[row for row in self.runs if row[2]<=sector<row[2]+row[3]]
        require(len(ranges)==1,'ambiguous or absent UDIF extent')
        typ,_,start,count,offset,n=ranges[0]
        require(0<n<=2**21 and offset+n<=self.limit and sector+8<=start+count and count<=4096,'bad extent')
        self.f.seek(offset)
        raw=self.f.read(n)
        if typ==0x80000005:
            z=zlib.decompressobj()
            raw=z.decompress(raw,count*512+1)
            require(z.eof and not z.unused_data,'invalid zlib stream')
        else:
            require(typ==1,'unsupported metadata compression')
        require(len(raw)==count*512,'unexpected extent size')
        pos=(sector-start)*512
        return raw[pos:pos+4096]


def inspect(volume):
    nx=volume.block(0)
    oid,tx=checked(nx,1)
    require(oid==1 and unpack_from('<4sIQ',nx,32)==(b'NXSB',4096,volume.blocks),'not a supported APFS container')
    omap_id=unpack_from('<Q',nx,160)[0]
    volume_id=unpack_from('<Q',nx,184)[0]
    require(volume_id and not any(nx[192:984]),'not a single-volume layout')
    omap=volume.block(omap_id)
    mid,mtx=checked(omap,11)
    require(mid==omap_id and mtx<=tx,'unexpected object map')
    root_id=unpack_from('<Q',omap,48)[0]
    root=volume.block(root_id)
    rid,rtx=checked(root,2)
    require(rid==root_id and rtx<=mtx and unpack_from('<I',root,28)[0]==11,'wrong volume map root')
    flags,level,count,off,size=unpack_from('<HHIHH',root,32)
    require((flags,level,count,off)==(7,0,1,0) and 4<=size<=3920,'unsupported object map tree')
    require(unpack_from('<III',root,4060)==(4096,16,16),'unexpected map record sizes')
    key,value=unpack_from('<HH',root,56)
    require(56+size+key+16<=4056-value and value>=16,'bad object map bounds')
    vid,vtx=unpack_from('<QQ',root,56+size+key)
    mode,length,address=unpack_from('<IIQ',root,4056-value)
    require(vid==volume_id and vtx<=rtx and mode==0 and length==4096,'invalid mapped volume')
    sb=volume.block(address)
    require(checked(sb,13)==(vid,vtx) and sb[32:36]==b'APSB','wrong volume superblock')
    def features(block,offset):
        return dict(zip(('features','read_only_compatible','incompatible'),unpack_from('<3Q',block,offset)))
    return {'container_xid':tx,'volume_xid':vtx,'volume_block':address,'block_count':volume.blocks,
            'container':features(nx,48),'volume':features(sb,40),'volume_flags':unpack_from('<Q',sb,264)[0],
            'formatter':sb[272:304].split(b'\0')[0].decode('ascii'),
            'last_writer':sb[320:352].split(b'\0')[0].decode('ascii')}


def compare(source,copy):
    with source.open('rb') as a,copy.open('rb') as b:
        before,after=inspect(Volume(a)),inspect(Volume(b))
    changes={section:{k:[v,after[section][k]] for k,v in before[section].items() if v!=after[section][k]}
             for section in ('container','volume')}
    return {'source':before,'copy':after,'changes':changes,'ios10_mount_verified':False}


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check',action='store_true')
    args=parser.parse_args()
    require(digest(IMAGE)==load(MANIFEST)['sha256'],'lab image has changed')
    data=compare(prepare('phone10'),IMAGE)
    report=REPORT/'apfs-lab01.json'
    if not args.check:
        save(report,data)
    require(load(report)==data,'changed container or volume features')
    print('Active APFS feature differences:',data['changes'])
