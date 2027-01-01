"""Read-only comparison of local desktop bring-up prerequisites. Never writes an IPSW."""
from compare import files, name_index
from firmware import REPORT, require, load, save
from identity import inspect_inputs
from port import OUT, TOUCH_NODE

IO = '/device-tree/arm-io/'
LABELS = ('phone10','pod12','pod15')
NODES = ('apcie/pci-bridge0/s3e','nvme-mmu0','disp0','mipi-dsim/lcd')
PROGRAMS = ('sbin/launchd', 'usr/libexec/backboardd',
            'System/Library/CoreServices/SpringBoard.app/SpringBoard',
            'System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64')


def normalized(tree, node):
    # Compare references within each tree, not the integer values across releases.
    handles = {}
    for path,item in tree.items():
        key = item['properties'].get('AAPL,phandle')
        if key is not None:
            require(key not in handles, 'ambiguous device reference')
            handles[key] = path
    path = node if node.startswith('/device-tree/') else IO+node
    p = tree[path]['properties'].copy()
    p.pop('AAPL,phandle',None)
    for key,raw in p.items():
        if key in ('iommu-parent','interrupt-parent','dma-parent'):
            require(raw and len(raw)%8==0, 'invalid parent vector')
            p[key] = [handles[raw[i:i+8]] for i in range(0,len(raw),8)]
        elif key == 'function-pcie_port_control':
            require(len(raw)==24 and raw[8:16]=='43747250','unexpected PCIe control layout')
            p[key] = [handles[raw[:8]],raw[8:16],handles[raw[16:]]]
        elif key.startswith('function-'):
            p[key] = [handles[raw[:8]],raw[8:]]
    return p


def difference(a,b):
    return {'only_first':sorted(a.keys()-b.keys()),'only_second':sorted(b.keys()-a.keys()),
            'different':sorted(k for k in a.keys() & b.keys() if a[k]!=b[k])}


def inspect():
    ids=inspect_inputs()
    trees={l:files(l,'devices') for l in LABELS}
    db={l:files(l,'bundles') for l in LABELS}
    catalog=load(OUT/'manifest.json')
    matches=name_index(db['phone10'])
    nodes={}
    for name in NODES:
        a,b,c=(normalized(trees[l],name) for l in LABELS)
        nodes[name]={'D10_vs_N112_12':difference(a,b),'N112_12_vs_N112_15':difference(b,c)}
    drivers={}
    for node in ('apcie','nvme-mmu0','disp0','mipi-dsim','mipi-dsim/lcd','spi2/multi-touch'):
        names=trees['pod12'][IO+node]['compatible']
        drivers[node]=sorted({r[3] for n in names for r in matches.get(n,[])})
    nvme=[db[l]['com.apple.iokit.IONVMeFamily']['IOKitPersonalities']['AppleEmbeddedNVMeController'] for l in LABELS]
    return {'scope':'Factory IPSW metadata and staged files only. No boot, mount or hardware test.',
            'matching_factory_inputs':ids['matching_factory_inputs'], 'profile_counts':catalog['counts'],
            'missing_in_staged_rootfs':[p for p in PROGRAMS if not (OUT/'rootfs'/p).is_file()],
            'D10_name_matches_for_N112':drivers,'touch_catalog_simulation':TOUCH_NODE in catalog['name_match_simulation']['added'],
            'device_tree':nodes,'D10_N112_12_embedded_nvme_personality_equal':nvme[0]==nvme[1],
            'apfs_versions':{l:db[l]['com.apple.filesystems.apfs']['CFBundleVersion'] for l in LABELS},
            'runtime_verified':False}


if __name__=='__main__':
    data=inspect()
    save(REPORT/'desktop-check.json',data)
    print('Matching local factory inputs:',len(data['matching_factory_inputs']))
    print('Not in the configuration-only overlay (not a test of the DMG):', ', '.join(data['missing_in_staged_rootfs']))
    print('Offline evidence only. No restore image generated.')
