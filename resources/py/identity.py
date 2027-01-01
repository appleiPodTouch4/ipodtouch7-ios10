"""Read factory restore identities. An identity match alone does not prove bootability."""
import argparse
import plistlib
import zipfile
from firmware import ROOT, REPORT, save, load, require

TARGET = {'product':'iPod9,1', 'board':'n112ap', 'chip':0x8010, 'board_id':0x16,
          'build':'14G60','version':'10.3.3'}


def number(v):
    return int(v,0) if isinstance(v,str) else v


def inspect(manifest, restore):
    products = sorted(manifest['SupportedProductTypes'])
    rows = []
    for ident in manifest['BuildIdentities']:
        info = ident['Info']
        signature = (info['DeviceClass'].lower(),number(ident['ApChipID']),number(ident['ApBoardID']))
        mapped = any((x['BoardConfig'].lower(),number(x['CPID']),number(x['BDID'])) == signature
                     for x in restore['DeviceMap'])
        row = {'board':signature[0],'chip':signature[1],'board_id':signature[2],
               'behavior':info['RestoreBehavior'],'in_restore_map':mapped}
        row['n112'] = (mapped and TARGET['product'] in products
                       and all(row[k]==TARGET[k] for k in ('board','chip','board_id')))
        rows.append(row)
    build,version = manifest['ProductBuildVersion'],manifest['ProductVersion']
    match = any(r['n112'] and r['behavior']=='Erase' for r in rows)
    return {'products':products,'build':build,'version':version,'identities':rows,
            'n112_restore_identity':match,
            'target_identity':match and (build,version)==(TARGET['build'],TARGET['version'])}


def inspect_inputs():
    records = {}
    for file in sorted((ROOT / 'ipsw').glob('*.ipsw')) or sorted(ROOT.glob('*.ipsw')):
        with zipfile.ZipFile(file) as archive:
            for name in ['BuildManifest.plist','Restore.plist']:
                require(archive.namelist().count(name)==1, 'missing or duplicate '+name)
            records[file.name] = inspect(plistlib.loads(archive.read('BuildManifest.plist')),
                                         plistlib.loads(archive.read('Restore.plist')))
    require(records,'no local IPSWs')
    return {'target':TARGET,'sources':records,
            'matching_factory_inputs':[f for f,m in records.items() if m['target_identity']],
            'scope':'Local factory manifests only. No device access or restore compatibility claim.'}


if __name__=='__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check',action='store_true')
    args=parser.parse_args()
    data=inspect_inputs()
    path=REPORT/'factory-identities.json'
    if args.check:
        require(load(path)==data, 'restore input inventory changed')
    else:
        save(path,data)
    print('Factory iPod9,1/14G60 identities:',len(data['matching_factory_inputs']))
