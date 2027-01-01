"""Port SPI touch and LM3534 data to a path-based, non-bootable board description."""
import argparse
import plistlib
from struct import unpack

from compare import files
from desktop_check import IO, normalized
from firmware import ROOT, require, load, save, sha
from port import CATALOG, OUT as STAGE, TOUCH_NODE
from rootfs import PATHS, PLUGIN

OUT = ROOT/'port/input-14G60'
BL = '/device-tree/backlight'
SPI = IO+'spi2'
LM = IO+'i2c0/lm3534'
TOUCH_PATH = PATHS['touch'].format(board='N112')
MEMORY_PATH = PATHS['memory'].format(board='N112')
LM_ID = 'com.apple.driver.AppleLMBacklight'


def project(legacy, phone, first, last):
    """Keep N102 protocol, D10 bus functions and exact N112 interrupt tuple.
    Never emit a phandle from a different tree or guess its byte order.
    """
    for tree,board in zip((legacy,phone,first,last),('N102AP','D10AP','N112AP','N112AP')):
        require(tree['/device-tree']['compatible'][0]==board, 'wrong board: '+board)
    touch = normalized(legacy, TOUCH_NODE)
    donor = normalized(phone, TOUCH_NODE)
    native = normalized(first, TOUCH_NODE)
    functions = {k for k in touch if k.startswith('function-')}
    require(functions=={'function-'+n for n in ('power_ana','power_ldo','enable_cs','clock_enable','reset')},
            'unexpected touch control set')
    for key in functions:
        touch[key] = donor[key]
    touch['interrupts'] = native['interrupts']
    require(len(bytes.fromhex(touch['interrupts']))==8 and touch['interrupts']!=donor['interrupts'],
            'wrong interrupt descriptor')
    nodes = {TOUCH_NODE:touch, SPI:normalized(phone,SPI), BL:normalized(legacy,BL), LM:normalized(legacy,LM)}
    for path,values in nodes.items():
        require(values==normalized(first,path)==normalized(last,path), 'board projection differs: '+path)
    cs = nodes[SPI]['function-spi_cs0']
    enable = touch['function-enable_cs']
    require(cs[0]==enable[0]==IO+'gpio' and cs[1][:16]==enable[1][:16], 'chip select mismatch')
    require(nodes[BL]['function-backlight_enable'][0]==LM, 'wrong backlight controller')
    curve = list(unpack('<17I',bytes.fromhex(nodes[BL]['backlight-marketing-table'])))
    anchors = [int.from_bytes(bytes.fromhex(nodes[BL][k]),'little') for k in ('LminProduct','LmidProduct','LmaxProduct')]
    require(all(a<b for a,b in zip(curve,curve[1:])) and curve[::8]==anchors, 'inconsistent LM3534 table')
    return nodes,curve


def inputs():
    manifest = load(STAGE/'manifest.json')['files']
    result = {}
    for source in ('rootfs/'+TOUCH_PATH,'review/'+MEMORY_PATH,CATALOG):
        src = STAGE/source
        require(src.is_file() and not src.is_symlink() and src.resolve().is_relative_to(STAGE.resolve()), 'bad input')
        raw = src.read_bytes()
        require(sha(raw)==manifest[source]['sha256'], 'changed input: '+source)
        result[source] = raw
    return result


def build():
    inputs_raw = inputs()
    nodes,curve = project(*(files(l,'devices') for l in ('pod10','phone10','pod12','pod15')))
    legacy,phone = (files(l,'bundles') for l in ('pod10','phone10'))
    lm = phone[LM_ID]['IOKitPersonalities']['AppleLMBacklight']
    require('backlight,lm3534' in lm['IONameMatch'] and lm['IOClass']=='AppleLMBacklight' and
            legacy[LM_ID]['build_uuid']==phone[LM_ID]['build_uuid'] and phone[LM_ID]['build_uuid'], 'wrong LM driver')
    [personality] = plistlib.loads(inputs_raw[CATALOG])['IOKitPersonalities'].values()
    props = plistlib.loads(inputs_raw['rootfs/'+TOUCH_PATH])
    key = personality['mt-merge-personality']
    require(list(props)==[key] and key=='C1F58,1' and personality['IONameMatch']==['multi-touch,n102'], 'wrong touch data')
    [plugin] = personality['IOCFPlugInTypes'].values()
    require(PLUGIN.endswith('/'+plugin), 'wrong HID plugin')
    return {'target':'N112AP','base':'14G60','format':'path-resolved board properties, not a DeviceTree image',
            'sources':{'SPI2':'D10','touch_default':'N102','touch_functions':'D10','touch_interrupts':'N112',
                       'backlight':'N102','reference_builds':['16F8202','19H422']},
            'nodes':nodes,'backlight_curve_raw':curve,'touch_merge':key,'personality':personality,
            'inputs':{k:sha(v) for k,v in inputs_raw.items()},'kernel_integrated':False}


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check',action='store_true')
    args=parser.parse_args()
    data=build()
    path=OUT/'board.json'
    if not args.check:
        save(path,data)
    require(load(path)==data,'stale touch or backlight data')
    print('N112AP: SPI2, touch, LM3534 and backlight match both references after resolving device paths.')
