"""Board-level audio routes and typed AudioUnit comparison; never writes to a device."""
import copy
import plistlib
import struct

from compare import TRANSFER, dependency_comparison, files, name_index
from firmware import require, sha

IO = '/device-tree/arm-io/'
DRIVER = 'com.apple.driver.'
CODEC, AMP = TRANSFER[1:]
SENS = tuple(int.from_bytes(key, 'big') for key in (b'aufx', b'sens', b'appl'))
LABELS = ('pod10', 'phone10', 'pod12', 'pod15')


def unit_id(entry):
    return tuple(entry[k] for k in ('type','subtype','manufacturer'))


def strip_projection(candidate, reference):
    """Recognize, but do not install, the iOS 12 bypassed AUMicSense slot."""
    if candidate == reference:
        return 'identical'
    before, native = map(plistlib.loads, (candidate, reference))
    if 'strips' not in native:
        return 'different-preset'
    projected = copy.deepcopy(native)
    ignored = 0
    for strip in projected['strips']:
        remaining = []
        for effect in strip['effects']:
            if (unit_id(effect['unit']) == SENS and unit_id(effect['aupreset']) == SENS
                    and type(effect.get('bypass')) is int and effect['bypass'] == 1):
                ignored += 1
            else:
                remaining.append(effect)
        strip['effects'] = remaining
    # Canonical plist comparison preserves number types, effect order and opaque data.
    if ignored == 1 and plistlib.dumps(projected) == plistlib.dumps(before):
        return 'only-bypassed-micsense'
    return 'different-chain'


def _unique_path(tree, compat, parent=None):
    paths = [k for k,v in tree.items() if compat in v['compatible'] and k.startswith(IO)
             and (parent is None or k.rsplit('/',2)[-2].startswith(parent))]
    require(len(paths) == 1, 'ambiguous audio endpoint: '+compat)
    return paths[0]


def _prop(tree, path, key):
    return bytes.fromhex(tree[path]['properties'][key])


def _controller(index, tree, path, expected):
    matches = {item for c in tree[path]['compatible'] for item in index.get(c,()) if item[-1] == expected}
    require(len(matches) == 1, 'controller not identified: '+path)
    return next(iter(matches))[0]


def resolve_routes(tree, base, donor):
    """Select native endpoint paths, never a numeric phandle from a donor board."""
    require('N112AP' in tree['/device-tree']['compatible'], 'not N112AP')
    idx = name_index(base)
    switch = IO+'i2s-switch'
    require(_controller(idx,tree,switch,'AppleAE2I2SSwitch5') == DRIVER+'AppleAE2Audio', 'I2S switch mismatch')
    handle = _prop(tree,switch,'AAPL,phandle')
    require(len(handle)==4 and sum(n['properties'].get('AAPL,phandle')==handle.hex() for n in tree.values())==1, 'ambiguous I2S handle')
    routes = {}
    for role,chip,ctrl,provider,driver in (
            ('codec','cs42l81','AppleSamsungSPIController','AppleARMSPIDevice',CODEC),
            ('speaker','cs35l19','AppleS5L8940XI2CController','AppleARMIICDevice',AMP),
            ('voice','voice',None,'AppleARMIISDevice',DRIVER+'AppleEmbeddedAudio')):
        path = _unique_path(tree, 'audio-data,'+chip, 'mca')
        parent = path.rsplit('/',1)[0]
        props = tree[parent]['properties']
        require('isVirtual' not in props, 'virtual MCA: '+role)
        require(_controller(idx,tree,parent,'AppleAE2MCA') == DRIVER+'AppleAE2Audio', 'MCA mismatch')
        require(_prop(tree,parent,'mca-version') == struct.pack('<I',5), 'MCA version')
        link = _prop(tree,parent,'function-i2s_route')
        require(len(link)==20 and link[:4] == handle, 'invalid I2S route: '+role)
        descriptor = _prop(tree,path,'reg')
        require(len(descriptor)==36, 'audio descriptor size')
        item = {'data':path, 'switch':switch, 'route_signature':sha(link[4:]),
                'format_signature':sha(descriptor), 'driver':driver, 'provider':provider}
        if ctrl:
            control = _unique_path(tree, 'audio-control,'+chip)
            bus = control.rsplit('/',1)[0]
            parent_driver = _controller(idx,tree,bus,ctrl)
            candidates = name_index({driver:donor[driver]})['audio-control,'+chip]
            require(len(candidates)==1 and next(iter(candidates))[2:] == (provider,driver.split('.')[-1]), 'audio driver class')
            item.update(control=control, controller=parent_driver, control_signature=sha(_prop(tree,control,'reg')))
        else:
            require(_controller(idx,tree,path,'AppleSecondaryAudio')==driver, 'no voice declaration')
            item.update(source_signature=sha(_prop(tree,path,'data-sources')))
        routes[role] = item
    expected = {'codec':('spi1/audio-codec','mca0/audio-codec'),
                'speaker':('i2c2/audio-speaker','mca2/audio-speaker'),
                'voice':(None,'mca3/audio-codec-voice')}
    for k,(control,data) in expected.items():
        require(routes[k]['data']==IO+data and (control is None or routes[k]['control']==IO+control), 'unexpected N112 path: '+k)
    return routes


def board_audio(trees, db):
    s,p,t,u = [db[k] for k in LABELS]
    deps = dependency_comparison(s,p,t,u)
    for bid in [CODEC, AMP]:
        require(deps[bid]['same_personalities'] and not deps[bid]['differences'], 'audio dependency or declaration: '+bid)
        require(bid not in p and s[bid].get('CFBundleExecutable') and s[bid].get('build_uuid'), 'unexpected audio donor')
    for suffix in ('AppleAE2Audio','AppleEmbeddedAudio','AppleSamsungSPI','AppleS5L8940XI2C'):
        bid = DRIVER+suffix
        require(s[bid].get('build_uuid') and s[bid]['build_uuid']==p[bid].get('build_uuid'), 'driver build mismatch: '+bid)
    routes = resolve_routes(trees['pod12'],p,s)
    for label in ('pod12','pod15'):
        require(routes == resolve_routes(trees[label],db[label],s), 'native route conflict: '+label)
    old = trees['pod10']
    for role,chip,prefix in [('codec','cs42l81','spi'),('speaker','cs35l19','i2c'),('voice','voice',None)]:
        item = routes[role]
        data = _unique_path(old,'audio-data,'+chip,'mca')
        item['legacy_data'] = data
        item['legacy_format_equal'] = sha(_prop(old,data,'reg')) == item['format_signature']
        if prefix:
            control = _unique_path(old,'audio-control,'+chip,prefix)
            item['legacy_control'] = control
            require(item['control_signature']==sha(_prop(old,control,'reg')), 'inconsistent control descriptor')
        else:
            require(item['source_signature']==sha(_prop(old,data,'data-sources')), 'voice source mismatch')
    return {'routes':routes, 'missing_driver_code_in_base':[CODEC,AMP],
            'validation':'static only; no hardware I/O', 'target':'N112AP','reference_builds':['16F8202','19H422']}


def audio_evidence():
    return board_audio({k:files(k,'devices') for k in LABELS}, {k:files(k,'bundles') for k in LABELS})
