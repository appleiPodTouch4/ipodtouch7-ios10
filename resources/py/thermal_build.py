"""Generate raw thermal routing from local board data. Never install policy or replace the monitor."""
import argparse
from collections import defaultdict
import json
from pathlib import Path
import plistlib
import subprocess
import tempfile

from audio_build import validate_object
from cache_graph import closure
from compare import files, name_index
from desktop_check import IO, normalized
from firmware import ROOT, WORK, SOURCES, require, sha
from graphics import get_graph
from rootfs import BOARDS
from thermal_source import BASE

OUT=ROOT/'port/thermal-14G60'
SRC=ROOT/'drivers/thermal'
INC='n112_thermal_routes.inc'
OBJ='n112_thermal.arm64.o'
DIES=tuple('tempsensor'+str(i) for i in range(6))
PATHS=('dietempctl0','vtempctl0',*DIES,'uart5','uart5/gas-gauge','i2c1/pmu')


def source(label):
    record=files(label,'thermal')
    board=BOARDS[label]+'AP'
    require(record['board']==board and record['build']==SOURCES[label][0], 'wrong thermal source')
    raw=(WORK/'thermal'/label/'Info.plist').read_bytes()
    old=files(label,'rootfs')['thermal']
    folder=BASE+'/'+board+'.bundle/'
    require(sha(raw)==old[folder+'Info.plist']==record['info_sha256'] and
            record['profile']['sha256']==old[folder+board], 'changed thermal source')
    doc=plistlib.loads(raw)
    require(doc['CFBundleExecutable']==board and record['profile']['text_bytes']==0, 'unexpected board binary')
    require(record['monitor']['text_bytes']>0, 'missing thermal monitor code')
    minimum=[int(v) for v in doc['MinimumOSVersion'].split('.')]
    minimum += [0]*(3-len(minimum))
    require(minimum==record['profile']['minimum']==record['monitor']['minimum'], 'deployment mismatch')
    return doc,record


def hardware(trees,db):
    result={}
    serial_candidates=[]
    for label,board in [('phone10','D10AP'),('pod12','N112AP'),('pod15','N112AP')]:
        tree=trees[label]
        require(tree['/device-tree']['compatible'][0]==board,'wrong thermal board')
        index=name_index(db[label])
        for node in PATHS:
            matches={(bid,provider,cls) for name in tree[IO+node]['compatible']
                     for bid,_,provider,cls in index.get(name,())}
            if node=='uart5' and label=='phone10':
                # Both match by name. The class common to both N112 references is the
                # comparison target, not evidence the D10 driver would win the probe.
                serial_candidates=sorted(m[2] for m in matches)
                require(serial_candidates==['AppleSamsungI2STXSerial','AppleSamsungSerial'],'unexpected UART declarations')
                matches={m for m in matches if m[2]=='AppleSamsungSerial'}
            require(len(matches)==1,'missing or ambiguous thermal provider: '+node)
            bid,provider,cls=next(iter(matches))
            props=normalized(tree,node)
            entry={'driver':bid,'provider':provider,'class':cls,'properties':props}
            if label=='phone10':
                result[node]=entry
            elif node=='i2c1/pmu' and label=='pod12':
                old=result[node]
                require(all(old[k]==entry[k] for k in ('driver','class','provider')), 'PMU binding mismatch')
                require(all(old['properties'][key]==props[key] for key in old['properties'].keys()&props.keys()),
                        'PMU shared properties differ')
                result[node]=entry  # preserve the N112-only properties, never borrow D10 event lines
            else:
                require(entry==result[node], 'divergent thermal node: '+node)
    result['uart5']['D10_candidates']=serial_candidates
    result['uart5']['probe_verified']=False
    return result


def sensor_table(doc):
    table={}
    for item in doc['Sensors']:
        key=item['4CharCode']
        require(len(key)==4 and key.isascii() and key.isalnum() and key not in table, 'duplicate or invalid sensor')
        require(type(item['synthSensor']) is bool and item['matchName'] and item['matchName'].isascii()
                and item['matchName'].isprintable(), 'invalid sensor match')
        for flag in ('shadowSensor','infoOnly'):
            require(type(item.get(flag,False)) is bool, 'invalid route flag')
        table[key]=item
    return table


def routes(profile,reference,nodes):
    legacy,target=map(sensor_table,(profile,reference))
    require(target.keys()-legacy.keys()=={'TG1B','TP5d'},'unreviewed channel set')
    for key in target.keys()&legacy.keys():
        require(all(target[key][k]==legacy[key][k] for k in ('synthSensor','matchName')), 'incompatible channel: '+key)
    groups=defaultdict(list)
    for code,item in target.items():
        if not item['synthSensor']:
            groups[item['matchName']].append(code)
    require({k:sorted(v) for k,v in groups.items() if len(v)>1}=={'gas gauge battery':['TG0B','TG1B']}
            and [k for k,s in target.items() if s.get('shadowSensor')]==['TG1B'], 'ambiguous battery mapping')
    require(target['TP5d']['matchName']=='PMU tdev5' and target['TP5d'].get('infoOnly') is True,'PMU tdev5 mismatch')
    bindings={}
    for node in DIES:
        props=nodes[node]['properties']
        location=bytes.fromhex(props['location-id'])[::-1].decode('ascii')
        name=bytes.fromhex(props['location-name']).rstrip(b'\0').decode('ascii')
        require(location.endswith('i') and props['sensor-AvgMax']=='01000000','missing die statistics')
        for suffix,prefix in [('i',''),('a','Avg: '),('x','Max: ')]:
            code=location[:-1]+suffix
            require(code not in bindings and code in target and target[code]['matchName']==prefix+name,
                    'incorrect die channel: '+code)
            bindings[code]=node
    result=[]
    for key,s in target.items():
        if s['synthSensor']:
            continue
        node=bindings.get(key)
        if not node:
            require(key.startswith(('TP','TG')),'unresolved thermal source')
            node='i2c1/pmu' if key.startswith('TP') else 'uart5/gas-gauge'
        result.append({'code':key,'name':s['matchName'],'node':IO+node,'shadow':s.get('shadowSensor',False),
                       'info_only':s.get('infoOnly',False),'in_14G60_table':key in legacy})
    require(len(bindings)==18 and len(result)==27 and len(groups)==26,'unexpected thermal routing coverage')
    return result


def policy_check(d10,ref):
    # Compare corresponding named zones, not array offsets. No fitting or substitution of limits.
    def zones(doc):
        table=doc['DecisionTreeTable']
        names=[v['description'] for v in doc['hotspots']]
        require(len(names)==len(set(names))==len(table),'ambiguous thermal zones')
        return {name:table['HotSpotDecisionTableNormal'+str(i)] for i,name in enumerate(names,1)}
    base,current=map(zones,(d10,ref))
    for name,items in current.items():
        require(name in base and items.keys()==base[name].keys(),'unsupported protection zone')
        for key,curve in items.items():
            old=base[name][key]
            require(curve.keys()==old.keys() and curve['dtFormatType']==old['dtFormatType']==1,'different curve format')
            x,y=curve['controlEfforts'],curve['maxLIs']
            require(len(x)==len(y)>=2 and all(type(v) is int for v in x+y) and x[0]==0 and x[-1]==255
                    and all(a<b for a,b in zip(x,x[1:])), 'invalid decision curve')
    return {'zones':list(current),'curve_count':sum(len(v) for v in current.values()),
            'unported_controls':['thermalMitigationLimits','lowTempMitigationLimits','shadowSensor'],
            'installed':False}


def evidence():
    records={l:source(l) for l in BOARDS}
    a,b,c=[records[k][1] for k in ('pod10','phone10','pod12')]
    require(a['monitor']['sha256']==b['monitor']['sha256'], 'different 14G60 monitor')
    require(b['profile']['minimum']<=[10,3,3]<c['profile']['minimum'], 'unexpected thermal deployment')
    labels=('phone10','pod12','pod15')
    nodes=hardware({l:files(l,'devices') for l in labels},{l:files(l,'bundles') for l in labels})
    d10,ref=records['phone10'][0],records['pod12'][0]
    policy=policy_check(d10,ref)
    graph=get_graph('phone10','arm64')
    deps=closure({**graph,'/ThermalMonitor':b['monitor']['image']},['/ThermalMonitor'])
    require(not deps['required_not_in_cache'] and not deps['compatibility_field_shortfalls'],'missing monitor library')
    return {'hardware':nodes,'channels':routes(d10,ref,nodes),'policy':policy,
            'synthetic_excluded':[s['4CharCode'] for s in ref['Sensors'] if s['synthSensor']],
            'monitor_dependencies_including_self':len(deps['paths']),
            'sources':{l:{'sha256':rec['info_sha256'],'minimum':rec['profile']['minimum'],
                    'monitor_sha256':rec['monitor']['sha256'],'literal_presence':rec['monitor']['literal_presence']}
                    for l,(_,rec) in records.items()},'hardware_verified':False}


def render(channels):
    rows=['/* Raw telemetry routes only. Generated from local N112 data. */','static const struct Route routes[] = {']
    for c in channels:
        values=[json.dumps(c['name']),json.dumps(c['code']),str(int(c['shadow'])),str(int(c['info_only']))]
        rows.append('    {'+', '.join(values)+'},')
    return ('\n'.join(rows)+'\n};\n').encode()


def build(check):
    report=evidence()
    inc=render(report['channels'])
    with tempfile.TemporaryDirectory(dir=WORK) as folder:
        d=Path(folder)
        (d/INC).write_bytes(inc)
        subprocess.run(['xcrun','--sdk','iphoneos','clang','-target','arm64-apple-ios10.3.3','-std=c11',
                        '-O2','-Wall','-Wextra','-Werror','-ffreestanding','-I',folder,'-c',str(SRC/'n112_thermal.c'),
                        '-o',str(d/OBJ)],check=True)
        obj=(d/OBJ).read_bytes()
    validate_object(obj,'n112_thermal_route')
    report['sha256']={OBJ:sha(obj),INC:sha(inc)}
    outputs={OBJ:obj,INC:inc,'manifest.json':(json.dumps(report,sort_keys=True,indent=2)+'\n').encode()}
    require(OUT.resolve()==OUT, 'invalid thermal directory')
    if not check:
        OUT.mkdir(exist_ok=True,parents=True)
    for name,raw in outputs.items():
        path=OUT/name
        require(not path.is_symlink(),'invalid thermal file')
        if not check:
            path.write_bytes(raw)
        require(path.read_bytes()==raw,'stale thermal data: '+name)
    print('N112 ARM64 thermal telemetry: 26 sources, 27 raw channels; no control policy installed.')


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check',action='store_true')
    build(parser.parse_args().check)
