"""N112 capture profiles: keep the 14G60 schema; never transplant D10 calibration."""
from copy import deepcopy
import math
import plistlib

from firmware import require

ROLES = {1: 'PortTypeBack', 2: 'PortTypeFront'}
IDS = {'PortTypeBack': '0x0229', 'PortTypeFront': '0x0190'}
FORMATS = 'AVCaptureDeviceFormats'
STREAMS = 'FigCaptureStreamFormats'
PRESETS = 'AVCaptureSessionPresets'
PREFIX = 'AVCaptureSessionPreset'
GEOMETRY = ('SensorWidth', 'SensorHeight', 'SensorCropWidth', 'SensorCropHeight')


def shared(dst, phone, target, key):
    # Use the typed serialization: True, 1 and 1.0 must not compare equal here.
    require(key not in dst and key in phone and key in target and
            plistlib.dumps(phone[key]) == plistlib.dumps(target[key]), 'no 14G60/N112 consensus: '+key)
    dst[key] = deepcopy(phone[key])


def tuning(doc, role):
    t = doc['TuningParameters']
    return t[role][t['DefaultSensorIDs'][role]]


def gnr_diff(phone, ref):
    """Account for variable length curves and per-band keys without mixing tables."""
    differences = []
    for group, branches in ref.items():
        for name, params in branches.items():
            old = phone[group][name]
            path = group+'/'+name
            require(len(params['Bands']) == len(old['Bands']) == 4, 'unexpected GNR band count')
            for index, (new_band, old_band) in enumerate(zip(params['Bands'], old['Bands'])):
                for field in sorted(new_band.keys() | old_band.keys()):
                    a, b = old_band.get(field), new_band.get(field)
                    for value in (a,b):
                        if isinstance(value, list):
                            require(len(value)>0 and len(value)%2==0 and all(
                                type(x) in (int,float) and math.isfinite(x) for x in value), 'invalid GNR curve')
                    if type(a) != type(b) or (isinstance(a,list) and len(a)!=len(b)):
                        differences.append(f'{path}/Bands/{index}/{field}')
    return sorted(differences)


def setup_profile(src, phone, ref):
    out = deepcopy(src)
    for doc in (src, ref):
        t = doc['TuningParameters']
        require(t['DefaultSensorIDs'] == IDS and t['NoiseReductionMethod'] == 2, 'incorrect iPod sensor or NR method')
        require(all(list(t[role]) == [sensor] for role,sensor in IDS.items()), 'unexpected sensor calibration')
    for role,field in [('PortTypeBack','UseFocusNow'),('PortTypeFront','StillImageStabilization')]:
        a,b,c = (tuning(d,role) for d in (out,phone,ref))
        shared(a,b,c,field)
        require('GNRParameters' not in a, 'unreviewed GNR input')
    return out


def cameras(doc):
    result = {}
    for device in doc['AVCaptureDevices']:
        if device['mediaType'] != 'vide':
            continue
        pos = device['position']
        require(type(pos) is int and pos in ROLES and pos not in result, 'ambiguous camera position')
        result[pos] = device
    require(result.keys()==ROLES.keys(), 'missing camera')
    return result


def resolve(table, name):
    visited = set()
    while True:
        require(isinstance(name,str) and name not in visited and name != 'Common' and name in table,
                'missing, reserved or cyclic camera alias: '+str(name))
        visited.add(name)
        value = table[name]
        if isinstance(value,dict):
            return name, value
        name = value


def geometry(fmt, stream):
    w,h = fmt['Width'], fmt['Height']
    sw,sh,cw,ch = (stream[k] for k in GEOMETRY)
    require(all(type(x) is int and 0<x<=65535 for x in (w,h,sw,sh,cw,ch)), 'invalid mode fields')
    require(w<=cw<=sw and h<=ch<=sh, 'invalid capture crop')
    return w,h,sw,sh,cw,ch


def session_profile(src, phone, ref):
    out = deepcopy(src)
    devices, donor, target = map(cameras,(out,phone,ref))
    for pos,dev in devices.items():
        d10, n112 = donor[pos], target[pos]
        if pos == 1:
            for key in ('highDynamicRangeSceneDetectionSupported', 'stillImageCaptureNowAfterAutofocusTimeout',
                        'stillImageContrastBasedAutofocusTimeout', 'stillImagePhaseDetectionAutofocusTimeout'):
                shared(dev, d10, n112, key)
        else:
            require('hdrSupported' not in dev, 'unreviewed front HDR flag')
        legacy, other, native = (d['MultiStream'] for d in (dev,d10,n112))
        for key in ['StillImageNoiseReductionAndStabilizationScheme'] + (['AEMaxGain'] if pos==1 else []):
            shared(legacy[FORMATS]['Common'], other[FORMATS]['Common'], native[FORMATS]['Common'], key)
        removed = legacy[FORMATS].keys()-native[FORMATS].keys()
        require(removed == ({'1080p30-Cinemascope'} if pos==1 else set()), 'unexpected legacy format')
        for name in removed:
            del legacy[FORMATS][name]
        for table in (FORMATS, STREAMS, PRESETS):
            for name in legacy[table].keys()-{'Common'}:
                key, item = resolve(legacy[table],name)
                native_key, other_item = resolve(native[table],name)
                require(key == native_key, 'different camera alias: '+name)
                keys = {FORMATS: ('Width','Height','CaptureStreamFormat'), STREAMS: GEOMETRY,
                        PRESETS: ('DeviceFormat','MinFrameRate','MaxFrameRate')}[table]
                for field in keys:
                    x,y = (dict(t[table].get('Common',{}), **v).get(field) for t,v in
                           [(legacy,item),(native,other_item)])
                    require(x is not None and type(x)==type(y) and x==y, 'different capture field: '+name+'/'+field)
                if table == PRESETS:
                    resolve(legacy[FORMATS], item['DeviceFormat'])
                elif table == FORMATS:
                    geometry(item, resolve(legacy[STREAMS], item['CaptureStreamFormat'])[1])
    return out


def modes(setup, session, caps):
    rows = []
    for pos,role in ROLES.items():
        sensor = setup['TuningParameters']['DefaultSensorIDs'][role]
        require(sensor == IDS[role], 'sensor mismatch')
        m = cameras(session)[pos]['MultiStream']
        presets = m[PRESETS]
        names = sorted(presets.keys()-{'Common'})
        if pos==1:
            names.append('720p120')  # direct device format, not an AV session preset
        for name in names:
            slow = name == '720p120'
            if slow:
                rate = caps['rear-max-slomo-video-fps-720p']
                require(caps['rear-slowmo']==1 and rate==120, 'unexpected slow-motion capabilities')
                preset = {'DeviceFormat': name, 'MinFrameRate':rate, 'MaxFrameRate':rate}
            else:
                require(name.startswith(PREFIX), 'unknown capture preset')
                preset = {**presets['Common'], **resolve(presets,name)[1]}
            fmt, f = resolve(m[FORMATS],preset['DeviceFormat'])
            stream, s = resolve(m[STREAMS],f['CaptureStreamFormat'])
            w,h,sw,sh,cw,ch = geometry(f,s)
            lo, hi = preset['MinFrameRate'], preset['MaxFrameRate']
            require(all(type(x) is int and 0<x<=65535 for x in (lo,hi)), 'invalid frame rate')
            require((stream=='Video-HighFPS-Binned')==slow and (not slow or (w,h)==(1280,720)), 'wrong high-speed path')
            if not slow:
                side = 'rear' if pos==1 else 'front'
                limit = caps[side+'-max-video-fps-720p']
                if stream=='Video' and h>720:
                    require(pos==1 and h<=1080, 'unsupported high resolution video')
                    limit = caps['rear-max-video-fps-1080p']
                require(lo<=hi<=limit, 'unsupported frame rate')
            rows.append(dict(position=pos,sensor=int(sensor,16),name=name,format=fmt,stream=stream,
                             width=w,height=h,sensor_width=sw,sensor_height=sh,crop_width=cw,crop_height=ch,
                             fps_min=lo,fps_max=hi))
    return rows
