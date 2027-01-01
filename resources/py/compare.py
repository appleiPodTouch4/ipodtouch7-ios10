"""Static evidence only: a name or bundle match is not a successful probe."""
import csv
from collections import Counter, defaultdict
from firmware import REPORT, SOURCES, load, save, require

TRANSFER = ('com.apple.driver.AppleMultitouchSPIN102', 'com.apple.driver.AppleCS42L81Audio',
            'com.apple.driver.AppleCS35L19Amp')


def csv_table(name, headings, rows):
    with (REPORT/name).open('w', newline='', encoding='utf-8-sig') as out:
        w = csv.writer(out)
        w.writerow(headings)
        w.writerows(rows)


def name_index(bundles):
    index = defaultdict(set)
    for bid, bundle in bundles.items():
        for name, item in bundle.get('IOKitPersonalities', {}).items():
            matches = item.get('IONameMatch', [])
            for m in matches if isinstance(matches, list) else [matches]:
                index[m].add((bid, name, item.get('IOProviderClass', ''), item.get('IOClass', '')))
    return index


def libs(bundle):
    return bundle.get('OSBundleLibraries_arm64', bundle.get('OSBundleLibraries', {}))


def closure(graph, root):
    todo, seen = [root], set()
    while todo:
        bid = todo.pop()
        if bid in seen:
            continue
        seen.add(bid)
        todo.extend(libs(graph[bid]))
    return sorted(seen-{root})


def dependency_comparison(s, p, t, u):
    out = {}
    for bid in TRANSFER:
        result = {}
        for key in closure(s, bid):
            src = s[key].get('CFBundleVersion')
            dst = p.get(key, {}).get('CFBundleVersion')
            uuid_a, uuid_b = s[key].get('build_uuid'), p.get(key, {}).get('build_uuid')
            result[key] = {'pod10_uuid': uuid_a, 'phone10_uuid': uuid_b,
                           'same_edges': key in p and libs(s[key]) == libs(p[key]),
                           'same_minimum': key in p and s[key].get('OSBundleCompatibleVersion') == p[key].get('OSBundleCompatibleVersion'),
                           'same_uuid': (None if key.startswith('com.apple.kpi.') else bool(uuid_a and uuid_a == uuid_b)),
                           'pod10': src, 'phone10': dst, 'same_version': bool(src) and src == dst,
                           'direct_request': libs(s[bid]).get(key)}
        out[bid] = {
            'same_personalities': all(d[bid]['IOKitPersonalities'] == s[bid]['IOKitPersonalities'] for d in (t, u)),
            'executable': s[bid].get('CFBundleExecutable'), 'direct': len(libs(s[bid])),
            'total': len(result), 'matching_uuids': sum(x['same_uuid'] is True for x in result.values()),
            'differences': [b for b, info in result.items() if not (info['same_version'] and info['same_minimum'] and info['same_edges']) or info['same_uuid'] is False],
            'dependencies': result,
        }
    return out


def files(label, name):
    return load(REPORT/label/(name+'.json'))


def node_rows(trees, db):
    idx = {label: name_index(b) for label, b in db.items()}
    counts = Counter()
    rows = []
    for path, node in sorted(trees['pod12'].items()):
        comps = node['compatible']
        matched = {k: set().union(*(index.get(c, set()) for c in comps)) for k, index in idx.items()}
        phone, pod = matched['phone10'], matched['pod10']
        base = matched['pod12']
        if comps:
            counts['with_compatible'] += 1
        if base:
            counts['native_name_hits'] += 1
        if phone or pod:
            counts['donor_name_hits'] += 1
        if base and not (phone or pod):
            counts['native_only'] += 1
        if phone:
            counts['phone_name_hits'] += 1
        if pod and not phone:
            counts['pod_only_name_hits'] += 1
        if base and (phone or pod):
            counts['both_name_hits'] += 1
        def classes(hits):
            return {(x[2], x[3]) for x in hits}
        if base and classes(base) & classes(phone | pod):
            counts['same_class_pair'] += 1
        def display(hits):
            return '; '.join(f'{k} / {n} [{p} → {c}]' for k, n, p, c in sorted(hits))
        rows.append([path, '; '.join(comps), *(display(matched[k]) for k in ['phone10','pod10','pod12','pod15'])])
    csv_table('nodes.csv', ['七代 12.3.1 路径','compatible','iPhone 7 · 10','六代 · 10','七代 · 12','七代 · 15'], rows)
    return dict(counts)


def properties(trees):
    rows = []
    for path, node in sorted(trees['pod12'].items()):
        names = node['compatible']
        for label in ('phone10','phone10b','pod10','pod15'):
            candidates = [q for q, v in trees[label].items() if q == path or
                          (names and v['compatible'] and v['compatible'][0] == names[0])]
            for q in candidates:
                a = node['properties']
                ref = trees[label][q]
                b = ref['properties']
                changes = sorted(key for key in a.keys() & b.keys() if a[key] != b[key])
                rows.append([path, label, q, q == path, bool(names and ref['compatible'] and names[0] == ref['compatible'][0]),
                             ';'.join(changes), ';'.join(sorted(a.keys()-b.keys())), ';'.join(sorted(b.keys()-a.keys()))])
    csv_table('properties.csv', ['目标路径','参考','参考路径','路径相同','首选标识相同','值不同','仅目标','仅参考'], rows)


def compare():
    db = {k: files(k, 'bundles') for k in SOURCES}
    trees = {k: files(k, 'devices') for k in SOURCES}
    s,p,t,u = (db[k] for k in ('pod10','phone10','pod12','pod15'))
    require(db['phone10b'] == p, 'D10 vs D101 kernel records differ')
    rows = []
    for bid in sorted(s.keys() | p.keys() | t.keys() | u.keys()):
        rows.append([bid]+[d[bid].get('CFBundleVersion','(未标版本)') if bid in d else '' for d in (p,s,t,u)])
    csv_table('bundles.csv', ['Bundle ID','iPhone 7 · 10','六代 · 10','七代 · 12','七代 · 15'], rows)
    summary = {'target_entries': len(t), 'shared_with_phone': len(t.keys() & p.keys()),
               'pod_only': sorted((t.keys() & s.keys())-p.keys()),
               'not_in_10': sorted(t.keys()-s.keys()-p.keys()),
               'nodes': node_rows(trees, db), 'unresolved_direct_ids': {}}
    for label, bundles in db.items():
        summary['unresolved_direct_ids'][label] = sorted({k for d in bundles.values() for k in libs(d)} - bundles.keys())
    properties(trees)
    save(REPORT/'dependencies.json', dependency_comparison(s,p,t,u))
    summary['wifi_module'] = {label: bytes.fromhex(tree['/device-tree/arm-io/uart4/wlan']['properties']['module-instance']).rstrip(b'\x00').decode() for label, tree in trees.items()}
    nv = 'com.apple.iokit.IONVMeFamily'
    summary['embedded_nvme_personality_equal'] = (p[nv]['IOKitPersonalities']['AppleEmbeddedNVMeController'] == t[nv]['IOKitPersonalities']['AppleEmbeddedNVMeController'])
    summary['caches'] = {}
    for arch, file in [('arm64', 'dyld-images'), ('armv7s', 'dyld-armv7s')]:
        pod, phone = (set(files(k, file)) for k in ('pod10', 'phone10'))
        summary['caches'][arch] = {'common': len(pod & phone), 'pod10_only': sorted(pod-phone), 'phone10_only': sorted(phone-pod)}
    save(REPORT/'comparison.json', summary)
    print('iOS 12 entries:', len(t), 'in phone:', summary['shared_with_phone'], 'additional in pod:', len(summary['pod_only']), 'unresolved IDs:', len(summary['not_in_10']))
    print(summary['nodes'], summary['wifi_module'])


if __name__ == '__main__':
    compare()
