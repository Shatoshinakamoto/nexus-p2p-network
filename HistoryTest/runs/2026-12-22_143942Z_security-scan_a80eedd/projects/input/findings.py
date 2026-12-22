"""List what osv-scanner matched, per lock file, and mark every CVE that is in the CISA catalog. Exit 1 on a match."""
import json, sys
d = json.load(open(sys.argv[1])); k = json.load(open(sys.argv[2]))
kev = {v['cveID'] for v in k['vulnerabilities']}
print('CISA catalog', k['catalogVersion'], 'with', len(kev), 'entries;', len(d['results']), 'lock files with packages read')
hits = 0
for r in sorted(d['results'], key=lambda r: r['source']['path']):
    rows = {}
    for p in r['packages']:
        for v in p.get('vulnerabilities') or []:
            ids = {v['id'], *v.get('aliases', [])}
            listed = sorted(i for i in ids if i in kev); hits += bool(listed)
            sev = next((g.get('max_severity') for g in p.get('groups') or [] if v['id'] in g['ids']), '') or ''
            kind = ((v.get('affected') or [{}])[0].get('database_specific') or {}).get('informational') or ''
            rows.setdefault(f"{p['package']['name']} {p['package']['version']}", []).append(f"{v['id']}{' (' + sev + ')' if sev else ''}{' ' + kind if kind else ''}{' IN THE CISA CATALOG ' + ','.join(listed) if listed else ''}")
    src = r['source']['path'].split('/tree/')[-1]
    print(f"{src}: {len(r['packages'])} packages, {sum(map(len, rows.values()))} advisories")
    for name, vs in sorted(rows.items()): print('   ', name, '-', '; '.join(sorted(vs)))
print('matches with the CISA catalog:', hits)
sys.exit(1 if hits else 0)
