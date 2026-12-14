"""EVIL AI 6.3: Offline NIST CSF 2.0 + MITRE ATT&CK STIX importer.

Usage: python -m scripts.import_frameworks
Requires only Python standard library. No network requests.
Creates data/frameworks.db; DOES NOT modify data/intelligence.db.
"""
import hashlib
import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
NIST_FILE = ROOT / 'data' / 'frameworks' / 'nist' / 'nist_csf_2_0.json'
MITRE_FILE = ROOT / 'data' / 'frameworks' / 'mitre' / 'mitre_attack_enterprise.json'
OUTPUT = ROOT / 'data' / 'frameworks.db'

SCHEMA = '''
CREATE TABLE sources (name TEXT PRIMARY KEY, path TEXT NOT NULL, sha256 TEXT NOT NULL,
                     imported_utc TEXT NOT NULL, version TEXT);
CREATE TABLE nist_functions (id TEXT PRIMARY KEY, name TEXT NOT NULL, description TEXT);
CREATE TABLE nist_categories (id TEXT PRIMARY KEY, function_id TEXT NOT NULL,
    name TEXT NOT NULL, description TEXT, FOREIGN KEY(function_id) REFERENCES nist_functions(id));
CREATE TABLE nist_subcategories (id TEXT PRIMARY KEY, category_id TEXT NOT NULL,
    description TEXT NOT NULL, source_pdf_page INTEGER,
    FOREIGN KEY(category_id) REFERENCES nist_categories(id));
CREATE TABLE nist_tiers (tier INTEGER PRIMARY KEY, name TEXT NOT NULL);
CREATE TABLE mitre_objects (stix_id TEXT PRIMARY KEY, attack_id TEXT, object_type TEXT NOT NULL,
    name TEXT NOT NULL, description TEXT, tactics TEXT, platforms TEXT,
    is_subtechnique INTEGER NOT NULL DEFAULT 0, parent_attack_id TEXT,
    modified TEXT, version TEXT);
CREATE INDEX idx_mitre_attack_id ON mitre_objects(attack_id);
CREATE INDEX idx_mitre_type ON mitre_objects(object_type);
CREATE TABLE mitre_relationships (stix_id TEXT PRIMARY KEY, relationship_type TEXT NOT NULL,
    source_ref TEXT NOT NULL, target_ref TEXT NOT NULL, description TEXT);
CREATE INDEX idx_rel_source ON mitre_relationships(source_ref);
CREATE INDEX idx_rel_target ON mitre_relationships(target_ref);
'''


def hash_file(path):
    h = hashlib.sha256()
    with path.open('rb') as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b''):
            h.update(chunk)
    return h.hexdigest()


def load_json(path):
    with path.open('r', encoding='utf-8-sig') as f:
        return json.load(f)


def import_nist(conn, data):
    if not isinstance(data, dict) or not isinstance(data.get('functions'), list):
        raise ValueError('NIST file must have a top-level "functions" array')
    nf = nc = ns = 0
    for function in data['functions']:
        fid = function['id']
        conn.execute('INSERT INTO nist_functions VALUES (?,?,?)',
                     (fid, function['name'], function.get('description')))
        nf += 1
        for category in function.get('categories', []):
            cid = category['id']
            conn.execute('INSERT INTO nist_categories VALUES (?,?,?,?)',
                         (cid, fid, category['name'], category.get('description')))
            nc += 1
            for sub in category.get('subcategories', []):
                conn.execute('INSERT INTO nist_subcategories VALUES (?,?,?,?)',
                             (sub['id'], cid, sub['description'], sub.get('source_pdf_page')))
                ns += 1
    for tier in data.get('tiers', []):
        conn.execute('INSERT INTO nist_tiers VALUES (?,?)', (tier['tier'], tier['name']))
    if (nf, nc, ns) != (6, 22, 106):
        raise ValueError(f'NIST Core count mismatch: got {(nf,nc,ns)}, expected (6,22,106). '
                         'Check that the converted PDF JSON is complete.')
    return nf, nc, ns


def attack_external_id(obj):
    for ref in obj.get('external_references', []):
        if ref.get('source_name') in ('mitre-attack', 'mitre-mobile-attack', 'mitre-ics-attack'):
            if ref.get('external_id'):
                return ref['external_id']
    return None


def import_mitre(conn, data):
    if not isinstance(data, dict) or data.get('type') != 'bundle' or not isinstance(data.get('objects'), list):
        raise ValueError('MITRE dataset must be an ATT&CK STIX bundle with an "objects" array')
    supported = {'attack-pattern', 'x-mitre-tactic', 'course-of-action',
                 'malware', 'tool', 'intrusion-set', 'campaign', 'x-mitre-data-source',
                 'x-mitre-data-component'}
    objs = data['objects']
    active = [o for o in objs if isinstance(o, dict)
              and not o.get('revoked') and not o.get('x_mitre_deprecated')]
    tactic_lookup = {o.get('x_mitre_shortname'): attack_external_id(o)
                     for o in active if o.get('type') == 'x-mitre-tactic'}
    # Some subtechniques have a parent defined through STIX subtechnique-of relationships.
    parent_stix = {o.get('source_ref'): o.get('target_ref') for o in active
                   if o.get('type') == 'relationship'
                   and o.get('relationship_type') == 'subtechnique-of'}
    id_lookup = {o.get('id'): attack_external_id(o) for o in active
                 if o.get('type') == 'attack-pattern'}
    inserted = relationships = 0
    for obj in active:
        typ = obj.get('type')
        if typ == 'relationship':
            if obj.get('id') and obj.get('source_ref') and obj.get('target_ref'):
                conn.execute('INSERT OR REPLACE INTO mitre_relationships VALUES (?,?,?,?,?)',
                             (obj['id'], obj.get('relationship_type', ''), obj['source_ref'],
                              obj['target_ref'], obj.get('description')))
                relationships += 1
            continue
        if typ not in supported or not obj.get('id') or not obj.get('name'):
            continue
        phases = [p.get('phase_name') for p in obj.get('kill_chain_phases', [])
                  if p.get('kill_chain_name') == 'mitre-attack' and p.get('phase_name')]
        # Store tactic names as present in STIX; do not manufacture a mapping.
        conn.execute('INSERT OR REPLACE INTO mitre_objects VALUES (?,?,?,?,?,?,?,?,?,?,?)', (
            obj['id'], attack_external_id(obj), typ, obj['name'], obj.get('description'),
            json.dumps(phases, ensure_ascii=False),
            json.dumps(obj.get('x_mitre_platforms', []), ensure_ascii=False),
            int(bool(obj.get('x_mitre_is_subtechnique'))),
            id_lookup.get(parent_stix.get(obj['id'])), obj.get('modified'),
            obj.get('x_mitre_version')))
        inserted += 1
    if not inserted:
        raise ValueError('MITRE STIX bundle contained no supported active ATT&CK objects')
    return inserted, relationships


def main():
    for path in (NIST_FILE, MITRE_FILE):
        if not path.is_file():
            raise SystemExit(f'[ERROR] Missing file: {path}\n'
                             'Check its filename and folder; do not rename other project files.')
    print('[SYSTEM] Offline importer: no network access')
    print('[SYSTEM] CVE database data/intelligence.db will NOT be changed')
    print('[LOAD] NIST JSON ...', flush=True)
    nist = load_json(NIST_FILE)
    print('[LOAD] MITRE STIX JSON (this may be large) ...', flush=True)
    mitre = load_json(MITRE_FILE)
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    temp = OUTPUT.with_name('frameworks.building.db')
    if temp.exists():
        temp.unlink()
    conn = sqlite3.connect(temp)
    try:
        conn.executescript(SCHEMA)
        with conn:
            nf, nc, ns = import_nist(conn, nist)
            no, nr = import_mitre(conn, mitre)
            stamp = datetime.now(timezone.utc).isoformat()
            for name, path, version in [
                ('nist_csf', NIST_FILE, nist.get('metadata', {}).get('published', '2.0')),
                ('mitre_attack_enterprise', MITRE_FILE, 'STIX bundle; see object versions')]:
                conn.execute('INSERT INTO sources VALUES (?,?,?,?,?)',
                             (name, str(path.relative_to(ROOT)), hash_file(path), stamp, version))
        result = conn.execute('PRAGMA integrity_check').fetchone()[0]
        if result != 'ok':
            raise RuntimeError('Database integrity check failed: ' + result)
    except Exception:
        conn.close()
        temp.unlink(missing_ok=True)
        raise
    conn.close()
    temp.replace(OUTPUT)
    print(f'[OK] NIST: {nf} functions, {nc} categories, {ns} subcategories')
    print(f'[OK] MITRE: {no} active objects, {nr} relationships')
    print(f'[DONE] Framework database: {OUTPUT}')
    print('[NEXT] python main.py (then query ID.RA-01 or T1059.001)')


if __name__ == '__main__':
    main()
