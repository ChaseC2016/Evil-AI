"""EVIL AI - offline NVD and CISA KEV JSON-to-SQLite importer.

Run from the Evil-AI project directory:
    python -m scripts.import_vulnerabilities

Never makes network requests. Original files remain untouched.
"""
import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
IMPORTS = ROOT / 'data' / 'imports'
DB_PATH = ROOT / 'data' / 'intelligence.db'


def pick_description(cve):
    descriptions = cve.get('descriptions') or cve.get('description', {}).get('description_data', [])
    return next((v.get('value', '') for v in descriptions if v.get('lang') == 'en'), '')


def pick_score(cve):
    metrics = cve.get('metrics', {})
    for key in ('cvssMetricV40', 'cvssMetricV31', 'cvssMetricV30', 'cvssMetricV2'):
        for metric in metrics.get(key, []):
            data = metric.get('cvssData', {})
            score = data.get('baseScore')
            if score is not None:
                return float(score), data.get('baseSeverity') or metric.get('baseSeverity'), key.replace('cvssMetricV', '')
    # Legacy NVD 1.x format; supported as a convenience if a file is mislabeled.
    impact = cve.get('_legacy_impact', {})
    for key in ('baseMetricV3', 'baseMetricV2'):
        entry = impact.get(key, {})
        data = entry.get('cvssV3', entry.get('cvssV2', {}))
        if data.get('baseScore') is not None:
            return float(data['baseScore']), data.get('baseSeverity') or entry.get('severity'), key
    return None, None, None


def normalize_record(record):
    if 'cve' in record and isinstance(record['cve'], dict):
        cve = record['cve']
        if 'CVE_data_meta' in cve:
            cve = dict(cve)
            cve['_legacy_impact'] = record.get('impact', {})
            cve_id = cve['CVE_data_meta'].get('ID')
        else:
            cve_id = cve.get('id')
    else:
        return None
    if not cve_id or not str(cve_id).startswith('CVE-'):
        return None
    score, severity, metric_version = pick_score(cve)
    refs = cve.get('references', [])
    if isinstance(refs, dict):
        refs = refs.get('reference_data', [])
    urls = [r['url'] for r in refs if isinstance(r, dict) and isinstance(r.get('url'), str)]
    return (cve_id, pick_description(cve), score, severity, metric_version,
            cve.get('published') or record.get('publishedDate'),
            cve.get('lastModified') or record.get('lastModifiedDate'),
            cve.get('vulnStatus'), json.dumps(urls[:30]), json.dumps(record, ensure_ascii=False))


def initialize(conn):
    conn.executescript('''
        CREATE TABLE IF NOT EXISTS vulnerabilities (
            cve_id TEXT PRIMARY KEY,
            description TEXT,
            cvss_score REAL,
            cvss_severity TEXT,
            cvss_version TEXT,
            published TEXT,
            last_modified TEXT,
            status TEXT,
            references_json TEXT,
            raw_json TEXT,
            source_file TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS kev (
            cve_id TEXT PRIMARY KEY,
            vendor TEXT,
            product TEXT,
            vulnerability_name TEXT,
            date_added TEXT,
            required_action TEXT,
            due_date TEXT,
            known_ransomware_campaign_use TEXT,
            notes TEXT,
            raw_json TEXT
        );
        CREATE TABLE IF NOT EXISTS import_log (
            file_name TEXT PRIMARY KEY,
            imported_at TEXT,
            record_count INTEGER
        );
    ''')


def load_json(path):
    with path.open('r', encoding='utf-8-sig') as handle:
        return json.load(handle)


def import_nvd(conn, path, data):
    records = data.get('vulnerabilities')
    if records is None:
        records = data.get('CVE_Items')
    if not isinstance(records, list):
        return None
    count = 0
    for item in records:
        normalized = normalize_record(item)
        if not normalized:
            continue
        conn.execute('''
            INSERT INTO vulnerabilities
            (cve_id, description, cvss_score, cvss_severity, cvss_version,
             published, last_modified, status, references_json, raw_json, source_file)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(cve_id) DO UPDATE SET
              description=excluded.description,
              cvss_score=excluded.cvss_score,
              cvss_severity=excluded.cvss_severity,
              cvss_version=excluded.cvss_version,
              published=excluded.published,
              last_modified=excluded.last_modified,
              status=excluded.status,
              references_json=excluded.references_json,
              raw_json=excluded.raw_json,
              source_file=excluded.source_file
            WHERE COALESCE(excluded.last_modified, '') >= COALESCE(vulnerabilities.last_modified, '')
        ''', (*normalized, path.name))
        count += 1
    return count


def import_kev(conn, data):
    records = data.get('vulnerabilities')
    if not isinstance(records, list) or not ('catalogVersion' in data or 'dateReleased' in data):
        return None
    count = 0
    for r in records:
        cve_id = r.get('cveID')
        if not cve_id:
            continue
        conn.execute('''
            INSERT OR REPLACE INTO kev
            (cve_id, vendor, product, vulnerability_name, date_added,
             required_action, due_date, known_ransomware_campaign_use, notes, raw_json)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ''', (cve_id, r.get('vendorProject'), r.get('product'), r.get('vulnerabilityName'),
              r.get('dateAdded'), r.get('requiredAction'), r.get('dueDate'),
              r.get('knownRansomwareCampaignUse'), r.get('notes'), json.dumps(r, ensure_ascii=False)))
        count += 1
    return count


def main():
    if not IMPORTS.is_dir():
        print(f'[ERROR] Create folder: {IMPORTS}')
        return
    files = sorted(IMPORTS.rglob('*.json'), key=lambda p: ('modified' in p.name.lower(), str(p).lower()))
    if not files:
        print(f'[ERROR] No .json files found under {IMPORTS}')
        print('Check that Windows is displaying actual JSON files rather than folders or ZIP files.')
        return
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(DB_PATH) as conn:
        initialize(conn)
        for path in files:
            print(f'[IMPORT] {path.relative_to(IMPORTS)} ...', flush=True)
            try:
                data = load_json(path)
                if not isinstance(data, dict):
                    print('  [SKIP] Top-level JSON is not an object')
                    continue
                with conn:
                    count = import_kev(conn, data)
                    source = 'CISA KEV'
                    if count is None:
                        count = import_nvd(conn, path, data)
                        source = 'NVD'
                    if count is None:
                        print('  [SKIP] Unknown JSON format')
                        continue
                    conn.execute('INSERT OR REPLACE INTO import_log VALUES (?, ?, ?)',
                        (str(path.relative_to(IMPORTS)), datetime.now(timezone.utc).isoformat(), count))
                print(f'  [OK] {source}: {count:,} records read')
            except (OSError, ValueError, sqlite3.Error, TypeError) as exc:
                print(f'  [ERROR] {exc}')
        nvd_total = conn.execute('SELECT COUNT(*) FROM vulnerabilities').fetchone()[0]
        kev_total = conn.execute('SELECT COUNT(*) FROM kev').fetchone()[0]
    print(f'\n[DONE] Database: {DB_PATH}')
    print(f'[DONE] Unique CVEs: {nvd_total:,} | CISA KEV entries: {kev_total:,}')
    print('[NEXT] Run: python main.py (then query CVE-2024-3094)')


if __name__ == '__main__':
    main()
