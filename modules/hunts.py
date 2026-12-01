"""hunts: the hunt records themselves (per-tenant runs). data = the full
record as JSON (lossless round-trip). Merge = union by id, higher rev wins."""
import json

DDL = """
CREATE TABLE IF NOT EXISTS hunts(id TEXT PRIMARY KEY, tenant TEXT, subject TEXT,
                                 status TEXT, rev INTEGER, last_edit_by TEXT,
                                 last_edit_ts TEXT, data TEXT)
"""


def merge(conn, val):
    if not isinstance(val, list):
        return
    for h in val:
        if not isinstance(h, dict) or not h.get('id'):
            continue
        stored = conn.execute('select rev from hunts where id = ?', (h['id'],)).fetchone()
        if stored and (h.get('rev') or 0) < (stored['rev'] or 0):
            continue                       # stored strictly newer — keep
        le = h.get('lastEdit') or {}
        conn.execute('insert into hunts values (?,?,?,?,?,?,?,?) on conflict(id) do update set '
                     'tenant = excluded.tenant, subject = excluded.subject, status = excluded.status, '
                     'rev = excluded.rev, last_edit_by = excluded.last_edit_by, '
                     'last_edit_ts = excluded.last_edit_ts, data = excluded.data',
                     (h['id'], h.get('tenant', ''), h.get('subject', ''), h.get('status', ''),
                      h.get('rev') or 0, le.get('by', ''), le.get('ts', ''), json.dumps(h)))


def snap(conn):
    rows = [dict(r) for r in conn.execute('select data from hunts order by id')]
    if not rows:
        return False, None
    return True, json.dumps([json.loads(r['data']) for r in rows])


MODULE = {'key': 'huntflow_hunts', 'ddl': DDL, 'merge': merge, 'snap': snap}
