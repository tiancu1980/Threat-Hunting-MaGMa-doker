"""refs: reference tables (kind -> named rows). Map sync with per-name GC
inside each kind."""
import json

DDL = """
CREATE TABLE IF NOT EXISTS refs(kind TEXT, name TEXT, descr TEXT,
                                PRIMARY KEY (kind, name))
"""


def merge(conn, val):
    if not isinstance(val, dict):
        return
    for kind, rows in val.items():
        if not isinstance(rows, list):
            continue
        kept = set()
        for r in rows:
            if isinstance(r, dict) and r.get('name'):
                kept.add(r['name'])
                conn.execute('insert into refs values (?,?,?) on conflict(kind, name) do update set descr = excluded.descr',
                             (str(kind), r['name'], r.get('desc', '')))
        for n in [r['name'] for r in conn.execute('select name from refs where kind = ?', (str(kind),))
                  if r['name'] not in kept]:
            conn.execute('delete from refs where kind = ? and name = ?', (str(kind), n))


def snap(conn):
    rows = [dict(r) for r in conn.execute('select kind, name, descr from refs order by kind, name')]
    if not rows:
        return False, None
    m = {}
    for r in rows:
        m.setdefault(r['kind'], []).append({'name': r['name'], 'desc': r['descr']})
    return True, json.dumps(m)


MODULE = {'key': 'huntflow_refs', 'ddl': DDL, 'merge': merge, 'snap': snap}
