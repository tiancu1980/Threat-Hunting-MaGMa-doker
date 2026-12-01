"""presence: who was last seen (per user). Upsert only — never GC'd."""
import json

DDL = """
CREATE TABLE IF NOT EXISTS presence(user TEXT PRIMARY KEY, last_seen TEXT)
"""


def merge(conn, val):
    if not isinstance(val, dict):
        return
    for user, ts in val.items():
        if not isinstance(ts, str):
            continue
        conn.execute('insert into presence values (?,?) on conflict(user) do update set last_seen = excluded.last_seen',
                     (str(user), ts))


def snap(conn):
    rows = [dict(r) for r in conn.execute('select user, last_seen from presence order by user')]
    if not rows:
        return False, None
    return True, json.dumps({r['user']: r['last_seen'] for r in rows})


MODULE = {'key': 'huntflow_presence', 'ddl': DDL, 'merge': merge, 'snap': snap}
