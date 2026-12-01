"""tenants: the customers. Upsert + GC of ids missing from the push; GC
cascades to that tenant's sla rows and sdm assignments."""
import json

DDL = """
CREATE TABLE IF NOT EXISTS tenants(id TEXT PRIMARY KEY, name TEXT)
"""


def merge(conn, val):
    if not isinstance(val, list) or not val:
        return                             # empty list: no GC
    seen = set()
    for t in val:
        if not isinstance(t, dict) or not t.get('id'):
            continue
        seen.add(t['id'])
        conn.execute('insert into tenants values (?,?) on conflict(id) do update set name = excluded.name',
                     (t['id'], t.get('name', '')))
    for i in [r['id'] for r in conn.execute('select id from tenants') if r['id'] not in seen]:
        conn.execute('delete from tenants where id = ?', (i,))
        conn.execute('delete from sla where tenant_id = ?', (i,))
        conn.execute('delete from sdm where tenant_id = ?', (i,))


def snap(conn):
    rows = [dict(r) for r in conn.execute('select * from tenants order by id')]
    if not rows:
        return False, None
    return True, json.dumps([{'id': t['id'], 'name': t['name']} for t in rows])


MODULE = {'key': 'huntflow_tenants', 'ddl': DDL, 'merge': merge, 'snap': snap}
