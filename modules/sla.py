"""sla: per-tenant SLA data (free-form dict per tenant). Map sync with
per-tenant GC of ids missing from the push."""
import json

DDL = """
CREATE TABLE IF NOT EXISTS sla(tenant_id TEXT PRIMARY KEY, data TEXT)
"""


def merge(conn, val):
    if not isinstance(val, dict) or not val:
        return
    seen = set()
    for tid, s in val.items():
        if not isinstance(s, dict):
            continue
        seen.add(str(tid))
        conn.execute('insert into sla values (?,?) on conflict(tenant_id) do update set data = excluded.data',
                     (str(tid), json.dumps(s)))
    for i in [r['tenant_id'] for r in conn.execute('select tenant_id from sla') if r['tenant_id'] not in seen]:
        conn.execute('delete from sla where tenant_id = ?', (i,))


def snap(conn):
    rows = [dict(r) for r in conn.execute('select * from sla order by tenant_id')]
    if not rows:
        return False, None
    return True, json.dumps({r['tenant_id']: json.loads(r['data']) for r in rows})


MODULE = {'key': 'huntflow_sla', 'ddl': DDL, 'merge': merge, 'snap': snap}
