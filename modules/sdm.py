"""sdm: SDM (service delivery manager) assignments — which user owns which
tenants. Full sync: the client sends the complete map, it replaces the table."""
import json

DDL = """
CREATE TABLE IF NOT EXISTS sdm(user TEXT, tenant_id TEXT,
                               PRIMARY KEY (user, tenant_id))
"""


def merge(conn, val):
    if not isinstance(val, dict):
        return
    conn.execute('delete from sdm')        # full sync: the client sends the complete map
    for user, ts in val.items():
        if isinstance(ts, list):
            for t in ts:
                if isinstance(t, str) and t:
                    conn.execute('insert or ignore into sdm values (?,?)', (str(user), t))


def snap(conn):
    rows = [dict(r) for r in conn.execute('select user, tenant_id from sdm order by user, tenant_id')]
    if not rows:
        return False, None
    m = {}
    for r in rows:
        m.setdefault(r['user'], []).append(r['tenant_id'])
    return True, json.dumps(m)


MODULE = {'key': 'huntflow_sdm_assign', 'ddl': DDL, 'merge': merge, 'snap': snap}
