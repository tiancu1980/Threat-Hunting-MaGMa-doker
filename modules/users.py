"""users: accounts, roles, tenant assignment, PBKDF2 password hashes.
Merge is admin-gated by the core (non-admin pushes get this key stripped).
A push without role/tenant keeps the stored value (no silent demotion); a
passHash of null/'hf-set'/'junk' never wipes the stored hash; 'admin' is never
GC'd."""
import json
import re
import time

from hfpass import wrap_pw

DDL = """
CREATE TABLE IF NOT EXISTS users(name TEXT PRIMARY KEY, role TEXT, tenant TEXT,
                                 pass_hash TEXT, created TEXT)
"""


def merge(conn, val):
    if not isinstance(val, list) or not val:
        return                             # empty list: no GC (an empty store must not wipe the DB)
    seen = set()
    for u in val:
        if not isinstance(u, dict) or not u.get('name'):
            continue
        seen.add(u['name'])
        row = conn.execute('select role, tenant, pass_hash from users where name = ?', (u['name'],)).fetchone()
        role = u.get('role') or (row['role'] if row else 'analyst')
        tenant = u.get('tenant') or (row['tenant'] if row else 'demo')
        stored = row['pass_hash'] if row else None
        incoming = u.get('passHash')
        if incoming in (None, 'hf-set'):
            pass_hash = stored             # never wipe or reset a stored hash
        elif isinstance(incoming, str) and re.fullmatch(r'[0-9a-f]{64}', incoming):
            salt = stored.split('$')[2] if stored and stored.startswith('pbkdf2$') else None
            pass_hash = wrap_pw(incoming, salt)    # re-wrap with the user's stored salt
        else:
            pass_hash = stored             # junk value — keep stored
        conn.execute('insert into users values (?,?,?,?,?) on conflict(name) do update set '
                     'role = excluded.role, tenant = excluded.tenant, '
                     'pass_hash = coalesce(excluded.pass_hash, users.pass_hash)',
                     (u['name'], role, tenant, pass_hash, time.strftime('%Y-%m-%dT%H:%M:%S')))
    for n in [r['name'] for r in conn.execute('select name from users')
              if r['name'] not in seen and r['name'] != 'admin']:   # admin is never GC'd
        conn.execute('delete from users where name = ?', (n,))


def snap(conn):
    """passHash comes back as the 'hf-set' marker (a password is stored) or
    null — the real hash never leaves the DB; checkPass goes through /api/chkpass."""
    rows = [dict(r) for r in conn.execute('select * from users order by name')]
    if not rows:
        return False, None
    return True, json.dumps(
        [{'name': u['name'], 'role': u['role'], 'tenant': u['tenant'],
          'passHash': 'hf-set' if u['pass_hash'] else None} for u in rows])


MODULE = {'key': 'huntflow_users', 'ddl': DDL, 'merge': merge, 'snap': snap}
