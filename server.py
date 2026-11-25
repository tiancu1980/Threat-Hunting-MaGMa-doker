#!/usr/bin/env python3
"""HuntFlow server — stdlib only (http.server + sqlite3 + hashlib).

Serves the static app at the origin root AND the /api/* routes on one port:
    POST /api/login      {name, passHash}   -> session cookie (hf_session)
    POST /api/chkpass    {name, passHash}   -> 200/401 (change-password drawer)
    GET  /api/logout                             -> kill session
    GET  /api/bootstrap                         -> legacy snapshot shape
    POST /api/save     client snapshot         -> merge into the DB
    POST /api/reset    factory snapshot (admin only) -> wipe + adopt

Wire protocol = the app's original snapshot shape:
    { "meta": {...}, "<huntflow key>": "<raw JSON string>" }
Merge rules ported from th-magma-public/sync/merge.py: hunts union by id,
higher rev wins (tie: incoming); users/tenants upsert + GC of missing (admin
is never GC'd); sla/refs map sync with per-key GC; sdm full sync; presence
upsert; flags scalar. Passwords: the client sends sha256(pw); at rest the DB
stores pbkdf2$iter$salt$digest (per-user salt) — never a bare hash.

In Docker: --bind 127.0.0.1 --port 8081 behind Caddy, HF_DB=/data/huntflow.db.
Local test:  python server.py   (0.0.0.0:8080, ./huntflow.db)
"""
import argparse
import hashlib
import json
import os
import re
import secrets
import sqlite3
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote

APP_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = None
CONN = None                       # one connection, every request serialized below
LOCK = threading.Lock()
SESSION_TTL = 30 * 86400          # 30 days, checked in real time on every request
PBKDF2_ITER = 200000
# the 10 data keys the client syncs (everything else huntflow_* is per-browser)
DATA_KEYS = [
    'huntflow_tenants', 'huntflow_hunts', 'huntflow_seed', 'huntflow_users',
    'huntflow_sdm_assign', 'huntflow_presence', 'huntflow_sla', 'huntflow_refs',
    'huntflow_migrated2', 'huntflow_migrated3',
]
MIME = {
    '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8',
    '.css': 'text/css; charset=utf-8', '.json': 'application/json',
    '.svg': 'image/svg+xml', '.png': 'image/png', '.jpg': 'image/jpeg',
    '.ico': 'image/x-icon', '.woff2': 'font/woff2', '.md': 'text/plain; charset=utf-8',
}


def now_iso():
    return time.strftime('%Y-%m-%dT%H:%M:%S')


# ---------- passwords: PBKDF2-SHA256 over the client's sha256(pw), per-user salt ----------
def wrap_pw(sha_hex, salt_hex=None):
    salt_hex = salt_hex or secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac('sha256', bytes.fromhex(sha_hex), bytes.fromhex(salt_hex), PBKDF2_ITER)
    return 'pbkdf2$%d$%s$%s' % (PBKDF2_ITER, salt_hex, dk.hex())


def verify_pw(stored, sha_hex):
    try:
        _, it, salt, digest = stored.split('$')
        dk = hashlib.pbkdf2_hmac('sha256', bytes.fromhex(sha_hex), bytes.fromhex(salt), int(it))
        return secrets.compare_digest(dk.hex(), digest)
    except (ValueError, TypeError):
        return False


# ---------- database ----------
DDL = """
CREATE TABLE IF NOT EXISTS users(name TEXT PRIMARY KEY, role TEXT, tenant TEXT,
                                 pass_hash TEXT, created TEXT);
CREATE TABLE IF NOT EXISTS tenants(id TEXT PRIMARY KEY, name TEXT);
-- hunts: the columns worth querying are materialized; data = the full record
-- as JSON (lossless round-trip — no per-field mapping to drift out of sync)
CREATE TABLE IF NOT EXISTS hunts(id TEXT PRIMARY KEY, tenant TEXT, subject TEXT,
                                 status TEXT, rev INTEGER, last_edit_by TEXT,
                                 last_edit_ts TEXT, data TEXT);
CREATE TABLE IF NOT EXISTS sla(tenant_id TEXT PRIMARY KEY, data TEXT);
CREATE TABLE IF NOT EXISTS sdm(user TEXT, tenant_id TEXT, PRIMARY KEY (user, tenant_id));
CREATE TABLE IF NOT EXISTS refs(kind TEXT, name TEXT, descr TEXT,
                                PRIMARY KEY (kind, name));
CREATE TABLE IF NOT EXISTS presence(user TEXT PRIMARY KEY, last_seen TEXT);
CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY, user TEXT, created REAL);
CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT);
"""


def init_db():
    global CONN
    CONN = sqlite3.connect(DB_PATH, check_same_thread=False)
    CONN.row_factory = sqlite3.Row
    CONN.execute('PRAGMA journal_mode=WAL')
    CONN.executescript(DDL)
    CONN.commit()
    startup_seed()


def startup_seed():
    """Fresh DB: create admin (password "admin") + the demo tenant.
    The 57 seed hunts still arrive via the client's seed-hunts.js on first
    login — login.html runs no push loop, so without this first login 401s."""
    if CONN.execute('select count(*) from users').fetchone()[0]:
        return
    CONN.execute('insert into users values (?,?,?,?,?)',
                 ('admin', 'admin', 'demo', wrap_pw(hashlib.sha256(b'admin').hexdigest()), now_iso()))
    CONN.execute('insert into tenants values (?,?)', ('demo', 'DEMO'))
    CONN.commit()


def session_user(token):
    """Real-time 30-day expiry: unknown or expired token -> None."""
    if not token:
        return None
    row = CONN.execute('select user, created from sessions where token = ?', (token,)).fetchone()
    if not row or time.time() - row['created'] > SESSION_TTL:
        CONN.execute('delete from sessions where token = ?', (token,))
        CONN.commit()
        return None
    return row['user']


def meta_get(key):
    row = CONN.execute('select value from meta where key = ?', (key,)).fetchone()
    return row['value'] if row else None


# ---------- merge: one client snapshot into the DB (always called under LOCK) ----------
def merge_hunts(hs):
    if not isinstance(hs, list):
        return
    for h in hs:
        if not isinstance(h, dict) or not h.get('id'):
            continue
        stored = CONN.execute('select rev from hunts where id = ?', (h['id'],)).fetchone()
        if stored and (h.get('rev') or 0) < (stored['rev'] or 0):
            continue                       # stored strictly newer — keep
        le = h.get('lastEdit') or {}
        CONN.execute('insert into hunts values (?,?,?,?,?,?,?,?) on conflict(id) do update set '
                     'tenant = excluded.tenant, subject = excluded.subject, status = excluded.status, '
                     'rev = excluded.rev, last_edit_by = excluded.last_edit_by, '
                     'last_edit_ts = excluded.last_edit_ts, data = excluded.data',
                     (h['id'], h.get('tenant', ''), h.get('subject', ''), h.get('status', ''),
                      h.get('rev') or 0, le.get('by', ''), le.get('ts', ''), json.dumps(h)))


def merge_users(us):
    if not isinstance(us, list) or not us:
        return                             # empty list: no GC (an empty store must not wipe the DB)
    seen = set()
    for u in us:
        if not isinstance(u, dict) or not u.get('name'):
            continue
        seen.add(u['name'])
        row = CONN.execute('select pass_hash from users where name = ?', (u['name'],)).fetchone()
        stored = row['pass_hash'] if row else None
        incoming = u.get('passHash')
        if incoming in (None, 'hf-set'):
            pass_hash = stored             # never wipe or reset a stored hash
        elif isinstance(incoming, str) and re.fullmatch(r'[0-9a-f]{64}', incoming):
            salt = stored.split('$')[2] if stored and stored.startswith('pbkdf2$') else None
            pass_hash = wrap_pw(incoming, salt)    # re-wrap with the user's stored salt
        else:
            pass_hash = stored             # junk value — keep stored
        CONN.execute('insert into users values (?,?,?,?,?) on conflict(name) do update set '
                     'role = excluded.role, tenant = excluded.tenant, '
                     'pass_hash = coalesce(excluded.pass_hash, users.pass_hash)',
                     (u['name'], u.get('role', 'analyst'), u.get('tenant', 'demo'), pass_hash, now_iso()))
    for n in [r['name'] for r in CONN.execute('select name from users')
              if r['name'] not in seen and r['name'] != 'admin']:   # admin is never GC'd
        CONN.execute('delete from users where name = ?', (n,))


def merge_tenants(ts):
    if not isinstance(ts, list) or not ts:
        return                             # empty list: no GC
    seen = set()
    for t in ts:
        if not isinstance(t, dict) or not t.get('id'):
            continue
        seen.add(t['id'])
        CONN.execute('insert into tenants values (?,?) on conflict(id) do update set name = excluded.name',
                     (t['id'], t.get('name', '')))
    for i in [r['id'] for r in CONN.execute('select id from tenants') if r['id'] not in seen]:
        CONN.execute('delete from tenants where id = ?', (i,))
        CONN.execute('delete from sla where tenant_id = ?', (i,))
        CONN.execute('delete from sdm where tenant_id = ?', (i,))


def merge_sdm(m):
    if not isinstance(m, dict):
        return
    CONN.execute('delete from sdm')        # full sync: the client sends the complete map
    for user, ts in m.items():
        if isinstance(ts, list):
            for t in ts:
                if isinstance(t, str) and t:
                    CONN.execute('insert or ignore into sdm values (?,?)', (str(user), t))


def merge_sla(m):
    if not isinstance(m, dict) or not m:
        return
    seen = set()
    for tid, s in m.items():
        if not isinstance(s, dict):
            continue
        seen.add(str(tid))
        CONN.execute('insert into sla values (?,?) on conflict(tenant_id) do update set data = excluded.data',
                     (str(tid), json.dumps(s)))
    for i in [r['tenant_id'] for r in CONN.execute('select tenant_id from sla') if r['tenant_id'] not in seen]:
        CONN.execute('delete from sla where tenant_id = ?', (i,))


def merge_refs(m):
    if not isinstance(m, dict):
        return
    for kind, rows in m.items():
        if not isinstance(rows, list):
            continue
        kept = set()
        for r in rows:
            if isinstance(r, dict) and r.get('name'):
                kept.add(r['name'])
                CONN.execute('insert into refs values (?,?,?) on conflict(kind, name) do update set descr = excluded.descr',
                             (str(kind), r['name'], r.get('desc', '')))
        for n in [r['name'] for r in CONN.execute('select name from refs where kind = ?', (str(kind),))
                  if r['name'] not in kept]:
            CONN.execute('delete from refs where kind = ? and name = ?', (str(kind), n))


def merge_presence(m):
    if not isinstance(m, dict):
        return
    for user, ts in m.items():
        if not isinstance(ts, str):
            continue
        CONN.execute('insert into presence values (?,?) on conflict(user) do update set last_seen = excluded.last_seen',
                     (str(user), ts))


def merge_snapshot(data):
    for k in DATA_KEYS:
        v = data.get(k)
        if v is None:
            continue
        if isinstance(v, (dict, list)):
            v = json.dumps(v)
        if not isinstance(v, str):
            continue
        try:
            val = json.loads(v)
        except ValueError:
            continue                       # corrupt value — keep what is stored
        if k == 'huntflow_hunts':
            merge_hunts(val)
        elif k == 'huntflow_users':
            merge_users(val)
        elif k == 'huntflow_tenants':
            merge_tenants(val)
        elif k == 'huntflow_sdm_assign':
            merge_sdm(val)
        elif k == 'huntflow_sla':
            merge_sla(val)
        elif k == 'huntflow_refs':
            merge_refs(val)
        elif k == 'huntflow_presence':
            merge_presence(val)
        else:                              # huntflow_seed / migrated2 / migrated3 flags
            CONN.execute('insert or replace into meta values (?,?)', (k, val))
    meta = data.get('meta') or {}
    CONN.execute('insert or replace into meta values (?,?)', ('mergedTs', now_iso()))
    CONN.execute('insert or replace into meta values (?,?)',
                 ('lastUpdate', json.dumps({'by': meta.get('by'), 'ts': meta.get('ts'), 'fp': meta.get('fp')})))
    CONN.commit()


def snapshot():
    """DB -> the legacy snapshot shape the client already consumes.
    passHash comes back as the 'hf-set' marker (a password is stored) or null —
    the real hash never leaves the DB; checkPass goes through /api/chkpass."""
    d = {'meta': {'mergedTs': meta_get('mergedTs') or '',
                  'sources': json.loads(meta_get('lastUpdate') or '[]')}}
    users = [dict(r) for r in CONN.execute('select * from users order by name')]
    if users:
        d['huntflow_users'] = json.dumps(
            [{'name': u['name'], 'role': u['role'], 'tenant': u['tenant'],
              'passHash': 'hf-set' if u['pass_hash'] else None} for u in users])
    tenants = [dict(r) for r in CONN.execute('select * from tenants order by id')]
    if tenants:
        d['huntflow_tenants'] = json.dumps([{'id': t['id'], 'name': t['name']} for t in tenants])
    hunts = [dict(r) for r in CONN.execute('select data from hunts order by id')]
    if hunts:
        d['huntflow_hunts'] = json.dumps([json.loads(h['data']) for h in hunts])
    sla = [dict(r) for r in CONN.execute('select * from sla order by tenant_id')]
    if sla:
        d['huntflow_sla'] = json.dumps({r['tenant_id']: json.loads(r['data']) for r in sla})
    sdm = [dict(r) for r in CONN.execute('select * from sdm order by user, tenant_id')]
    if sdm:
        m = {}
        for r in sdm:
            m.setdefault(r['user'], []).append(r['tenant_id'])
        d['huntflow_sdm_assign'] = json.dumps(m)
    refs = [dict(r) for r in CONN.execute('select * from refs order by kind, name')]
    if refs:
        m = {}
        for r in refs:
            m.setdefault(r['kind'], []).append({'name': r['name'], 'desc': r['descr']})
        d['huntflow_refs'] = json.dumps(m)
    pres = [dict(r) for r in CONN.execute('select * from presence order by user')]
    if pres:
        d['huntflow_presence'] = json.dumps({r['user']: r['last_seen'] for r in pres})
    for k in ('huntflow_seed', 'huntflow_migrated2', 'huntflow_migrated3'):
        if meta_get(k) is not None:
            d[k] = meta_get(k)
    return d


class Handler(BaseHTTPRequestHandler):
    server_version = 'HuntFlow/1.0'

    def _json(self, code, obj, extra=None):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-store')
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _read_json(self):
        try:
            length = int(self.headers.get('Content-Length') or 0)
            return json.loads(self.rfile.read(length) or b'{}')
        except (ValueError, OSError):
            return None

    def _cookie(self, name):
        for part in (self.headers.get('Cookie') or '').split(';'):
            p = part.strip()
            if p.startswith(name + '='):
                return p[len(name) + 1:]
        return ''

    def _login(self, data, chk_only=False):
        """Verify {name, passHash}. chk_only: 200/401 with no session (drawer)."""
        name = str(data.get('name') or '').lower()
        sha = data.get('passHash')
        with LOCK:
            row = CONN.execute('select name, role, tenant, pass_hash from users where name = ?',
                               (name,)).fetchone()
        if not row:
            return self._json(401, {'error': 'unknown'})
        if not row['pass_hash']:
            return self._json(401, {'error': 'nopass'})
        if not (isinstance(sha, str) and re.fullmatch(r'[0-9a-f]{64}', sha)
                and verify_pw(row['pass_hash'], sha)):
            return self._json(401, {'error': 'badpass'})
        if chk_only:
            return self._json(200, {'ok': True})
        token = secrets.token_urlsafe(32)
        with LOCK:
            CONN.execute('delete from sessions where created < ?', (time.time() - SESSION_TTL,))
            CONN.execute('insert into sessions values (?,?,?)', (token, row['name'], time.time()))
            CONN.commit()
        self._json(200, {'name': row['name'], 'role': row['role'], 'tenant': row['tenant']},
                  {'Set-Cookie': 'hf_session=%s; HttpOnly; SameSite=Strict; Path=/' % token})

    def do_GET(self):
        path = unquote(self.path.split('?', 1)[0])
        if path == '/api/bootstrap':
            with LOCK:
                if not session_user(self._cookie('hf_session')):
                    return self._json(401, {'error': 'unauthenticated'})
                d = snapshot()
            if not any(k in d for k in DATA_KEYS):
                return self._json(404, {'error': 'no data yet'})
            return self._json(200, d)
        if path == '/api/logout':
            with LOCK:
                CONN.execute('delete from sessions where token = ?', (self._cookie('hf_session'),))
                CONN.commit()
            return self._json(200, {'ok': True},
                              {'Set-Cookie': 'hf_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0'})
        self._static(path)

    def do_POST(self):
        path = unquote(self.path.split('?', 1)[0])
        data = self._read_json() or {}
        if path == '/api/login':
            return self._login(data)
        if path in ('/api/chkpass', '/api/save', '/api/reset'):
            with LOCK:
                user = session_user(self._cookie('hf_session'))
            if not user:
                return self._json(401, {'error': 'unauthenticated'})
            if path == '/api/chkpass':
                return self._login(data, chk_only=True)   # _login takes LOCK itself
            with LOCK:
                if path == '/api/save':
                    merge_snapshot(data)
                    return self._json(200, {'mergedTs': meta_get('mergedTs')})
                # /api/reset — factory state, admin only; wipe then adopt the snapshot
                role = CONN.execute('select role from users where name = ?', (user,)).fetchone()
                if not role or role['role'] != 'admin':
                    return self._json(403, {'error': 'forbidden'})
                for t in ('hunts', 'sla', 'sdm', 'refs', 'presence', 'users', 'tenants', 'sessions'):
                    CONN.execute('delete from ' + t)
                merge_snapshot(data)
                if not CONN.execute('select count(*) from users').fetchone()[0]:
                    startup_seed()          # never lock everyone out
                return self._json(200, {'ok': True})
        self._json(404, {'error': 'not found'})

    def _static(self, path):
        if path == '/':
            path = '/index.html'
        rel = path.lstrip('/').replace('\\', '/')
        if any(seg == '..' for seg in rel.split('/')):
            return self._json(404, {'error': 'not found'})
        # realpath containment: normpath collapses leading '..' to nothing on
        # Windows, so never trust it here
        full = os.path.realpath(os.path.join(APP_DIR, rel))
        if not full.startswith(os.path.realpath(APP_DIR) + os.sep) or not os.path.isfile(full):
            return self._json(404, {'error': 'not found'})
        body = open(full, 'rb').read()
        self.send_response(200)
        self.send_header('Content-Type', MIME.get(os.path.splitext(full)[1].lower(),
                                                  'application/octet-stream'))
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-cache')
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


def main():
    global DB_PATH
    ap = argparse.ArgumentParser(description='HuntFlow app + API server (stdlib only)')
    ap.add_argument('--bind', default='0.0.0.0')
    ap.add_argument('--port', type=int, default=8080)
    ap.add_argument('--db', default=os.environ.get('HF_DB') or os.path.join(APP_DIR, 'huntflow.db'))
    a = ap.parse_args()
    DB_PATH = a.db
    init_db()
    srv = ThreadingHTTPServer((a.bind, a.port), Handler)
    print('HuntFlow on http://%s:%d  (db: %s)' % (a.bind, a.port, DB_PATH))
    srv.serve_forever()


if __name__ == '__main__':
    main()
