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

In Docker: --bind 0.0.0.0 --port 8080, HF_DB=/data/huntflow.db (one container, plain HTTP).
Local test:  python server.py   (0.0.0.0:8080, ./huntflow.db)
"""
import argparse
import hashlib
import html
import json
import os
import re
import secrets
import sqlite3
import sys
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
MAX_BODY = 5 * 1024 * 1024          # POST bodies larger than this are rejected (413)
MAX_LOGO = 1500 * 1024              # base64 data-URI cap for the custom logo (~1.1 MiB)
RL_WINDOW, RL_LOCK_TTL = 300, 300   # login: 5-minute window, 5-minute lockout
RL_MAX = 10                         # failed logins per IP in the window before lockout
LOGIN_FAILS = {}                    # ip -> [timestamps] (in-memory, per host)
LOGIN_LOCKS = {}                    # ip -> unlock timestamp
_TOO_LARGE = object()               # _read_json sentinel: 413 already sent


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

# Schema version. The DDL above (re)creates every table with IF NOT EXISTS, so a
# rebuild never touches existing data. Bump SCHEMA_VERSION and add a guarded step
# in migrate() ONLY when a feature reshapes a table the DDL can't touch (add or
# rename a column, change a type). A new field in the hunts.data JSON or a new
# huntflow_* meta key needs NO version bump — those are free-form.
SCHEMA_VERSION = 1


def migrate():
    """Versioned, idempotent migration. Runs on EVERY startup: a fresh DB
    (user_version 0) or any pre-migration DB applies the steps below; a current
    DB is a no-op. The version lives in the file header (PRAGMA user_version),
    so it survives rebuilds and travels with the DB on the volume."""
    v = CONN.execute('PRAGMA user_version').fetchone()[0]
    if v < SCHEMA_VERSION:
        # v0 -> v1 (baseline): nothing to reshape — DDL built the current tables.
        # Add future steps here, oldest first, each guarded by its target version:
        #   if v < 2:
        #       CONN.execute('ALTER TABLE hunts ADD COLUMN priority TEXT')
        print('schema: migrated %d -> %d' % (v, SCHEMA_VERSION))
        # trusted integer constant — PRAGMA user_version can't take a bind param
        CONN.execute('PRAGMA user_version = %d' % int(SCHEMA_VERSION))
        CONN.commit()


def init_db():
    global CONN
    CONN = sqlite3.connect(DB_PATH, check_same_thread=False)
    CONN.row_factory = sqlite3.Row
    CONN.execute('PRAGMA journal_mode=WAL')
    CONN.executescript(DDL)
    CONN.commit()
    migrate()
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


def brand_html():
    """Topbar brand for the error page: custom logo + org name if the admin set
    them (POST /api/brand), else the default. The logo data-URI is regex-
    validated on storage, so it is safe to embed unescaped."""
    org = html.escape(meta_get('brand_org') or 'HuntFlow')
    logo = meta_get('brand_logo') or ''
    if logo:
        return ('<span class="logo" style="background:transparent">'
                '<img src="%s" alt="" style="width:100%%;height:100%%;object-fit:cover;border-radius:8px">'
                '</span> %s') % (logo, org)
    return '<span class="logo">M</span> %s' % org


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
        row = CONN.execute('select role, tenant, pass_hash from users where name = ?', (u['name'],)).fetchone()
        # a push without role/tenant keeps the stored value (no silent demotion)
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
        CONN.execute('insert into users values (?,?,?,?,?) on conflict(name) do update set '
                     'role = excluded.role, tenant = excluded.tenant, '
                     'pass_hash = coalesce(excluded.pass_hash, users.pass_hash)',
                     (u['name'], role, tenant, pass_hash, now_iso()))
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


# ---------- error rendering: JSON to API clients, a branded page to browsers ----------
ERROR_TEXT = {
    400: ('Bad request', 'The server could not understand this request.'),
    401: ('Unauthenticated', 'Sign in to continue.'),
    403: ('Forbidden', 'Your account does not have permission for this action.'),
    404: ('Not found', 'No page or resource at this address.'),
    405: ('Method not allowed', 'This route does not accept the requested method.'),
    413: ('Request too large', 'The request body exceeds the 5 MiB limit.'),
    429: ('Too many requests', 'Too many failed attempts — try again in a few minutes.'),
    500: ('Internal error', 'Something went wrong on the server.'),
}

ERROR_PAGE = '''<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="X-Content-Type-Options" content="nosniff">
<title>{code} · HuntFlow</title>
<style>
:root {{ --bg:#0a0e14; --surface:#111722; --border:#243040; --text:#e6ebf2; --muted:#8b95a5;
  --accent:#38bdf8; --violet:#a78bfa; --danger:#f87171; --radius:12px;
  --font:'Inter','Segoe UI',system-ui,sans-serif; }}
@media (prefers-color-scheme: light) {{ :root {{ --bg:#f6f8fb; --surface:#ffffff; --border:#dde3ec;
  --text:#16202e; --muted:#5b6675; }} }}
* {{ box-sizing:border-box }}
body {{ margin:0; min-height:100vh; background:var(--bg); color:var(--text); font-family:var(--font);
  display:flex; flex-direction:column; }}
.topbar {{ display:flex; align-items:center; gap:10px; padding:14px 22px; background:var(--surface);
  border-bottom:1px solid var(--border); }}
.brand {{ display:flex; align-items:center; gap:10px; font-weight:700; font-size:15px; }}
.brand .logo {{ width:28px; height:28px; display:grid; place-items:center; border-radius:8px;
  background:linear-gradient(135deg,var(--accent),var(--violet)); color:#06121f;
  font-weight:800; font-size:14px; }}
.deny {{ flex:1; display:flex; flex-direction:column; align-items:center; justify-content:center;
  gap:10px; padding:80px 20px; text-align:center; }}
.deny .code {{ font-size:56px; font-weight:800; color:var(--danger); opacity:.6; margin:0; }}
.deny h1 {{ margin:0; font-size:22px; }}
.deny p {{ margin:0 0 18px; color:var(--muted); font-size:14px; max-width:420px; }}
.actions {{ display:flex; gap:10px; flex-wrap:wrap; justify-content:center; }}
.btn {{ display:inline-flex; align-items:center; gap:6px; padding:9px 16px; border-radius:var(--radius);
  border:1px solid var(--border); background:transparent; color:var(--text);
  font:600 13px var(--font); text-decoration:none; cursor:pointer; }}
.btn.primary {{ background:var(--accent); border-color:var(--accent); color:#041018; }}
</style>
</head>
<body>
<header class="topbar"><div class="brand">{brand}</div></header>
<main class="deny">
  <div class="code">{code}</div>
  <h1>{title}</h1>
  <p>{msg}</p>
  <div class="actions">{actions}</div>
</main>
</body>
</html>'''


class Handler(BaseHTTPRequestHandler):
    server_version = 'HuntFlow/1.0'

    def _json(self, code, obj, extra=None):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('X-Frame-Options', 'DENY')
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _error(self, code, message=None):
        """Error response with content negotiation: a browser navigation sends
        Accept: text/html -> branded HTML page; the app's fetch/XHR send
        Accept: */* (no text/html) -> the JSON body the client already maps."""
        if 'text/html' in (self.headers.get('Accept') or ''):
            title, msg = ERROR_TEXT.get(code, ('Error', 'Something went wrong.'))
            actions = ('<a class="btn primary" href="/login.html">Sign in</a>'
                       '<a class="btn" href="/index.html">Back to home</a>') if code == 401 \
                else '<a class="btn primary" href="/index.html">Back to home</a>'
            body = ERROR_PAGE.format(code=code, title=title, msg=msg,
                                     brand=brand_html(), actions=actions).encode()
            self.send_response(code)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            self.send_header('X-Content-Type-Options', 'nosniff')
            self.send_header('X-Frame-Options', 'DENY')
            self.end_headers()
            self.wfile.write(body)
            return
        self._json(code, {'error': message or 'error'})

    def _read_json(self):
        try:
            length = int(self.headers.get('Content-Length') or 0)
        except ValueError:
            return None
        if length > MAX_BODY:                       # body cap: never read more than this
            self._error(413, 'too large')
            return _TOO_LARGE
        try:
            return json.loads(self.rfile.read(length) or b'{}')
        except (ValueError, OSError):
            return None

    def _cookie(self, name):
        for part in (self.headers.get('Cookie') or '').split(';'):
            p = part.strip()
            if p.startswith(name + '='):
                return p[len(name) + 1:]
        return ''

    def log_event(self, msg):
        """Auth/security events to the Docker log (stderr); per-request access
        logging stays off (log_message below)."""
        sys.stderr.write('[%s] %s %s %s %s\n' %
                         (now_iso(), self.client_address[0], self.command, self.path, msg))
        sys.stderr.flush()

    def _login(self, data, chk_only=False):
        """Verify {name, passHash}. chk_only: 200/401 with no session (drawer).
        Returns the status code (the caller rate-limits /api/login on it)."""
        name = str(data.get('name') or '').lower()
        sha = data.get('passHash')
        with LOCK:
            row = CONN.execute('select name, role, tenant, pass_hash from users where name = ?',
                               (name,)).fetchone()
        if not row:
            self._json(401, {'error': 'unknown'})
            return 401
        if not row['pass_hash']:
            self._json(401, {'error': 'nopass'})
            return 401
        if not (isinstance(sha, str) and re.fullmatch(r'[0-9a-f]{64}', sha)
                and verify_pw(row['pass_hash'], sha)):
            self._json(401, {'error': 'badpass'})
            return 401
        if chk_only:
            self._json(200, {'ok': True})
            return 200
        token = secrets.token_urlsafe(32)
        with LOCK:
            CONN.execute('delete from sessions where created < ?', (time.time() - SESSION_TTL,))
            CONN.execute('insert into sessions values (?,?,?)', (token, row['name'], time.time()))
            CONN.commit()
        self.log_event('login ok user=%s role=%s' % (row['name'], row['role']))
        self._json(200, {'name': row['name'], 'role': row['role'], 'tenant': row['tenant']},
                  {'Set-Cookie': 'hf_session=%s; HttpOnly; SameSite=Strict; Path=/' % token})
        return 200

    def _login_limited(self, data):
        """Rate limit for /api/login: RL_MAX failures from one IP within
        RL_WINDOW lock the IP out for RL_LOCK_TTL (429). A success clears it.
        In-memory only — a container restart resets the counters."""
        ip = self.client_address[0]
        now = time.time()
        fails = [t for t in LOGIN_FAILS.get(ip, []) if now - t < RL_WINDOW]
        if fails:
            LOGIN_FAILS[ip] = fails
        if LOGIN_LOCKS.get(ip, 0) > now or len(fails) >= RL_MAX:
            self.log_event('login rate limited (lockout active)')
            self._error(429, 'rate limited')
            return 429
        code = self._login(data)
        if code == 200:
            LOGIN_FAILS.pop(ip, None)
        elif code == 401:
            fails.append(now)
            LOGIN_FAILS[ip] = fails
            if len(fails) >= RL_MAX:
                LOGIN_LOCKS[ip] = now + RL_LOCK_TTL
                self.log_event('login locked out after %d failures' % len(fails))
        return code

    def do_GET(self):
        path = unquote(self.path.split('?', 1)[0])
        if path == '/api/bootstrap':
            with LOCK:
                if not session_user(self._cookie('hf_session')):
                    self.log_event('unauthenticated /api/bootstrap')
                    return self._error(401, 'unauthenticated')
                d = snapshot()
            if not any(k in d for k in DATA_KEYS):
                return self._error(404, 'no data yet')
            return self._json(200, d)
        if path == '/api/brand':                     # branding is not secret: the
            with LOCK:                              # login page fetches it unauthenticated
                return self._json(200, {'org': meta_get('brand_org') or '',
                                        'logo': meta_get('brand_logo') or ''})
        if path == '/api/logout':
            with LOCK:
                CONN.execute('delete from sessions where token = ?', (self._cookie('hf_session'),))
                CONN.commit()
            return self._json(200, {'ok': True},
                              {'Set-Cookie': 'hf_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0'})
        self._static(path)

    def do_POST(self):
        path = unquote(self.path.split('?', 1)[0])
        data = self._read_json()
        if data is _TOO_LARGE:
            return
        data = data or {}
        if path == '/api/login':
            code = self._login_limited(data)
            if code == 401:
                self.log_event('login fail')
            return
        if path in ('/api/chkpass', '/api/save', '/api/reset'):
            with LOCK:
                user = session_user(self._cookie('hf_session'))
            if not user:
                self.log_event('unauthenticated ' + path)
                return self._error(401, 'unauthenticated')
            if path == '/api/chkpass':
                if str(data.get('name') or '').lower() != user:
                    # oracle fix: chkpass validates the session user's own
                    # password only — never another user's
                    self.log_event('chkpass for another user rejected (user=%s)' % user)
                    return self._error(403, 'forbidden')
                return self._login(data, chk_only=True)   # _login takes LOCK itself
            with LOCK:
                if path == '/api/save':
                    role = CONN.execute('select role from users where name = ?', (user,)).fetchone()
                    if not role or role['role'] != 'admin':
                        # role gate: identity keys merge only for admin — a
                        # non-admin push cannot change roles, tenants or passwords
                        for k in ('huntflow_users', 'huntflow_tenants'):
                            if k in data:
                                del data[k]
                    merge_snapshot(data)
                    return self._json(200, {'mergedTs': meta_get('mergedTs')})
                # /api/reset — factory state, admin only; wipe then adopt the snapshot
                role = CONN.execute('select role from users where name = ?', (user,)).fetchone()
                if not role or role['role'] != 'admin':
                    return self._error(403, 'forbidden')
                for t in ('hunts', 'sla', 'sdm', 'refs', 'presence', 'users', 'tenants', 'sessions'):
                    CONN.execute('delete from ' + t)
                merge_snapshot(data)
                if not CONN.execute('select count(*) from users').fetchone()[0]:
                    startup_seed()          # never lock everyone out
                self.log_event('factory reset by %s' % user)
                return self._json(200, {'ok': True})
        if path == '/api/brand':
            with LOCK:
                user = session_user(self._cookie('hf_session'))
                row = CONN.execute('select role from users where name = ?', (user,)).fetchone() if user else None
            if not user or not row or row['role'] != 'admin':
                self.log_event('brand change rejected (unauthenticated or non-admin)')
                return self._error(403, 'forbidden')
            org = data.get('org')
            logo = data.get('logo')
            if org is not None:
                org = str(org).strip()
                if len(org) > 100:
                    return self._error(400, 'organization name is longer than 100 characters')
            if logo:
                if not re.fullmatch(r'data:image/(png|jpeg|webp|svg\+xml);base64,[A-Za-z0-9+/=]{8,}', logo):
                    return self._error(400, 'logo must be a png, jpeg, webp or svg image')
                if len(logo) > MAX_LOGO:
                    return self._error(413, 'logo is larger than ~1 MiB')
            if org is None and logo is None:
                return self._error(400, 'nothing to save')
            with LOCK:
                if org is not None:
                    CONN.execute('insert or replace into meta values (?,?)', ('brand_org', org))
                if logo is not None:                       # '' clears the logo
                    CONN.execute('insert or replace into meta values (?,?)', ('brand_logo', logo))
                CONN.commit()
            self.log_event('brand updated (org=%s, logo=%s)' % (bool(org), bool(logo)))
            return self._json(200, {'ok': True})
        return self._error(404, 'not found')

    def _static(self, path):
        if path == '/':
            path = '/index.html'
        rel = path.lstrip('/').replace('\\', '/')
        if any(seg == '..' for seg in rel.split('/')):
            return self._error(404, 'not found')
        # realpath containment: normpath collapses leading '..' to nothing on
        # Windows, so never trust it here
        full = os.path.realpath(os.path.join(APP_DIR, rel))
        if not full.startswith(os.path.realpath(APP_DIR) + os.sep) or not os.path.isfile(full):
            return self._error(404, 'not found')
        ext = os.path.splitext(full)[1].lower()
        if ext not in MIME:                     # allowlist: no .py / .db / dotfiles
            return self._error(404, 'not found')
        body = open(full, 'rb').read()
        self.send_response(200)
        self.send_header('Content-Type', MIME[ext])
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-cache')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('X-Frame-Options', 'DENY')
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
