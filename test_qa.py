"""QA + security battery. Boots a throwaway server (temp DB, port 8099; a
second instance on 8100 for the rate-limit test) and runs numbered functional
(Q*) and security (S*) checks. Stdlib only.
Run: python -I test_qa.py   (non-zero exit on any failure)
"""
import hashlib
import json
import os
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
PORT, PORT2 = 8099, 8100
BASE = 'http://127.0.0.1:%d' % PORT
ADMIN_SHA = hashlib.sha256(b'admin').hexdigest()
BOB_SHA = hashlib.sha256(b'bobpw').hexdigest()
FAILS = []
RAN = 0


def req(method, path, body=None, cookie=None, raw=None, base=BASE, timeout=30):
    data = raw
    if body is not None:
        data = json.dumps(body).encode()
    r = urllib.request.Request(base + path, data=data, method=method)
    r.add_header('Accept', '*/*')
    if data is not None:
        r.add_header('Content-Type', 'application/json')
    if cookie:
        r.add_header('Cookie', 'hf_session=' + cookie)
    try:
        with urllib.request.urlopen(r, timeout=timeout) as resp:
            return resp.status, dict(resp.headers), resp.read().decode('utf-8', 'replace')
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read().decode('utf-8', 'replace')
    except (urllib.error.URLError, OSError) as e:
        return 0, {}, 'NET-ERR: %r' % (e,)


def check(num, ok, note=''):
    global RAN
    RAN += 1
    print('%-22s %s  %s' % (num, 'PASS' if ok else 'FAIL', note))
    if not ok:
        FAILS.append(num)


def boot(port):
    tmp = tempfile.mkdtemp(prefix='hf-qa-')
    p = subprocess.Popen([sys.executable, os.path.join(HERE, 'server.py'),
                          '--db', os.path.join(tmp, 'qa.db'), '--port', str(port)],
                         cwd=HERE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(80):
        s, _, _ = req('GET', '/login.html', base='http://127.0.0.1:%d' % port)
        if s == 200:
            return p, tmp
        time.sleep(0.25)
    p.kill()
    shutil.rmtree(tmp, ignore_errors=True)
    raise SystemExit('server did not come up on port %d' % port)


def cookie_of(h):
    sc = h.get('Set-Cookie') or ''
    return sc.split('hf_session=', 1)[1].split(';', 1)[0] if 'hf_session=' in sc else ''


def main():
    proc, tmp = boot(PORT)
    db = os.path.join(tmp, 'qa.db')
    try:
        # ---------- functional: static + auth ----------
        s, h, _ = req('GET', '/login.html')
        check('Q1 static login page', s == 200 and 'text/html' in h.get('Content-Type', ''))
        check('Q2 root serves index', req('GET', '/')[0] == 200)
        s, h, _ = req('GET', '/css/app.css')
        check('Q3 css asset', s == 200 and 'text/css' in h.get('Content-Type', ''))
        check('Q4 missing page 404', req('GET', '/nope.html')[0] == 404)
        s, _, b = req('GET', '/api/brand')
        check('Q5 public brand (empty)', s == 200 and json.loads(b).get('org') == '')

        check('Q6 unknown user 401', req('POST', '/api/login', {'name': 'ghost', 'passHash': ADMIN_SHA})[0] == 401)
        check('Q7 wrong password 401', req('POST', '/api/login', {'name': 'admin', 'passHash': '0' * 64})[0] == 401)
        s, h, _ = req('POST', '/api/login', {'name': 'admin', 'passHash': ADMIN_SHA})
        admin = cookie_of(h)
        check('Q8 login + cookie flags', s == 200 and admin
              and 'HttpOnly' in h.get('Set-Cookie', '') and 'SameSite=Strict' in h.get('Set-Cookie', ''))

        check('Q9 bootstrap unauth 401', req('GET', '/api/bootstrap')[0] == 401)
        check('Q10 forged token 401', req('GET', '/api/bootstrap', cookie='f' + 'a' * 41)[0] == 401)
        s, _, b = req('GET', '/api/bootstrap', cookie=admin)
        d = json.loads(b) if s == 200 else {}
        check('Q11 bootstrap returns admin', s == 200
              and any(u['name'] == 'admin' for u in json.loads(d.get('huntflow_users', '[]'))))

        # ---------- functional: save round-trip ----------
        req('POST', '/api/save', cookie=admin, body={
            'meta': {'by': 'qa', 'ts': '2026-12-01T00:00:00', 'fp': 'qa1'},
            'huntflow_hunts': json.dumps([{'id': 'H-qa', 'tenant': 'demo', 'subject': 'qa hunt',
                                          'status': 'open', 'rev': 1,
                                          'lastEdit': {'by': 'qa', 'ts': '2026-12-01T00:00:00'}}]),
            'huntflow_presence': json.dumps({'qa': '2026-12-01T00:00:00'}),
            'huntflow_plugins': json.dumps({'mcp': {'on': True, 'endpoint': 'http://x'}}),
            'huntflow_seed': 'true'})
        s, _, b = req('GET', '/api/bootstrap', cookie=admin)
        d = json.loads(b)
        check('Q12 save round-trip hunt', s == 200
              and any(h['id'] == 'H-qa' and h['rev'] == 1 for h in json.loads(d.get('huntflow_hunts', '[]'))))
        check('Q13 presence + flag round-trip',
              json.loads(d.get('huntflow_presence', '{}')).get('qa') == '2026-12-01T00:00:00'
              and d.get('huntflow_seed') == '1'
              and json.loads(d.get('huntflow_plugins', '{}')).get('mcp', {}).get('on') is True)

        # ---------- functional: users + non-admin ----------
        req('POST', '/api/save', cookie=admin, body={
            'meta': {'by': 'qa', 'ts': '2026-12-01T00:00:00', 'fp': 'qa2'},
            'huntflow_users': json.dumps([
                {'name': 'admin', 'role': 'admin', 'tenant': 'demo', 'passHash': 'hf-set'},
                {'name': 'bob', 'role': 'analyst', 'tenant': 'demo', 'passHash': BOB_SHA}])})
        s, h, _ = req('POST', '/api/login', {'name': 'bob', 'passHash': BOB_SHA})
        bob = cookie_of(h)
        check('Q14 analyst login', s == 200 and bool(bob))

        s, _, _ = req('POST', '/api/save', cookie=bob, body={
            'meta': {'by': 'bob', 'ts': 't', 'fp': 'f'},
            'huntflow_users': json.dumps([{'name': 'evil', 'role': 'admin',
                                           'tenant': 'demo', 'passHash': BOB_SHA}]),
            'huntflow_tenants': json.dumps([{'id': 'evil-tenant', 'name': 'X'}]),
            'huntflow_presence': json.dumps({'bob': '2026-12-01T00:01:00'})})
        _, _, b = req('GET', '/api/bootstrap', cookie=admin)
        d = json.loads(b)
        check('Q15 non-admin identity push stripped', s == 200
              and not any(u['name'] in ('evil', 'evil-tenant') for u in json.loads(d.get('huntflow_users', '[]'))))
        check('Q16 non-admin data still merges',
              json.loads(d.get('huntflow_presence', '{}')).get('bob') == '2026-12-01T00:01:00')

        check('Q17 non-admin reset 403', req('POST', '/api/reset', cookie=bob, body={'meta': {}})[0] == 403)
        check('Q18 non-admin brand 403', req('POST', '/api/brand', cookie=bob, body={'org': 'Evil'})[0] == 403)
        check('Q19 chkpass another user 403',
              req('POST', '/api/chkpass', cookie=bob, body={'name': 'admin', 'passHash': ADMIN_SHA})[0] == 403)
        check('Q20 chkpass wrong password 401',
              req('POST', '/api/chkpass', cookie=bob, body={'name': 'bob', 'passHash': '0' * 64})[0] == 401)
        check('Q21 chkpass own password 200',
              req('POST', '/api/chkpass', cookie=bob, body={'name': 'bob', 'passHash': BOB_SHA})[0] == 200)

        # ---------- functional: brand (admin) ----------
        check('Q22 brand set', req('POST', '/api/brand', cookie=admin, body={'org': 'QA Org'})[0] == 200)
        s, _, b = req('GET', '/api/brand')
        check('Q23 brand get', s == 200 and json.loads(b)['org'] == 'QA Org')
        check('Q24 org >100 chars 400', req('POST', '/api/brand', cookie=admin, body={'org': 'x' * 101})[0] == 400)
        check('Q25 non-image logo 400',
              req('POST', '/api/brand', cookie=admin, body={'logo': 'data:text/html;base64,PGgxPlg8L2gxPg=='})[0] == 400)
        check('Q26 oversize logo 413',
              req('POST', '/api/brand', cookie=admin,
                  body={'logo': 'data:image/png;base64,' + 'A' * (1600 * 1024)})[0] == 413)
        check('Q27 valid logo 200',
              req('POST', '/api/brand', cookie=admin, body={'logo': 'data:image/png;base64,' + 'A' * 64})[0] == 200)
        check('Q28 logo clear 200', req('POST', '/api/brand', cookie=admin, body={'logo': ''})[0] == 200)

        # ---------- security: static + input ----------
        trav = all(req('GET', p)[0] == 404 for p in
                   ('/..%2fserver.py', '/%2e%2e%2fserver.py', '/css/../../server.py',
                    '/..%5cserver.py', '/%252e%252e/server.py', '/..%2fmodules%2fusers.py'))
        check('S1 path traversal all 404', trav)
        disc = all(req('GET', p)[0] == 404 for p in
                   ('/server.py', '/hfpass.py', '/modules/users.py', '/modules/__init__.py',
                    '/test_qa.py', '/PLAN.md', '/SECURITY-VERIFICATION-2026-11-30.md',
                    '/CLAUDE.md', '/.git/config', '/huntflow.db'))
        check('S2 source/config disclosure all 404', disc)
        check('S3 SQLi login 401',
              req('POST', '/api/login', {'name': "admin' OR '1'='1", 'passHash': ADMIN_SHA})[0] == 401)
        s, _, _ = req('POST', '/api/login', raw=b'[1,2,3]')
        check('S4 array body does not crash handler', s == 401)
        s, _, _ = req('POST', '/api/login', raw=b'[' * 5000 + b']' * 5000)
        check('S5 deep-nested login JSON handled', s == 401)
        check('S6 server alive after S4/S5', req('GET', '/login.html')[0] == 200)
        s, _, _ = req('POST', '/api/save', cookie=admin,
                      body={'huntflow_users': '[' * 5000 + ']' * 5000})
        check('S7 deep-nested save value handled', s == 200)
        s, _, _ = req('POST', '/api/save', cookie=admin, body={'meta': 42})
        check('S8 non-object meta handled', s == 200)
        check('S9 non-UTF8 body 401', req('POST', '/api/login', raw=b'{"name": "\xff\xfe"}')[0] == 401)
        # header-only probe: the cap is decided from Content-Length before any body read,
        # so declare 6 MiB and send nothing — the 413 must come back on its own
        sk = socket.create_connection(('127.0.0.1', PORT), timeout=5)
        sk.sendall(b'POST /api/login HTTP/1.0\r\nContent-Type: application/json\r\n'
                   b'Content-Length: 6291456\r\n\r\n')
        sk.settimeout(5)
        hdr = sk.recv(4096).decode('latin1', 'replace').split('\r\n', 1)[0]
        sk.close()
        check('S10 oversize body 413 (never read)', ' 413 ' in hdr, hdr)
        s, h, _ = req('GET', '/login.html')
        check('S11 security headers on static',
              h.get('X-Content-Type-Options') == 'nosniff' and h.get('X-Frame-Options') == 'DENY')
        s, h, _ = req('GET', '/api/bootstrap')
        check('S12 security headers on API',
              h.get('X-Content-Type-Options') == 'nosniff' and h.get('X-Frame-Options') == 'DENY')

        # ---------- security: sessions ----------
        req('POST', '/api/save', cookie=admin, body={
            'meta': {'by': 'qa', 'ts': 't', 'fp': 'f'},
            'huntflow_users': json.dumps([
                {'name': 'admin', 'role': 'admin', 'tenant': 'demo', 'passHash': 'hf-set'}])})
        check('S13 deleted user session dies', req('GET', '/api/bootstrap', cookie=bob)[0] == 401)
        conn = sqlite3.connect(db)
        old = 'oldtok' + 'b' * 40
        conn.execute('insert into sessions values (?,?,?)', (old, 'admin', time.time() - 31 * 86400))
        conn.commit()
        conn.close()
        check('S14 expired session 401', req('GET', '/api/bootstrap', cookie=old)[0] == 401)
        check('Q29 logout 200', req('GET', '/api/logout', cookie=bob)[0] == 200)
        check('Q30 post-logout 401', req('GET', '/api/bootstrap', cookie=bob)[0] == 401)

        # ---------- functional: factory reset (destructive — last on this instance) ----------
        s, _, _ = req('POST', '/api/reset', cookie=admin, body={
            'meta': {'by': 'qa', 'ts': 't', 'fp': 'f'},
            'huntflow_hunts': json.dumps([{'id': 'H-reset', 'tenant': 'demo', 'subject': 'r',
                                          'status': 'open', 'rev': 2,
                                          'lastEdit': {'by': 'qa', 'ts': '2026-12-01T00:00:00'}}])})
        check('Q31 factory reset 200', s == 200)
        check('Q32 reset wiped sessions', req('GET', '/api/bootstrap', cookie=admin)[0] == 401)
        s, h, _ = req('POST', '/api/login', {'name': 'admin', 'passHash': ADMIN_SHA})
        check('Q33 re-login after reset (reseeded)', s == 200)
        _, _, b = req('GET', '/api/bootstrap', cookie=cookie_of(h))
        d = json.loads(b)
        check('Q34 reset state adopted',
              [x['id'] for x in json.loads(d.get('huntflow_hunts', '[]'))] == ['H-reset']
              and [u['name'] for u in json.loads(d.get('huntflow_users', '[]'))] == ['admin'])

        # ---------- security: slow read (typer) — expect close at the 30 s handler timeout ----------
        sk = socket.create_connection(('127.0.0.1', PORT), timeout=5)
        sk.sendall(b'POST /api/login HTTP/1.0\r\nContent-Type: application/json\r\n'
                   b'Content-Length: 1000000\r\n\r\n{"na')
        sk.settimeout(38)
        t0 = time.time()
        try:
            got = sk.recv(4096)
            check('S15 slow body handled by server', True,
                  'waited %.0fs, got %r' % (time.time() - t0, got[:40]))
        except socket.timeout:
            check('S15 slow body handled by server', False,
                  'waited %.0fs — server never responded' % (time.time() - t0))
        except OSError:
            check('S15 slow body handled by server', True, 'waited %.0fs (connection reset)' % (time.time() - t0))
        finally:
            sk.close()

        # ---------- security: drip (the S15 stall's evasive twin) — a byte every ~29 s
        # (always under the 30 s per-socket timeout) keeps each read alive, so only the
        # 60 s whole-body deadline can stop it: bytes at t=0/29/58, then one past 60 ----------
        sk = socket.create_connection(('127.0.0.1', PORT), timeout=5)
        sk.sendall(b'POST /api/login HTTP/1.0\r\nContent-Type: application/json\r\n'
                   b'Content-Length: 1000\r\n\r\na')
        sk.settimeout(3)
        for pause, piece in ((29, b'b'), (29, b'c'), (4, b'd')):     # t=0, 29, 58, 62
            time.sleep(pause)
            sk.sendall(piece)
        t0 = time.time()
        got = b''
        while b'\r\n\r\n' not in got and time.time() - t0 < 10:
            try:
                part = sk.recv(4096)
            except socket.timeout:
                break
            if not part:
                break
            got += part
        sk.close()
        check('S19 drip body 408 at deadline', b' 408 ' in got,
              'waited %.0fs, got %r' % (time.time() - t0, got[:40]))

    finally:
        proc.kill()
        shutil.rmtree(tmp, ignore_errors=True)

    # ---------- security: rate limit (second instance, so the main one stays usable) ----------
    proc2, tmp2 = boot(PORT2)
    try:
        b2 = 'http://127.0.0.1:%d' % PORT2
        codes = [req('POST', '/api/login', base=b2,
                     body={'name': 'admin', 'passHash': '0' * 64})[0] for _ in range(10)]
        check('S16 ten failures 401', all(c == 401 for c in codes), str(codes))
        check('S17 eleventh locked 429',
              req('POST', '/api/login', base=b2, body={'name': 'admin', 'passHash': '0' * 64})[0] == 429)
        check('S18 correct password also locked 429',
              req('POST', '/api/login', base=b2, body={'name': 'admin', 'passHash': ADMIN_SHA})[0] == 429)
    finally:
        proc2.kill()
        shutil.rmtree(tmp2, ignore_errors=True)

    print('%d checks, %d failed' % (RAN, len(FAILS)))
    if FAILS:
        print('FAILED: %s' % ', '.join(FAILS))
        sys.exit(1)
    print('QA OK')


if __name__ == '__main__':
    main()
