"""Self-check for the modules/ registry: merge + snapshot invariants on a
throwaway DB. Stdlib only, no network, no files outside a temp dir.
Run: python -I test_modules.py
"""
import hashlib
import json
import os
import sqlite3
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import server
from hfpass import verify_pw

SHA = hashlib.sha256(b'pw-test').hexdigest()


def main():
    tmp = os.path.join(tempfile.mkdtemp(prefix='hf-test-'), 't.db')
    conn = sqlite3.connect(tmp)
    conn.row_factory = sqlite3.Row
    conn.executescript(server.DDL)
    users, hunts, refs = (server.MODULE_BY_KEY[k] for k in
                          ('huntflow_users', 'huntflow_hunts', 'huntflow_refs'))

    # users: PBKDF2 wrap; 'hf-set'/junk never wipe; no silent demotion
    users['merge'](conn, [{'name': 'alice', 'role': 'manager', 'tenant': 't1', 'passHash': SHA},
                          {'name': 'admin', 'role': 'admin', 'tenant': 'demo', 'passHash': None}])
    (h,) = [r[0] for r in conn.execute('select pass_hash from users where name = ?', ('alice',))]
    assert h.startswith('pbkdf2$') and verify_pw(h, SHA), 'hash not wrapped / not verifiable'
    users['merge'](conn, [{'name': 'alice', 'passHash': 'hf-set'},
                          {'name': 'admin', 'role': 'admin', 'tenant': 'demo', 'passHash': 'junk'}])
    r = dict(conn.execute('select role, pass_hash from users where name = ?', ('alice',)).fetchone())
    assert r['role'] == 'manager', 'push without role must keep the stored role'
    assert r['pass_hash'] == h, 'hf-set must keep the stored hash'
    (a,) = [x[0] for x in conn.execute("select pass_hash from users where name = 'admin'")]
    assert a is None, 'junk passHash must not be stored'

    # users: GC of deleted rows; admin never GC'd
    users['merge'](conn, [{'name': 'alice', 'passHash': 'hf-set'},
                          {'name': 'dave', 'passHash': None},
                          {'name': 'admin', 'passHash': None}])
    users['merge'](conn, [{'name': 'alice', 'passHash': 'hf-set'},
                          {'name': 'admin', 'passHash': None}])
    names = [r[0] for r in conn.execute('select name from users')]
    assert 'dave' not in names, 'deleted user must be GC-ed'
    assert 'admin' in names, 'admin must never be GC-ed'

    # hunts: union by id, strictly-newer rev wins, stale rev rejected
    hunts['merge'](conn, [{'id': 'H1', 'subject': 's1', 'rev': 3}])
    hunts['merge'](conn, [{'id': 'H1', 'subject': 'stale', 'rev': 2},
                          {'id': 'H2', 'subject': 's2', 'rev': 5}])
    subj = {r[0]: r[1] for r in conn.execute('select id, subject from hunts')}
    assert subj == {'H1': 's1', 'H2': 's2'}, 'stale rev must not overwrite'

    # refs: per-kind map sync with per-name GC
    refs['merge'](conn, {'tactic': [{'name': 'A', 'desc': 'a1'}, {'name': 'B', 'desc': 'b1'}]})
    refs['merge'](conn, {'tactic': [{'name': 'B', 'desc': 'b2'}]})
    rows = {r[0]: r[1] for r in conn.execute('select name, descr from refs where kind = ?', ('tactic',))}
    assert rows == {'B': 'b2'}, 'dropped name must be GC-ed, updated one kept'

    # core wiring: flags round-trip through merge_snapshot/snapshot; no raw hash on the wire
    server.CONN = conn
    server.merge_snapshot({'huntflow_seed': 'true'})
    snap = server.snapshot()
    # 'true' -> json true -> sqlite 1 -> '1' (same normalization as the original)
    assert snap['huntflow_seed'] == '1', 'flag lost in merge/snapshot'
    for u in json.loads(snap['huntflow_users']):
        assert u['passHash'] in ('hf-set', None), 'raw hash must not leave the DB'

    print('MODULES OK')


if __name__ == '__main__':
    main()
