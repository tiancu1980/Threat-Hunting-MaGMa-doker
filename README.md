# HuntFlow Web — self-contained Docker deployment

The HuntFlow threat-hunting app (a copy of `th-magma-public`) in one container:
a stdlib-only Python server + SQLite database (single source of truth). No
host installation: `docker run` → open a browser.

## Deploy

```
docker build -t huntflow .
docker run -d --name huntflow -p 8080:8080 -v huntflow-data:/data huntflow
```

Open `http://localhost:8080` (or `http://<machine-ip>:8080` from the LAN).
Plain HTTP only — there is no TLS in this deployment.

First run: **admin / admin** — change the password right away (topbar → Change
password). Every other account is created by an admin (Admin → Users & roles)
with a policy password.

## Data

Everything lives in one SQLite file on the `huntflow-data` **named volume**:
`/data/huntflow.db` — hunts, users, tenants, SLAs, SDM assignments, references,
presence, flags. The database runs in WAL mode (a `-wal`/`-shm` pair sits beside
the main file); see Upgrading for how to back it up safely.

## Upgrading (data survives)

The `huntflow-data` named volume is decoupled from the container and the image:
it survives `docker build` and `docker rm huntflow`. To upgrade, rebuild and
re-run against the **same volume name** — your hunts and accounts come straight
back:

```
docker build -t huntflow .
docker rm huntflow          # removes the container only, not the volume
docker run -d --name huntflow -p 8080:8080 -v huntflow-data:/data huntflow
```

Data is lost **only** if the volume itself is removed: never `docker volume rm
huntflow-data`, and be careful with `docker volume prune` / `docker system
prune -a` and a Docker Desktop reinstall — each can drop it.

Schema changes ride along automatically: on every start the server runs an
idempotent, versioned migration (`PRAGMA user_version`), so new features that
reshape the schema upgrade the existing DB in place — no manual step. How to add
one: `CLAUDE.md` §Schema & migrations.

Backup before you upgrade (WAL-safe, one file, no downtime):

```
docker exec huntflow python -c "import sqlite3; c=sqlite3.connect('/data/huntflow.db'); c.execute('PRAGMA wal_checkpoint(TRUNCATE)'); c.close()"
docker cp huntflow:/data/huntflow.db .\huntflow-backup.db
```

## Without Docker (local test)

```
python server.py
```
serves the identical app on `0.0.0.0:8080` with the DB at `./huntflow.db`.

## If th-magma-public changes

This folder is a snapshot. Re-copy the 12 `.html` files, `css/`, `js/` and
`data/` from `../th-magma-public` into this folder, bump `js/app.js?v=` in every
page, rebuild. The original folder is never modified.

## Limitations

- **Plain HTTP only.** Login works from any origin: the password hash is
  SHA-256 computed in the browser, via Web Crypto in secure contexts
  (`localhost`, HTTPS) and via a built-in pure-JS SHA-256 fallback elsewhere.
  The hash travels unencrypted, so treat this as a private/LAN app — don't
  expose port 8080 to the internet.
- Merges are per-record **rev-wins** (same semantics as the original sync): two
  people saving the same hunt, the later save wins; if a pull superseded your
  unsaved drawer edits you get a warning toast. No field-level merge.
- Passwords: the browser sends `SHA-256(pw)` over the wire (client format
  unchanged); at rest the DB stores per-user salted **PBKDF2-SHA256** — never a
  bare hash.
- Sessions: 30-day expiry checked in real time on every request; logout clears
  the current browser's cookie only.
- The app copy is one-way: changes made here do not flow back to
  `th-magma-public`.
