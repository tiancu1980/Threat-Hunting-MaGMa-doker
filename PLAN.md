# huntflow-web — plan tracker

Goal: HuntFlow (copy of `../th-magma-public`) as a standalone Docker app —
`docker run` → browser → use. SQLite in the container is the single source of
truth. **Plain HTTP, no TLS** (user decision, 2026-11-25 — supersedes the
original plan's Caddy/8443/TLS sections).

| # | Task | Status | Result |
|---|------|--------|--------|
| 1 | Folder + app copy (12 html, css/, js/, data/, LICENSE) | done | original untouched; `?v=8` bump in place |
| 2 | `server.py` — static + API + SQLite + PBKDF2 + 2-row seed | done | 6 routes, 30-day real-time session check |
| 3 | `js/app.js` — server-backed data layer | done | deviates from plan: real localStorage kept as **server cache** (no instance-method patching/canary); `hydrate()` force-pull on boot, ~300 ms debounced push, 60 s poll, rev-wins union + conflict toast |
| 4 | `login.html` API login | done | works over plain HTTP — pure-JS SHA-256 fallback in `hashPw` (crypto.subtle is undefined in non-secure contexts) |
| 5 | `admin.html` (dataKeys / import push / factory reset) | done | 3 edits as planned |
| 6 | Two-tab propagation (≤60 s poll) | done | verified in browser |
| 7 | All 12 pages as admin | done | walk complete |
| 8 | `Dockerfile` — one container, one process | done | **no Caddy** (dropped per user); python:3.12-slim, `0.0.0.0:8080`, volume `/data`. Bug found + fixed: `COPY css js data ./` flattened asset dirs → pages 404'd `js/app.js`; now `COPY css/ ./css/` etc. |
| 9 | Container E2E | done | page 200 HuntFlow; unauthed bootstrap 401; login admin/admin → 200 + hf_session; authed bootstrap → admin; wrong password 401; DB at rest `pbkdf2$200000$…` (0 hunts); `docker restart` → still 200 — **5/5 twice** |
| 10 | Browser verification | done | `sha256Hex("abc")` = FIPS vector; matches `crypto.subtle` for 20- and 200-char inputs; in-app login admin/admin → Backlog renders all 57 hunts |
| 11 | PLAN.md + git init/commit | done | this file; commit as ReaverVision |
| — | LAN second-machine check | skipped | substituted by host + in-container checks; plain HTTP needs no cert acceptance, so nothing transport-specific is left untested |

## Known deviations from the approved plan

- **No TLS / no Caddy** — user: "we do not need tls or https". Single port 8080,
  plain HTTP, LAN access over plain HTTP. Login fixed for non-secure contexts
  with the pure-JS SHA-256 fallback.
- **Client** — plan called for patching localStorage instance methods + canary
  banner; shipped simpler: localStorage is a cache of the server, every write
  pushes, every boot hydrates. Same guarantees for this deployment.
- **hunts table** — hybrid: named columns for the ~35 known fields + `data` JSON
  column for anything else (lossless round-trip, no per-field migration).

## Residual risks (also in README)

- Plain HTTP: SHA-256(pw) and all data travel unencrypted — private/LAN only,
  do not expose 8080 to the internet.
- Merges are rev-wins per record; no field-level merge (same as the original).
- Container runs as root; acceptable for a private single-user deployment.
- Docker Desktop not auto-started after reboot → `docker start huntflow`.

## Deploy

```
docker build -t huntflow .
docker run -d --name huntflow -p 8080:8080 -v huntflow-data:/data huntflow
```
→ http://localhost:8080 (or http://<machine-ip>:8080 from the LAN), admin/admin.
