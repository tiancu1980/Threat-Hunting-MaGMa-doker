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
- **Net-new in the QA phase (not in the original build plan)** — R10 content-negotiated
  branded error pages, R11 admin branding (org name + logo, survives factory reset),
  and the C1 stale-session redirect guard in `login.html`. All three added during the
  2026-11-25 QA pass; see QA-FINDINGS.md.

## Residual risks (also in README)

- Plain HTTP: SHA-256(pw) and all data travel unencrypted — private/LAN only,
  do not expose 8080 to the internet.
- Merges are rev-wins per record; no field-level merge (same as the original).
- Container runs as root; acceptable for a private single-user deployment.
- Docker Desktop not auto-started after reboot → `docker start huntflow`.

## QA & security (2026-11-25, plan approved)

Test target: disposable `huntflow-qa` container (port 8090, anonymous `/data`
volume) — the running `huntflow` + `huntflow-data` are never mutated by QA.
Rules: max 2 agents at a time, one task per agent, agents READ-ONLY on the repo.

| # | Task | Status | Result |
|---|------|--------|--------|
| Q0 | QA container `huntflow-qa` on :8090 (fresh volume) | done | running, fresh DB (admin, 0 hunts) |
| Q1 | A1 server audit (scout, read-only): authn/authz/merge/traversal/DoS/headers | done | verified vs code: 7 real findings (S1-S7, 2 high) + 8 rejected false positives → QA-FINDINGS.md §1 |
| Q2 | A2 client audit (scout, read-only): XSS surface, storage, hashPw, ?v= refs | done | verified vs code: no exploitable XSS — every data-derived `innerHTML` escapes via esc()/E(); no eval/Function/document.write; sales:220 unescaped lookup is a hardcoded constant; ?v= consistent (js 8 / css 6); A2 noise rejected → QA-FINDINGS.md §2 |
| Q3 | B1 black-box API attack (terminal) vs :8090 only — after A1/A2 | done | B1 agent failed to hand back twice (empty transcript) → matrix re-run in main session vs a freshly recreated `huntflow-qa`: **S1 CONFIRMED (self-elevation + admin takeover + role demotion), S2 CONFIRMED (oracle 200 on another user's pw), S3/S4/S5/S6 CONFIRMED; unauthed 4/4 401, forged token 401, reset 403 for non-admin; new S8 (role default 'analyst' demotion) → QA-FINDINGS.md §3 |
| Q4 | B2 functional browser QA (browser) vs :8090 — after Q3 (shared state) | done | all 10 steps pass (QA-FINDINGS.md §4): 12-page walk 0 console errors; user create + 2-context login; change-pw cycle (wrong current / weak-blocked / success / old rejected / new accepted); analyst hunt edit; two-tab propagation ≤1 poll cycle; export 10 keys/57 hunts; factory reset → 57 hunts + bob deleted + admin/admin; fresh-context bootstrap 401; only console error = expected 401 after bob deleted |
| Q5 | `QA-FINDINGS.md` consolidated (severity/file:line/evidence/action) | done | §1 server (S1-S8), §2 client (no XSS), §3 B1 matrix, §4 B2, remediation plan R1-R9 + recommendations, retesting plan (6 stages), best-practices checklist |
| Q6 | Triage + safe fixes (main session) + re-run negative tests | done | all R1–R8 applied + re-verified; R9 healthcheck; + R10 branded errors, R11 branding (user requests), C1 redirect-loop fix (found in retest). Restest: retest1.py **35/35**, R5 3/3, restart persistence pass, R9 `healthy`, C1 ghost→1 bootstrap hit (was ~16 req/s), B2 re-run 12 pages 0 console errors + user create/login + hunt edit/propagation + factory reset (branding survives). Image rebuilt, `huntflow-qa` recreated → QA-FINDINGS.md "Restest results" |
| Q7 | Re-verify: E2E on real container, remove `huntflow-qa` | done | real container post-migration: page 200, unauthed bootstrap 401, login admin→`badpass` / ghost→`unknown` (correct), 57 hunts served from `huntflow-data` (WAL, `HF_DB=/data/huntflow.db`); `huntflow-qa` removed, only `huntflow` on 8080 |
| Q8 | Git commit (ReaverVision, no Co-Authored-By) | done | f6b7aca = fixes R1–R11 + C1; second commit = migration + upgrade-persistence docs (below) |

## Data migration + upgrade persistence (2026-11-25)

The 57 real hunts were in a **local** host `huntflow.db` (WAL mode) while the
`huntflow-data` volume held a near-empty copy — two diverged stores. Promoted the
local data into the volume so the container is the single source of truth. A
named volume already survives rebuilds; these rows + the Deploy/Upgrading notes
make that explicit.

| # | Task | Status | Result |
|---|------|--------|--------|
| M1 | Promote local WAL `huntflow.db` → `huntflow-data` volume | done | `PRAGMA wal_checkpoint(TRUNCATE)` → standalone 90 KB copy (57 hunts); verify-before-swap (asserted 57); old volume DB kept as `/data/huntflow.old.bak` |
| M2 | Kill 3 stray host `server.py` procs; recreate `huntflow` from fixed image | done | single container on `0.0.0.0:8080`, healthy, serving the migrated 57 hunts |
| M3 | Document upgrade persistence (README §Upgrading + here) | done | named volume survives `build`/`rm`/recreate; never `docker volume rm huntflow-data`; WAL-safe backup one-liner |
| M4 | Versioned, idempotent schema migration in code — `SCHEMA_VERSION` + `migrate()` keyed on `PRAGMA user_version` | done | runs on **every** startup, no-op when current; fresh-DB idempotency test green (0→1, 9 tables, admin, then no-op); production stamped 0→1 (57 hunts), no-op restart confirmed (stays 1 / 57) |
| M5 | Docs — `CLAUDE.md` §Schema & migrations (add-a-migration recipe) + README §Upgrading pointer | done | `CLAUDE.md` is gitignored (local, per project rule) so it ships to this machine only; README pointer + in-code comments carry it to any clone |
| M6 | Git commit (ReaverVision, no Co-Authored-By) | done | new commit on top of 3b88c62: `server.py` migration + `README.md` + `PLAN.md`; `CLAUDE.md` left out (ignored) |

## Deploy

First deploy (fresh volume → first run **admin / admin**):

```
docker build -t huntflow .
docker run -d --name huntflow -p 8080:8080 -v huntflow-data:/data huntflow
```
→ http://localhost:8080 (or http://<machine-ip>:8080 from the LAN).

**Upgrading (data survives):** the `huntflow-data` named volume is decoupled from
the container and image — it survives rebuild and `docker rm`. Re-run the `run`
line against the **same volume name**; your hunts and accounts come back. Never
`docker volume rm huntflow-data` (that, and `volume prune` / Desktop reinstall,
are the only ways data is lost). Back up first (WAL-safe, one file, no downtime):

```
docker exec huntflow python -c "import sqlite3; c=sqlite3.connect('/data/huntflow.db'); c.execute('PRAGMA wal_checkpoint(TRUNCATE)'); c.close()"
docker cp huntflow:/data/huntflow.db .\huntflow-backup.db
```

See README.md §Upgrading.
