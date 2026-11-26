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

## Import / export / factory-reset verification (2026-11-25)

Confirmed the three admin data controls still work on the rebuilt image
(versioned-migration `migrate()` + `SCHEMA_VERSION`). Tested on two disposable
containers (`hf-qa-api` :8090, `hf-qa-ui` :8091, fresh volumes) — the live
`huntflow` + `huntflow-data` were never touched.

| # | Check | Path | Result |
|---|-------|------|--------|
| V1 | Export | `d-export` / `GET /api/bootstrap` | PASS — 10 dataKeys, 57 hunts, admin + demo tenant present |
| V2 | Import | `d-import` / `POST /api/save` | PASS — mutated hunt merged back on re-export (status + comment) |
| V3 | Factory reset (real UI) | `d-reset` browser button | PASS — 57 hunts + DEMO tenant restored, admin re-login OK, `pass_hash` = real PBKDF2 (len 111) |
| V4 | Factory reset (synthetic API) | `POST /api/reset` with the server's own bootstrap snapshot | reveals a latent edge (below) — **not** a UI path |
| V5 | Cleanup | remove QA containers + volumes | done — only `huntflow` + `huntflow-data` remain; 5 stray test files removed |

**V4 — latent edge (not a live bug).** The real `d-reset` (admin.html:397)
calls `App.wipe()` then `App.seed()`; the re-seed is **hunts + tenant only, no
users key**, so the reset payload carries **no `huntflow_users`**. The server
wipes the users table, `count(users)==0`, so `startup_seed()` re-creates
**admin/admin** with a real PBKDF2 hash → reset always lands in a working state
(V3). My synthetic test instead posted the server's own snapshot (which carries
`huntflow_users=[{admin,'hf-set'}]`); a wipe-first reset then re-creates that
user from the `hf-set` marker with a **NULL password**, and `count(users)==1`
skips the `startup_seed()` safety net → login returns `nopass`. This payload is
not producible by any UI button (import uses `/api/save`, which keeps the stored
hash). Flagged as a **hardening opportunity only**: if a reset ever carries users
whose hash ends up NULL, re-seed the default instead of leaving them locked out.
No code change applied — outside "confirm it works," needs sign-off.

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

## Multi-tenant portfolio & per-customer runs (2026-11-25)

Feature: cross-customer **portfolio** backlog; one hunt **run separately per customer**
(Option B: a template/origin hunt + per-customer clones via a new `templateId` field);
a distinct **Risk (KRI)** tier; initiate + new-hunt for any accessible customer. **Full QA
of the new feature + full regression that all existing features still work** (user
requirement). Design: `docs/superpowers/specs/2026-11-25-multi-tenant-portfolio-design.md`.
Option B = **no schema migration, no server change, KPI engine untouched** (`templateId`
rides in the hunts `data` blob; a hunt with none is its own one-customer template).

| # | Task | Status | Result |
|---|------|--------|--------|
| D1 | Design doc (A/B, data model, portfolio, KRI, access, two-gate QA, persistence+sync) | done | **approved by user 2026-11-26** ("go ahead"). Builder-check §16 + persistence §17 in the design. Implementation plan written: `docs/superpowers/plans/2026-11-25-multi-tenant-portfolio.md` (5 tasks, self-reviewed: spec coverage + types + Review Focus #1 pinned to Task 3) |
| D2 | Build — `app.js` helpers + `backlog`/`new-hunt`/dashboard edits | done | T1 data-layer (`6fe0d3a`: `nextHuntId`/`accessibleTenants`/`groupPortfolio`/`cloneHunt`/`kri` + `?v=11`); T2 new-hunt customer picker (`f842c7b`); T3 cross-customer **portfolio backlog** (`82dbe50`: group by effective `templateId`, initiate-to-clone with dedupe guard, per-customer scope, SDM-scoped via `accessibleTenants`) — verified: grouping, clone round-trip 60→61, dedupe→null; T4 **Risk (KRI) tier** — card on index/manager/sdm (fed by `App.kri` over the page's selected scope) + manager per-customer Incidents/Vulns/Dwell columns — verified in-browser: card == `App.kri` (all-scope [0,0,194], single-scope [0,0,0]), per-customer cells == `App.kpis` == `App.kri([t])` on all 3 rows, 0 console errors on all 3 pages |
| D3 | QA Gate 1 — new feature (throwaway container) | done | all on `huntflow-qa` :8090 (fresh volume, 58 hunts, 0 console errors): **clone/initiate** via pinit → `HUNT-2026-001` (own id/tenant/metrics, `templateId=AO-COL-01`, proposal/approved) + full lifecycle → finalized (runs 1, 3 inc / 5 vuln / 40 dwell, rev 6); **dedupe** → `App.cloneHunt` returns null, pinit buttons 57→56; **portfolio** "N of M customers" grouping; **KRI** card == `App.kri` == manual sum (all-scope [3,5,191], ACME [3,5,40] == `App.kpis` == `App.kri([acme])`); **access** real SDM login scoped to assigned customers (no demo leak); **multi-client sync** ≤1 poll rev-wins (isolated context advanced rev 5→6); **persistence** — `docker restart` keeps all 58 hunts + clone intact (rev 6, comment), export→import round-trip idempotent (8 keys, 58 hunts, clone survives, `mergedTs` advances), unauthed bootstrap 401 |
| D4 | QA Gate 2 — full regression (all existing features) | done | all on `huntflow-qa` :8090: **12-page walk** (index/manager/sdm/sales/hunts/attack/new-hunt/references/calculator/admin/backlog/login) 0 console errors; **new-hunt customer picker** present + populated (3 customers); **backlog portfolio** grouping intact (2-of-3 + 1-of-3, 113 pinit in all-scope); **login** valid (admin, SDM) + wrong-pw rejected `401 badpass`, unknown user `401 unknown`, no session issued; **import/export** round-trip idempotent (D3); **per-customer KPI** parity (manager cells == `App.kpis` == `App.kri([t])`); **hunt lifecycle** (proposal→refining→finalized via the clone); **two-tab/multi-client** propagation ≤1 poll rev-wins (D3); **factory reset** (real UI + confirm) → 57 hunts + admin/admin (real PBKDF2), QA data wiped, re-login OK |
| D5 | Live deploy — back up volume → rebuild → re-verify happy path | done | WAL-safe backup of `huntflow-data` → standalone 90 KB copy (57 hunts, 1 user, `integrity_check` ok, schema v1) at `%TEMP%\huntflow-backup\huntflow-backup.db` (WAL checkpointed TRUNCATE first). Live `huntflow` was `Exited(255)` — stopped externally (Docker Desktop), **not** an app crash (last log lines normal: unauth bootstrap + 2 login-fail, no traceback). Rebuilt image (all layers CACHED — content-verified it already carries T1–T4: `groupPortfolio`/`cloneHunt`/`kri` in app.js, `data-kri` on index/sdm/manager, `initiate` in backlog, customer picker in new-hunt) → `docker rm huntflow` (was stopped) → `docker run -d --name huntflow -p 8080:8080 -v huntflow-data:/data huntflow`. Re-verified: container Up(healthy) :8080; **57 hunts** served (real `huntflow-data`, not seed); unauth bootstrap **401**; admin login **200**+`hf_session` cookie; **backlog** renders full portfolio (57 hunts, each "1 of 1 customers", `initiate` buttons, SYNC stamp); **dashboard KRI** card = Risk KRI (0/0/0 — correct, all 57 DEMO hunts `refining`, no runs yet); **0 console errors** on backlog + dashboard. `huntflow-data` volume never removed |
| D6 | Git commit (ReaverVision, no Co-Authored-By) | done | `docs/` (design + implementation plan; typo `proosedBy`→`proposedBy` fixed) + `PLAN.md` (D1–D6) committed as ReaverVision / 41986941+tiancu1980 noreply, **no Co-Authored-By**. Feature code (`js/app.js` + `backlog`/`new-hunt`/`index`/`manager`/`sdm.html`) already committed T1–T4 (`6fe0d3a`→`2aada2f`). Working tree clean. No remote → no push

## Documentation (2026-11-26)

User request: rewrite the docs for the shipped feature, and add a bugs section
+ a future-developments (roadmap) section to the repo. Both new sections live
in `README.md` (the one user-facing doc); the fixed S1–S8 vulns stay in
`QA-FINDINGS.md`, not re-listed as open bugs. No code change — docs only.

| # | Task | Status | Result |
|---|------|--------|--------|
| DOC1 | Rewrite `README.md`: multi-tenant portfolio (backlog, initiate-to-clone via `templateId`, per-customer KPI/KCI/KRI, Risk (KRI) tier, aggregated role dashboards) + **Known issues** + **Roadmap** (SIEM, AI-driven hunting, recurrent-task automation, AI-model connections, MCP deployment, webhook) | done | full rewrite; Deploy/Data/Upgrading/local-test preserved verbatim; limitations folded into Known issues; committed as ReaverVision, no Co-Authored-By, no remote → no push | |

## Publish to GitHub (2026-11-26)

User request: push the repo to a **private** GitHub repo + create "the version".
The repo is **deploy-complete** — a fresh `docker build` + `docker run` from git
alone reproduces the full app with all factory data. Every Dockerfile COPY input
is tracked (`server.py`, 12 `.html`, `css/`, `js/` incl. `js/seed-hunts.js` which
holds the 57 hunts, `data/`, `LICENSE`); the db is **runtime state** (on the
`/data` volume, created at boot by `startup_seed()` admin+demo plus the client
seed), **not** a build input, so it is correctly gitignored and not committed.
Confirmed factory-only, no production data, no credentials: live db = 1 user
(`admin`), 1 tenant (`DEMO`), 57 hunts; `config/` empty; `*.db`/`config/`/
`CLAUDE.md`/`.claude/` all gitignored and absent from git.

| # | Task | Status | Result |
|---|------|--------|--------|
| PUB1 | Push `main` (8614d2d + full history) to a private repo | done | added `origin` = `https://github.com/tiancu1980/huntflow-web.git` (HTTPS — no SSH key on this box; GCM cached credential, no browser prompt) → `git push -u origin main` = `* [new branch] main -> main`. Pre-push gate: tree clean, all deploy inputs tracked, no db/config/.env/CLAUDE in git. Repo created **private** via GitHub MCP (id 1473183775) |
| PUB2 | Create + push the version tag | done | annotated **`v1.0.0`** on `8614d2d` (matches `pyproject.toml` `version = "1.0.0"`), tagger ReaverVision / 41986941+tiancu1980 noreply, no Co-Authored-By line → `* [new tag] v1.0.0 -> v1.0.0`. Verified on GitHub: `main` carries every file; `v1.0.0` points at `8614d2d` |
