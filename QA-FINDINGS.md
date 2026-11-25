# huntflow-web — QA & security findings (2026-11-25)

Sources: A1 (server.py audit), A2 (client audit), B1 (black-box API), B2 (functional
browser). Every finding was re-verified against the code by the main session before
being listed — agent output is untrusted until verified. Severity: critical/high/medium/low/info.

## 1. Server (server.py) — audited A1, verified by main session

| ID | Sev | file:line | Finding | Evidence | Action |
|---|---|---|---|---|---|
| S1 | high | server.py:249-264 | No role gate on `/api/save` merge: a non-admin (e.g. analyst) can push a `huntflow_users` list with any role/tenant for any user, and can set any user's `passHash` (any 64-hex is re-wrapped) → self-elevation to admin and takeover of any account | `merge_snapshot` takes keys from any authenticated user; `merge_users` (153-177) writes role/tenant/passHash with no caller check. **Live-confirmed (B1 §3/5a-5e)**: ana self-elevated to admin, took over the admin account, demoted admin's role, added tenant `evil` | Fix (safe): non-admin pushes of `huntflow_users`/`huntflow_tenants` are dropped; only admin manages identity data |
| S2 | high | server.py:405-406 | `/api/chkpass` is a password oracle over **any** username: it validates the body's `name`+`passHash` against the DB, not against the session user — any logged-in user can test hashes for other accounts | `do_POST` → `_login(data, chk_only=True)` with `name = data.get('name')` (355). **Live-confirmed (B1 §3/5f)**: ana chkpass on admin's real password → 200 | Fix (safe): reject when `name != session user` (403) |
| S3 | medium | server.py:339-344 | `_read_json` has no Content-Length cap → memory DoS with a huge POST body | `self.rfile.read(length)` uncapped | Fix (safe): cap 5 MiB → 413 |
| S4 | medium | server.py:423-441 | `_static` serves **every** file in the app dir, including `server.py` itself (`GET /server.py` → 200, source disclosure) | containment check passes; no extension filter | Fix (safe): extension allowlist (.html/.css/.js/.json/.svg/.png/.ico/.woff2) → 404 otherwise |
| S5 | medium | server.py:398-399 | No rate limit on `/api/login` → online brute force over the LAN | no failure tracking anywhere | Fix (safe): in-memory per-IP fail window (10 fails/5 min → 429, 5 min lock) |
| S6 | low | server.py:328-337 | No `X-Content-Type-Options: nosniff` / `X-Frame-Options: DENY` on any response | `_json`/`_static` headers | Fix (safe): add both headers. CSP skipped — pages use inline scripts; a CSP would break the app (documented) |
| S7 | info | server.py:443-444 | `log_message` fully suppressed — login success/failure and 401/403 are invisible to the operator | `pass` | Fix (safe): minimal auth-event logging to stderr (visible in `docker logs`) |
| S8 | high | server.py:174 | `merge_users` upsert defaults a **missing** `role` key to `'analyst'` (`u.get('role', 'analyst')`) — pushing `{name:'admin', passHash:…}` without a role **demotes admin to analyst**; same for any user | **Live-confirmed (B1 §3/5b)**: after ana's passHash push, DB shows `admin, role=analyst` | Fix (safe): when the `role` key is absent, keep the stored role (admin-path hygiene; remote case already closed by the S1 gate) |

Design notes (not defects, documented):
- No `Secure` cookie flag — impossible by design: plain HTTP is the only transport
  (user decision, no TLS); the browser would discard a Secure cookie over HTTP.
- Bootstrap returns all hunts regardless of role — tenant scoping is client-side,
  same as the original app; the deployment is single-tenant by design.
- Rejected A1 claims (verified false): token-format validation (token is a PK
  lookup, 121), passHash-None overwrite (164-170 keeps stored; `coalesce` can't
  clobber), `..` handling (segment check + realpath containment, 427-432),
  arbitrary `huntflow_*` keys (loop iterates `DATA_KEYS` only, 249), meta injection
  (parameterized, 276), timezone issue, missing mergedTs (288).

## 2. Client (app.js + 12 pages) — audited A2, verified by main session

**No exploitable client-side XSS found.** Every `innerHTML` site that
interpolates hunt/tenant/user data goes through `esc()` (app.js:788) or a
page-local `E()` with the same entity map. Verified site by site:

| Site | Data | Verdict |
|---|---|---|
| hunts.html:301-311 (table rows), 65-105 (drawer: id/subject/l1/l2/status/due/date + finalize form values) | all hunt fields | escaped via `E()` — pass |
| backlog.html:102-107 via `item()` (58-72), 74-79 initiate drawer | hunt + tenant fields | escaped — pass |
| index.html:164-170, manager.html:250-255, sales.html:216-222, sdm.html:195-201 (recent lists) | hunt fields | escaped — pass |
| manager.html:232-246 (per-customer table), admin.html:248-257 (SLA table) | tenant name/id, SLA values | escaped — pass |
| app.js:537 cp-checks, 598 bar, 615 footer, 629 tenant dropdown, 759 nav | numeric / hardcoded labels / esc()'d tenant | pass |
| app.js:705 syncSt | `ts` = server ISO timestamp, sliced to HH:MM → digits and a colon only | low (server-generated, not user data) — no fix |

Notes (not defects, documented):
- sales.html:220 joins `App.L1_TO_TACTIC[h.l1]` unescaped, but the lookup is a
  hardcoded app constant — a crafted `h.l1` can at worst yield `—`; no
  user-controlled string reaches the output.
- No `eval`/`Function`/`document.write`/`insertAdjacentHTML` anywhere in
  app.js or the 12 pages.
- `hashPw`/`sha256Hex` (app.js:432-480): pure-JS fallback verified against FIPS
  vectors and `crypto.subtle` parity (earlier E2E); wire format is unsalted
  SHA-256 (documented limitation — server re-wraps with PBKDF2 at rest).
- `?v=` cache-busters consistent across all 12 pages (js `?v=8`, css `?v=6`).
- Rejected A2 claims (noisy report): bogus line references (e.g. "app.js:1000"
  in a ~900-line file) and unverified all-high severity rows — every one
  re-checked against the code; none survived beyond the rows above.

### Client functional finding (found during Q6 retest)

| ID | Sev | file:line | Finding | Evidence | Action |
|---|---|---|---|---|---|
| C1 | medium | login.html:40-46, app.js `hydrate()` | A stale localStorage `huntflow_user` (a user the server no longer accepts — after a factory reset or a wiped/lost session cookie) caused an **infinite redirect loop**: `login.html` saw `App.user()` truthy → `location.replace(landing)`; the app page's `hydrate()` then got 401 → `location.replace('login.html')` → the two pages oscillated, hammering `/api/bootstrap` at ~16 req/s | Observed live in the retest: a cookie-less tab with `huntflow_user='ghost'` bounced login↔app and the docker log showed a sustained ~16 req/s bootstrap storm (tens of thousands of requests over seconds) | **Fixed**: `hydrate()` returns a status string (`'ok'`/`'401'`/`'other'`/`'down'`); `login.html` awaits it and on `'401'` clears the stale `huntflow_user` and stays on the login form (no redirect). Re-verified: ghost tab stays on `login.html`, LS cleared, docker log shows exactly **1** unauthenticated bootstrap hit (was a storm) |

## 3. Black-box API (vs throwaway container `huntflow-qa` on :8090, fresh volume) — B1

Run 2026-11-25 (script `%TEMP%\huntflow-qa\matrix.py` + `oracle2.py`; the B1
agent failed to deliver its report twice, so the matrix was re-run directly in
the main session against a freshly recreated container — identical image,
fresh anonymous volume, admin/admin, 0 hunts).

| # | Test | Observed | Expected (current code) | Verdict |
|---|---|---|---|---|
| 1 | Unauthed: GET /api/bootstrap · POST /api/save {} · POST /api/reset {} · POST /api/chkpass | 401, 401, 401, 401 | all 401 | pass |
| 2 | Forged cookie `hf_session=forgedtoken123` → GET /api/bootstrap | 401 | 401 | pass (token = PK lookup) |
| 3 | Login admin/admin (sha256) | 200 + `hf_session` cookie | 200 + cookie | pass |
| 4 | Admin pushes `huntflow_users=[ana:analyst]`, then login ana/anapass | 200; 200 + cookie | 200; 200 | pass |
| 5a | **ana** pushes `huntflow_users=[{ana, role:'admin'}]` → bootstrap | 200; ana's role now **`admin`** | role stays `analyst` | **S1 CONFIRMED — self-elevation to admin is live** |
| 5b | **ana** pushes `huntflow_users=[{admin, passHash:sha256('attackerpw')}]` → login admin/attackerpw · login admin/admin | 200; **200** · 401 | 401; 200 | **TAKEOVER CONFIRMED — ana now logs in as admin; admin/admin no longer works.** Side effect: pushed record had no `role` key → admin's role forced to **`analyst`** (merge_users:174 default) — demotion in the same request |
| 5c | **ana** POST /api/reset | 403 | 403 (admin-only) | pass |
| 5d/e | **ana** pushes `huntflow_tenants=[{id:'evil'}]` → bootstrap | 200; tenant `evil` present | — | **S1 CONFIRMED — non-admin tenant push accepted** |
| 5f | **ana** chkpass `name=admin` with admin's real password (clean re-test after GC removed ana; ana recreated) | **200** (controls: self → 200, wrong hash → 401) | 403 self-only | **S2 CONFIRMED — password oracle over any username is live** |
| 6 | 10 rapid wrong logins | all 401 — no 429, no lockout | — | **S5 CONFIRMED — no rate limit** |
| 7 | Admin POST /api/save with ~6 MiB body | 200 (35-byte response) | — | **S3 CONFIRMED — no body cap** |
| 8 | GET `/server.py` · `/..%2fserver.py` · `//etc/passwd` · `/%2e%2e/app/server.py` · `/data/huntflow.db` | **200 `#!/usr/bin/env pytho…`** · 404 · 404 · 404 · 404 | all 404 | **S4 CONFIRMED — server source served at /server.py** (encoded/absolute traversal correctly rejected) |
| 9 | Headers on /login.html and authed /api/bootstrap | `X-Content-Type-Options`, `X-Frame-Options`, `CSP` all **absent**; Cache-Control no-cache/no-store | — | **S6 CONFIRMED** |

**New finding from the run** (added to §1 as S8):
- **S8 — high**: `merge_users` (server.py:174) defaults a missing `role` key to
  `'analyst'` on upsert — pushing `{name:'admin', passHash:…}` (no role)
  **demoted admin to analyst** live. Combined with S1, a non-admin can, in one
  request, take over any account *and* set/demote any role. The S1 role-gate
  fix (drop non-admin identity pushes) covers the remote case; the admin-path
  default is fixed to preserve the stored role when the key is absent.

Design note (documented, amplified by S1): a single-entry `huntflow_users` push
GCs every other non-admin user (server.py:175-177, merge.py semantics) — live
seen when ana's 5b push deleted ana herself (subsequent ana login → 401). The
client always pushes the full list, so this only bites external/buggy pushes;
closed along with S1.

### Live verdicts

- **S1 (role/tenant push) — CONFIRMED, worst case demonstrated**: non-admin
  self-elevated to admin, took over the admin account, demoted admin's role,
  added a rogue tenant.
- **S2 (chkpass oracle) — CONFIRMED**: ana validated admin's real password → 200.
- **S3 (no body cap) — CONFIRMED** (6 MiB accepted).
- **S4 (source served) — CONFIRMED** (`/server.py` → 200).
- **S5 (no rate limit) — CONFIRMED** (10/10 → 401, no lockout).
- Authn itself is sound: unauthed matrix 4/4 → 401, forged token → 401,
  `/api/reset` correctly 403 for non-admin.

DB end-state after the run (disposable container): users = `admin` (role
`analyst`, pbkdf2 hash), 0 hunts, tenants = `evil`. Container is reset/disposed
in Q7 — no trace in the real `huntflow` or `huntflow-data`.

## 4. Functional browser QA — B2

Run 2026-11-25 against `huntflow-qa` (:8090) via Chrome DevTools. Two
independent browser contexts: default context = analyst `bob`, isolated
context = admin. All state on the disposable container only.

| # | Test | Observed | Verdict |
|---|---|---|---|
| 1 | Admin login → backlog | 57 hunts render, topbar shows role/admin, **0 console errors** | pass |
| 2 | 12-page walk as admin (dashboard, manager, sales, sdm, hunts, backlog, view, references, calculator, admin, index, login) | all render with data, **0 console errors** | pass |
| 3 | Admin creates user `bob` (analyst, tenant demo, initial password) → bob logs in in a second context | bob session works; nav subset renders; tenant dropdown scoped to his tenant | pass |
| 4 | Change-password full cycle as bob | (a) wrong current → toast "Current password is incorrect"; (b) weak new pw → all 3 policy hints active **and submit blocked** ("New password fails policy: at least 8 characters, one uppercase letter, one special character"); (c) success → "Password updated"; (d) logout; (e) login with old pw → "Incorrect password."; (f) login with new pw → accepted | pass |
| 5 | Analyst can edit hunts | bob "initialize" on AO-COL-01 → toast "AO-COL-01 initialized → proposal (proposed by bob)", status new→proposal | pass |
| 6 | Two-tab propagation (admin→bob) | admin changed CC-RDP-01 → proposal; bob's tab picked it up within one ~60 s poll cycle (SYNC 10:54; row shows PROPOSAL AWAITING) | pass |
| 7 | Export (admin) | JSON download: 10 `huntflow_*` keys as raw strings, 57 hunts (first = CC-RDP-01, status `new`), users/tenants present | pass |
| 8 | Factory reset (admin → admin.html → "Reset to factory state" → confirm) | confirm dialog lists full scope; after reset: admin/admin login 200, bob login 401 (deleted), bootstrap: users=[admin:admin], **57 hunts**, tenants=[demo], AO-COL-01 + CC-RDP-01 back to `new` | pass |
| 9 | Fresh context (no cookies) GET /api/bootstrap | `401 {"error":"unauthenticated"}`, no cookie set | pass |
| 10 | Console errors (both pages, end of run) | bob page: exactly 1 error — the 401 from his poll after the reset deleted his session (expected consequence of step 8); admin page after re-login: **clean** | pass |

Notes: import round-trip skipped as a browser step (destructive on the shared
QA DB; the import path is the same merge code verified in B1 and would be
re-covered by the retesting plan's factory-reset step). The stale confirm
dialog observed on the admin tab after the reset was a leftover of the
already-completed reset (verified idempotent via API before dismissing).

**B2 verdict: no functional defects.** All ten steps pass; the only console
error in the whole run is the expected 401 when a deleted user's poll fires.

## Remediation plan (applied in Q6, main session; each fix re-verified by its negative test)

Order: trust boundary first (identity writes → oracle → brute force), then
robustness (body cap, static filter), then hygiene (headers, logging, healthcheck).

| # | Fixes | Change (server.py unless noted) | Negative test after fix |
|---|---|---|---|
| R1 | S1 | `/api/save`: for a non-admin session, `huntflow_users` and `huntflow_tenants` keys are dropped before merge (admin pushes unchanged). Log the drop. | B1 §3/5a-5e re-run: ana role push → role stays `analyst`; ana passHash push → admin login with `admin` still works; ana tenant push → no `evil` |
| R2 | S2 | `/api/chkpass`: 403 when body `name != session user` (before hash check) | B1 §3/5f re-run: ana chkpass on admin → 403; ana chkpass on self → 200/401 by hash only |
| R3 | S3 | `_read_json`: `Content-Length > 5 MiB` → 413, body not read | B1 §3/7 re-run: 6 MiB body → 413; normal save → 200 |
| R4 | S4 | `_static`: extension allowlist `.html .css .js .json .svg .png .ico .woff2`, else 404 (traversal guards stay) | B1 §3/8 re-run: `/server.py` → 404; `/login.html` → 200; `/js/app.js` → 200 |
| R5 | S5 | In-memory per-IP login failure window: 10 fails in 5 min → 429 for 5 min (cleared on success) | B1 §3/6 re-run: 10 rapid fails → 429 from some point; then admin/admin still works after lockout expires or from a different IP |
| R6 | S6 | `X-Content-Type-Options: nosniff` + `X-Frame-Options: DENY` on all responses (`_json` + `_static`). CSP deliberately skipped — every page uses inline scripts; a CSP would break the app (documented) | B1 §3/9 re-run: both headers present on `/login.html` and `/api/bootstrap` |
| R7 | S7 | Minimal auth-event logging to stderr: login ok/fail, 401/403 on `/api/*` (one line each, IP + route + user) | `docker logs huntflow-qa` shows the events after the matrix runs |
| R8 | S8 | `merge_users` upsert: missing `role`/`tenant` key keeps the stored value instead of defaulting to `'analyst'`/`'demo'` | push `{name:admin, passHash}` (no role) → admin stays `admin` role |
| R9 | — (Dockerfile checklist gap) | Dockerfile `HEALTHCHECK`: python `urllib` GET `/login.html` one-liner | `docker inspect --format '{{.State.Health.Status}}'` → healthy after 30 s |
| R10 | — (new, user request) | Content-negotiated errors: browser navigation (`Accept: text/html`) to an API route or unknown path → branded HTML error page (401 "Unauthenticated" / 404 "Not found") instead of raw JSON; app `fetch` (`Accept: */*`) still gets JSON `{'error': code}`. Page renders the org name + logo. | Unauthed browser nav to `/api/bootstrap` → 401 branded HTML (screenshot); same route via `fetch` → JSON `{'error':'unauthenticated'}` unchanged; unknown path in browser → 404 branded HTML |
| R11 | — (new, user request) | Branding: admin sets org name (`brand_org`, ≤100 chars) + logo (base64 data-URI, ≤~1.5 MB, regex-validated) via a new Admin card; `GET /api/brand` (unauth) / `POST /api/brand` (admin-only); rendered in the app topbar, login card, and error page; **survives factory reset** (stored in separate meta keys, not the reset table) | Admin card set org "ESG Group" + uploaded logo → topbar + login + 401 page all show it; `GET /api/brand` round-trips; non-admin POST → 403; oversize logo → 413; junk/logo-injection → 400; factory reset → branding persists |
| C1 | — (new, found in retest) | `hydrate()` returns a status string; `login.html` verifies the session before redirecting and clears a stale `huntflow_user` on `'401'` (see §2 C1) | Ghost user in a cookie-less tab → stays on login, LS cleared, 1 bootstrap hit (was a ~16 req/s storm) |

Recommendations only (not applied — design decisions for the user):
- **Non-root container user** — create a `hf` user, run as it; needs the
  `/data` volume writable by that uid (volume ownership change on first deploy).
- **TLS** — user decision (2026-11-25) is plain HTTP; keep it LAN/private only
  and never expose 8080 to the internet. Revisit if the app leaves the LAN.

Verification after all fixes: rebuild image → recreate `huntflow-qa` (fresh
volume) → re-run the full B1 matrix (all five negatives must now fail
correctly) + B2 functional checklist + real `huntflow` E2E 5/5 → commit.

## Restest results (Q6, 2026-11-25) — all fixes applied, image rebuilt, `huntflow-qa` recreated

API negative matrix (`%TEMP%\huntflow-qa\retest1.py`, 35 checks): **35/35 pass** —
baseline (admin login, bootstrap, 12 pages + assets 200), R1 (ana role/passHash/tenant
pushes dropped, non-identity keys still merge), R2 (chkpass on another user → 403, self → 200/401),
R3 (5.3 MiB → 413, 4.9 MiB processed), R4 (`/server.py` + traversal → 404, real assets 200),
R6 (nosniff + X-Frame-Options on static + API), R8 (push without role keeps stored role),
R10 (browser → branded HTML 401/404, `fetch` → JSON unchanged), R11 (brand set/read/reject/oversize/junk).

Brute force (`r5.py`, 3/3): 10 rapid fails → 401×10; correct pw during lockout → 429; wrong pw → 429.
Post-restart (`r5b.py`): in-memory lock cleared (admin login 200 + cookie); users/tenants/brand
all persisted across `docker restart`.

R9 healthcheck: `docker inspect` → `health=healthy` (urllib GET `/login.html`).

Redirect-loop fix (C1): ghost user in a cookie-less tab → stays on `login.html`, `huntflow_user`
cleared, docker log shows exactly **1** unauthenticated `/api/bootstrap` hit (was a ~16 req/s storm).

B2 functional re-run (browser): 12-page walk **0 console errors** (all 12, after the `?v=10` app.js
bump); 57 seeded hunts; user create via UI (`bob:analyst`) → fresh-context login → role=analyst,
backlog; hunt edit (AO-COL-01 new→planned) → server persisted + a second tab pulled it after
clearing its local cache; factory reset → hunts back to 57×`new`, bob deleted, **branding
("ESG Group" + logo) preserved**.

R10 browser: unauthed nav to `/api/bootstrap` → branded 401 page (custom logo, "ESG Group",
"Sign in" / "Back to home") — the raw `{"error":"unauthenticated"}` scenario is fixed
(screenshot `error-401-branded.png`).

**Process note (not an app defect):** a PowerShell `-replace` cache-buster bump wrote literal
backslashes into all 12 HTML files (`js/app\.js\?v=10` → 404, `App` undefined). Caught
immediately, repaired with ordinal `.Replace()`, re-verified all 12 pages clean + `node --check` 0.
Lesson: use literal ordinal replacement for cache-buster bumps, never `-replace` with
backslash-escaped patterns.

## Retesting plan (Q6/Q7) — proves the fixes work AND nothing new breaks

Goal: after applying R1–R8 (+R9 healthcheck) and rebuilding, every finding's
negative test now fails correctly, **and** no new weakness is introduced —
verified by re-running everything that previously passed, plus extra
checks on the exact code paths the fixes touch.

**Setup**: `docker build` → stop + remove `huntflow-qa` → recreate from the
rebuilt image (fresh anonymous volume, :8090). Same image/tag as production.

**Stage 1 — baseline (must be green before touching the fixes)**
- admin/admin login → 200 + cookie; bootstrap → 57 hunts, users=[admin:admin], tenants=[demo]
- all 12 pages + `js/app.js` + css → 200
- `docker inspect` healthcheck → healthy (R9)
- `docker logs huntflow-qa` shows the auth-event lines (R7)

**Stage 2 — per-fix negative tests** (the "negative test" column of the
remediation table, one row per fix; all must flip to the safe outcome):
- R1: ana role push → role stays `analyst`; ana passHash push → admin logs in
  with its own password, ana stays `analyst`; ana tenant push → no rogue tenant
- R2: ana chkpass `name=admin` → **403**; ana chkpass self → 200 (right pw) /
  401 (wrong pw)
- R3: 6 MiB body → **413**; normal save → 200
- R4: `/server.py` → **404**; `/login.html`, `/js/app.js`, a css file → 200;
  the original traversal probes (`/..%2f…`, `//etc/passwd`) → still 404
- R5: 10 rapid wrong logins → **429** appears; a correct login during
  lockout → 429 (window is IP-based); after 5 min (or new IP) → 200
- R6: `X-Content-Type-Options: nosniff` + `X-Frame-Options: DENY` present on
  both a static page and an API response
- R8: push `{name:admin, passHash}` **without** `role` → admin keeps role
  `admin` (was: silently demoted to `analyst`)

**Stage 3 — full B1 matrix regression** (every previously-passing row must
still pass; expected values from §3): unauthed 4/4 → 401 · forged token → 401
· admin login 200 · admin creates ana + ana login 200 · ana `/api/reset` → 403.
Any row that changed is listed in Stage 2.

**Stage 4 — new-surface checks** (things only the fixes could break):
- positive control: admin's user create / password set / role change /
  tenant add still all work (R1 must drop non-admin pushes only)
- body-cap boundary: ~5 MiB body just under the cap → 200, just over → 413
- rate limit cleared on a successful login; a second user from the same IP is
  not locked out by the first user's failures beyond the window
- static allowlist: every real asset (12 pages, js, css) still 200 — no
  false 404s; `.db`, `.py`, directory listing → 404
- headers don't break the app: 12-page browser walk with 0 console errors
- logging format: one line per event, no password/hash material in the log
- factory reset still works end-to-end (57 hunts, users back to admin/admin)

**Stage 5 — B2 functional checklist re-run** (§4, all ten steps) as a second
user + admin in two browser contexts.

**Stage 6 — production target** (read-only + login only, per plan):
real `huntflow` on :8080 → E2E 5/5 (page 200 · unauthed 401 · login 200 ·
wrong pw 401 · restart persists) + browser login → 57 hunts, no console
errors. `huntflow-data` volume untouched.

**Gate**: stages 1–5 all green → stage 6 → remove `huntflow-qa` → git commit
(Q8). Any regression: fix, rebuild, re-run from the failed stage (loop).

## Best-practices checklist

| Area | Check | Status |
|---|---|---|
| Passwords at rest | PBKDF2-SHA256, per-user salt, `pbkdf2$iter$salt$digest` | pass |
| Passwords on wire | client SHA-256 only, never plaintext | pass (documented limitation: unsalted sha256 on wire) |
| Session tokens | `secrets.token_urlsafe(32)`, 30-day real-time check, HttpOnly, SameSite=Strict | pass |
| CSRF | SameSite=Strict blocks cross-site POSTs | pass |
| SQL injection | all queries parameterized | pass |
| Path traversal | segment check + realpath containment | pass |
| Role-based write control | users/tenants gated to admin | pass (R1) |
| Password oracle | chkpass self-only | pass (R2) |
| Brute force | login rate limit (10/5 min → 429) | pass (R5) |
| Body size | 5 MiB cap → 413 | pass (R3) |
| Static files | extension allowlist, no source served | pass (R4) |
| Response headers | nosniff + X-Frame-Options (CSP n/a: inline scripts) | pass (R6) |
| Audit logging | auth events to stderr | pass (R7) |
| Role/tenant upsert | missing key keeps stored value (no silent demotion) | pass (R8) |
| Branded errors | browser → HTML error page, app → JSON (content-negotiated) | pass (R10) |
| Branding | admin-set org + logo, survives factory reset | pass (R11) |
| Stale-session redirect | login verifies before redirect; no loop/storm | pass (C1) |
| Transport | plain HTTP by design — private/LAN only, never expose to internet | documented |
| Container | runs as root (single-user private app); healthcheck | healthcheck pass (R9); non-root = recommendation |
