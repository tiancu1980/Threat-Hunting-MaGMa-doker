# Security & data verification — HuntFlow Docker app (2026-11-30)

Scope: the git repo (28 tracked files, 12 commits, private `tiancu1980/Threat-Hunting-MaGMa-doker`,
HEAD `ed15f36`), the built Docker image (verified by listing the image filesystem), and the
**live** `huntflow-data` volume (verified by querying the container's DB).

## 1. Private / customer data: NONE found

| Class | Result |
|---|---|
| Private/internal IPs (10./172.16-31/192.168) | none — only `127.0.0.1` / `0.0.0.0` (bind + healthcheck) |
| Email addresses | none |
| Credentials / API keys / tokens in code | none — server generates salts/tokens at runtime (`secrets`); stored `passHash` is PBKDF2, never a password |
| Domains | only public: googleapis (fonts), sqrrl.com, github.com, icann.org, creativecommons.org, opensource.org, mega.io, blogspot |
| UNC / file-share paths | none (backslash hits are Windows registry paths inside MITRE technique text) |
| Tenants | all 57 seed hunts = `tenant:"demo"`; no editor names embedded |
| Hunt content | generic ATT&CK/MaGMa/SQRRL methodology (Mimikatz, LSASS, RDP, …) — no customer specifics |
| `data/magma.json` | public MaGMa workbook dump: L1/L2/L3 catalog, scope/usage/process/data-sources/techniques definitions, no company names |
| Docs (README/HOW-TO/CLAUDE) | "customer" only as the multi-tenancy concept; no company names |
| Git history | no `.db`, `config/`, `sync/`, `.env`, `.p7s`, `.xlsx`, `.docx` ever committed |
| Image filesystem | exactly the 28 source files; no `*.db`, no `.env`, no config (`find` came back empty) |
| **Live volume** | demo-only: 1 user `admin`, 1 tenant `demo/DEMO`, 57 demo hunts, empty sla/sdm/refs/presence |

**Verdict: the shippable artifact (repo + image) and the current live instance contain no
private or customer data.**

Caveat to know: once real customers are added, their data lives **only** in the
`huntflow-data` Docker volume (`/data/huntflow.db`) — correctly excluded from the image
(`.dockerignore: *.db`) and the repo (`.gitignore: *.db`). Treat that volume as sensitive:
back it up securely, never copy it into an image or the repo, and `docker volume rm`
when the deployment is discarded. The local `./huntflow.db` (created by `python server.py`)
is the same story: gitignored, not shipped, but contains whatever was saved in local runs.

## 2. Safety review (`server.py`, 695 lines, stdlib-only)

**Verified good:**
- Passwords: PBKDF2-SHA256, 200k iters, per-user random salt, over client sha256;
  constant-time compare; hash never leaves the DB (`hf-set` marker); junk/`hf-set` pushes
  can never wipe or reset a stored hash.
- Sessions: `secrets.token_urlsafe(32)`, 30-day TTL checked per request + purge on login,
  `HttpOnly; SameSite=Strict` cookie (strong CSRF posture for the POST endpoints).
- Brute force: 10 fails / 5 min per IP → 5-min lockout (429), success clears.
- chkpass oracle fixed: validates the session user's own password only (403 otherwise).
- Role gates: non-admin `/api/save` strips `huntflow_users`/`huntflow_tenants` (no role,
  tenant or password changes); `/api/reset` and `/api/brand` admin-only; factory reset
  re-seeds admin so nobody can lock everyone out.
- Static serving: `..` segment check **and** realpath containment + extension allowlist
  (no `.py`, `.db`, dotfiles) + `nosniff` + `X-Frame-Options: DENY` + `no-store` on API.
- Body caps: 5 MiB request / 1.5 MiB logo (regex-validated data-URI).
- SQL: 100% parameterized; single connection behind a global lock (no race, no scale-out).
- Supply chain: **zero third-party dependencies** (stdlib only) — nothing to audit or pin.

**Findings:**
- F1 [Medium — action now] **Default `admin`/`admin`** is created on first boot
  (`startup_seed`). The current live instance is running it, bound to `0.0.0.0:8080`.
  Change the admin password in the app immediately; the PBKDF2 wrap makes rotation safe.
- F2 [Medium — by design] **Plain HTTP, no TLS**: session cookie and the password hash
  travel in the clear; no `Secure` flag (would break on plain HTTP). Fine on a trusted
  LAN segment; put a TLS-terminating reverse proxy in front before any wider exposure.
- F3 [Low — by design, structural limit] **No server-side tenant isolation**:
  `/api/bootstrap` returns the full snapshot (all tenants, hunts, SLA, users) to any
  authenticated user; the server doesn't check that a user's pushes stay inside their
  tenants (client-side `accessibleTenants` only). Safe under the current trust model
  (only the service provider's own staff log in; customers have no accounts — they are
  rows, not users). It becomes a cross-tenant leak **the moment untrusted or customer
  accounts are introduced** — that is the one thing to build first before that happens.
- F4 [Low — fixed this pass] local runs served `.md` files (`CLAUDE.md`, `README.md`,
  `HOW-TO.md`) because the MIME allowlist included `.md`. Removed from the allowlist
  (no page or script fetches `.md`; the image ships no `.md` at all).
- F5 [Low / informational] rate-limit counters are in-memory (reset on container
  restart); changing a password does not invalidate that user's other sessions.
- F6 [Low — fixed in the 2026-12-01 QA pass] **drip slow-read**: a byte every
  ~29 s kept the per-read 30 s socket timeout from ever firing, so a worker could
  be pinned until the body completed (days). Fixed: a 60 s whole-body deadline,
  checked on every byte → 408 (test S19). Same pass also fixed: RecursionError on
  deep JSON, non-dict bodies, non-object `meta`, sessions outliving a deleted
  user, and the missing socket read timeout (PLAN.md A3, A6).

**Verdict: safe for its intended deployment** — trusted LAN, staff-only logins,
multi-customer portfolio tracked by the provider's team. Ship to the private repo as-is.
Do not expose beyond the trusted segment without F2's TLS proxy, and do not add
non-staff accounts without F3's server-side scoping.

## 3. Modularity (how to add modules later)

A module in this app = **one `huntflow_*` data key + one HTML page** (sharing the
`js/app.js` layer). Three paths, cheapest first:

- **Path A — free-form data (0 server logic):** new key in `FLAG_KEYS`
  (`modules/__init__.py`) and `app.js` → stored via the existing meta branch,
  returned in `snapshot()`. + a page. No schema, no migration.
- **Path B — persisted & queryable:** one `modules/<name>.py` (a `MODULE` dict:
  `key` / `ddl` / `merge` / `snap`) + one line in `ALL` (`modules/__init__.py`).
  The core's `DDL` / `merge_snapshot` / `snapshot` iterate the registry; a
  `/api/*` route (if any) goes in `server.py`.
- **Path C — module registry: done (2026-11-30).** `server.py` is now the core
  (transport, auth, db-init, static, brand); `modules/` holds one file per data
  domain; `hfpass.py` the shared PBKDF2 helper. Verified wire-identical to the
  `ed15f36` monolith (two-phase equivalence run: DB dump + snapshot output),
  `test_modules.py` is the self-check; the `huntflow-data` volume was untouched.

`CLAUDE.md` now carries the module convention so future sessions pick it up.
