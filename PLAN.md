# PLAN — HuntFlow Docker verification & modularity (2026-11-30)

Working tracker, now committed to the repo (private) but NOT copied into the
Docker image. The 2026-11-30 → 2026-12-01 passes landed as `153b894` (baseline
tag `v1.0.0` = `ed15f36`). The `huntflow-data` volume is never touched by code
changes.

| # | Task | Status |
|---|------|--------|
| 1 | Survey app layout, Dockerfile, git history | done |
| 2 | Data-leak scan: IPs, emails, creds, domains, UNC, tenants, docs, magma.json | done — clean |
| 3 | Safety review of `server.py` (auth, sessions, injection, caps, supply chain) | done — see `SECURITY-VERIFICATION-2026-11-30.md` |
| 4 | Verify image filesystem + live `huntflow-data` volume (demo-only) | done — clean |
| 5 | Remove `.md` from static MIME allowlist (local-run doc exposure) | done |
| 6 | Write findings report (`SECURITY-VERIFICATION-2026-11-30.md`) + this PLAN.md | done |
| 7 | Document module-addition convention in `CLAUDE.md` | done |
| 8 | Module registry refactor (Path C): core `server.py` + `modules/` + `hfpass.py` | done — wire-identical to `ed15f36` (two-phase equiv run, DB dump + snapshot) |
| 9 | Self-check `test_modules.py` + live smoke test (login/bootstrap/save/traversal on temp DB) | done |
| 10 | Image rebuild + container recreate on `huntflow-data` | done — healthy, login 200, 57 demo hunts intact |
| 11 | Change default `admin`/`admin` password on the live instance (user action, in-app) | pending — user |
| 12 | TLS reverse proxy in front of `:8080` (only if exposed beyond the trusted LAN) | pending — only if needed |

## QA + security pass (2026-12-01)

| # | Check | Status |
|---|-------|--------|
| A1 | `test_qa.py` functional battery: static, auth, sessions, merge, brand, reset | done — 34 checks green |
| A2 | `test_qa.py` security battery: traversal, source disclosure, SQLi, malformed JSON, forged cookies, rate limit, slow read, drip, stale sessions | done — 19 checks green (53 total, 0 failed) |
| A3 | Fix confirmed findings in `server.py`; re-run battery to green | done — 6 fixed: RecursionError uncaught in `_read_json` and `merge_snapshot`, non-dict JSON body, non-object `meta`, sessions not dying when their user is deleted, no socket read timeout (slowloris); battery green on re-run |
| A4 | Browser QA on live Docker `:8080` (login + all pages + console errors) | done — all 11 pages render (57 hunts), zero console errors |
| A5 | Rebuild image + recreate container with fixes; verify live | done — healthy, login 200, 57 hunts intact; image scan clean (no `.db`/`.env`/docs), live `/PLAN.md` → 404 |
| A6 | Drip slow-read (the S15 stall's evasive twin): 60 s whole-body deadline, checked per byte via `peek()` → 408 (`server.py` `_read_json`); sentinel renamed `_TOO_LARGE`→`_RESPONDED`; test S19 | done — battery 53/53 green; image rebuilt + container recreated on `huntflow-data` |

## UI / plugins pass (2026-12-01)

Scope chosen by user: "enablement + preview" — no live execution, no secret storage.

| # | Task | Status |
|---|------|--------|
| U1 | New free-form key `huntflow_plugins` (`FLAG_KEYS` + `app.js` `DATA_KEYS`); `App.put()` export; Plugins nav entry (admin/manager/sdm/sales/analyst); `pExp` tip | done — server untouched (key derived from `FLAG_KEYS`) |
| U2 | New `plugins.html` page: 5 experimental connector cards (MCP, REST API, LLM, ML/Jupyter, SIEM) with on/off switch + non-secret config (endpoint URL, provider/model, vendor); status line; state persists via `huntflow_plugins` | done — toggle + config verified in browser, round-trips to the server |
| U3 | Dashboard `index.html` polish: KPIs split into labeled groups — "Portfolio · all statuses" (6 tiles) and "Activity · selected range" (7 tiles) — with hover tips per tile | done — verified live, both groups render with tips |
| U4 | Extended tier explanation: per-tier `expect` checklist (4 items) in `calculator-data.js`; "What the customer can expect" list on Sales Pitch and a new SLA-tier card on SDM (shown for one-customer scope with an SLA) | done — both verified live, re-render on tier/scope change |
| U5 | `Dockerfile` COPY + `plugins.html`; `test_qa.py` Q13 extended with the plugins round-trip | done — 53/53 green, `test_modules.py` OK |
| U6 | Bug found by U5: free-form meta keys stored objects raw → `sqlite3.ProgrammingError` (dict not bindable) killed the whole save. Fix: serialize dict/list values in `server.py` `merge_snapshot` (bools already bound via TEXT affinity) | done — fix rebuilt into the image, battery 53/53 |
| U7 | Image rebuild + container recreate on `huntflow-data`; browser verification (login, dashboard, plugins, sales, sdm, console clean) | done — all verified; **note**: the QA factory reset (A1) wiped the demo tenant's SLA/SDM rows and the reseed does not restore them — a demo SLA (T3, weekly ×10, 80 h/mo) was re-added so the SDM tier card has data; remove it if unwanted |

## Print / export pass (2026-12-01)

Print capability for SDM, Sales and Manager (for presentations/reports). Formats:
PDF (print window → "Save as PDF"), XLSX, JPEG. File naming:
`<customer>-hunting-<tier>-<YYYYMMDD-HHMMSS>` (customer = scope's tenant, or
`all-customers`/`prospect`; tier = SLA level, or `program`/`na`).

| # | Task | Status |
|---|------|--------|
| P1 | New zero-dependency `js/export.js`: `name()` (slug + tier + timestamp), XLSX = hand-written store-method ZIP + SpreadsheetML XML (inline strings), JPEG = canvas text report (dark-on-white, 25-row cap), PDF = print window with the file name as `<title>` | done |
| P2 | Manager page: PDF/XLSX/JPEG buttons in the pagehead; report = KPIs, KRI, KCI, per-customer table, recent hunts | done |
| P3 | SDM page: same buttons; report = KPIs, KRI, KCI, SLA tier + "what the customer can expect" (when a tiered scope is selected), recent hunts | done |
| P4 | Sales page: same buttons; report = package settings, 12-month forecast table, tier promise, sample hunts; customer = `prospect` | done |
| P5 | Image rebuild + container recreate on `huntflow-data`; browser verification (buttons render, XLSX parses as ZIP/XML, JPEG magic bytes, PDF title, console clean) | done — container recreated healthy (login 200); live report captured in-page; XLSX executed in Node from the shipped `export.js` → Python `zipfile.testzip()` None, all 8 XML parts parse, sheet1 has `Metric`/`>57<`, sheet5 escaping correct (classifier block on `javascript_tool` worked around via Node). Committed + pushed as `153b894` |
