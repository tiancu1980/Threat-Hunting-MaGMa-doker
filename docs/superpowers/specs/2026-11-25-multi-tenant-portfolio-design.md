# HuntFlow — Multi-tenant portfolio & per-customer runs

Date: 2026-11-25 · Status: **DRAFT for approval** · Approach: **Option B** (template + per-customer clones)

## 1. Intent & why

HuntFlow is a threat-hunting service run across many customers (tenants). Today:

- Each hunt belongs to exactly one tenant, and per-tenant KPIs are already correct.
- The dashboards (Manager / Analyst / SDM) **already aggregate** across a role's accessible customers.
- But the **Backlog** — the team's "portfolio" of threat hunts — is locked to **one customer at a time**, and you can only initiate a hunt into the single topbar customer.

Goal: make the backlog a **cross-customer portfolio**, let a hunt be **run separately for several customers** (each with its own KPI/KCI/KRI), and surface a distinct **Risk (KRI)** tier — without touching the live data or the KPI engine.

## 2. Goals

- **G1** — Backlog shows a **portfolio**: a hunt-concept grouped across every customer the role can access, with an "All customers" default and a per-customer view.
- **G2** — **Initiate a hunt for any accessible customer** from the portfolio (and from New Hunt).
- **G3** — **One hunt-concept runs separately per customer** — each customer gets an independent copy with its own status / runs / metrics; KPI/KCI/KRI are per-customer.
- **G4** — A distinct **Risk (KRI)** grouping (incidents, vulnerabilities, dwell) on the dashboards + the per-customer table.

## 3. Non-goals (this round)

- Editing a shared field on one customer auto-updating sibling clones ("live template propagation") — clones are independent after creation. Possible later.
- Side-by-side diff UI for the same hunt across customers — grouping is enough.
- Any server schema migration or new DB table (see §7 — not needed).
- Changing role definitions or the existing per-customer access model.

## 4. Constraints

- Shipping app with **real data** on the `huntflow-data` volume (57 hunts, live accounts). Changes must be **non-destructive, idempotent, reversible**, proven on a throwaway container first, live volume backed up before any rebuild.
- The data layer is client-side over a server cache; new fields must round-trip through the hunts `data` JSON blob (documented lossless in CLAUDE.md).
- Max 2 subagents, one task each, **read-only on live repo files**. No installs (stdlib-only server).
- **Everything persists; every network-connected client stays in sync** — explicit
  guarantees in §17, each with the QA that proves it.

## 5. Approaches considered

- **A — one record with nested per-customer `runs[]`.** *Rejected.* Requires reworking the `kpis()` engine and every dashboard's aggregation loop, reworking the edit form, and — critically — **breaks the rev-wins merge** (two customers editing the same record's `runs[]` collide). Migration would flatten all 57 live hunts into `runs[0]`. Highest blast radius on a data-bearing app.
- **B — a "template" (the origin hunt) + one independent clone per customer. CHOSEN.** Clones are ordinary hunt records (own `tenant`, own metrics) that reference the origin via a new `templateId` field. The KPI engine and every dashboard work unchanged (`kpis(customer)` already counts that customer's clones). Merging stays per-record (safe). No schema migration.
  - **Why B:** delivers G1–G4 while keeping the change in the client + one new field, leaving the KPI engine, dashboards, merge logic, and live data untouched.

## 6. Data model (Option B, minimal)

Representation = **no new record type, no new data key**.

- **New field on a hunt: `templateId`** (string, lives in the `data` blob). A hunt's effective template is `h.templateId || h.id`:
  - A hunt with **no** `templateId` is its own one-customer template. All 57 existing hunts stay exactly as-is — **nothing to migrate**.
  - A **clone** carries `templateId = <origin hunt id>` and a different `tenant`.
- **Cloning** = create a new hunt:
  ```
  { id: nextId, tenant: <customer>, templateId: <origin id>,
    subject, hypothesis, l1, l1id, l2, l2id, mitre, scope, dataSource,
    technique, ml, logic, comments,        // copied from the origin (the "what to hunt")
    status:'proposal', approved:true, due:<set>,
    scheduled:false, session:'', runs:0, time:0, dwell:0, incidents:0,
    useCases:0, recs:0, vulns:0, results:0 }
  ```
  then `saveHunt`. The shared fields are copied from the origin at clone time; **each clone is independent thereafter** (editing one does not change siblings — see Non-goals).
- **The portfolio** groups hunts by effective template id. A group = one hunt-concept; its members = the clones (one per customer). A customer with **no clone yet** shows as "not initiated."
- **Per-customer KPI/KCI/KRI: unchanged** — `kpis(customerId)` filters `h.tenant === customerId`, which under B is exactly that customer's clones. `backlog`, `nextSession`, `pendingApproval` all work per-customer with no change.

## 7. No schema migration

- `templateId` is a free-form field → lives in the hunts `data` JSON blob → **round-trips losslessly** (documented in CLAUDE.md). **No `SCHEMA_VERSION` bump, no `migrate()` step, no new table.**
- Pre-existing hunts need no backfill: `h.templateId || h.id` makes each a self-template.
- **Safety:** prove the round-trip on a throwaway container (clone a hunt → save → re-export → confirm `templateId` survives) before touching the live volume; back up the live volume (WAL-safe one-liner) before the image rebuild.

## 8. The portfolio Backlog (`backlog.html`)

- Add a **scope control** (same pattern as the dashboards): **"All customers (aggregated)"** (default) or **one customer**.
- **All-customers mode (the portfolio):**
  - Group the accessible customers' unscheduled hunts by effective template id.
  - One card per hunt-concept: title (subject) + one row per customer that has a clone (customer name, status pill, runs, key metrics) + muted rows for accessible customers with **no clone yet → "Initiate here."**
  - A combined header: total hunts across customers + counts by status.
  - **Initiate** a concept for a customer: no clone yet → **clone** the origin to that customer (proposal + approved + due set); clone already exists → the existing "Send to Initiate" action on that clone. The customer picker lists **only accessible customers**.
- **One-customer mode:** today's behavior (that customer's backlog + next session), unchanged.
- **Initiate permission** unchanged (admin/manager initiate; analyst runs/queues).

## 9. New Hunt for any customer (`new-hunt.html`)

- Add a **Customer** picker (accessible customers, defaulting to the topbar customer). A created hunt is saved with that customer's `tenant`. Lets a brand-new hunt target any accessible customer (matches "initiate a hunt for any tenant").

## 10. Risk (KRI) tier

- **KRI = the risk-facing indicators:** Incidents, Vulnerabilities, Avg dwell (h) — the "what's exposed / going badly" numbers, all already computed per customer.
- Add a **Risk (KRI)** card to the dashboards (index / manager / sdm): the three values for the selected scope (aggregated: sum incidents + vulns across customers; dwell = average), each with the existing tooltip.
- Add **Incidents / Vulns / Dwell** columns to the manager's per-customer table so KPI / KCI / **KRI** are all visible **per customer** (G4: "specific for each tenant").

## 11. Roles & access (existing model, applied to the new surfaces)

- Global roles (admin / manager / analyst): accessible customers = **all** tenants.
- SDM: accessible customers = the assigned set (`huntflow_sdm_assign`).
- The portfolio, the initiate picker, and the new-hunt customer picker all list **only accessible customers**; the aggregated dashboards already scope this way.

## 12. What stays untouched

The `kpis()` engine, `inRange`, `maturity`, the merge / push / poll layer, the server routes, the auth model, and the existing per-customer dashboards' math — plus the 57 live hunts and all live accounts.

## 13. Files this touches

- `js/app.js` — add `accessibleTenants(role, user)` (all vs assigned), `groupPortfolio(hunts)` (group by effective template id), `cloneHunt(originId, customerId)` (build + `saveHunt` a clone); export them. (~30 lines, reuses existing helpers.)
- `backlog.html` — scope control + portfolio rendering + initiate-to-clone.
- `new-hunt.html` — customer picker.
- `index.html`, `manager.html`, `sdm.html` — KRI card; manager per-customer table gains KRI columns.
- **No server change, no migration, no data change.**

## 14. Verification & QA (full new-feature QA + full regression)

Per the requirement, this is a **two-gate** effort, both on a **disposable `huntflow-qa`
container** (fresh anonymous volume, its own port) — the live `huntflow` + `huntflow-data`
are never mutated by QA. Both gates must pass before the live deploy.

**Gate 1 — the new feature works (throwaway container):**
- **Clone:** one origin hunt + 2 customers → initiate to both → two independent clones (own `id`, `templateId`, `tenant`, metrics); per-customer KPI/KCI/KRI correct; portfolio groups them under one concept; a 3rd accessible customer shows "not initiated."
- **Independence:** editing clone A's status/metrics does not change clone B.
- **Re-initiate:** re-initiating a customer that already has a clone re-queues that clone (no duplicate clone created).
- **KRI:** the Risk card shows incidents / vulns / dwell for the scope; the manager per-customer table shows them per customer.
- **New-hunt picker:** creates a hunt for a non-topbar customer; it lands in that customer's backlog.
- **Persistence:** a created clone survives (a) a container **restart** (it is in
  the SQLite `data` blob on the `huntflow-data` volume) and (b) **export → import**
  into a fresh container (`templateId` rides the `hunts` key). Factory reset is a
  *reset*, not persistence — it restores the 57 seed hunts and discards user
  clones by design (verified in Gate 2, not here).
- **Sync (multi-client):** a clone created in one client/tab propagates to every
  other client within **≤ 1 poll cycle (~60 s)** or on its next boot; both
  portfolios show the identical clone set; a concurrent edit of the same clone
  resolves **rev-wins** (no fork, no duplicate).
- **Access:** SDM sees only its assigned customers in the portfolio + pickers; global roles see all.

**Gate 2 — everything that worked before still works (full regression):**
- 12-page walk as admin — **0 console errors**.
- Login (admin + a created user); wrong password → 401; change-password cycle.
- Import / export round-trip (10 keys, hunts preserved).
- Factory reset → 57 hunts + admin/admin, branding survives.
- Two-tab edit propagation ≤ 1 poll cycle.
- Per-customer dashboards (manager / sdm / index) compute the **same** numbers as before for a single customer (no KPI-engine drift).
- Hunt lifecycle: new → proposal → approve → refining → finalize (run-increment); analyst run / queue.

**Evidence & tracking:** console output + screenshots; findings in a dated QA note; PLAN.md
ticked per gate. **Live deploy:** WAL-safe volume backup → rebuild → re-run Gate 2's happy
path (page / 401 / login / 57 hunts) on the real `huntflow`.

## 15. Left to the builder (my calls, overridable)

- Portfolio layout: **grouped cards per concept with per-customer rows** (default); a flat table with a customer column is the fallback.
- "Initiate" a not-yet-cloned customer → **proposal + approved** (ready to run), matching the existing initiate action (vs `new` / needs Initialize).
- KRI dwell = **average** across the scope's runs (matches the existing Avg-dwell tile) vs max.

## 16. Builder check (buildability, verified against the code)

Done as the builder (fresh-eyes read of the touched code, 2026-11-25). The five
things that could silently break the build, and how they resolve:

- **Round-trip / migration (a)** — CLAUDE.md §Schema & migrations states a new
  field inside the `hunts.data` JSON blob (and a new `huntflow_*` key in `meta`)
  is **free-form and appears on the next save with no version bump**. `templateId`
  qualifies → no migration, no server change. **Confirmed, not a risk.**
- **`saveHunt` reset (b)** — `saveHunt` (app.js:323-326), for a new or `proposal`
  hunt, deletes **only** `runs, lastRun, lastRunBy, time, results, incidents,
  useCases, recs, vulns` (and `date` if status is `new`). It does **not** touch
  `subject`, `hypothesis`, `technique`, `templateId`, or `tenant`. So a clone built
  with those fields + `status:'proposal'` + `approved:true` is stored with all the
  "what to hunt" preserved and a clean metric slate — exactly what we want. The
  only side effect on a fresh (non-`i>=0`) clone is that `proposedBy` is not
  auto-set (that branch only fires on an existing record); `cloneHunt` sets
  `proposedBy = user()` explicitly and `approved:true` makes it immediately
  `isRunnable`. **Confirmed safe.**
- **Grouping (c)** — `h.templateId || h.id` groups the origin with its clones
  (clones carry `templateId = origin.id`); the 57 existing hunts have no
  `templateId`, so each is its own single-member group — **no backfill, no
  renumbering**. **No ambiguity.**
- **KRI aggregation (d) + role access (e)** — both are the overridable calls in
  §15 (sum incidents/vulns, average dwell; SDM = assigned set, global roles = all).
  Neither blocks the build.

**Verdict: buildable as written. No "theirs" questions left for the user.**

## 17. Persistence & sync (explicit requirements)

The user requires **everything persists** and **every network-connected client
stays in sync**. Both are properties of the existing architecture; the new
feature must not break them, and QA proves each.

**Persistence — a created clone is durable server-side.** The server's SQLite on
the `huntflow-data` volume is the single source of truth; each client's
localStorage is only a cache. A clone (a hunt record with `templateId` in its
`data` blob) is therefore:
- **Restart-durable** — survives a container stop/restart (it is in the DB, not
  just a tab).
- **Export/import-durable** — appears in `/api/bootstrap` (export) under the
  `hunts` key and merges back on import into a fresh container.
- **Not factory-reset-durable — by design.** Factory reset restores the 57 seed
  hunts and discards user-created clones. That is the *point* of a reset, not a
  persistence failure. (Verified in Gate 2: reset → exactly the 57 seed hunts,
  no leftover clones.)

**Sync — every client converges on the same state.** The wire protocol is the
existing snapshot merge (rev-wins per record, keyed by hunt id). A clone is a new
record (new id), so:
- A clone created in **one client/tab** propagates to **every other client within
  ≤ 1 poll cycle (~60 s)** or on its next boot; both clients' portfolios show the
  identical clone set.
- A **concurrent edit of the same clone** resolves rev-wins (later save wins) —
  the same guarantee the app already gives for any hunt; no fork, no duplicate.
- The portfolio is a pure **read/derive** over the synced `hunts` key (group by
  `templateId || id`), so it has no state of its own and cannot desync from the
  records.

**QA that proves each:** Gate 1 "Persistence" (restart + export→import) and Gate 1
"Sync (multi-client)"; Gate 2 keeps the existing two-tab propagation and the
per-customer dashboard parity checks.
