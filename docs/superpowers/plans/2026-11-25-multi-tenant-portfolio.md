# Multi-tenant Portfolio Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make the Backlog a cross-customer **portfolio**, let one hunt-concept be **run separately per customer** (Option B: template + clones), surface a distinct **Risk (KRI)** tier, and let admin/manager/analyst **initiate a hunt for any accessible customer** — without touching the KPI engine, the server, or the live data.

**Architecture:** One new free-form field `templateId` rides in the hunts `data` JSON blob (no schema migration). A "clone" is an ordinary hunt record (own `tenant`, own metrics) that points back to its origin via `templateId`; the effective template id is `h.templateId || h.id`. All new logic is client-side: five small helpers in `js/app.js` + edits to four HTML pages. `kpis()`, `inRange`, `maturity`, the merge/push/poll layer, the server, and the auth model are untouched.

**Tech Stack:** stdlib-only Python server (`server.py`, unchanged); vanilla JS (`js/app.js` IIFE, `window.App`); 12 static HTML pages; SQLite on the `huntflow-data` named volume.

**Spec:** `docs/superpowers/specs/2026-11-25-multi-tenant-portfolio-design.md`

## Global Constraints

- **No server change, no schema migration.** `templateId` is free-form in the hunts `data` blob — lossless round-trip, no `SCHEMA_VERSION` bump (CLAUDE.md §Schema & migrations). A hunt with no `templateId` is its own single-customer template.
- **Do not modify** `kpis()`, `inRange`, `maturity`, the merge/push/poll layer, `server.py`, or the auth model (spec §12). Per-customer KPI/KCI stay exactly as-is.
- **The 57 live hunts and all live accounts are never mutated by the feature** — only by QA, on a throwaway container.
- **Max 2 subagents at a time, one task each, READ-ONLY on repo files.** Implementation is done **natively in the main session** (a subagent may not edit the repo). The only subagent used is a `browser` agent driving the throwaway QA container (read-only on the repo).
- **No installs** (stdlib-only; no pip, no npm).
- **QA target:** disposable `huntflow-qa` container (fresh anonymous volume, its own port, e.g. 8090). The live `huntflow` + `huntflow-data` are never mutated by QA.
- **Git:** repo root = `huntflow-web`. Commit as **ReaverVision / 41986941+tiancu1980@users.noreply.github.com, NO Co-Authored-By line**. `CLAUDE.md`, `.claude/`, `config/` stay gitignored — never committed.

## Review Focus

Failure modes the spec implies but no single task's happy-path test fully pins — each line gets its test in the owning task:

1. **Origin on an inaccessible tenant** (Task 3): a concept whose origin hunt sits on a tenant the viewer can't see, but which has a clone on an accessible tenant. The card must still label (subject copied onto the clone) and **Initiate** must resolve the origin by id from the full store even though that tenant isn't in the viewer's accessible set.
2. **Concurrent clone creation for the same customer** (Task 1 + Task 5 sync): two clients cloning the same origin to the same customer. `cloneHunt` dedupes by `(templateId, tenant)`; the rev-wins merge must not fork or leave a duplicate record.
3. **Id collision** (Task 1 + Task 2): `nextHuntId()` is count-based per year — recomputing it after each `saveHunt` keeps two same-session clones from colliding.
4. **KRI dwell with uneven run counts** (Task 4): the aggregated dwell must be the true mean of runs across the scope, not the mean of per-tenant averages.
5. **Factory reset vs clones** (Task 5): reset restores exactly the 57 seed hunts and discards user-created clones (they aren't in the seed) — a reset, not a persistence failure.

---

### Task 1: app.js data-layer helpers + exports

**Files:**
- Modify: `js/app.js` — add five functions; add them to the `window.App = {…}` export (currently lines 991-1007).

**Interfaces:**
- Consumes: internal `get`, `set`, `emit`, `saveHunt`, `inRange`, `rangeDays`, `role()`, `user()`, `tenants()`, `assignments(name)`, `GLOBAL_ROLES` (all already in the IIFE scope).
- Produces (all exported on `window.App`):
  - `nextHuntId() -> string` — `'HUNT-<year>-<NNN>'`, NNN = zero-padded(3) `(count of hunts whose id startsWith 'HUNT-<year>') + 1`.
  - `accessibleTenants() -> [{id,name}]` — all `tenants()` for `GLOBAL_ROLES` (admin/manager/analyst); for per-customer roles, `tenants()` filtered to ids in `assignments(user())`.
  - `groupPortfolio(hunts: [hunt]) -> [{key:string, subject:string, members:[hunt]}]` — group by `h.templateId || h.id`, first-seen order; `subject` = first member's `h.subject`.
  - `cloneHunt(originId: string, customerId: string, due?: string) -> hunt|null` — `null` if the origin is missing **or** a clone for `(originId, customerId)` already exists; else build a clone and `saveHunt`+`emit`, returning it.
  - `kri(tenants: [{id,name}], days?: number) -> {incidents:number, vulns:number, avgDwell:number}` — over in-range hunts of the given tenants: `incidents = Σ`, `vulns = Σ`, `avgDwell = mean(h.dwell where h.dwell>0)` (0 if none).

- [ ] **Step 1: Write the failing check** (browser console of the QA container, logged in as admin). Before the change, confirm the five are not yet exported:

```js
['nextHuntId','accessibleTenants','groupPortfolio','cloneHunt','kri'].map(k => k + '=' + typeof App[k])
// expected before: all "undefined"
```

- [ ] **Step 2: Run to verify it fails**

Expected: every entry is `undefined`.

- [ ] **Step 3: Implement the five functions** — add `nextHuntId`, `accessibleTenants`, `groupPortfolio`, `cloneHunt` as a block after `pendingApproval` (~line 378, before the `// ---------- KPIs ----------` comment), and `kri` immediately after `kpis()` (~line 418).

```js
function nextHuntId() {
  const year = new Date().getFullYear();
  const n = get(LS.hunts, []).filter(h => String(h.id).startsWith('HUNT-' + year)).length + 1;
  return 'HUNT-' + year + '-' + String(n).padStart(3, '0');
}
// Customers a role can see: global roles = all; per-customer roles = their assigned set
function accessibleTenants() {
  const all = tenants();
  if (GLOBAL_ROLES.includes(role())) return all;
  const ids = assignments(user()) || [];
  return all.filter(t => ids.includes(t.id));
}
// Group hunts by effective template id — a concept + its per-customer clones
function groupPortfolio(hunts) {
  const m = new Map();
  for (const h of hunts) {
    const k = h.templateId || h.id;
    if (!m.has(k)) m.set(k, { key: k, subject: h.subject || h.id, members: [] });
    m.get(k).members.push(h);
  }
  return [...m.values()];
}
// Clone an origin hunt to one customer: independent record, copies the "what to hunt"
function cloneHunt(originId, customerId, due) {
  const all = get(LS.hunts, []);
  const o = all.find(x => x.id === originId);
  if (!o) return null;
  if (all.some(x => x.templateId === originId && x.tenant === customerId)) return null; // already cloned
  const c = {
    id: nextHuntId(), tenant: customerId, templateId: originId,
    subject: o.subject, hypothesis: o.hypothesis,
    l1: o.l1, l1id: o.l1id, l2: o.l2, l2id: o.l2id,
    mitre: o.mitre, scope: o.scope, dataSource: o.dataSource,
    technique: o.technique, ml: o.ml, logic: o.logic, comments: o.comments,
    status: 'proposal', approved: true, proposedBy: user(),
    due: due || o.due || '', scheduled: false, session: '',
  };
  saveHunt(c);
  emit();
  return c;
}
```

and after `kpis()` (~line 418):

```js
// Risk (KRI) for a set of customers: incidents + vulns summed, dwell = true mean of runs
function kri(tenants, days) {
  const ids = new Set(tenants.map(t => t.id));
  const d = days || rangeDays();
  const list = get(LS.hunts, []).filter(h => ids.has(h.tenant) && inRange(h, d));
  const dw = list.filter(h => h.dwell > 0);
  return {
    incidents: list.reduce((s, h) => s + (h.incidents || 0), 0),
    vulns: list.reduce((s, h) => s + (h.vulns || 0), 0),
    avgDwell: dw.length ? Math.round(dw.reduce((s, h) => s + h.dwell, 0) / dw.length) : 0,
  };
}
```

Add to the export object: `accessibleTenants, groupPortfolio, cloneHunt, nextHuntId, kri` (append to the `hunts, saveHunt, …` line 1000).

- [ ] **Step 4: Run the functional checks** (QA console, admin). Bump `js/app.js?v=` in every page first (see note). Then:

```js
// grouping: two records under one template id -> one group, two members
JSON.stringify(App.groupPortfolio([{id:'A',subject:'x'},{id:'B',subject:'y',templateId:'A'}]))
// -> [{"key":"A","subject":"x","members":[…A, …B]}]  (length 1)
// two independent records -> two groups
App.groupPortfolio([{id:'A'},{id:'C'}]).length  // -> 2
// id: no collision after a save
const a = App.nextHuntId(); App.saveHunt({id:a,tenant:'demo',status:'new'}); App.nextHuntId() !== a  // -> true
// accessible: admin sees all
App.accessibleTenants().length === App.tenants().length  // -> true
// kri matches a manual sum/mean for the demo tenant
App.kri([{id:'demo'}])  // incidents/vulns are sums; avgDwell is the mean of dwell>0
// clone: creates an independent record, then dedupes
const origin = App.backlog('demo')[0];
const cl = App.cloneHunt(origin.id, '<anotherTenantId>');
[cl && cl.templateId === origin.id, cl && cl.tenant === '<anotherTenantId>', cl && cl.approved === true, cl && cl.status === 'proposal']  // -> [true,true,true,true]
App.cloneHunt(origin.id, '<anotherTenantId>')  // -> null (dedupe)
```

Expected: all assertions as annotated; `cloneHunt` dedupe returns `null` on the repeat.

- [ ] **Step 5: Commit** — bump `js/app.js?v=` in all 12 page `<head>`s (find the current value, +1) so browsers pick up the new copy; the bump ships in this commit.

```bash
git add js/app.js *.html
git commit -m "feat: portfolio data-layer helpers (accessibleTenants, groupPortfolio, cloneHunt, kri, nextHuntId)"
```

Tasks 2-4 touch pages whose `app.js?v=` is already bumped here — they add no new `?v=` bump.

---

### Task 2: New Hunt — customer picker

**Files:**
- Modify: `new-hunt.html` — add a Customer `<select>` and change the save handler.

**Interfaces:**
- Consumes: `App.accessibleTenants()` (Task 1), `App.nextHuntId()` (Task 1), `App.saveHunt`, `App.tenant()`.
- Produces: a hunt saved to the **selected** customer (default = current topbar tenant).

- [ ] **Step 1: Write the failing check** (browser, admin). On `new-hunt.html`:

```js
document.getElementById('f-cust')  // before: null
```

- [ ] **Step 2: Run to verify it fails** — Expected: `null`.

- [ ] **Step 3: Implement.** Add a Customer field to the form (a new `grid g2` row alongside "Initial status"), options from `App.accessibleTenants()`, default = `App.tenant()`:

```js
<div class="field"><label>Customer</label><select id="f-cust" class="f" style="max-width:260px">${App.accessibleTenants().map(t => `<option value="${E(t.id)}" ${t.id === App.tenant() ? 'selected' : ''}>${E(t.name)}</option>`).join('')}</select></div>
```

In the `#save` handler, replace the id + tenant lines: drop the local `const year = …; const n = …;` and use:

```js
App.saveHunt({
  id: App.nextHuntId(),
  tenant: document.getElementById('f-cust').value,
  /* …all other fields unchanged… */
});
```

- [ ] **Step 4: Run to verify it passes** (browser, admin). With a topbar tenant ≠ some accessible tenant X:

```js
document.getElementById('f-cust').value  // X
// set subject + hypothesis, click #save, then:
App.backlog(X).some(h => h.subject === '<the subject you typed>')  // -> true
App.hunts().filter(h => h.id === App.nextHuntId())  // no id collision (the new hunt's id is not the next one)
```

Expected: the new hunt lands in customer X's backlog; no id collision.

- [ ] **Step 5: Commit**

```bash
git add new-hunt.html
git commit -m "feat: new-hunt customer picker (any accessible customer) + shared nextHuntId"
```

---

### Task 3: Portfolio Backlog

**Files:**
- Modify: `backlog.html` — add a scope control and a portfolio render; keep the one-customer mode.

**Interfaces:**
- Consumes: `App.accessibleTenants()`, `App.groupPortfolio()`, `App.cloneHunt()`, `App.backlog(tenantId)`, `App.nextSession(tenantId)`, `App.tenantName()`, `App.kpis` (per row metrics), `App.saveHunt`, `App.schedule`.
- Produces: an "All customers (aggregated)" portfolio (grouped cards + not-initiated Initiate rows) and an unchanged per-customer mode.

- [ ] **Step 1: Write the failing check** (browser, admin):

```js
document.getElementById('scope')  // before: null
```

- [ ] **Step 2: Run to verify it fails** — Expected: `null`.

- [ ] **Step 3: Implement.**

Add a scope control in the pagehead (persist in `localStorage['huntflow_backlog_scope']`, default `'all'`):

```html
<select id="scope" class="select">
  <option value="all">All customers (aggregated)</option>
  <!-- one <option value="<id>"> per App.accessibleTenants() -->
</select>
```

Rewrite `render()` on a `scope` variable:
- **`scope === 'all'` (portfolio):** hide the shuffle bar and the Next Session panel (per-customer actions). Compute `const acc = App.accessibleTenants(); const allBack = acc.flatMap(t => App.backlog(t.id)); const groups = App.groupPortfolio(allBack);`. Header = total across customers + counts by status (from `allBack`). For each group render a card titled `group.subject`: one row per member (customer name = `App.tenantName(m.tenant)`, status pill, `m.runs`, `m.incidents`/`m.vulns`); then, for each `acc` tenant with no member in the group, a muted "not initiated" row with an **Initiate** button (only when `canInitiate()`). Keep the existing per-row action buttons (approve/init/queue) on member rows via the same `data-id` delegation.
- **`scope === <tenantId>` (one customer):** exactly today's behavior — that tenant's backlog, Next Session, shuffle/queue.
- **Initiate on a not-initiated tenant** → `const c = App.cloneHunt(group.key, tenantId, due);` then `render()`. `group.key` is the origin id; `cloneHunt` resolves it from the full store (works even if that origin's tenant is outside the viewer's accessible set — Review Focus #1). If a clone already exists (dedupe returns `null`), re-queue the existing clone instead of creating one (no duplicate).

- [ ] **Step 4: Run to verify it passes** (browser — Gate 1 portfolio slices):

```js
// group a known origin + its clones under one card; a 3rd accessible tenant shows "not initiated"
App.backlog('<t1>'); App.backlog('<t2>')  // seeded clones from Task 1 appear grouped by templateId
// Initiate a not-yet-cloned customer -> new clone row appears
App.cloneHunt('<originId>', '<t3>')  // row for <t3> now shows the hunt
// re-initiate the same -> no duplicate
App.cloneHunt('<originId>', '<t3>')  // -> null; member count for <t3> under that template stays 1
```
- SDM access: log in as an `sdm` user with assigned tenants; the `#scope` list and portfolio show **only** the assigned customers (not all).
- **Review Focus #1** — an origin hunt whose own tenant is outside the viewer's accessible set, but which has a clone on an accessible tenant: the card still labels (subject is copied onto the clone) and **Initiate** still clones to an assigned customer — `cloneHunt` resolves the origin by `id` from the full store, not by tenant access.
- One-customer regression: select a single customer → that tenant's backlog + Next Session + shuffle still work.

Expected: grouping correct; Initiate creates exactly one clone; re-initiate dedupes; SDM scoped to assigned; one-customer mode unchanged.

- [ ] **Step 5: Commit**

```bash
git add backlog.html
git commit -m "feat: cross-customer portfolio backlog (group by template, initiate-to-clone, scope control)"
```

---

### Task 4: Risk (KRI) card + per-customer KRI columns

**Files:**
- Modify: `index.html`, `manager.html`, `sdm.html` — add a Risk (KRI) card; manager's per-customer table gains KRI columns.

**Interfaces:**
- Consumes: `App.kri(tenants, days)` (Task 1), `App.kpis(tenantId, days)` (returns `.incidents/.vulns/.avgDwell` per tenant), `App.accessibleTenants()`, `App.rangeDays()`, the pages' existing scope variable.
- Produces: KRI visible for the selected scope (aggregated) and per customer.

- [ ] **Step 1: Write the failing check** (browser, admin) on each dashboard:

```js
// before: no KRI card / no per-customer KRI columns
document.querySelector('[data-kri]')  // null
```

Add a `data-kri` marker to the new KRI card element so this check is well-defined.

- [ ] **Step 2: Run to verify it fails** — Expected: `null` on all three pages.

- [ ] **Step 3: Implement.**
- **KRI card** (each of index/manager/sdm): three tiles — Incidents, Vulnerabilities, Avg dwell — from `App.kri(scopeTenants, App.rangeDays())`, where `scopeTenants` = the page's current scope (aggregated → `App.accessibleTenants()`; single customer → `[that tenant]`). Reuse the existing KPI tile markup; wrap the card in an element carrying `data-kri`.
- **Manager per-customer table** (`#custs`): add three columns Incidents / Vulns / Dwell; each row reads `App.kpis(t.id, days).incidents` / `.vulns` / `.avgDwell`.

- [ ] **Step 4: Run to verify it passes** (browser, admin):

```js
// KRI card matches a manual compute over the scope
const acc = App.accessibleTenants();
const k = App.kri(acc);
// cross-check incidents/vulns vs summing App.kpis(t) per tenant, and avgDwell as the mean of runs (NOT mean of per-tenant avgDwell) — Review Focus #4
// manager table: each row's Incidents/Vulns/Dwell == App.kpis(row.tenantId).incidents/.vulns/.avgDwell
```

Expected: KRI card numbers match the manual aggregate; per-customer columns match `kpis()` per row; dwell is the run-mean, not the mean-of-means.

- [ ] **Step 5: Commit**

```bash
git add index.html manager.html sdm.html
git commit -m "feat: Risk (KRI) tier — dashboard card + per-customer KRI columns"
```

---

### Task 5: Full regression (Gate 2) + live deploy + final commit

**Files:** none new — verification, ops, and the closing commit.

- [ ] **Step 1: Build the throwaway QA container** (fresh anonymous volume, port 8090). Log in as admin (seeds 57 hunts). Never touch the live `huntflow` / `huntflow-data`.

- [ ] **Step 2: Gate 1 — the new feature** (re-run on the QA container). Confirm all of Task 1-4's browser assertions hold, plus the **persistence + sync** checks (spec §17):
  - **Persistence:** create a clone → `docker restart huntflow-qa` → the clone is still present. Export (`GET /api/bootstrap`) includes the clone with its `templateId`; import into a second fresh container → clone present.
  - **Sync (multi-client):** create a clone in one browser tab → a second tab reflects it within ≤ 1 poll (~60 s); both portfolios show the identical clone set. Concurrent edit of the same clone in two tabs → one record, rev-wins, no fork (Review Focus #2).

- [ ] **Step 3: Gate 2 — full regression** (QA container):
  - 12-page walk as admin → **0 console errors**.
  - Login (admin + a created user); wrong password → 401; change-password cycle.
  - Import/export round-trip (10 keys, hunts preserved).
  - Factory reset → **exactly the 57 seed hunts** + admin/admin + branding survives; any user-created clones are gone (Review Focus #5).
  - Two-tab edit propagation ≤ 1 poll cycle.
  - Per-customer dashboards (manager/sdm/index) compute the **same** numbers as before for a single customer (KPI-engine parity — no drift from the new helpers).
  - Hunt lifecycle: new → proposal → approve → refining → finalize (run-increment); analyst run/queue.

- [ ] **Step 4: Live deploy** (only after both gates pass):

```
docker exec huntflow python -c "import sqlite3; c=sqlite3.connect('/data/huntflow.db'); c.execute('PRAGMA wal_checkpoint(TRUNCATE)'); c.close()"
docker cp huntflow:/data/huntflow.db huntflow-backup.db
docker build -t huntflow .
docker rm huntflow
docker run -d --name huntflow -p 8080:8080 -v huntflow-data:/data huntflow
```
Then re-verify the live container: page 200, unauthed bootstrap 401, login → admin, 57 hunts served, portfolio renders, **0 console errors**. Remove `huntflow-qa` and any QA volumes.

- [ ] **Step 5: Commit** (ReaverVision, no Co-Authored-By):

```bash
git add js/app.js backlog.html new-hunt.html index.html manager.html sdm.html docs/superpowers/plans/2026-11-25-multi-tenant-portfolio.md docs/superpowers/specs/2026-11-25-multi-tenant-portfolio-design.md
git commit -m "feat: multi-tenant portfolio + per-customer runs (Option B) + KRI tier"
```

- [ ] **Step 6: Update `PLAN.md`** — tick D1–D6 done with results; append the dated QA note.

## Verification (end-to-end)

1. Tasks 1-4 each verified in the browser on the QA container and each committed.
2. Task 5: Gate 1 (new feature + persistence + sync) and Gate 2 (full regression) both green; live container re-verified; `huntflow-qa` removed.
3. `git log` shows the ReaverVision commit(s); working tree clean; live `huntflow` + `huntflow-data` running with the feature and the 57 hunts intact.
