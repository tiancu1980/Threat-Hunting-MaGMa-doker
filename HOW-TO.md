# Threat-Hunting-MaGMa-doker — how to use, per role

Step-by-step usage for the five roles: **admin · manager · analyst · sdm ·
sales**. New to the app? Read [The app in one page](#the-app-in-one-page)
first.

This is the **Docker deployment**: one container serves the whole app and a
single SQLite database (the source of truth) to every client on port `8080`.
Unlike the standalone public copy, there is **no file share and no browser
`localStorage`** — all clients read and write the container's database, and a
60-second poll keeps them in sync automatically. Everyone logs in, picks the
tenant in the topbar, and the navigation shows exactly what your role may use
— anything else is not listed (and, where guarded, answers **403 — not your
role** if opened by URL).

## The app in one page

**Login** — `http://localhost:8080` (or `http://<container-ip>:8080`). Username
+ password the admin set for you; on a fresh deploy the first account is
`admin` / `admin` (change it on first login).

**The topbar** (on every page):

| Element | What it does |
|---------|--------------|
| **HuntFlow + tenant name** | brand + the tenant your views are currently scoped to |
| **Tenant select** | switch tenant. Admin / manager / analyst / sales see all tenants; **SDM and Sales see only their assigned customers** and auto-switch to the first one |
| **Role pill** | your role (read-only) |
| **● sync** | in sync with the container: **green** = up to date · **orange** = a change hasn't landed yet · **grey** = the container is unreachable (click it to retry — your edits stay in this browser until it is back) |
| **⚿ Change password** | change your own password |
| **30 / 90 / 365 / 1095 d** | range picker — drives every window on the dashboards (30 d = last month … 1095 d = 3 years) |
| **username / logout** | who you are + sign out |

**Hunts and maturity** — every hunt records **who** last changed it and
**when** (plus a revision counter). Maturity is derived from the run count:
**new** (0 runs) → **experimental** (1–2 runs) → **final** (3+ runs) — or
earlier at the hunt's **rehunt target** (manager-set, default 3 runs; the hunt
auto-matures when a completed run reaches it), or by hand when the manager
marks it mature. The **Backlog shuffle** offers never-run hunts first, then
the oldest last run; unapproved *proposal* hunts — and hunts **sent to the SOC**
for that customer — are excluded from it.

**The portfolio** — the Backlog is a cross-customer **portfolio** by default:
it groups each hunt-concept across every customer you can access ("3 of 5
customers"), showing which customers already have a run and which are not
initiated yet. Pick one customer to drop to its own backlog, as before.

**Tips** — every tile, field and header carries a small **ⓘ** with an
explaining bubble (hover or focus).

## Admin — every page

The admin sees everything, including the other roles' views. Day to day you
mostly live in **Admin** (and the dashboards):

1. **Users & roles** (Admin → Users) — create one account per person:
   username, role (admin / manager / analyst / sdm / sales) and, for
   sdm / sales, the customers they are assigned. Tell the person their
   password; they log in with it.
2. **Customers** (Admin → Customers) — add the tenants/customers the team
   hunts for. Rename (the id stays, so hunts/SLAs/assignments keep working)
   or delete them.
3. **SLAs** — per customer: asset band, concurrency multiplier, monthly
   hours, ad-hoc hours. These drive the "allocated" numbers on the SDM and
   manager views and the calculator.
4. **References** — the hunting library the team shares.
5. **Data** — export everything as one JSON file (backup — **it contains
   password hashes, keep it somewhere secure**), import to restore, or
   **Reset to factory state** (wipes the container's database: back to
   admin/admin, ACME, 57 new hunts).

You can also open any analyst/manager/sdm/sales page yourself (e.g. to
inspect a dashboard or approve a hunt).

## Manager — 7 pages

Manager View · Backlog · Hunts · ATT&CK · References · Calculator ·
Plugins. The manager is the team's **traffic controller**:

1. **Manager View** — the KPI dashboard: hunt efficiency, SLA compliance,
   planned vs spent hours, all windowed by the topbar range. A **Risk (KRI)**
   card shows Incidents, Vulnerabilities and Avg dwell for the scope, and the
   per-customer table shows each customer's KPI / KCI / KRI. The **PDF / XLSX /
   JPEG** buttons (top right) export this view as a report — see the Reports &
   exports section.
2. **Approvals** — the *Approvals* card lists **unapproved proposal** hunts
   (analysts may move a hunt *new → proposal*; only that step is gated).
   Click **✓ Approve** per hunt, or **Approve all** — approving unlocks the
   hunt's **Advance** button and puts it back into the shuffle. Tick
   **mark mature** on a row to approve it *and* declare it mature at once.
   The **SOC handover** card lists every mature hunt: proposed ones first
   (SDM proposals), then the rest. **Send to SOC** records the handover (who +
   when): the hunt stays in the backlog with a *sent to SOC* pill but is done
   for that customer — no queue, initiate or rerun. **SOC detections** and
   **Mature (final)** are KPI tiles and report sections — the added-value
   metric of the program.
3. **Backlog / Hunts** — the cross-customer portfolio (see above); the
   manager can initiate a hunt for any customer they can access and open any
   hunt to **edit it** (status stepper + run stats), just like the analyst.
4. **Calculator** — the only role that can **save** a scenario (asset band,
   concurrency multiplier, monthly + ad-hoc hours); that becomes the
   customer's SLA.
5. **ATT&CK / References** — the kill-chain map and the library.
6. **Plugins** — the experimental **connectors** preview (MCP, REST API,
   LLM, ML/Jupyter, SIEM): an on/off switch per connector plus non-secret
   config (endpoint URL, provider/model, vendor). Configuration only for
   now — nothing is executed and no secrets are stored.

**Not for you:** the Admin pages, and the SDM/Sales views (not in your
navigation).

## Analyst — 6 pages

Backlog · Dashboard · Hunts · ATT&CK · New Hunt · Plugins. The analyst is
the **hands on the keyboard** — this is where hunts get run:

1. **Backlog** — the cross-customer portfolio; click **Shuffle** and pick the
   offered hunt (never-run first, then oldest last run). Use the scope
   control to look at one customer or all customers at once.
2. **Run the hunt** — open it (from Backlog or Hunts) and walk the TaHiTI
   process: **I Initiate → II Hunt → III Finalize**. The status stepper is
   yours to move (analyst, manager and admin can change it). Record every run
   in **Run stats** (time, results, dwell, incidents, use cases, recs, vulns)
   — editable at any status.
3. **Finalize** — on a refining hunt the finalize form aggregates over the
   hunt's life: date (blank = today), time adds to the total, the counts
   accumulate, dwell is averaged over the run windows.
4. **New Hunt** — propose new hunts with the form (a customer picker — any
   customer you can access — plus kill-chain stage, attack type, technique,
   …). A new hunt starts **new** (it carries no accumulated data) and you may
   move it *new → proposal* freely — a **manager** then approves it.
5. **Dashboard** — your personal view of the work (windowed by the range
   picker), with a **Risk (KRI)** card.
6. **Plugins** — the same experimental connectors preview as the manager's
   (see above).

**Not for you:** Admin, Manager View, the SDM/Sales views, Calculator and
References — they're not in your navigation (Calculator answers 403 if
opened by URL).

## SDM — 4 pages

SDM View · ATT&CK · Calculator · Plugins. The SDM owns **one customer's
security posture**:

1. **SDM View** — pick the customer in the topbar (you only see your
   **assigned customers**; the app auto-switches to your first one). The
   view opens on per-customer tiles — hunt coverage, maturity mix, run
   activity — plus **4 KCI** and a **Risk (KRI)** card. Hover any **ⓘ** for
   what a number means. The **PDF / XLSX / JPEG** buttons (top right) export
   this view as a report — see the Reports & exports section.
2. **SOC proposals** — the *SOC proposals* card lists your customers' mature
   hunts. **Propose to SOC** flags one for handover; the manager sends it over
   from the Manager view (SOC handover card). **SOC detections** / **Mature
   (final)** KPI tiles and a report section track the handovers.
3. **Scope selector** — narrow the tiles (e.g. by kill-chain area) before
   you report upward.
4. **Calculator** — visualize the effort/packaging numbers for the customer
   (**visualize-only** — the save row is hidden; SLAs are saved by the
   manager).
5. **ATT&CK** — the kill-chain map for the customer's hunts.
6. **Plugins** — the same experimental connectors preview as the manager's
   (see above).

The manager sets your customer assignments in Admin → Users. You cannot open
the Sales view (403), and analyst/manager pages aren't in your navigation.

## Sales — 4 pages

Sales View · ATT&CK · Calculator · Plugins. Sales turns the hunt operation
into a **story the customer can buy**:

1. **Sales View** — a **12-month illustrative forecast** (Monte Carlo —
   indicative, not a promise) with 8 tiles: where the hunt program stands and
   where it's heading. The **packaging controls** (scope, concurrency, …)
   re-cut the numbers on the fly; the months table breaks the forecast down.
   The **PDF / XLSX / JPEG** buttons (top right) export it as a report — see
   the Reports & exports section.
2. **Calculator** — visualize effort/packaging for the customer
   (**visualize-only**, no save row).
3. **ATT&CK** — the kill-chain map, scoped to your assigned customers.
4. **Plugins** — the same experimental connectors preview as the manager's
   (see above).

Same assignment scoping as the SDM (topbar select = your customers only,
auto-switch to the first). You cannot open the SDM view (403), and
analyst/manager pages aren't in your navigation.

## Cross-cutting behavior

- **403 guards** — pages outside your role answer *403 — not your role*
  when opened by URL (admin ← manager, manager ← analyst, sdm ↔ sales,
  calculator ← analyst). The navigation simply doesn't list them.
- **Sync** — every change is written to the container's database and pulled
  by the other clients automatically (a 60-second poll); the **● sync** pill
  shows the state. Grey = the container is unreachable — click it to retry;
  your edits stay in this browser until it is back.
- **Tips** — ⓘ bubbles on every tile, field and header.

## Reports & exports (PDF · XLSX · JPEG)

The **Manager**, **SDM** and **Sales** views each carry three export buttons
(top right of the page). All three render the same report for the current
scope and topbar range:

| Button | What you get |
|--------|--------------|
| **PDF** | a print-ready layout in a new window — pick **Save as PDF** in the print dialog (light, presentation-style layout) |
| **XLSX** | a styled workbook — a **Summary** sheet (title + the KPI table) plus one sheet per section |
| **JPEG** | a dark-themed image of the same report, for pasting into chat or slides |

Files are named `<customer>-hunting-<tier>-<timestamp>` — the customer is the
selected scope's tenant (or `all-customers` / `prospect`), the tier is the
customer's SLA level (or `program` / `na`). Report content:

- **Manager** — the KPI tiles (incl. **SOC detections** / **Mature (final)**),
  KRI (risk), KCI (compliance), the per-customer table, the **SOC handover**
  list, recent hunts.
- **SDM** — the same KPI / KRI / KCI plus the customer's **SLA tier** and
  "what the customer can expect" (when the customer has a tiered SLA), the
  **SOC proposals** list, recent hunts.
- **Sales** — the packaging summary, the **12-month delivery forecast**, the
  tier's "what the customer can expect", and sample hunts (customer =
  `prospect`).

## The end-to-end flow (who does what, in order)

1. **Admin** creates the customers, the users + roles, the sdm/sales
   assignments, and sets the SLAs.
2. **Analysts** shuffle the backlog, run hunts (Initiate → Hunt → Finalize),
   and propose new ones (new → proposal).
3. **Manager** approves the proposals (optionally marking them mature), steers
   statuses, keeps the SLAs up to date, and saves calculator scenarios. Hunts
   mature at their rehunt target (default 3 runs) or by hand.
4. **SDM** proposes mature hunts to the SOC; the **Manager** sends them over —
   each handover is a **SOC detection**, done for that customer (the concept
   stays available for other customers).
5. **SDM** reads per-customer health and reports;
6. **Sales** turns it into the 12-month forecast. Everyone works on the same database — each change
   attributed to the person who made it.
