/* MAGMA Threat Hunting — core app: tenancy, roles, backlog shuffle, statuses, KPIs.
   Static-only: works over file:// (embedded data fallback) or any static server. */
(function () {
  'use strict';

  const LS = {
    tenants: 'huntflow_tenants', tenant: 'huntflow_tenant', role: 'huntflow_role',
    range: 'huntflow_range', hunts: 'huntflow_hunts', seed: 'huntflow_seed',
    users: 'huntflow_users', sdm: 'huntflow_sdm_assign',
    fp: 'huntflow_fp', sync: 'huntflow_sync', presence: 'huntflow_presence',
  };
  // The 10 data keys synced to the HuntFlow container (SQLite is the single
  // source of truth; localStorage is its cache). Everything else huntflow_*
  // (user/tenant/role/range/fp/sync/auto/scope) is per-browser session state.
  const DATA_KEYS = [
    'huntflow_tenants', 'huntflow_hunts', 'huntflow_seed', 'huntflow_users',
    'huntflow_sdm_assign', 'huntflow_presence', 'huntflow_sla', 'huntflow_refs',
    'huntflow_migrated2', 'huntflow_migrated3', 'huntflow_plugins',
  ];
  // the version baked into this build — compared with the GitHub latest release (topbar notice)
  const APP_VERSION = '1.3.0';
  const GH_REPO = 'tiancu1980/Threat-Hunting-MaGMa-doker';
  let onDataWrite = null;      // chrome() installs the ~300 ms debounced push
  let lastPushed = null;       // last successful snapshot — conflict detection

  // 14 MITRE ATT&CK tactics + L1 kill-chain -> tactic mapping
  const TACTICS = ['Reconnaissance', 'Resource Development', 'Initial Access', 'Execution', 'Persistence',
    'Privilege Escalation', 'Defense Evasion', 'Credential Access', 'Discovery', 'Lateral Movement',
    'Collection', 'Command and Control', 'Exfiltration', 'Impact'];
  const L1_TO_TACTIC = {
    'Reconnaissance': ['Reconnaissance', 'Discovery'],
    'Delivery': ['Initial Access', 'Execution'],
    'Exploitation': ['Execution', 'Privilege Escalation'],
    'Installation': ['Persistence', 'Defense Evasion'],
    'Command & Control': ['Command and Control'],
    'Actions on Objectives': ['Collection', 'Exfiltration', 'Impact'],
  };

  // ---------- persistence helpers ----------
  const get = (k, d) => { try { const v = localStorage.getItem(k); return v ? JSON.parse(v) : d; } catch (e) { return d; } };
  const set = (k, v) => { localStorage.setItem(k, JSON.stringify(v)); if (DATA_KEYS.indexOf(k) !== -1) onDataWrite && onDataWrite(); };

  function tenants() {
    let t = get(LS.tenants, null);
    // demo is seeded once on first run only — after that it is a normal, deletable tenant
    if (!t) { t = [{ id: 'demo', name: 'ACME' }]; set(LS.tenants, t); }
    // one-time rename: the example tenant was called DEMO before 2026-12-05
    let renamed = false;
    t.forEach(x => { if (x && x.id === 'demo' && x.name === 'DEMO') { x.name = 'ACME'; renamed = true; } });
    if (renamed) { t = t.filter((x, i) => t.findIndex(y => y.id === x.id) === i); set(LS.tenants, t); }
    return t;
  }
  // Per-customer SLA: hunt level (T1-T4), scheduled recurrence, max concurrent hunts,
  // plus ad-hoc hunts (own recurrence + concurrency)
  const SLA_DEFAULT = { level: 'T2', recurrence: 'weekly', concurrent: 3, hours: 20, adhoc: { recurrence: 'monthly', concurrent: 2, hours: 8 } };
  function sla(tenantId) {
    const all = get('huntflow_sla', {}) || {};
    const stored = all[tenantId || tenant()] || {};
    // deep-merge so ad-hoc sub-fields added later still get their defaults
    return Object.assign({}, SLA_DEFAULT, stored,
      stored.adhoc ? { adhoc: Object.assign({}, SLA_DEFAULT.adhoc, stored.adhoc) } : {});
  }
  // Allocated hours/month straight from the SLA: `hours` and `adhoc.hours` are FTE h/mo
  // (frequency already baked in — the calculator matrix is per-month), `mult` is the
  // concurrent-hunts multiplier (same table as the calculator). Legacy SLAs saved before
  // 2026-11-21 carry no `mult` → derive it from `concurrent` so they still match the calc.
  const CONC_MULT = [[5, 1], [10, 2], [15, 3], [20, 4], [25, 5]];
  const RUNS_PER_MONTH = { daily: 30, weekly: 4, monthly: 1 };
  function slaMonthlyHours(tenantId) {
    const s = sla(tenantId);
    const mult = s.mult != null ? s.mult : (CONC_MULT.find(x => (s.concurrent || 0) <= x[0]) || [0, 1])[1];
    const scheduled = Math.round(s.hours * mult * 10) / 10;
    const adhoc = Math.round((s.adhoc.hours || 0) * mult * 10) / 10;
    return { scheduled, adhoc, total: Math.round((scheduled + adhoc) * 10) / 10, mult };
  }
  function setSla(tenantId, patch) {
    const all = get('huntflow_sla', {}) || {};
    const cur = all[tenantId] || {};
    all[tenantId] = Object.assign({}, SLA_DEFAULT, cur, patch,
      patch.adhoc ? { adhoc: Object.assign({}, SLA_DEFAULT.adhoc, (cur.adhoc || {}), patch.adhoc) } : {});
    set('huntflow_sla', all);
    emit();
  }

  // Login: the active user (name); role is derived from the user record
  function user() { return localStorage.getItem('huntflow_user') || ''; }
  function setUser(name) {
    const u = users().find(x => x.name === name);
    if (u) localStorage.setItem('huntflow_user', name);
    emit();
  }
  function logout() { localStorage.removeItem('huntflow_user'); location.href = 'login.html'; }
  function userRole() {
    const u = users().find(x => x.name === user());
    return u ? u.role : 'analyst';
  }

  // ---------- attribution: browser fingerprint + change stamp ----------
  // One-time per browser profile: stable code + a signature of browser traits.
  function fingerprint() {
    let f = get(LS.fp, null);
    if (!f) {
      const rnd = () => Math.floor(Math.random() * 36).toString(36).toUpperCase();
      let code = ''; for (let i = 0; i < 4; i++) code += rnd(); code += '-'; for (let i = 0; i < 4; i++) code += rnd();
      let sig;
      try {
        const c = document.createElement('canvas'); c.width = 240; c.height = 60;
        const x = c.getContext('2d'); x.textBaseline = 'top'; x.font = '15px Arial'; x.fillText('huntflow-fp', 2, 2);
        x.fillStyle = 'rgba(102,153,204,0.5)'; x.fillRect(10, 10, 60, 30);
        sig = [c.toDataURL().length, screen.width + 'x' + screen.height, navigator.language,
          (Intl.DateTimeFormat().resolvedOptions().timeZone || '').replace(/[^A-Za-z0-9]/g, ''), Math.round(devicePixelRatio * 100)].join('|');
      } catch { sig = 'n/a'; }
      f = { code, sig, ts: new Date().toISOString() };
      set(LS.fp, f);
    }
    return f;
  }
  // stamp a record: who (account), on which browser (fingerprint), when, which revision
  function stampRec(r) {
    r.rev = (r.rev || 0) + 1;
    r.lastEdit = { by: user() || 'anonymous', fp: fingerprint().code, ts: new Date().toISOString() };
    return r;
  }

  // References (data sources) from the workbook + admin-added ones
  // Three reference tables from the Magma workbook (see docs/extracted-2026-11-13-references.md)
  function refBase(kind) { return (window.REF_BASE && REF_BASE[kind]) || []; }
  function refs(kind) {
    const extra = (get('huntflow_refs', {}) || {})[kind] || [];
    return refBase(kind).concat(extra);
  }
  function addRef(kind, name, desc) {
    const all = get('huntflow_refs', {}) || {};
    all[kind] = all[kind] || [];
    all[kind].push({ name, desc });
    set('huntflow_refs', all);
    emit();
  }
  function delRef(kind, i) {
    const all = get('huntflow_refs', {}) || {};
    all[kind] = all[kind] || [];
    all[kind].splice(i, 1);
    set('huntflow_refs', all);
    emit();
  }

  function tenant() {
    const ts = tenants();
    const id = localStorage.getItem(LS.tenant) || 'demo';
    return ts.some(t => t.id === id) ? id : (ts[0] ? ts[0].id : 'demo');
  }
  function tenantName() { const t = tenants().find(x => x.id === tenant()); return t ? t.name : 'ACME'; }
  function role() { return userRole(); }
  function rangeDays() { return parseInt(localStorage.getItem(LS.range) || '365', 10); }

  // ---------- data: fetch magma.json, fall back to embedded ----------
  let DATA = null;
  async function loadMagma() {
    if (DATA) return DATA;
    try {
      const r = await fetch('data/magma.json');
      if (!r.ok) throw new Error('http ' + r.status);
      DATA = await r.json();
      return DATA;
    } catch (e) {
      DATA = window.MAGMA_EMBEDDED || { L2: { headers: [], rows: [] }, L3: { headers: [], rows: [] } };
      return DATA;
    }
  }
  // Expose embed hook: js/data-embed.js (auto-generated) sets window.MAGMA_EMBEDDED
  // The workbook's L1/L2 name+id columns are VLOOKUP/LEFT formulas (openpyxl
  // dumps the formula text). Only the L2 identifier (e.g. 'CC-RDP') and attack
  // type are literals, so: L1 id = first 2 chars of L2 id, L1 name = kill-chain
  // map, L2 name = lookup in L2 literals.
  const L1ID_TO_NAME = { RE: 'Reconnaissance', DE: 'Delivery', EX: 'Exploitation', IN: 'Installation', CC: 'Command & Control', AO: 'Actions on Objectives' };
  function l2Rows() {
    return (DATA && DATA.L2.rows) || (window.MAGMA_EMBEDDED && window.MAGMA_EMBEDDED.L2.rows) || [];
  }
  function clean(s) { s = String(s == null ? '' : s); return s.startsWith('=') ? '' : s; }
  function rowToHunt(r, i) {
    let l2id = clean(r[4]);
    if (!l2id) l2id = String(r[5] || '').replace(/-\d+$/, '');
    const l1id = l2id.slice(0, 2);
    const l1 = clean(r[1]) || L1ID_TO_NAME[l1id] || '';
    const hit = l2Rows().find(x => clean(x[2]) === l2id);
    const l2 = clean(r[3]) || (hit ? clean(hit[3]) : l2id);
    return {
      id: r[5] || ('L3-' + i), tenant: 'demo',
      l1, l1id, l2, l2id,
      date: String(r[6] || '').slice(0, 10), subject: r[7] || '', hypothesis: r[8] || '', mitre: r[9] || '',
      time: parseFloat(r[10]) || 0, dwell: parseFloat(r[11]) || 0,
      incidents: parseInt(r[12]) || 0, useCases: parseInt(r[13]) || 0,
      recs: parseInt(r[14]) || 0, vulns: parseInt(r[15]) || 0,
      scope: r[16] || '', dataSource: r[17] || '', technique: r[18] || '', comments: r[19] || '',
      due: '', results: 0, approved: false,
      status: r[6] ? 'finalized' : 'refining', mature: !!r[6], scheduled: false, session: '',
    };
  }

  // ---------- seeding: first load -> copy all L3 rows into the default tenant ----------
  async function seed(opts) {
    // The DB is the source of truth: force-pull it before anything local.
    // opts.noHydrate skips it for the factory-reset flow (a wipe must not be
    // immediately re-hydrated with the pre-reset data).
    if (!opts || !opts.noHydrate) await hydrate();
    if (localStorage.getItem(LS.seed)) return;
    if (!window.MAGMA_SEED_HUNTS) await new Promise(res => { const s = document.createElement('script'); s.src = 'js/seed-hunts.js'; s.onload = res; s.onerror = res; document.head.appendChild(s); });
    const all = get(LS.hunts, []);
    if (window.MAGMA_SEED_HUNTS && window.MAGMA_SEED_HUNTS.length) {
      // shipped first-run data (js/seed-hunts.js): production hunts, tenant anonymized to demo, never run
      window.MAGMA_SEED_HUNTS.forEach(h => {
        ['date', 'runs', 'lastRun', 'lastRunBy'].forEach(k => delete h[k]); // new hunts carry no run/completion data
        if (!all.some(x => x.id === h.id)) all.push(h);
      });
    } else {
      const d = await loadMagma();
      (d.L3.rows || []).forEach((r, i) => {
        if (!r[5] && !r[7]) return;            // skip empty placeholder rows (no hunt id, no subject)
        const h = rowToHunt(r, i);
        if (!all.some(x => x.id === h.id)) all.push(h);
      });
    }
    // one-time: give the (seeded) hunts their run history (finalized = 1 run, last run = completion date)
    if (!localStorage.getItem('huntflow_migrated3')) {
      all.forEach(h => { h.runs = h.runs || 0; if (h.status === 'finalized' && !h.runs && h.date) { h.runs = 1; h.lastRun = h.date; } });
      localStorage.setItem('huntflow_migrated3', '1');
    }
    set(LS.hunts, all);
    localStorage.setItem(LS.seed, '1');
    await initUserPasses();
  }

  // ---------- server sync: hydrate + apply ----------
  // Every page boot pulls the DB state and force-applies it to localStorage
  // (no sync-stamp guard — a fresh tab with an empty cache must fill up).
  // Server unreachable: no-op, the local cache serves (offline-resilient).
  async function hydrate() {
    try {
      const r = await fetch('/api/bootstrap', { cache: 'no-store' });
      if (r.status === 401) {
        if (!/login\.html$/.test(location.pathname)) location.replace('login.html');
        return '401';
      }
      if (!r.ok) return 'other';             // 404 = nothing stored yet — seed locally
      applyRemote(await r.json());
      return 'ok';
    } catch { return 'down'; }
  }
  // Apply a server snapshot. Rules: hunts = union by id, strictly higher rev
  // wins (local survives on higher rev; a pull can never shrink the backlog);
  // users/tenants = union by name/id (a locally-added, not-yet-pushed record
  // survives); maps (sla/sdm/refs/presence) = per-key union, server wins per
  // key; flags = verbatim.
  function applyRemote(d) {
    const conflicts = [];
    DATA_KEYS.forEach(k => {
      const v = d[k];
      if (v == null) return;
      let server; try { server = JSON.parse(v); } catch { return; }
      if (k === LS.hunts) {
        if (!Array.isArray(server)) return;
        let loc = []; try { loc = JSON.parse(localStorage.getItem(k) || '[]'); } catch {}
        if (!Array.isArray(loc)) loc = [];
        const byId = new Map();
        server.forEach(h => { if (h && h.id) byId.set(h.id, h); });
        const last = lastPushedHunts();
        loc.forEach(h => {
          if (!h || !h.id) return;
          const r = byId.get(h.id);
          if (!r) return;                       // absent on server -> keep local (no hunt GC)
          const lr = h.rev || 0, rr = r.rev || 0;
          if (lr > rr) { byId.set(h.id, h); return; }
          if (rr > lr && last && last.has(h.id) && JSON.stringify(last.get(h.id)) !== JSON.stringify(h))
            conflicts.push(h.subject || h.id);   // server superseded your unsaved edits
          byId.set(h.id, r);                    // server newer / equal -> server wins
        });
        localStorage.setItem(k, JSON.stringify([...byId.values()]));
      } else if (Array.isArray(server)) {       // users / tenants
        let loc = []; try { loc = JSON.parse(localStorage.getItem(k) || '[]'); } catch {}
        if (!Array.isArray(loc)) loc = [];
        const keyf = r => (r && typeof r === 'object') ? (r.name || r.id) : null;
        const seen = new Set(loc.map(keyf).filter(Boolean));
        server.forEach(r => { if (keyf(r) && !seen.has(keyf(r))) loc.push(r); });
        localStorage.setItem(k, JSON.stringify(loc));
      } else if (server && typeof server === 'object') {   // sla / sdm / refs / presence
        let loc = {}; try { loc = JSON.parse(localStorage.getItem(k) || '{}'); } catch {}
        if (!loc || typeof loc !== 'object' || Array.isArray(loc)) loc = {};
        Object.keys(loc).forEach(mk => { if (!(mk in server)) server[mk] = loc[mk]; });
        localStorage.setItem(k, JSON.stringify(server));
      } else {
        localStorage.setItem(k, v);             // flags: raw string
      }
    });
    if (conflicts.length && window.toast)
      window.toast('Server copy of ' + conflicts.slice(0, 3).join(', ') + (conflicts.length > 3 ? '…' : '') +
        ' is newer — your unsaved edits were superseded');
  }
  function lastPushedHunts() {
    if (!lastPushed) return null;
    try {
      const m = new Map();
      (JSON.parse(lastPushed.huntflow_hunts || '[]') || []).forEach(x => { if (x && x.id) m.set(x.id, x); });
      return m;
    } catch { return null; }
  }

  // ---------- hunt store ----------
  function hunts(tenantId) {
    const all = get(LS.hunts, []);
    const t = tenantId || tenant();
    return all.filter(h => h.tenant === t);
  }
  function saveHunt(h) {
    const all = get(LS.hunts, []);
    const i = all.findIndex(x => x.id === h.id);
    if (i >= 0) {
      const prev = all[i];
      // a completed run (…→ finalized) increments the run history for this TH
      if (h.status === 'finalized' && prev.status !== 'finalized') {
        h.runs = (prev.runs || 0) + 1;
        h.lastRun = h.date || new Date().toISOString().slice(0, 10);
        h.lastRunBy = user();
        autoMature(h);
      }
      if (h.status === 'proposal' && !prev.proposedBy) h.proposedBy = user();
    }
    h = stampRec(h);
    if (i >= 0) all[i] = Object.assign({}, all[i], h); else all.push(h);
    // a new/proposal hunt is never run: it carries no run history or accumulated data
    const store = all[i >= 0 ? i : all.length - 1];
    if (store.status === 'new' || store.status === 'proposal') {
      ['runs', 'lastRun', 'lastRunBy', 'time', 'results', 'incidents', 'useCases', 'recs', 'vulns'].forEach(k => delete store[k]);
      if (store.status === 'new') delete store.date; // completed date belongs to run history
    }
    set(LS.hunts, all);
  }
  function setStatus(id, status) {
    const all = get(LS.hunts, []);
    const h = all.find(x => x.id === id);
    if (h) {
      stampRec(h);
      const was = h.status;
      h.status = status;
      if (status === 'proposal' && !h.proposedBy) h.proposedBy = user();
      if (status === 'finalized' && was !== 'finalized') { h.runs = (h.runs || 0) + 1; h.lastRun = h.date || new Date().toISOString().slice(0, 10); h.lastRunBy = user(); autoMature(h); }
      if (status === 'new' || status === 'proposal') {
        ['runs', 'lastRun', 'lastRunBy', 'time', 'results', 'incidents', 'useCases', 'recs', 'vulns'].forEach(k => delete h[k]);
        if (status === 'new') { delete h.date; h.approved = false; } // back to new = not approved
      }
      set(LS.hunts, all);
    }
    emit();
  }
  function schedule(id, on) {
    const all = get(LS.hunts, []);
    const h = all.find(x => x.id === id);
    if (h) { h.scheduled = !!on; if (!on) h.session = ''; set(LS.hunts, all); }
  }
  // Unapproved proposals need manager approval before they can enter a hunting session;
  // a hunt already sent to SOC is done for this customer — never re-run or re-queued here
  function isRunnable(h) { return !(h.status === 'proposal' && !h.approved) && !h.socSent; }
  // Pick N backlog hunts for the next session — priority: never-run first, then oldest last run first
  function shuffle(n, tenantId) {
    const t = tenantId || tenant();
    const pool = get(LS.hunts, []).filter(h => h.tenant === t && !h.scheduled && isRunnable(h))
      .sort((a, b) => (a.lastRun || '0000').localeCompare(b.lastRun || '0000'));
    const picked = pool.slice(0, Math.min(n, pool.length));
    const all = get(LS.hunts, []);
    picked.forEach(p => { const h = all.find(x => x.id === p.id); if (h) { h.scheduled = true; h.session = 'next'; } });
    set(LS.hunts, all);
    emit();
    return picked.map(p => p.id);
  }
  // Backlog = the collection of ALL threat hunts (every status), not yet queued for a session
  function backlog(tenantId) {
    const t = tenantId || tenant();
    return get(LS.hunts, []).filter(h => h.tenant === t && !h.scheduled);
  }
  function nextSession(tenantId) {
    const t = tenantId || tenant();
    return get(LS.hunts, []).filter(h => h.tenant === t && h.scheduled);
  }
  // Proposal hunts awaiting manager approval
  function pendingApproval(tenantId) {
    const all = get(LS.hunts, []).filter(h => h.status === 'proposal' && !h.approved);
    return tenantId ? all.filter(h => h.tenant === tenantId) : all;
  }

  // ---------- Portfolio (cross-customer) ----------
  function nextHuntId() {
    const year = new Date().getFullYear();
    const n = get(LS.hunts, []).filter(h => String(h.id).startsWith('HUNT-' + year)).length + 1;
    return 'HUNT-' + year + '-' + String(n).padStart(3, '0');
  }
  // Customers the current user can act on: all for global roles, assigned set for SDM/sales.
  function accessibleTenants() {
    const all = tenants();
    if (GLOBAL_ROLES.includes(role())) return all;
    const ids = assignments(user()) || [];
    return all.filter(t => ids.includes(t.id));
  }
  // Group hunts by effective template id (h.templateId || h.id) — one concept, its per-customer members.
  function groupPortfolio(hunts) {
    const m = new Map();
    for (const h of hunts) {
      const k = h.templateId || h.id;
      if (!m.has(k)) m.set(k, { key: k, subject: h.subject || h.id, members: [] });
      m.get(k).members.push(h);
    }
    return [...m.values()];
  }
  // Clone an origin hunt to a customer: independent copy (own id/tenant/metrics) with templateId = origin id.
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

  // ---------- KPIs ----------
  // one range rule shared by KPIs + recent lists: undated hunts count only in long ranges
  function inRange(h, d) {
    d = d || rangeDays();
    if (d >= 9999) return true;
    const cutoff = new Date(Date.now() - d * 86400000).toISOString().slice(0, 10);
    return !h.date || h.date >= cutoff;
  }
  // maturity is derived from runs: 0 = new, 1-2 = experimental, 3+ = final —
  // or earlier at the hunt's rehunt target (manager-set, default 3), or by hand (h.mature)
  function isMature(h) { return !!h.mature || (h.runs || 0) >= (h.rehuntTarget || 3); }
  // a completed run that reaches the target matures the hunt automatically
  function autoMature(h) { if (!h.mature && (h.runs || 0) >= (h.rehuntTarget || 3)) h.mature = true; }
  function maturity(h) { if (isMature(h)) return 'final'; const r = h.runs || 0; return r >= 1 ? 'experimental' : 'new'; }

  // Status tiles (total/finalized/mature/refining/proposal/completion/tactics) describe the
  // CURRENT pipeline (same set as the TaHiTI board — never range-filtered).
  // Activity tiles (results/time/dwell/incidents/usecases/recs/vulns) use the selected range.
  function kpis(tenantId, days) {
    const t = tenantId || tenant();
    const d = days || rangeDays();
    const all = get(LS.hunts, []).filter(h => h.tenant === t);
    const list = all.filter(h => inRange(h, d));
    const finalized = all.filter(h => h.status === 'finalized').length;
    const mature = all.filter(h => isMature(h)).length;   // 3+ runs (or the hunt's target), or marked mature by hand
    const socSent = all.filter(h => h.socSent).length;
    const refining = all.filter(h => h.status === 'refining').length;
    const proposal = all.filter(h => h.status === 'proposal').length;
    const tactics = new Set();
    all.forEach(h => { (L1_TO_TACTIC[h.l1] || []).forEach(x => tactics.add(x)); });
    const dw = list.filter(h => h.dwell > 0);
    return {
      total: all.length, finalized, mature, socSent, refining, proposal,
      completionRate: all.length ? Math.round(finalized / all.length * 1000) / 10 : 0,
      results: list.reduce((s, h) => s + (h.results || 0), 0),
      timeSpent: Math.round(list.reduce((s, h) => s + (h.time || 0), 0)),
      avgDwell: dw.length ? Math.round(dw.reduce((s, h) => s + h.dwell, 0) / dw.length) : 0,
      incidents: list.reduce((s, h) => s + (h.incidents || 0), 0),
      useCases: list.reduce((s, h) => s + (h.useCases || 0), 0),
      recs: list.reduce((s, h) => s + (h.recs || 0), 0),
      vulns: list.reduce((s, h) => s + (h.vulns || 0), 0),
      attckTechniques: tactics.size,
    };
  }
  // Risk (KRI) indicators across a set of customers: sum incidents/vulns, true mean of the runs' dwell.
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

  // ---------- users (admin) ----------
  function users() {
    let u = get(LS.users, null);
    if (!u) {
      u = [
        { name: 'admin', role: 'admin', tenant: 'demo', passHash: null },
      ];
      set(LS.users, u);
    }
    return u;
  }
  // Pure-JS SHA-256 — fallback for non-secure contexts where crypto.subtle
  // is undefined (plain http://<ip>; localhost is a secure context).
  function sha256Hex(bytes) {
    const K = [0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
               0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
               0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
               0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
               0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
               0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
               0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
               0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2];
    const rot = (x, n) => (x >>> n) | (x << (32 - n));
    let h = [0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
    const bitLen = bytes.length * 8;
    const padded = new Uint8Array((((bytes.length + 8) >> 6) << 6) + 64);
    padded.set(bytes);
    padded[bytes.length] = 0x80;
    const dv = new DataView(padded.buffer);
    dv.setUint32(padded.length - 4, bitLen >>> 0, false);
    dv.setUint32(padded.length - 8, Math.floor(bitLen / 0x100000000), false);
    const w = new Array(64);
    for (let i = 0; i < padded.length; i += 64) {
      for (let t = 0; t < 16; t++) w[t] = dv.getUint32(i + t * 4, false);
      for (let t = 16; t < 64; t++) {
        const s0 = rot(w[t - 15], 7) ^ rot(w[t - 15], 18) ^ (w[t - 15] >>> 3);
        const s1 = rot(w[t - 2], 17) ^ rot(w[t - 2], 19) ^ (w[t - 2] >>> 10);
        w[t] = (w[t - 16] + s0 + w[t - 7] + s1) | 0;
      }
      let a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
      for (let t = 0; t < 64; t++) {
        const S1 = rot(e, 6) ^ rot(e, 11) ^ rot(e, 25);
        const ch = (e & f) ^ (~e & g);
        const t1 = (hh + S1 + ch + K[t] + w[t]) | 0;
        const S0 = rot(a, 2) ^ rot(a, 13) ^ rot(a, 22);
        const maj = (a & b) ^ (a & c) ^ (b & c);
        const t2 = (S0 + maj) | 0;
        hh = g; g = f; f = e; e = (d + t1) | 0; d = c; c = b; b = a; a = (t1 + t2) | 0;
      }
      h = [(h[0]+a)|0,(h[1]+b)|0,(h[2]+c)|0,(h[3]+d)|0,(h[4]+e)|0,(h[5]+f)|0,(h[6]+g)|0,(h[7]+hh)|0];
    }
    return h.map(x => (x >>> 0).toString(16).padStart(8, '0')).join('');
  }
  // SHA-256 hex — Web Crypto in secure contexts, pure-JS elsewhere
  async function hashPw(pw) {
    const bytes = new TextEncoder().encode(pw);
    if (crypto.subtle) {
      const buf = await crypto.subtle.digest('SHA-256', bytes);
      return [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, '0')).join('');
    }
    return sha256Hex(bytes);
  }
  // policy: 8+ chars, at least one uppercase, at least one special char
  function pwValid(pw) {
    const reasons = [];
    if (pw.length < 8) reasons.push('at least 8 characters');
    if (!/[A-Z]/.test(pw)) reasons.push('one uppercase letter');
    if (!/[^A-Za-z0-9]/.test(pw)) reasons.push('one special character');
    return { ok: !reasons.length, reasons };
  }
  // Verified server-side: the DB stores a PBKDF2-wrapped hash, so the raw
  // sha256 (what passHash fields carry) can never be compared locally.
  async function checkPass(name, pw) {
    let h;
    try { h = await hashPw(pw); } catch { return false; }
    try {
      const r = await fetch('/api/chkpass', { method: 'POST', body: JSON.stringify({ name, passHash: h }) });
      return r.ok;
    } catch { return false; }
  }
  function setPass(name, hash) {
    const u = users();
    const i = u.findIndex(x => x.name === name);
    if (i >= 0) { u[i].passHash = hash; set(LS.users, u); emit(); }
  }
  // one-time init: admin starts with password "admin"; others set it on first login
  async function initUserPasses() {
    const u = users().find(x => x.name === 'admin');
    if (u && !u.passHash) setPass('admin', await hashPw('admin'));
  }
  // one-time migration: old model (mature = 3rd phase) -> finalized phase + mature flag
  (function migrate() {
    if (localStorage.getItem('huntflow_migrated2')) return;
    const all = get(LS.hunts, []);
    all.forEach(h => {
      if (h.status === 'mature') { h.status = 'finalized'; h.mature = true; }
      if (h.mature == null) h.mature = false;
      if (h.due === undefined) h.due = '';
      if (h.results === undefined) h.results = 0;
    });
    set(LS.hunts, all);
    localStorage.setItem('huntflow_migrated2', '1');
  })();

  // ---------- change-password drawer (topbar) ----------
  function changePass() {
    const me = user();
    if (!me) return;
    const d = drawer(`
      <h2>Change password</h2>
      <div class="sub" style="margin-bottom:14px">Signed in as <b>${esc(me)}</b> (tenant: ${esc(tenant())}) · policy: 8+ chars, 1 uppercase, 1 special</div>
      <div class="field"><label class="req">Current password</label><input id="cp-cur" type="password" class="f"></div>
      <div class="field"><label class="req">New password</label><input id="cp-new" type="password" class="f"></div>
      <div id="cp-checks" style="font-size:12px;margin-bottom:10px"></div>
      <div class="field"><label class="req">Confirm new password</label><input id="cp-again" type="password" class="f"></div>
      <button class="btn primary" id="cp-save">Update password</button>`, null);
    const upd = () => {
      const v = pwValid(d.querySelector('#cp-new').value);
      d.querySelector('#cp-checks').innerHTML = v.reasons.length
        ? v.reasons.map(r => `<div style="color:var(--danger)">${icon('x', 12)} needs ${r}</div>`).join('')
        : `<div style="color:var(--success)">${icon('check', 12)} password meets the policy</div>`;
    };
    d.querySelector('#cp-new').addEventListener('input', upd); upd();
    d.querySelector('#cp-save').onclick = async () => {
      const cur = d.querySelector('#cp-cur').value, nw = d.querySelector('#cp-new').value, ag = d.querySelector('#cp-again').value;
      if (!(await checkPass(me, cur))) { window.toast('Current password is incorrect'); return; }
      const v = pwValid(nw);
      if (!v.ok) { window.toast('New password fails policy: ' + v.reasons.join(', ')); return; }
      if (nw !== ag) { window.toast('Confirmation does not match'); return; }
      setPass(me, await hashPw(nw));
      window.toast('Password updated');
      d.classList.remove('open');
    };
  }

  // ---------- change bus ----------
  const subs = [];
  function emit() { subs.forEach(f => f()); }
  function onchange(cb) { subs.push(cb); }
  // customers assigned to a per-customer user (SDM / Sales) — huntflow_sdm_assign map
  function assignments(name) { return ((get(LS.sdm, {}) || {})[name]) || []; }
  function setRole(r) { localStorage.setItem(LS.role, r); emit(); }
  function setTenant(id) { localStorage.setItem(LS.tenant, id); emit(); }
  function setRange(d) { localStorage.setItem(LS.range, String(d)); emit(); }

  // ---------- nav by role ----------
  const ALL_PAGES = [
    ['backlog.html', 'Backlog', 'layers'],
    ['index.html', 'Dashboard', 'grid'],
    ['manager.html', 'Manager View', 'shield'],
    ['sdm.html', 'SDM View', 'signal'],
    ['sales.html', 'Sales View', 'rise'],
    ['hunts.html', 'Hunts', 'target'],
    ['attack.html', 'ATT&CK', 'zap'],
    ['new-hunt.html', 'New Hunt', 'plus'],
    ['references.html', 'References', 'book'],
    ['calculator.html', 'Calculator', 'calculator'],
    ['plugins.html', 'Plugins', 'package'],
    ['admin.html', 'Admin', 'key'],
  ];
  // Admin / Manager / Analyst are GLOBAL (all customers); SDM and Sales are per-customer (huntflow_sdm_assign)
  const GLOBAL_ROLES = ['admin', 'manager', 'analyst'];
  const NAV = {
    admin: ALL_PAGES,
    // each role lands on its own dashboard
    manager: ['manager.html', 'backlog.html', 'hunts.html', 'attack.html', 'references.html', 'calculator.html', 'plugins.html'].map(p => ALL_PAGES.find(x => x[0] === p)),
    analyst: ALL_PAGES.filter(p => !['admin.html', 'references.html', 'calculator.html', 'manager.html', 'sdm.html', 'sales.html'].includes(p[0])),
    sdm: ['sdm.html', 'attack.html', 'calculator.html', 'plugins.html'].map(p => ALL_PAGES.find(x => x[0] === p)),
    sales: ['sales.html', 'attack.html', 'calculator.html', 'plugins.html'].map(p => ALL_PAGES.find(x => x[0] === p)),
  };
  function nav(r) { return NAV[r] || NAV.analyst; }

  // nav grouping: primary pills stay visible, the rest fold into dropdowns
  const NAV_GROUPS = [
    { pages: ['index.html', 'hunts.html', 'backlog.html', 'new-hunt.html'] },
    { label: 'Views', icon: 'signal', pages: ['manager.html', 'sdm.html', 'sales.html'] },
    { label: 'Tools', icon: 'package', pages: ['attack.html', 'references.html', 'calculator.html', 'plugins.html'] },
    { pages: ['admin.html'] },
  ];

  // Tracker for analyst hunts awaiting approval
  let analystPending = null;

  // ---------- shared UI: topbar, nav, toast, drawer ----------
  function chrome() {
    // Topbar
    const bar = document.createElement('header');
    bar.className = 'topbar';
    bar.innerHTML =
      '<div class="brand"><span class="logo" id="t-logo">M</span> <span id="t-brandname">HuntFlow</span> <small id="t-tenantname">' + esc(tenantName()) + '</small></div>' +
      '<div class="spacer"></div>' +
      '<select class="select" id="t-tenant" title="Tenant"></select>' + tip('tenant') +
      '<select class="select" id="t-range" title="Range">' +
      '<option value="30">30d</option><option value="90">90d</option><option value="365">1y</option><option value="1095">3y</option></select>' + tip('range') +
      '<div class="usermenu">' +
      '<button class="userbtn" id="t-userbtn" title="Account & status">' +
      '<b id="t-user"></b>' + icon('chevron-down', 14) + '</button>' +
      '<div class="userdrop" id="t-drop">' +
      '<div class="urow"><span class="pill mature" id="t-role"></span></div>' +
      '<div class="urow"><span class="pill" id="t-syncst" style="color:var(--muted)" title="Checking…">sync</span></div>' +
      '<button class="btn sm ghost" id="t-pass" title="Change password">' + icon('key', 14) + ' Change password</button>' +
      '<button class="btn sm ghost" id="t-logout">Logout</button>' +
      '</div></div>';
    document.body.prepend(bar);
    loadBrand();
    armTips();
    // ---- theme + accent controls (persisted per browser: huntflow_ui) ----
    (function uiTheme() {
      let cfg = {};
      try { cfg = JSON.parse(localStorage.getItem('huntflow_ui') || '{}') || {}; } catch { /* corrupt — fall through to defaults */ }
      const ACCENTS = [['cyan', '#38bdf8'], ['violet', '#a78bfa'], ['green', '#34d399'], ['amber', '#f5b544']];
      const cur = () => ({ theme: cfg.theme || (matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark'), accent: cfg.accent || 'cyan' });
      const ctl = document.createElement('span');
      ctl.className = 'themectl';
      ctl.innerHTML = ACCENTS.map(a =>
        `<span class="accentdot" data-accent="${a[0]}" style="background:${a[1]}" title="Accent: ${a[0]}" role="button" tabindex="0"></span>`).join('') +
        '<button class="iconbtn" id="t-theme" title="Toggle dark / light theme"></button>';
      bar.querySelector('.usermenu').before(ctl);
      const apply = () => {
        const c = cur();
        document.documentElement.dataset.theme = c.theme;
        document.documentElement.dataset.accent = c.accent;
        ctl.querySelector('#t-theme').innerHTML = icon(c.theme === 'dark' ? 'sun' : 'moon', 16);
        ctl.querySelectorAll('.accentdot').forEach(d => d.classList.toggle('on', d.dataset.accent === c.accent));
      };
      ctl.addEventListener('click', e => {
        const dot = e.target.closest('.accentdot');
        if (dot) cfg.accent = dot.dataset.accent;
        else if (e.target.closest('#t-theme')) cfg.theme = cur().theme === 'dark' ? 'light' : 'dark';
        else return;
        localStorage.setItem('huntflow_ui', JSON.stringify(cfg));
        apply();
      });
      ctl.addEventListener('keydown', e => {
        if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); e.target.click(); }
      });
      apply();
    })();
    // update check: baked-in version vs the GitHub latest release — once a day, silent offline
    (function updateCheck() {
      const newer = (a, b) => {
        const pa = a.split('.').map(Number), pb = b.split('.').map(Number);
        for (let i = 0; i < 3; i++) if ((pa[i] || 0) !== (pb[i] || 0)) return (pa[i] || 0) > (pb[i] || 0);
        return false;
      };
      const show = tag => {
        const el = document.createElement('a');
        el.className = 'pill experimental';
        el.style.cssText = 'text-decoration:none';
        el.title = 'A newer HuntFlow version is published on GitHub — rebuild the container to upgrade';
        el.href = 'https://github.com/' + GH_REPO + '/releases';
        el.target = '_blank'; el.rel = 'noopener';
        el.innerHTML = icon('arrow-right', 12) + ' v' + esc(tag) + ' available';
        bar.querySelector('.usermenu').before(el);
      };
      try {
        const c = JSON.parse(localStorage.getItem('hf_version_check') || 'null');
        if (c && c.ts && Date.now() - c.ts < 864e5) { if (c.tag && newer(c.tag, APP_VERSION)) show(c.tag); return; }
        fetch('https://api.github.com/repos/' + GH_REPO + '/releases/latest', { headers: { Accept: 'application/vnd.github+json' } })
          .then(r => (r.ok ? r.json() : null))
          .then(j => {
            const tag = j && j.tag_name ? String(j.tag_name).replace(/^v/i, '') : '';
            localStorage.setItem('hf_version_check', JSON.stringify({ ts: Date.now(), tag }));
            if (tag && newer(tag, APP_VERSION)) show(tag);
          }).catch(() => {});
      } catch { /* offline or blocked — stay silent */ }
    })();
    // presence: stamp last activity (synced via the auto-sync file); dot = green < 5 min
    if (user()) { const p = get(LS.presence, {}); p[user()] = new Date().toISOString(); set(LS.presence, p); }
    const foot = document.createElement('footer');
    foot.className = 'footer';
    foot.innerHTML = '© 2026 Tudorel Iancu · <a href="https://opensource.org/license/mit" target="_blank" rel="noopener">MIT License</a> · Based on the MaGMa for Threat Hunting framework by FI-ISAC / Betaalvereniging Nederland (Dutch Payments Association), CC BY 4.0';
    document.body.append(foot);

    const ts = bar.querySelector('#t-tenant');
    const renderTenants = () => {
      // SDM / Sales see only their assigned customers (per-customer access)
      let list = tenants();
      if (['sdm', 'sales'].includes(role())) {
        const a = assignments(user());
        if (a.length) {
          list = list.filter(t => a.includes(t.id));
          if (list.length && !list.some(t => t.id === tenant())) setTenant(list[0].id);
        }
      }
      ts.innerHTML = list.map(t => `<option value="${esc(t.id)}" ${t.id === tenant() ? 'selected' : ''}>${esc(t.name)}</option>`).join('');
    };
    renderTenants();
    ts.addEventListener('change', () => setTenant(ts.value));
    const renderUser = () => {
      bar.querySelector('#t-role').textContent = role();
      bar.querySelector('#t-user').textContent = user();
      bar.querySelector('#t-logout').style.display = user() ? '' : 'none';
    };
    renderUser(); subs.push(renderUser);
    bar.querySelector('#t-logout').addEventListener('click', logout);
    bar.querySelector('#t-pass').addEventListener('click', changePass);
    // user menu dropdown: toggle on click, close on outside click / Esc / action
    const um = bar.querySelector('.usermenu'), drop = bar.querySelector('#t-drop');
    bar.querySelector('#t-userbtn').addEventListener('click', () => drop.classList.toggle('open'));
    document.addEventListener('click', e => { if (!um.contains(e.target)) drop.classList.remove('open'); });
    document.addEventListener('keydown', e => { if (e.key === 'Escape') drop.classList.remove('open'); });
    drop.addEventListener('click', e => { if (e.target.closest('#t-pass,#t-logout')) drop.classList.remove('open'); });

    // ---- server sync — fully automatic ----
    // The HuntFlow container is the single source of truth (SQLite on its
    // /data volume). Push: every data-key write schedules a save within 300 ms
    // (+ immediate flush when the tab hides); Pull: poll every 60 s, apply when
    // newer. Topbar pill: green = up; grey = click to retry.
    let serverUp = null;   // null = unknown yet, true/false = last poll result
    const syncOut = (auto) => {
      const data = { meta: { by: user() || 'anonymous', fp: fingerprint().code, ts: new Date().toISOString() } };
      DATA_KEYS.forEach(k => { data[k] = localStorage.getItem(k); });
      const payload = JSON.stringify(data);
      fetch('/api/save', { method: 'POST', body: payload })
        .then(r => {
          if (r.status === 401) { location.replace('login.html'); return; }
          if (!r.ok) throw new Error(r.status);
          serverUp = true;
          lastPushed = data;
          set(LS.sync, data.meta);
          if (!auto) window.toast('Synced to HuntFlow');
        })
        .catch(() => {
          serverUp = false;
          if (!auto) window.toast('The HuntFlow container is not reachable — changes stay in this browser and sync when it is back');
        });
    };
    let pushT = null;
    const queuePush = () => {
      if (!user() || localStorage.getItem('huntflow_auto') === '0') return;
      clearTimeout(pushT);
      pushT = setTimeout(() => { pushT = null; syncOut(true); }, 300);
    };
    onDataWrite = queuePush;
    // flush pending writes when the tab is hidden (the page is still alive
    // while hidden — a plain fetch is enough, no keepalive)
    document.addEventListener('visibilitychange', () => {
      if (document.hidden && pushT) { clearTimeout(pushT); pushT = null; syncOut(true); }
    });
    let lastSnap = DATA_KEYS.map(k => k + '=' + localStorage.getItem(k)).join('§');
    let downNotified = false;
    setInterval(() => {
      if (!user() || localStorage.getItem('huntflow_auto') === '0') return;
      const snap = DATA_KEYS.map(k => k + '=' + localStorage.getItem(k)).join('§');
      if (snap === lastSnap) return;
      lastSnap = snap;
      if (serverUp === false) {
        // failover: no auto push while the server is down — the user saves
        // manually via the (grey, clickable) sync pill
        if (!downNotified) {
          downNotified = true;
          window.toast('HuntFlow container is down — auto sync paused. Click the sync pill to retry.');
        }
        return;
      }
      syncOut(true);
    }, 3000);
    const syncSt = bar.querySelector('#t-syncst');
    // green = in sync (< 30 min) · orange = out of sync · grey = server not running
    // Pill = status only (browsers cannot launch programs). When it turns
    // grey, tell the user to restart via the launcher (start-huntflow).
    let pillState = 'grey';
    const setSyncSt = (state, ts) => {
      const c = { green: 'var(--success)', orange: 'var(--warn)', grey: 'var(--muted)' }[state];
      syncSt.style.color = c;
      syncSt.style.background = state === 'grey' ? 'transparent' : 'color-mix(in srgb, ' + c + ' 12%, transparent)';
      syncSt.innerHTML = 'sync' + (ts ? ' ' + ts.slice(11, 16) : '');
      syncSt.title = state === 'green' ? 'In sync — last pull ' + ts + ' (automatic)'
        : state === 'orange' ? 'Out of sync — nothing new pulled in > 30 min'
        : 'The HuntFlow container is not reachable — click to retry';
      syncSt.style.cursor = state === 'grey' ? 'pointer' : 'default';
      if (state === 'grey' && pillState !== 'grey') {
        window.toast('The HuntFlow container is not reachable — edits stay in this browser and sync when it is back; click the pill to retry');
      }
      if (state !== 'grey') downNotified = false;
      pillState = state;
    };
    syncSt.addEventListener('click', () => { if (pillState === 'grey') syncOut(false); });
    const poll = async () => {
      try {
        const r = await fetch('/api/bootstrap', { cache: 'no-store' });
        serverUp = true;
        if (r.status === 401) { location.replace('login.html'); return; }
        if (r.status === 404) {
          // server up but no data yet (nothing saved since first login)
          const s = get(LS.sync, null);
          setSyncSt('orange', s && s.ts);
          syncSt.title = 'HuntFlow server is running but has no data yet';
          return;
        }
        if (r.ok) {
          const d = await r.json();
          if (d.meta && d.meta.mergedTs && localStorage.getItem('huntflow_auto') !== '0') {
            const p2 = get(LS.sync, null);
            if (!p2 || !p2.ts || Date.parse(p2.ts) < Date.parse(d.meta.mergedTs)) {
              applyRemote(d);
              set(LS.sync, { by: 'auto-merge', fp: 'sync', ts: d.meta.mergedTs });
              lastSnap = DATA_KEYS.map(k => k + '=' + localStorage.getItem(k)).join('§');
            }
          }
          const s = get(LS.sync, null);
          const stale = !s || !s.ts || Date.now() - Date.parse(s.ts) > 30 * 60000;
          setSyncSt(stale ? 'orange' : 'green', s && s.ts);
          return;
        }
        serverUp = false;
      } catch { serverUp = false; }
      setSyncSt('grey', get(LS.sync, null) && get(LS.sync, null).ts);
    };
    // adaptive poll: every 60 s while up, every 15 s while down (failover —
    // detect a restarted server quickly)
    const pollLoop = () => { poll().then(() => setTimeout(pollLoop, serverUp ? 60000 : 15000)); };
    pollLoop();
    bar.querySelector('#t-range').value = String(rangeDays());
    bar.querySelector('#t-range').addEventListener('change', e => setRange(parseInt(e.target.value, 10)));

    // Nav
    const navEl = document.createElement('nav');
    const renderNav = () => {
      const here = (location.pathname.split('/').pop() || 'index.html');
      const allowed = App.nav(role());
      const pill = ([href, label, ic]) =>
        `<a href="${href}" class="${here === href ? 'active' : ''}">${icon(ic, 14)} ${label}</a>`;
      const parts = NAV_GROUPS.map(g => {
        const items = g.pages.map(h => allowed.find(p => p[0] === h)).filter(Boolean);
        if (!items.length) return '';
        if (!g.label) return items.map(pill).join('');
        const active = items.some(p => p[0] === here);
        return `<span class="navmenu"><button class="navbtn ${active ? 'active' : ''}" title="${g.label}">${icon(g.icon, 14)} ${g.label} ${icon('chevron-down', 12)}</button><span class="navdrop">${items.map(pill).join('')}</span></span>`;
      }).filter(Boolean);
      navEl.innerHTML = parts.join('<span class="navsep"></span>');
    };
    renderNav();
    document.body.insertBefore(navEl, document.body.children[1]);
    subs.push(renderNav);   // re-render nav on role/tenant/range change
    navEl.addEventListener('click', e => {
      const closeAll = () => navEl.querySelectorAll('.navmenu.open').forEach(m => m.classList.remove('open'));
      const btn = e.target.closest('.navbtn');
      if (btn) { const m = btn.parentElement, was = m.classList.contains('open'); closeAll(); if (!was) m.classList.add('open'); }
      else if (e.target.closest('a')) closeAll();
    });
    document.addEventListener('click', e => { if (!navEl.contains(e.target)) navEl.querySelectorAll('.navmenu.open').forEach(m => m.classList.remove('open')); });
    document.addEventListener('keydown', e => { if (e.key === 'Escape') navEl.querySelectorAll('.navmenu.open').forEach(m => m.classList.remove('open')); });

    // first-visit coach hint: one dismissible line per role, stored per browser
    (function hints() {
      const HINTS = {
        admin: 'Admin — manage customers, users, branding and data from the Admin page.',
        manager: 'Manager — approve proposals, send mature hunts to the SOC and track SLA from this dashboard.',
        analyst: 'Analyst — your work happens in the Backlog: shuffle hunts into a session, then run them.',
        sdm: 'SDM — this dashboard covers your assigned customers; proposals go through the manager.',
        sales: 'Sales — build the offer in the Sales view and price it with the Calculator.',
      };
      const r = role();
      if (!HINTS[r]) return;
      const seen = get('huntflow_hints', {});
      if (seen[r]) return;
      const b = document.createElement('div');
      b.className = 'hintbar reveal';
      b.innerHTML = icon('compass', 14) + '<span>' + HINTS[r] + '</span>' +
        '<button class="iconbtn" title="Dismiss">' + icon('x', 12) + '</button>';
      document.body.insertBefore(b, document.body.children[2] || null);
      b.querySelector('button').onclick = () => { seen[r] = 1; set('huntflow_hints', seen); b.remove(); };
    })();

    // every card heading gets its 3D badge icon (keyword → icon; unmatched headings stay plain)
    const headIcons = () => {
      const MAP = [
        [/attack types/i, 'book'], [/threat hunting process|backlog/i, 'layers'],
        [/att&ck|attack/i, 'zap'], [/recent/i, 'clock'], [/risk|kri\b|kci\b/i, 'shield'],
        [/approvals/i, 'check'], [/soc/i, 'radio'], [/customers|tenant|sla/i, 'list'],
        [/users|roles/i, 'key'], [/assignment/i, 'shuffle'], [/branding/i, 'star'], [/data|backup/i, 'database'],
        [/connectors|plugins|packaging|forecast/i, 'package'], [/parameters/i, 'calculator'],
        [/effort|hours/i, 'clock'], [/activity/i, 'signal'], [/per month/i, 'target'],
        [/tier promise|what they get|promise/i, 'star'], [/next session|queue/i, 'timer'],
      ];
      document.querySelectorAll('.card h3').forEach(h => {
        if (h.querySelector('svg')) return;
        const hit = MAP.find(([re]) => re.test(h.textContent));
        if (hit) h.insertAdjacentHTML('afterbegin', icon(hit[1], 15) + ' ');
      });
    };
    // deferred: pages like admin re-render body.innerHTML after chrome(), so
    // badge once the current task's render has settled
    const queueHeadIcons = () => setTimeout(headIcons, 0);
    queueHeadIcons();
    subs.push(queueHeadIcons);   // re-apply after data re-renders (backlog groups, references)

    // Toast
    const toast = document.createElement('div');
    toast.id = 'toast';
    document.body.appendChild(toast);
    App.toast = window.toast = (msg) => {
      toast.innerHTML = icon('check', 14) + '<span>' + esc(msg) + '</span>';
      toast.classList.add('show');
      clearTimeout(window._toastT);
      window._toastT = setTimeout(() => toast.classList.remove('show'), 3200);
    };
    App.drawer = window.drawer = (html, closeCb) => {
      let d = document.getElementById('magma-drawer');
      if (!d) { d = document.createElement('div'); d.id = 'magma-drawer'; d.className = 'drawer'; document.body.appendChild(d); }
      d.innerHTML = '<button class="x" id="d-x">' + icon('x', 18) + '</button>' + html;
      d.classList.add('open');
      d.querySelector('#d-x').onclick = () => { d.classList.remove('open'); closeCb && closeCb(); };
      return d;
    };
    return { onRoleOrRange: emit };
  }

  // escape text before innerHTML injection (hypotheses/comments are workbook data)
  function esc(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  }

  // inline SVG icons (Lucide-style: 24 viewBox, stroke 2, round caps/joins, currentColor)
  const ICONS = {
    layers: '<path d="m12 2 9 5-9 5-9-5 9-5Z"/><path d="m3 12 9 5 9-5"/><path d="m3 17 9 5 9-5"/>',
    check: '<path d="m4 12 5 5L20 6"/>',
    star: '<path d="m12 2 3.1 6.3 6.9 1-5 4.9 1.2 6.8L12 17.8 5.8 21l1.2-6.8-5-4.9 6.9-1L12 2Z"/>',
    pencil: '<path d="M17 3a2.8 2.8 0 1 1 4 4L7.5 20.5 2 22l1.5-5.5Z"/>',
    plus: '<path d="M12 5v14M5 12h14"/>',
    target: '<circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="4.5"/>',
    timer: '<path d="M10 2h4"/><circle cx="12" cy="14" r="8"/><path d="m12 14 3-3"/>',
    clock: '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>',
    alert: '<path d="M10.3 3.6 1.9 18a2 2 0 0 0 1.7 3h16.8a2 2 0 0 0 1.7-3L13.7 3.6a2 2 0 0 0-3.4 0Z"/><path d="M12 9v4"/><path d="M12 17h.01"/>',
    refresh: '<path d="M21 12a9 9 0 1 1-2.64-6.36L21 8"/><path d="M21 3v5h-5"/>',
    shield: '<path d="M12 22s8-3.5 8-10V5l-8-3-8 3v7c0 6.5 8 10 8 10Z"/>',
    grid: '<rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/>',
    hourglass: '<path d="M6 2h12M6 22h12M8 2v4l4 6 4-6V2M8 22v-4l4-6 4 6v4"/>',
    list: '<path d="M8 6h13M8 12h13M8 18h13"/><path d="M3 6h.01M3 12h.01M3 18h.01"/>',
    shuffle: '<path d="M16 3h5v5"/><path d="M4 20 21 3"/><path d="M21 16v5h-5"/><path d="m15 15 6 6"/><path d="m4 4 5 5"/>',
    play: '<polygon points="6 3 20 12 6 21"/>',
    'arrow-right': '<path d="M5 12h14"/><path d="m13 6 6 6-6 6"/>',
    minus: '<path d="M5 12h14"/>',
    save: '<path d="M19 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h11l5 5v11a2 2 0 0 1-2 2Z"/><path d="M17 21v-8H7v8"/><path d="M7 3v5h8"/>',
    x: '<path d="M18 6 6 18M6 6l12 12"/>',
    key: '<circle cx="8" cy="16" r="5"/><path d="M21 3l-9.5 9.5"/><path d="m15.5 8.5 2 2"/><path d="m18.5 5.5 2 2"/>',
    download: '<path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><path d="m7 10 5 5 5-5"/><path d="M12 15V3"/>',
    upload: '<path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><path d="m7 8 5-5 5 5"/><path d="M12 3v12"/>',
    // ATT&CK kill chain (attack.html) — one per tactic, plus the four MaGMa phase icons
    eye: '<path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7-10-7-10-7Z"/><circle cx="12" cy="12" r="3"/>',
    wrench: '<path d="M14.7 6.3a1 1 0 0 0 0 1.4l1.6 1.6a1 1 0 0 0 1.4 0l3.77-3.77a6 6 0 0 1-7.94 7.94l-6.91 6.91a2.12 2.12 0 0 1-3-3l6.91-6.91a6 6 0 0 1 7.94-7.94l-3.76 3.76Z"/>',
    door: '<path d="M15 3h4a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2h-4"/><polyline points="10 17 15 12 10 7"/><line x1="15" x2="3" y1="12" y2="12"/>',
    anchor: '<circle cx="12" cy="5" r="3"/><line x1="12" x2="12" y1="22" y2="8"/><path d="M5 12H2a10 10 0 0 0 20 0h-3"/>',
    rise: '<polyline points="22 7 13.5 15.5 8.5 10.5 2 17"/><polyline points="16 7 22 7 22 13"/>',
    ghost: '<path d="M9 10h.01"/><path d="M15 10h.01"/><path d="M12 2a8 8 0 0 0-8 8v12l3-3 2.5 2.5L12 19l2.5 2.5L17 19l3 3V10a8 8 0 0 0-8-8Z"/>',
    compass: '<circle cx="12" cy="12" r="10"/><polygon points="16.24 7.76 14.12 14.12 7.76 16.24 9.88 9.88 16.24 7.76"/>',
    move: '<path d="m18 8 4 4-4 4"/><path d="M2 12h20"/><path d="m6 8-4 4 4 4"/>',
    database: '<ellipse cx="12" cy="5" rx="9" ry="3"/><path d="M3 5v14c0 1.66 4 3 9 3s9-1.34 9-3V5"/><path d="M3 12c0 1.66 4 3 9 3s9-1.34 9-3"/>',
    radio: '<path d="M4.9 19.1C1 15.2 1 8.8 4.9 4.9"/><path d="M7.8 16.2c-2.3-2.3-2.3-6.1 0-8.5"/><circle cx="12" cy="12" r="2"/><path d="M16.2 7.8c2.3 2.3 2.3 6.1 0 8.5"/><path d="M19.1 4.9C23 8.8 23 15.2 19.1 19.1"/>',
    'cloud-up': '<path d="M4 14.9A7 7 0 1 1 15.7 8h1.8a4.5 4.5 0 0 1 2.5 8.2"/><path d="M12 12v9"/><path d="m16 16-4-4-4 4"/>',
    flame: '<path d="M8.5 14.5A2.5 2.5 0 0 0 11 12c0-1.38-.5-2-1-3-1.07-2.14-.22-4.05 2-6 .5 2.5 2 4.9 4 6.5 2 1.6 3 3.5 3 5.5a7 7 0 1 1-14 0c0-1.15.43-2.29 1-3a2.5 2.5 0 0 0 2.5 2.5Z"/>',
    package: '<path d="M21 16V8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16Z"/><path d="m3.3 7 8.7 5 8.7-5"/><path d="M12 22V12"/>',
    signal: '<path d="M5 20v-5"/><path d="M10 20v-9"/><path d="M15 20v-13"/><path d="M20 20V4"/>',
    zap: '<polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2"/>',
    sun: '<circle cx="12" cy="12" r="4"/><path d="M12 2v2"/><path d="M12 20v2"/><path d="m4.93 4.93 1.41 1.41"/><path d="m17.66 17.66 1.41 1.41"/><path d="M2 12h2"/><path d="M20 12h2"/><path d="m6.34 17.66-1.41 1.41"/><path d="m19.07 4.93-1.41 1.41"/>',
    moon: '<path d="M12 3a6 6 0 0 0 9 9 9 9 0 1 1-9-9Z"/>',
    book: '<path d="M4 19.5A2.5 2.5 0 0 1 6.5 17H20"/><path d="M6.5 2H20v20H6.5A2.5 2.5 0 0 1 4 19.5v-15A2.5 2.5 0 0 1 6.5 2Z"/>',
    'chevron-down': '<path d="m6 9 6 6 6-6"/>',
    calculator: '<rect x="4" y="2" width="16" height="20" rx="2"/><line x1="8" x2="16" y1="6" y2="6"/><path d="M8 10h.01M12 10h.01M16 10h.01M8 14h.01M12 14h.01M16 14h.01M8 18h.01M12 18h.01M16 18h.01"/>',
  };
  function icon(name, s) {
    return `<svg width="${s || 16}" height="${s || 16}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${ICONS[name] || ''}</svg>`;
  }

  // ---------- pipeline stage flow: the hunting program at a glance ----------
  // Idea → Approve → Hunt → Final → SOC. Counts come from the passed hunt list;
  // a stage with hunts is "on" (accent glow), the picked one gets the strong ring.
  const PIPELINE_STAGES = [
    { key: 'new', label: 'Idea', icon: 'star', desc: 'Hunt ideas — not started yet' },
    { key: 'proposal', label: 'Approve', icon: 'check', desc: 'Proposals awaiting manager approval' },
    { key: 'refining', label: 'Hunt', icon: 'refresh', desc: 'Hunts being executed right now' },
    { key: 'finalized', label: 'Final', icon: 'save', desc: 'Documented and completed runs' },
    { key: 'soc', label: 'SOC', icon: 'radio', desc: 'Mature hunts handed over as live detections' },
  ];
  function pipeline(el, list, onPick, activeKey) {
    const n = k => k === 'soc' ? list.filter(h => h.socSent).length : list.filter(h => h.status === k).length;
    el.innerHTML = PIPELINE_STAGES.map((s, i) =>
      (i ? '<span class="parrow">' + icon('arrow-right', 14) + '</span>' : '') +
      `<button type="button" class="pstage ${n(s.key) ? 'on' : ''} ${activeKey === s.key ? 'cur' : ''}" data-stage="${s.key}" title="${s.desc}">
        <span class="pic">${icon(s.icon, 15)}</span><span class="plb">${s.label}</span><span class="pn">${n(s.key)}</span></button>`).join('');
    el.querySelectorAll('.pstage').forEach(b => b.onclick = () => onPick && onPick(b.dataset.stage));
  }
  // stage key → predicate for filtering a hunt list with the pipeline picker
  function stageFilter(key) {
    return key === 'soc' ? h => !!h.socSent : h => h.status === key;
  }

  // inline SVG sparkline (values → line + area), for KPI trend chips
  function spark(values, opts) {
    const o = Object.assign({ w: 120, h: 30, stroke: 'var(--accent)' }, opts || {});
    const max = Math.max(1, ...values), n = values.length || 1;
    const pt = (v, i) => [(i / (n - 1 || 1)) * o.w, o.h - 3 - (v / max) * (o.h - 8)];
    const pts = values.map((v, i) => pt(v, i).map(x => x.toFixed(1)).join(',')).join(' ');
    const area = values.length > 1 ? pts + ` ${o.w},${o.h - 3} 0,${o.h - 3}` : '';
    // labels: dot + value on every point (used by the dashboard 12-month charts)
    const dots = o.labels ? values.map((v, i) => {
      const [x, y] = pt(v, i), ty = y < 13 ? y + 11 : y - 5;
      return `<circle cx="${x.toFixed(1)}" cy="${y.toFixed(1)}" r="2.2" fill="${o.stroke}"/>` +
        `<text x="${x.toFixed(1)}" y="${ty.toFixed(1)}" text-anchor="middle" font-size="9" fill="var(--text)" opacity=".8">${Math.round(v * 10) / 10}</text>`;
    }).join('') : '';
    // xlabels: tick text under each point (e.g. month names)
    const xi = i => (i / (n - 1 || 1)) * o.w;
    const xl = o.xlabels ? o.xlabels.map((t, i) =>
      `<text x="${xi(i).toFixed(1)}" y="${o.h + 9}" text-anchor="middle" font-size="9" fill="var(--muted)">${t}</text>`).join('') : '';
    return `<svg width="${o.w}" height="${o.h + (o.xlabels ? 12 : 0)}" style="display:block;overflow:visible"><polygon points="${area}" fill="${o.stroke}" opacity=".15"/><polyline points="${pts}" fill="none" stroke="${o.stroke}" stroke-width="1.6" stroke-linejoin="round" stroke-linecap="round"/>${dots}${xl}</svg>`;
  }

  // count-up animation for KPI numbers
  function countUp(el, target, suffix) {
    const t0 = performance.now(), dur = 700;
    function tick(t) {
      const p = Math.min(1, (t - t0) / dur), e = 1 - Math.pow(1 - p, 3);
      el.textContent = (Number.isInteger(target) ? Math.round(target * e) : (target * e).toFixed(1)) + (suffix || '');
      if (p < 1) requestAnimationFrame(tick);
    }
    requestAnimationFrame(tick);
  }

  // ---------- info tips: one shared map for every page ----------
  // Plain-English docs for untrained readers: what it is, how it is computed,
  // how to set it, which direction is good.
  const TIPS = {
    // hunt drawer fields + metrics
    sub: 'Short name of the hunt — shown in the backlog, dashboard and reports',
    l1: 'MaGMa kill-chain stage the attack belongs to',
    l2: 'Attack type code — Magma built-ins plus custom types added on the References page',
    date: 'Day the hunt completed (or is expected to)',
    due: 'Date the hunt must be finished — overdue hunts turn red',
    scope: 'Who / what the hunt covers (from References → Scope)',
    ds: 'Where the hunting data comes from (from References → Data Sources)',
    tech: 'Main analysis technique used (from References → Analysis Techniques)',
    ml: 'ML portfolio entry — picking one auto-fills the TH logic below',
    time: 'Total analyst hours spent on this hunt, all runs combined',
    res: 'Alerts / confirmed TTPs the hunt found',
    dwell: 'Timeframe covered: how long the activity sat in the environment (h)',
    inc: 'Incidents opened from this hunt’s findings',
    uc: 'Detection use cases / rules created or improved by this hunt',
    rec: 'Security recommendations produced by the hunt',
    vuln: 'Vulnerabilities confirmed or found by the hunt',
    logic: 'The search logic / query used for the hunt (KQL, Splunk, Velociraptor VQL…)',
    mitre: 'Related MITRE ATT&CK technique — code and name',
    hyp: 'Testable statement grounded in adversary behaviour / threat intel',
    com: 'Free-form notes on the hunt',
    runs: 'How many times the hunt has been run — it matures automatically at its rehunt target (default 3 runs)',
    pb: 'Who proposed this hunt',
    // shared topbar
    tenant: 'Which customer (tenant) this view shows. SDMs and Sales only see the customers assigned to them; Admin sees all. Pick one and every number on the page switches to that customer.',
    range: 'The time window every number on this page responds to: 30d = last month, 90d = last quarter, 1y / 3y = last year / three years. Change it and the KPIs, charts and recent lists re-measure instantly. Hunts without a completion date count in every window.',
    // SDM dashboard
    sScope: 'Who these numbers are about: one customer (its real data) or All customers (aggregated across every customer you are assigned to). Set it in the drop-down next to the title — the SLA line under the title updates to match.',
    sHunts: 'Total hunts in this customer’s backlog inside the selected window — the size of the hunting program. It grows as hunts are proposed and approved; a workload figure, not a result.',
    sFinalized: 'Hunts fully finished: executed, documented and handed over. These are the deliverables you can report to the customer, and the only hunts that count toward the Completion KCI.',
    sMature: 'Mature (final) hunts — reached their rehunt target (default 3 runs) or marked mature by the manager. A mature hunt is proven and repeatable: the bank of stable detections the program can hand to the SOC.',
    kSoc: 'Hunts handed over to the SOC as live detections / use cases — the added value the hunting program delivers. The manager sends mature hunts over (SDMs propose them first); a sent hunt is not run again for that customer.',
    matCtl: 'Maturity controls (manager): mark the hunt mature by hand, or set how many runs it takes to mature automatically (default 3).',
    soc: 'SOC handover: proposed by an SDM, sent by the manager. Once sent, this hunt is done for this customer — initiate the concept for a new customer instead.',
    sRefining: 'Hunts an analyst is building or verifying right now — work in progress. Useful, but not reliable enough to report on yet. A high number means work is underway, not that something is broken.',
    sProposal: 'Hunts proposed (by the customer, the SOC or your team) but not started. They wait in the queue for an analyst. Watch it together with the Backlog KCI — a growing queue means the team is under-resourced.',
    sCompletion: 'Percent of all hunts that are finalized (target 70%). Low means hunts are started but not finished — a delivery risk. Raise it by working down the Refining list.',
    sHours: 'Analyst hours spent on hunts inside the selected window. Compare with Allocated h/mo: spending well below the allocation leaves headroom; consistently above it means the SLA is under-priced.',
    sDwell: 'Average dwell time: how long the threat sat in the environment before a hunt found it, in hours (24 h = activity over roughly the last day). Lower is better — it proves you detect fast. Averaged over every hunt that has a dwell value. This is the headline value number for the customer.',
    sIncidents: 'Incidents opened from hunt findings inside the window — the direct, visible catches. Zero does not mean the hunts failed; it means nothing was confirmed in that window. This is the proof-of-value number you show the customer.',
    sUseCases: 'SOC detection use cases / rules created or improved because of hunts. Lasting assets: they keep protecting the customer after each hunt is over.',
    sRecs: 'Security recommendations produced during hunts — gaps to close, patterns to block, controls to harden. A concrete deliverable you can hand over and track to closure.',
    sAttck: 'How many of the 14 MITRE ATT&CK tactics at least one hunt covers, out of 14 total (from reconnaissance all the way to impact). Breadth of coverage: 14/14 means no phase of an attack is left unexamined.',
    sAlloc: 'Contracted hours per month from the customer’s SLA: scheduled hunts × hours per hunt, plus ad-hoc hunts. The budget baseline the Efficiency KCI measures against.',
    kSla: 'SLA compliance: runs finished in the selected range vs the runs the SLA promises for that window (planned, scaled by range). 100 % = exactly on contract. Below 100 % = you owe the customer runs. This is the first number a customer asks about.',
    kEff: 'Efficiency: hours actually spent in the selected range vs the monthly allocation scaled to the same window. Target: below 60 % — you deliver with headroom. Over 100 % means you are burning the allocation before the SLA is fully delivered.',
    kComp: 'Completion rate against its 70 % target: finalized hunts vs all hunts. Same number as the Completion tile, shown against the target here.',
    kBacklog: 'Hunts that exist but are not scheduled or started. 0 is the target — everything is managed. A growing backlog means new hunts arrive faster than analysts can start them.',
    cAct: 'Hunts finished per month over the months shown (follows the range picker) — the delivery pace. A flat line matches the SLA plan; dips are months where fewer hunts were finalized than planned.',
    cEff: 'Analyst hours per month over the months shown (follows the range picker). If the line trends toward the monthly allocation, the program is getting more expensive than budgeted.',
    cTact: 'ATT&CK coverage by tactic for the selected scope: each bar = how many hunts touch that tactic, relative to the most-covered tactic. Empty bars are tactics no hunt examines yet — natural candidates for new hunt proposals.',
    cProc: 'The TaHiTI process in three phases: I Initiate (trigger → abstract → backlog), II Hunt (define / refine → execute), III Finalize (document → handover → backlog update). The counts show where each hunt currently sits; click a hunt to open its record.',
    cRecent: 'The 10 most recently finished hunts in the selected window. Hrs = analyst hours for that hunt, Incidents = incidents it opened. Click a row to open the full hunt.',
    // Sales pitch
    pTier: 'Service tier from the pricing matrix (the same one the Service Calculator uses). The tier decides which hunting types are included and the committed hours. T1 is the lightest offer and includes no written reports.',
    pFreq: 'How often the scheduled hunts run: weekly, daily or monthly. Daily is derived as weekly × 5. More frequency = more runs = more committed hours and more value below.',
    pBand: 'The customer’s size by number of endpoints / assets. Bigger environments need more analyst time per hunt, so the band sets the hours (and the price) per hunt. Pick the closest band to the prospect.',
    pConc: 'How many hunts run concurrently in the program (5–25). The main dial for planned runs / month — bigger means a bigger program and a better volume discount on hours.',
    pAdhoc: 'Extra one-off hunts per month on top of the scheduled program (customer-triggered investigations, post-incident deep dives). Each one adds its own hours to the committed total.',
    sRunsMo: 'Planned hunts per month = concurrent hunts + ad-hoc hunts. The delivery volume the customer should expect from this offer.',
    sRunsYr: 'Monthly volume × 12 — the total hunts delivered in a year. Use it to make the program feel concrete: “180 hunts a year”.',
    sHoursS: 'Committed analyst hours per month: (scheduled + ad-hoc hours) × the volume multiplier for the concurrent level. For T1 this excludes written reports; other tiers include them. This is what the customer is paying for.',
    sTact: 'Of the 14 MITRE ATT&CK tactics (every phase of an attack, from reconnaissance to impact), how many at least one hunt in the library covers — the breadth of threat coverage the offer delivers.',
    sThemes: 'How many kill-chain stages (L1 themes) the hunt library covers — the different attack behaviours your analysts will hunt for.',
    sIncYr: 'What the program is expected to find: the typical (median, p50) incidents per year over 300 Monte Carlo simulations of this offer, using outcomes from our real hunt library. The range in brackets is the typical spread (p10–p90). Illustrative, not a guarantee.',
    sRecYr: 'Expected security recommendations per year, same method as incidents: median of 300 simulations, p10–p90 shown. Recommendations are the long-term fixes we hand the customer.',
    sDwellS: 'Typical dwell time of what we detect: the median (p50) in hours that threats sat in the environment before a hunt found them. The speed story: “we catch threats that have been inside for about X hours”.',
    cForecast: 'The 12-month delivery forecast for this offer (illustrative, from 300 simulations). Top chart: expected incidents per month — the line is a typical month (p50), the shaded band the top 10 % of outcomes. Bottom chart: committed hours per month with month-to-month variation.',
    cMonths: 'Month by month: planned runs (with a ramp-up in months 1–2), typical incidents, best-decile incidents, and committed hours. Every figure is what this exact offer produces in the model.',
    cTact2: 'What the program covers across the ATT&CK kill chain: each bar = how many hunts in the library touch that tactic, relative to the most-covered one. Shows the customer no phase of an attack is left unexamined.',
    cSamples: 'Recently finished hunts from our own library (no customer data) — a taste of what the engagement looks like. Typical dwell = how long that threat had been present when found; Incidents found = what it caught.',
    cTier: 'The promise of the selected tier: which hunting types it includes and what the customer gets. It updates when you change the tier in the packaging controls above.',
    pExp: 'Experimental preview: these connectors are not live yet. Toggling one on stores its non-secret configuration (endpoint URL, provider / model choice) — API keys are entered at runtime and are never stored. Live execution ships in a later release.',
  };
  function tip(k) { return '<span class="tip" data-tipkey="' + k + '" tabindex="0" aria-label="More information">i</span>'; }
  // floating bubble (body-level, so overflow-hidden tiles can’t clip it); flips below when there is no room above
  let tipBox = null, tipArmed = false;
  function hideTip() { if (tipBox) { tipBox.remove(); tipBox = null; } }
  function showTip(b) {
    hideTip();
    const txt = TIPS[b.dataset.tipkey] || b.getAttribute('data-tip') || '';
    if (!txt) return;
    tipBox = document.createElement('div');
    tipBox.className = 'tipbox';
    tipBox.textContent = txt;
    document.body.appendChild(tipBox);
    const r = b.getBoundingClientRect(), bw = tipBox.offsetWidth, bh = tipBox.offsetHeight;
    tipBox.style.left = Math.min(Math.max(8, r.left + r.width / 2 - bw / 2), innerWidth - bw - 8) + 'px';
    tipBox.style.top = (r.top - bh - 8 < 8 ? r.bottom + 8 : r.top - bh - 8) + 'px';
  }
  function armTips() {
    if (tipArmed) return; tipArmed = true;
    const el = e => (e.target instanceof Element ? e.target : null);
    document.addEventListener('mouseover', e => { const b = el(e) && el(e).closest('.tip'); if (b) showTip(b); });
    document.addEventListener('mouseout', e => { const b = el(e) && el(e).closest('.tip'); if (b && (!e.relatedTarget || !e.relatedTarget.closest('.tip'))) hideTip(); });
    document.addEventListener('focusin', e => { const b = el(e) && el(e).closest('.tip'); if (b) showTip(b); });
    document.addEventListener('focusout', () => hideTip());
    document.addEventListener('scroll', hideTip, true);
    document.addEventListener('keydown', e => { if (e.key === 'Escape') hideTip(); });
  }

  // ---------- branding: org name + logo set by the admin (server meta) ----------
  // Unauthenticated by design — the login page and the error pages need it.
  async function loadBrand() {
    try {
      const r = await fetch('/api/brand', { cache: 'no-store' });
      if (!r.ok) return;
      const b = await r.json();
      document.querySelectorAll('.brand').forEach(el => {
        const lg = el.querySelector('.logo');
        if (b.logo && lg) {
          lg.innerHTML = '<img src="' + b.logo + '" alt="" style="width:100%;height:100%;object-fit:cover;border-radius:8px">';
          lg.style.background = 'transparent';
        }
        const bn = el.querySelector('#t-brandname');
        if (bn) bn.textContent = b.org || 'HuntFlow';
      });
    } catch {}
  }

  window.App = {
    TACTICS, L1_TO_TACTIC, GLOBAL_ROLES, tip, TIPS,
    user, setUser, logout, userRole,
    role, setRole, tenant, setTenant, tenantName, tenants, users,
    refs, addRef, delRef,
    sla, setSla, slaMonthlyHours,
    hashPw, pwValid, checkPass, setPass, initUserPasses, changePass,
    rangeDays, setRange,
    loadMagma, seed, rowToHunt,
    hunts, saveHunt, setStatus, schedule, shuffle, backlog, nextSession, pendingApproval, isRunnable,
    nextHuntId, accessibleTenants, groupPortfolio, cloneHunt,
    kpis, kri, inRange, maturity, isMature, autoMature, APP_VERSION, nav, onchange, chrome, countUp, esc,
    spark, icon, assignments, runsPerMonth: RUNS_PER_MONTH,
    pipeline, stageFilter, PIPELINE_STAGES,
    loadBrand,
    put: (k, v) => set(k, v),      // write a data key to the local cache (auto-pushed to the server)
    dataKeys: () => DATA_KEYS.slice(),
    wipe: () => Object.keys(localStorage).filter(k => k.startsWith('huntflow_')).forEach(k => localStorage.removeItem(k)),
    hydrate,
  };
})();
