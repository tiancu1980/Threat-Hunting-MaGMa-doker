// Service calculator data — from "Threat Hunting Service Calculator.xlsx" (sheet TH Hour Calculator)
// and "Service_Description_Threat_Hunting.docx" (Tables 1 & 2 + tier descriptions).
// Full extraction: docs/extracted-2026-11-13-service-calculator.md
window.CALC = {
  bands: [500, 1500, 5000, 10000, 20000, '20000+'],
  // FTE hours/month per (tier × frequency × asset band)
  matrix: {
    T1: { monthly: [0.5, 1, 1.5, 2.5, 3, 5], weekly: [2, 4, 6, 10, 12, 18], adhoc: [1, 1.5, 2, 3, 4, 6] },
    T2: { monthly: [1.5, 2, 2.5, 3.5, 4.5, 8], weekly: [6, 8, 10, 14, 18, 24], adhoc: [2, 2.5, 3, 4, 5, 8] },
    T3: { monthly: [2.5, 3, 3.5, 4.5, 5.5, 10], weekly: [10, 12, 14, 18, 22, 28], adhoc: [3, 3.5, 4, 5, 6, 12] },
    T4: { monthly: [6, 7, 8, 10, 12, 40], weekly: [24, 28, 32, 40, 48, 160], adhoc: [5, 4.5, 5, 6, 7, 14] },
    T5: { monthly: [8, 9, 12, 18, 22, 80], weekly: [32, 36, 48, 72, 88, 320], adhoc: [7, 7.5, 8, 10, 15, 20] },
  },
  // concurrent hunts → multiplier (<=5 ×1, <=10 ×2, <=15 ×3, <=20 ×4, <=25 ×5)
  multipliers: [[5, 1], [10, 2], [15, 3], [20, 4], [25, 5]],
  // expect: what a customer should get per tier (shown on the Sales Pitch and the SDM SLA-tier card)
  tiers: {
    T1: { name: 'Tier 1 — Initial, Unstructured', types: 'Unstructured, ad-hoc', desc: 'Runs on existing automated alerting (IDS/SIEM/AV). We deliver fully-managed hunting on top of your current setup: each finding is raised as an incident with the evidence attached — no new tooling required.',
      expect: [
        'Hunts run on your existing automated alerting (IDS / SIEM / AV) — no new tooling to install',
        'Every finding is raised as an incident with the evidence attached',
        'Trigger-driven: you call a hunt, we run it',
        'Verbal handover — this tier includes no written reports',
      ] },
    T2: { name: 'Tier 2 — Minimal, Structured', types: 'Structured (data-driven), ad-hoc', desc: 'Routine collection of several data types; intel-driven detection. The first level where structured, hypothesis-based hunting occurs.',
      expect: [
        'Routine collection of several data types (endpoint + network) and intel-driven detection',
        'Structured, hypothesis-based hunting — the first level of real hunt engineering',
        'Written hunt reports per engagement',
        'Monthly KPI review: completion, dwell time, incidents found',
      ] },
    T3: { name: 'Tier 3 — Procedural, Structured', types: 'Data-driven, intelligence-driven, hybrid, ad-hoc', desc: 'Hunt procedures applied on a regular schedule over a large amount of collected data. The most common level among mature hunting programs.',
      expect: [
        'Hunt procedures on a regular schedule over a large amount of collected data',
        'Data-driven, intelligence-driven, hybrid and ad-hoc hunting',
        'Use cases created / improved from hunt findings — lasting detection assets',
        'Written reports plus a quarterly program review',
      ] },
    T4: { name: 'Tier 4 — Innovative, Structured', types: 'Data-driven, intelligence-driven, entity-driven, hybrid, ad-hoc', desc: 'The team creates and publishes its own procedures and applies advanced analytics (linked data, visualization, ML). Highly effective, with scalability limits as processes grow.',
      expect: [
        'The team creates and publishes its own hunt procedures (entity-driven)',
        'Advanced analytics on your data: linked data, visualization, ML',
        'All Tier 3 delivery, plus proactive, innovation-led hunting',
        'Scale note: highly effective, with process limits as the program grows',
      ] },
    T5: { name: 'Tier 5 — Leading, Structured', types: 'Data-driven, intelligence-driven, entity-driven, TTP-driven, hybrid, ad-hoc', desc: 'Tier 4 plus a high level of automation: a continuous stream of new hunting processes and constant improvement of the detection program.',
      expect: [
        'Everything in Tier 4, plus a high level of automation',
        'A continuous stream of new hunting processes',
        'TTP-driven hunts tied to your threat landscape',
        'Constant, measured improvement of the detection program',
      ] },
  },
};
