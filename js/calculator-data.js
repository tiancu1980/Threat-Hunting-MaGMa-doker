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
  tiers: {
    T1: { name: 'Tier 1 — Initial, Unstructured', types: 'Unstructured, ad-hoc', desc: 'Runs on existing automated alerting (IDS/SIEM/AV). We deliver fully-managed hunting on top of your current setup: each finding is raised as an incident with the evidence attached — no new tooling required.' },
    T2: { name: 'Tier 2 — Minimal, Structured', types: 'Structured (data-driven), ad-hoc', desc: 'Routine collection of several data types; intel-driven detection. The first level where structured, hypothesis-based hunting occurs.' },
    T3: { name: 'Tier 3 — Procedural, Structured', types: 'Data-driven, intelligence-driven, hybrid, ad-hoc', desc: 'Hunt procedures applied on a regular schedule over a large amount of collected data. The most common level among mature hunting programs.' },
    T4: { name: 'Tier 4 — Innovative, Structured', types: 'Data-driven, intelligence-driven, entity-driven, hybrid, ad-hoc', desc: 'The team creates and publishes its own procedures and applies advanced analytics (linked data, visualization, ML). Highly effective, with scalability limits as processes grow.' },
    T5: { name: 'Tier 5 — Leading, Structured', types: 'Data-driven, intelligence-driven, entity-driven, TTP-driven, hybrid, ad-hoc', desc: 'Tier 4 plus a high level of automation: a continuous stream of new hunting processes and constant improvement of the detection program.' },
  },
};
