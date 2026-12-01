// Report exports for the Manager / SDM / Sales pages: PDF (print dialog), XLSX, JPEG.
// Zero dependencies: XLSX = a store-method ZIP of the required XML parts; JPEG = a
// canvas text report; PDF = a clean print window whose <title> is the file name.
// Naming: <customer>-hunting-<tier>-<YYYYMMDD-HHMMSS>.
window.Export = (function () {
  const esc = s => String(s == null ? '' : s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');

  function slug(s) {
    return String(s || '').toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '') || 'customer';
  }

  function name(customer, tier) {
    const d = new Date(), p = x => String(x).padStart(2, '0');
    return slug(customer) + '-hunting-' + (tier || 'na') + '-' +
      d.getFullYear() + p(d.getMonth() + 1) + p(d.getDate()) + '-' + p(d.getHours()) + p(d.getMinutes()) + p(d.getSeconds());
  }

  function download(blob, filename) {
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 4000);
  }

  // ---------- XLSX: minimal ZIP (store method) + inline-string cells ----------
  const CRC_T = (() => { const t = new Uint32Array(256);
    for (let n = 0; n < 256; n++) { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1; t[n] = c >>> 0; }
    return t; })();
  const crc32 = b => { let c = 0xffffffff; for (let i = 0; i < b.length; i++) c = CRC_T[(c ^ b[i]) & 0xff] ^ (c >>> 8); return (c ^ 0xffffffff) >>> 0; };

  function zip(files) {
    const enc = new TextEncoder();
    const d = new Date();
    const dt = ((d.getHours() << 11) | (d.getMinutes() << 5) | (d.getSeconds() >> 1)) & 0xffff;
    const dd = (((d.getFullYear() - 1980) << 9) | ((d.getMonth() + 1) << 5) | d.getDate()) & 0xffff;
    const u16 = v => [v & 0xff, (v >> 8) & 0xff], u32 = v => [v & 0xff, (v >>> 8) & 0xff, (v >>> 16) & 0xff, (v >>> 24) & 0xff];
    const chunks = [], central = []; let off = 0;
    for (const [n, data] of files) {
      const nameB = enc.encode(n), crc = crc32(data);
      chunks.push(
        new Uint8Array([...u32(0x04034b50), ...u16(20), ...u16(0), ...u16(0), ...u16(dt), ...u16(dd),
          ...u32(crc), ...u32(data.length), ...u32(data.length), ...u16(nameB.length), ...u16(0)]),
        nameB, data);
      central.push(
        new Uint8Array([...u32(0x02014b50), ...u16(20), ...u16(20), ...u16(0), ...u16(0), ...u16(dt), ...u16(dd),
          ...u32(crc), ...u32(data.length), ...u32(data.length), ...u16(nameB.length), ...u16(0), ...u16(0), ...u16(0),
          ...u16(0), ...u32(0), ...u32(off)]),
        nameB);
      off += 30 + nameB.length + data.length;
    }
    const cdir = new Uint8Array(central.reduce((a, b) => a + b.length, 0));
    let p = 0; central.forEach(b => { cdir.set(b, p); p += b.length; });
    const eocd = new Uint8Array([...u32(0x06054b50), ...u16(0), ...u16(0), ...u16(files.length), ...u16(files.length),
      ...u32(cdir.length), ...u32(off), ...u16(0)]);
    const out = new Uint8Array(off + cdir.length + eocd.length);
    let q = 0; [...chunks, cdir, eocd].forEach(b => { out.set(b, q); q += b.length; });
    return out;
  }

  const colRef = i => { let s = ''; for (i++; i; i = Math.floor((i - 1) / 26)) s = String.fromCharCode(65 + (i - 1) % 26) + s; return s; };

  // ---------- XLSX: styled workbook mirroring the PDF (title block, KPI table, one sheet per section) ----------
  // style indexes: 0 default · 1 title · 2 muted · 3 section · 4 cyan header · 5 bordered · 6 zebra · 7 bold+bordered
  const STYLES = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>' +
    '<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">' +
    '<fonts count="5">' +
    '<font><sz val="11"/><name val="Calibri"/></font>' +
    '<font><b/><sz val="14"/><color rgb="FF0E7490"/><name val="Calibri"/></font>' +
    '<font><sz val="11"/><color rgb="FF5B6B7D"/><name val="Calibri"/></font>' +
    '<font><b/><sz val="12"/><color rgb="FF1A2330"/><name val="Calibri"/></font>' +
    '<font><b/><sz val="11"/><color rgb="FF0E7490"/><name val="Calibri"/></font>' +
    '</fonts>' +
    '<fills count="4">' +
    '<fill><patternFill patternType="none"/></fill>' +
    '<fill><patternFill patternType="gray125"/></fill>' +
    '<fill><patternFill patternType="solid"><fgColor rgb="FFE8F2F8"/><bgColor indexed="64"/></patternFill></fill>' +
    '<fill><patternFill patternType="solid"><fgColor rgb="FFF7FAFC"/><bgColor indexed="64"/></patternFill></fill>' +
    '</fills>' +
    '<borders count="2">' +
    '<border><left/><right/><top/><bottom/><diagonal/></border>' +
    '<border><left style="thin"><color rgb="FFD8E0EA"/></left><right style="thin"><color rgb="FFD8E0EA"/></right><top style="thin"><color rgb="FFD8E0EA"/></top><bottom style="thin"><color rgb="FFD8E0EA"/></bottom><diagonal/></border>' +
    '</borders>' +
    '<cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>' +
    '<cellXfs count="8">' +
    '<xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/>' +
    '<xf numFmtId="0" fontId="1" fillId="0" borderId="0" xfId="0" applyFont="1"/>' +
    '<xf numFmtId="0" fontId="2" fillId="0" borderId="0" xfId="0" applyFont="1"/>' +
    '<xf numFmtId="0" fontId="3" fillId="0" borderId="0" xfId="0" applyFont="1"/>' +
    '<xf numFmtId="0" fontId="4" fillId="2" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1"/>' +
    '<xf numFmtId="0" fontId="0" fillId="0" borderId="1" xfId="0" applyBorder="1"/>' +
    '<xf numFmtId="0" fontId="0" fillId="3" borderId="1" xfId="0" applyFill="1" applyBorder="1"/>' +
    '<xf numFmtId="0" fontId="3" fillId="0" borderId="1" xfId="0" applyFont="1" applyBorder="1"/>' +
    '</cellXfs>' +
    '<cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles>' +
    '</styleSheet>';
  const cell = (ref, s, v) =>
    v === null || v === undefined || v === '' ? (s < 5 ? '' : `<c r="${ref}" s="${s}"/>`)
      : typeof v === 'number' && isFinite(v) ? `<c r="${ref}" s="${s}"><v>${v}</v></c>`
      : `<c r="${ref}" s="${s}" t="inlineStr"><is><t xml:space="preserve">${esc(v)}</t></is></c>`;
  function xlsxBlob(r) {
    const enc = new TextEncoder();
    const xml = s => '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>' + s;
    const date = new Date().toLocaleString('en', { dateStyle: 'medium', timeStyle: 'short' });
    const R = (c, m) => ({ c, m });
    const sheets = [
      ['Summary', [30, 18], [
        R([['Threat hunting — ' + r.customer, 1]], 2),
        R([['Tier ' + (r.tier || '—') + '  ·  Generated ' + date, 2]]),
        R([]),
        R([['Metric', 4], ['Value', 4]]),
        ...(r.kpis || []).map((kv, i) => R([[kv[0], 7], [kv[1], i % 2 ? 6 : 5]])),
      ]],
      ...(r.sections || []).map(s => [s[0], Array(s[1].length).fill(18), [
        R([[s[0], 3]]),
        R(s[1].map(h => [h, 4])),
        ...s[2].map((row, i) => R(row.map(c => [c, i % 2 ? 6 : 5]))),
        s[3] > s[2].length ? R([['… +' + (s[3] - s[2].length) + ' more rows', 2]]) : R([]),
      ]]),
    ];
    const files = [
      ['[Content_Types].xml', enc.encode(xml(
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">' +
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>' +
        '<Default Extension="xml" ContentType="application/xml"/>' +
        '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>' +
        '<Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>' +
        sheets.map((s, i) => `<Override PartName="/xl/worksheets/sheet${i + 1}.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>`).join('') +
        '</Types>'))],
      ['_rels/.rels', enc.encode(xml(
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">' +
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>'))],
      ['xl/workbook.xml', enc.encode(xml(
        '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets>' +
        sheets.map((s, i) => `<sheet name="${esc(s[0]).slice(0, 31)}" sheetId="${i + 1}" r:id="rId${i + 1}"/>`).join('') +
        '</sheets></workbook>'))],
      ['xl/_rels/workbook.xml.rels', enc.encode(xml(
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">' +
        sheets.map((s, i) => `<Relationship Id="rId${i + 1}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet${i + 1}.xml"/>`).join('') +
        `<Relationship Id="rId${sheets.length + 1}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/></Relationships>`))],
      ['xl/styles.xml', enc.encode(STYLES)],
      ...sheets.map((s, i) => ['xl/worksheets/sheet' + (i + 1) + '.xml', enc.encode(xml(
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">' +
        '<cols>' + s[1].map((w, ci) => `<col min="${ci + 1}" max="${ci + 1}" width="${w}" customWidth="1"/>`).join('') + '</cols>' +
        '<sheetData>' + s[2].map((row, ri) =>
          '<row r="' + (ri + 1) + '">' + row.c.map((c, ci) => cell(colRef(ci) + (ri + 1), c[1], c[0])).join('') + '</row>').join('') +
        '</sheetData>' +
        (s[2][0].m ? `<mergeCells count="1"><mergeCell ref="A1:${colRef(s[2][0].m - 1)}1"/></mergeCells>` : '') +
        '</worksheet>'))])
    ];
    return new Blob([zip(files)], { type: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet' });
  }

  // ---------- report shape: { customer, tier, kpis: [[label, value]], sections: [[title, [headers], [rows]], ...], note } ----------
  function report(name, r) {
    const date = new Date().toLocaleString('en', { dateStyle: 'medium', timeStyle: 'short' });
    const kpis = (r.kpis || []).map(([l, v]) =>
      `<div class="kpi"><div class="v">${esc(v)}</div><div class="l">${esc(l)}</div></div>`).join('');
    return `<!DOCTYPE html><html><head><meta charset="utf-8"><title>${esc(name)}</title>
<style>
  @page { margin: 14mm; }
  * { box-sizing: border-box; }
  body { font-family: 'Segoe UI', Arial, sans-serif; color:#1a2330; margin:0; background:#fff; font-size:12px;
         -webkit-print-color-adjust: exact; print-color-adjust: exact; }
  .hd { background:#f4f7fa; border:1px solid #d8e0ea; border-top:5px solid #38bdf8; border-radius:10px; padding:20px 26px 18px; margin-bottom:18px; }
  .hd .wm { color:#0e7490; font-size:11px; font-weight:700; letter-spacing:2.5px; }
  .hd h1 { font-size:23px; margin:7px 0 5px; color:#1a2330; font-weight:800; }
  .hd .sub { color:#5b6b7d; font-size:12px; } .hd .sub b { color:#1a2330; }
  .kpis { display:grid; grid-template-columns:repeat(auto-fill, minmax(150px, 1fr)); gap:10px; margin-bottom:8px; }
  .kpi { background:#f4f7fa; border:1px solid #d8e0ea; border-left:3px solid #38bdf8; border-radius:8px; padding:10px 14px; }
  .kpi .v { font-size:21px; font-weight:800; color:#111; }
  .kpi .l { color:#5b6b7d; font-size:11px; margin-top:3px; }
  h2 { font-size:12.5px; margin:20px 0 8px; color:#0a0e14; border-left:4px solid #38bdf8; padding-left:10px;
       text-transform:uppercase; letter-spacing:1px; font-weight:700; }
  table { border-collapse:collapse; width:100%; }
  th, td { border:1px solid #e3e9f0; padding:6px 10px; text-align:left; font-size:11.5px; }
  th { background:#e8f2f8; color:#0e7490; font-weight:700; }
  tbody tr:nth-child(even) td { background:#f7fafc; }
  .note { color:#5b6b7d; font-size:11px; margin-top:14px; }
  .ft { color:#8b95a5; font-size:10.5px; margin-top:22px; border-top:1px solid #d8e0ea; padding-top:8px; }
</style></head><body>
<div class="hd"><div class="wm">HUNTFLOW</div>
<h1>Threat hunting — ${esc(r.customer)}</h1>
<div class="sub">Tier: <b>${esc(r.tier)}</b> &nbsp;·&nbsp; Generated: ${esc(date)}</div></div>
${kpis ? `<div class="kpis">${kpis}</div>` : ''}
${(r.sections || []).map(s => `<h2>${esc(s[0])}</h2><table><thead><tr>${s[1].map(h => `<th>${esc(h)}</th>`).join('')}</tr></thead><tbody>` +
  s[2].map(row => `<tr>${row.map(c => `<td>${esc(c)}</td>`).join('')}</tr>`).join('') + `</tbody></table>`).join('')}
${r.note ? `<div class="note">${esc(r.note)}</div>` : ''}
<div class="ft">HuntFlow &nbsp;·&nbsp; ${esc(date)}</div>
</body></html>`;
  }

  function pdf(r) {
    const n = name(r.customer, r.tier);
    const w = window.open('', '_blank', 'width=900,height=700');
    if (!w) { window.alert('Popup blocked — allow popups to print.'); return; }
    w.document.open(); w.document.write(report(n, r)); w.document.close();
    w.focus();
    setTimeout(() => w.print(), 400);   // choose "Save as PDF" in the dialog
  }

  // ---------- JPEG: dark branded report on a canvas (matches the app theme) ----------
  const MAXROWS = 25;
  const JC = { bg: '#0a0e14', surf: '#111722', surf2: '#1a2330', border: '#243040', text: '#e6ebf2', muted: '#8b95a5', accent: '#38bdf8' };
  function jpegBlob(r) {
    const W = 1240, M = 48, LH = 24, G = 12, F = 'Segoe UI, Arial, sans-serif';
    const sections = (r.sections || []).map(s => [s[0], s[1], s[2].slice(0, MAXROWS), s[2].length]);
    const kpis = (r.kpis || []).slice(0, 20);
    const kRows = kpis.length ? Math.ceil(kpis.length / 4) : 0, kCols = kpis.length ? Math.ceil(kpis.length / kRows) : 0;
    const kH = kRows * 78 + (kRows - 1) * G;
    const H = 120 + (kpis.length ? 18 + kH + 26 : 0)
      + sections.reduce((a, s) => a + 56 + s[2].length * LH + (s[3] > s[2].length ? LH : 0) + 24, 0)
      + (r.note ? 30 : 0) + 50;
    const cv = document.createElement('canvas'); cv.width = W; cv.height = H;
    const c = cv.getContext('2d');
    const text = (s, x, y, font, color) => { c.font = font; c.fillStyle = color; c.fillText(s, x, y); };
    c.fillStyle = JC.bg; c.fillRect(0, 0, W, H);
    c.fillStyle = JC.accent; c.fillRect(0, 0, W, 6);
    text('H U N T F L O W', M, 44, '700 11px ' + F, JC.accent);
    text('Threat hunting — ' + r.customer, M, 78, '800 27px ' + F, JC.text);
    text('Tier ' + (r.tier || '—') + '   ·   Generated ' + new Date().toLocaleString('en', { dateStyle: 'medium', timeStyle: 'short' }), M, 102, '400 13px ' + F, JC.muted);
    c.fillStyle = JC.border; c.fillRect(0, 114, W, 1);
    let y = 138;
    const fit = (s, w) => { s = String(s == null ? '' : s); if (c.measureText(s).width <= w) return s;
      while (s.length > 1 && c.measureText(s.slice(0, -1) + '…').width > w) s = s.slice(0, -1);
      return s.slice(0, -1) + '…'; };   // font = whatever c.font is set to
    if (kpis.length) {
      const tw = (W - 2 * M - G * (kCols - 1)) / kCols;
      kpis.forEach(([l, v], i) => {
        const x = M + (i % kCols) * (tw + G), ty = y + Math.floor(i / kCols) * (78 + G);
        c.fillStyle = JC.surf; c.fillRect(x, ty, tw, 78);
        c.fillStyle = JC.accent; c.fillRect(x, ty, 3, 78);
        c.font = '800 22px ' + F; text(fit(String(v), tw - 28), x + 14, ty + 40, '800 22px ' + F, JC.text);
        c.font = '400 11px ' + F; text(fit(String(l), tw - 28), x + 14, ty + 63, '400 11px ' + F, JC.muted);
      });
      y += 18 + kH + 26;
    }
    const GAP = 16;
    sections.forEach(([title, heads, rows, total]) => {
      c.fillStyle = JC.accent; c.fillRect(M, y - 11, 4, 17);
      text(title.toUpperCase(), M + 14, y + 3, '700 12.5px ' + F, JC.text);
      y += 30;
      c.font = '400 12.5px Consolas, monospace';
      const MINW = 60, CAP = 480;
      const widths = heads.map((h, ci) => {
        let w = c.measureText(h).width * 1.1;
        rows.forEach(row => { w = Math.max(w, c.measureText(String(row[ci] == null ? '' : row[ci])).width); });
        return Math.min(w, CAP);
      });
      while (widths.reduce((a, b) => a + b, 0) + GAP * (heads.length - 1) > W - 2 * M) {
        let bi = 0;
        for (let i = 1; i < widths.length; i++) if (widths[i] > widths[bi]) bi = i;
        if (widths[bi] <= MINW) break;
        widths[bi] -= 12;   // shrink the widest column first; floors keep every column readable
      }
      let xs = [], x = M;
      heads.forEach((h, ci) => { xs.push(x); x += widths[ci] + GAP; });
      c.fillStyle = JC.surf2; c.fillRect(M - 8, y - 16, W - 2 * M + 16, 25);
      heads.forEach((h, ci) => { c.font = '700 11.5px ' + F; text(fit(h, widths[ci]), xs[ci], y, '700 11.5px ' + F, JC.muted); });
      y += 26;
      rows.forEach((row, i) => {
        if (i % 2) { c.fillStyle = JC.surf; c.fillRect(M - 8, y - 16, W - 2 * M + 16, LH); }
        c.font = '400 12.5px Consolas, monospace';
        row.slice(0, heads.length).forEach((cell, ci) =>
          text(fit(cell, widths[ci]), xs[ci], y, '400 12.5px Consolas, monospace', JC.text));
        y += LH;
      });
      if (total > rows.length) { text('… +' + (total - rows.length) + ' more rows in the XLSX export', M, y, 'italic 400 12px ' + F, JC.muted); y += LH; }
      y += 24;
    });
    if (r.note) { y += 14; text(r.note, M, y, '400 12px ' + F, JC.muted); }
    c.fillStyle = JC.border; c.fillRect(0, H - 40, W, 1);
    text('HuntFlow  ·  ' + new Date().toLocaleString('en', { dateStyle: 'medium', timeStyle: 'short' }), M, H - 18, '400 11px ' + F, JC.muted);
    const a = document.createElement('a');
    a.href = cv.toDataURL('image/jpeg', 0.92);
    return a;   // caller converts to a blob via the data-URI
  }

  function dataUriToBlob(uri) {
    const b64 = uri.split(',')[1], bin = atob(b64);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return new Blob([bytes], { type: 'image/jpeg' });
  }

  // ---------- entry point: fmt = 'pdf' | 'xlsx' | 'jpeg' ----------
  function run(fmt, r) {
    const n = name(r.customer, r.tier);
    if (fmt === 'pdf') pdf(r);
    else if (fmt === 'xlsx') download(xlsxBlob(r), n + '.xlsx');
    else download(dataUriToBlob(jpegBlob(r).href), n + '.jpeg');
  }

  return { name, run, xlsxBlob, jpegBlob, reportHtml: report };
})();
