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

  // sheets: [[sheetName, rows]] — cells are numbers or strings; '' cells are skipped
  function xlsxBlob(sheets) {
    const enc = new TextEncoder();
    const xml = s => '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>' + s;
    const files = [
      ['[Content_Types].xml', enc.encode(xml(
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">' +
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>' +
        '<Default Extension="xml" ContentType="application/xml"/>' +
        '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>' +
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
        '</Relationships>'))],
      ...sheets.map((s, i) => ['xl/worksheets/sheet' + (i + 1) + '.xml', enc.encode(xml(
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>' +
        s[1].map((row, r) => '<row r="' + (r + 1) + '">' +
          row.map((c, ci) => c === null || c === undefined || c === '' ? ''
            : typeof c === 'number' && isFinite(c)
              ? `<c r="${colRef(ci)}${r + 1}"><v>${c}</v></c>`
              : `<c r="${colRef(ci)}${r + 1}" t="inlineStr"><is><t xml:space="preserve">${esc(c)}</t></is></c>`).join('') +
          '</row>').join('') +
        '</sheetData></worksheet>'))])
    ];
    return new Blob([zip(files)], { type: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet' });
  }

  // ---------- report shape: { customer, tier, kpis: [[label, value]], sections: [[title, [headers], [rows]], ...], note } ----------
  function report(name, r) {
    const date = new Date().toLocaleString('en', { dateStyle: 'medium', timeStyle: 'short' });
    return `<!DOCTYPE html><html><head><meta charset="utf-8"><title>${esc(name)}</title>
<style>
  @page { margin: 16mm; }
  body { font-family: 'Segoe UI', Arial, sans-serif; color:#111; margin:0; font-size:12px; }
  h1 { font-size:20px; margin:0 0 2px; } h2 { font-size:14px; margin:18px 0 6px; border-bottom:2px solid #111; padding-bottom:3px; }
  .sub { color:#555; margin-bottom:8px; }
  table { border-collapse:collapse; width:100%; margin-bottom:6px; }
  th, td { border:1px solid #bbb; padding:4px 8px; text-align:left; font-size:11.5px; }
  th { background:#f0f0f0; } td.num, th.num { text-align:right; }
  .kv td:first-child { width:40%; background:#f7f7f7; }
  .note { color:#555; font-size:11px; margin-top:10px; }
</style></head><body>
<h1>Threat hunting — ${esc(r.customer)}</h1>
<div class="sub">Tier: <b>${esc(r.tier)}</b> &nbsp;·&nbsp; Generated: ${esc(date)}</div>
${r.kpis && r.kpis.length ? `<table class="kv"><tbody>${r.kpis.map(([l, v]) => `<tr><td>${esc(l)}</td><td class="num">${esc(v)}</td></tr>`).join('')}</tbody></table>` : ''}
${(r.sections || []).map(s => `<h2>${esc(s[0])}</h2><table><thead><tr>${s[1].map(h => `<th>${esc(h)}</th>`).join('')}</tr></thead><tbody>` +
  s[2].map(row => `<tr>${row.map(c => `<td>${esc(c)}</td>`).join('')}</tr>`).join('') + `</tbody></table>`).join('')}
${r.note ? `<div class="note">${esc(r.note)}</div>` : ''}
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

  // ---------- JPEG: flat text report on a canvas (print-safe: dark on white) ----------
  const MAXROWS = 25;
  function jpegBlob(r) {
    const W = 1240, M = 48, LH = 24;
    const sections = (r.sections || []).map(s => [s[0], s[1], s[2].slice(0, MAXROWS), s[2].length]);
    const kpis = (r.kpis || []).slice(0, 20);
    const H = M * 2 + 70 + kpis.length * LH + sections.reduce((a, s) => a + 46 + s[2].length * LH, 0) + (r.note ? 40 : 0);
    const cv = document.createElement('canvas'); cv.width = W; cv.height = H;
    const c = cv.getContext('2d');
    const text = (s, x, y, font, color) => { c.font = font; c.fillStyle = color; c.fillText(s, x, y); };
    c.fillStyle = '#fff'; c.fillRect(0, 0, W, H);
    let y = M + 20;
    text('Threat hunting — ' + r.customer, M, y, '800 26px Segoe UI, Arial, sans-serif', '#111');
    y += 26;
    text('Tier ' + (r.tier || '—') + '   ·   Generated ' + new Date().toLocaleString('en', { dateStyle: 'medium', timeStyle: 'short' }), M, y, '400 13px Segoe UI, Arial, sans-serif', '#555');
    y += 34;
    kpis.forEach(([l, v]) => {
      text(l, M, y, '400 13px Segoe UI, Arial, sans-serif', '#333');
      text(String(v), M + 280, y, '600 13px Segoe UI, Arial, sans-serif', '#111');
      y += LH;
    });
    sections.forEach(([title, heads, rows, total]) => {
      y += 22;
      text(title, M, y, '700 15px Segoe UI, Arial, sans-serif', '#111');
      y += 22;
      c.fillStyle = '#eee'; c.fillRect(M - 8, y - 14, W - M * 2 + 16, 20);
      text(heads.join('   '), M, y, '700 11.5px Segoe UI, Arial, sans-serif', '#555');
      y += 20;
      rows.forEach(row => { text(row.map(x => String(x == null ? '' : x)).join('   '), M, y, '400 12.5px Consolas, monospace', '#222'); y += LH; });
      if (total > rows.length) { text('… +' + (total - rows.length) + ' more rows in the XLSX export', M, y, 'italic 400 12px Segoe UI, Arial, sans-serif', '#888'); y += LH; }
    });
    if (r.note) { y += 14; text(r.note, M, y, '400 12px Segoe UI, Arial, sans-serif', '#555'); }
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
    else if (fmt === 'xlsx')
      download(xlsxBlob([['Summary', [['Metric', 'Value'], ...r.kpis]],
        ...(r.sections || []).map(s => [s[0], [s[1], ...s[2]]])]), n + '.xlsx');
    else download(dataUriToBlob(jpegBlob(r).href), n + '.jpeg');
  }

  return { name, run, xlsxBlob, jpegBlob, reportHtml: report };
})();
