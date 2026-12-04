window.PDF_WORKER_URL='vendor/pdf.worker.min.js';window.SYNC_CFG={"repo": "kaushikjayant/health-records-vault", "branch": "main"};
/* ===== client-side vault: PBKDF2-SHA256 -> AES-256-GCM (WebCrypto) ===== */
window.VAULT = (() => {
  let key = null, raw = null;
  const b64d = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
  const b64e = u => { let s = ''; for (let i = 0; i < u.length; i += 0x8000) s += String.fromCharCode.apply(null, u.subarray(i, i + 0x8000)); return btoa(s); };
  const CHECK = 'sarla-vault-ok';
  const aes = k => crypto.subtle.importKey('raw', k, 'AES-GCM', false, ['encrypt', 'decrypt']);
  async function dec(bytes) {
    const u = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
    return new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: u.slice(0, 12) }, key, u.slice(12)));
  }
  async function enc(bytes) {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, bytes));
    const out = new Uint8Array(12 + ct.length); out.set(iv); out.set(ct, 12); return out;
  }
  async function verify(k, meta) {
    const prev = key; key = k;
    try { const t = new TextDecoder().decode(await dec(b64d(meta.check))); if (t === CHECK) return true; } catch (e) { /* wrong key */ }
    key = prev; return false;
  }
  async function meta() { const r = await fetch('vault.json', { cache: 'no-store' }); if (!r.ok) throw new Error('vault.json missing'); return r.json(); }
  return {
    ready: () => !!key,
    async login(user, pw) {
      const m = await meta();
      const base = await crypto.subtle.importKey('raw', new TextEncoder().encode(user.trim().toLowerCase() + '\n' + pw), 'PBKDF2', false, ['deriveBits']);
      const bits = new Uint8Array(await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: b64d(m.salt), iterations: m.iter }, base, 256));
      if (!(await verify(await aes(bits), m))) return false;
      raw = bits; sessionStorage.setItem('vk', b64e(bits)); return true;
    },
    async restore() {
      const s = sessionStorage.getItem('vk'); if (!s) return false;
      try { const bits = b64d(s); if (await verify(await aes(bits), await meta())) { raw = bits; return true; } } catch (e) { /* ignore */ }
      sessionStorage.removeItem('vk'); return false;
    },
    logout() { key = null; raw = null; sessionStorage.removeItem('vk'); },
    encrypt: enc, decryptBytes: dec,
    async fetchDec(name) { const r = await fetch('v/' + name); if (!r.ok) throw new Error('missing ' + name); return dec(await r.arrayBuffer()); },
    async loadApp() { const r = await fetch('app.enc', { cache: 'no-store' }); return JSON.parse(new TextDecoder().decode(await dec(await r.arrayBuffer()))); },
  };
})();

/* ===== utilities and data assembly ===== */
const APP = { seed: null, recs: [], manifest: {} };
const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => Array.from(r.querySelectorAll(s));
const esc = s => String(s == null ? '' : s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const num = v => { if (v == null || v === '') return null; if (typeof v === 'string' && /^\s*\d+(\.\d+)?\s*[-\u2013]\s*\d+(\.\d+)?\s*%?\s*$/.test(v)) { const m = v.match(/\d+(\.\d+)?/g).map(Number); return (m[0] + m[1]) / 2; } const n = typeof v === 'number' ? v : parseFloat(String(v).replace(/,/g, '')); return Number.isFinite(n) ? n : null; };
const fmt = v => Math.abs(v) >= 100 ? Number(v).toLocaleString('en-US', { maximumFractionDigits: 0 }) : String(+Number(v).toPrecision(6));
const tick = v => Math.abs(v) >= 10 ? fmt(Number(v.toPrecision(2))) : fmt(Math.round(v * 10) / 10);
const MON = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
const dparse = s => { const p = String(s).split('-').map(Number); return Date.UTC(p[0], (p[1] || 1) - 1, p[2] || 1); };
const dshow = s => { const p = String(s).split('-'); return p.length < 3 ? MON[p[1] - 1] + ' ' + p[0] : (+p[2]) + ' ' + MON[p[1] - 1] + ' ' + p[0]; };
const mshow = s => { const p = String(s).split('-'); return MON[p[1] - 1] + ' ' + p[0]; };
function toast(msg, ms) {
  let t = $('#toast'); if (!t) { t = document.createElement('div'); t.id = 'toast'; document.body.appendChild(t); }
  t.textContent = msg; t.className = 'show'; clearTimeout(t._h); t._h = setTimeout(() => t.className = '', ms || 4500);
}

const ALIASES = [
  [/^(hb ?a1c|a1c|glyc\w*\s*h\w*)|glycated|glycosylated/i, 'HbA1c'],
  [/nt[\s-]?pro[\s-]?bnp/i, 'NT-proBNP'],
  [/(fasting|fbs)/i, 'Fasting glucose', /(post|pp)/i],
  [/^(ultra.?sensitive )?tsh|thyroid stimulating/i, 'TSH'],
  [/^h(a)?emoglobin( \(hb\))?$|^hb$|^hgb$/i, 'Haemoglobin'],
  [/platelet/i, 'Platelets'], [/ldl/i, 'LDL cholesterol'], [/triglycerid/i, 'Triglycerides'],
  [/vitamin d|25.?oh/i, 'Vitamin D'], [/uric/i, 'Uric acid'],
  [/^(serum |s\.? )?creatinine$/i, 'Creatinine'], [/^(serum |s\.? )?sodium$/i, 'Sodium'],
  [/\balt\b|sgpt|alanine/i, 'ALT (SGPT)'], [/\bggt\b|gamma/i, 'GGT'],
  [/^c.?reactive|^crp/i, 'CRP'], [/ca[\s-]?125/i, 'CA-125'], [/lvef|ejection fraction/i, 'LVEF'],
];
function canon(name) {
  const n = String(name || '').trim();
  for (const [re, c, not] of ALIASES) if (re.test(n) && !(not && not.test(n))) return c;
  return n;
}

function allVitals() {
  const v = APP.seed.vitals.map(x => ({ ...x }));
  APP.recs.forEach(r => { const x = r.vitals; if (x && r.date && [x.sys, x.dia, x.pulse, x.spo2, x.rr].some(k => num(k) != null)) v.push({ d: r.date, sys: num(x.sys), dia: num(x.dia), pulse: num(x.pulse), spo2: num(x.spo2), rr: num(x.rr), src: r.title }); });
  return v.sort((a, b) => dparse(a.d) - dparse(b.d));
}

function allSeries() {
  const map = new Map();
  APP.seed.series.forEach(s => map.set(s.name, { name: s.name, unit: s.unit, ref: s.ref.slice(), pts: s.pts.map(p => ({ d: p[0], v: p[1], src: 'record' })) }));
  const add = (name, unit, ref, d, v, src) => {
    let s = map.get(name);
    if (!s) { s = { name, unit: unit || '', ref: [ref[0] ?? null, ref[1] ?? null], pts: [] }; map.set(name, s); }
    else if (s.ref[0] == null && s.ref[1] == null && (ref[0] != null || ref[1] != null)) s.ref = [ref[0] ?? null, ref[1] ?? null];
    if (!s.pts.some(p => p.d === d && Math.abs(p.v - v) < 1e-9)) s.pts.push({ d, v, src });
  };
  APP.recs.forEach(r => {
    if (!r.date) return;
    (r.labs || []).forEach(l => { const v = num(l.value); if (v != null && l.test) add(canon(l.test), l.unit, [num(l.lo), num(l.hi)], r.date, v, r.title); });
    const lv = num(r.lvef); if (lv != null) add('LVEF', '%', [50, null], r.date, lv, r.title);
  });
  map.forEach(s => s.pts.sort((a, b) => dparse(a.d) - dparse(b.d)));
  return Array.from(map.values());
}

function axisRange() {
  let y0 = 2023, y1 = 2026;
  const upd = d => { const y = +String(d).slice(0, 4); if (y && y < y0) y0 = y; if (y > y1) y1 = y; };
  allSeries().forEach(s => s.pts.forEach(p => upd(p.d)));
  allVitals().forEach(v => upd(v.d));
  $$('#timeline .ev[data-date]').forEach(e => upd(e.dataset.date));
  return { y0, y1, t0: Date.UTC(y0, 0, 1), t1: Date.UTC(y1, 11, 31) };
}
const inRange = (v, ref) => (ref[0] == null || v >= ref[0]) && (ref[1] == null || v <= ref[1]);
const distOut = (v, ref) => ref[0] != null && v < ref[0] ? ref[0] - v : (ref[1] != null && v > ref[1] ? v - ref[1] : 0);

/* ===== storage: IndexedDB, encrypted with the vault key when logged in ===== */
const Store = (() => {
  let dbp = null;
  const open = () => dbp || (dbp = new Promise((res, rej) => {
    const r = indexedDB.open('sarla-medical', 1);
    r.onupgradeneeded = () => { const d = r.result; d.createObjectStore('recs', { keyPath: 'id' }); d.createObjectStore('files', { keyPath: 'id' }); };
    r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error);
  }));
  const tx = async (st, mode, fn) => { const db = await open(); return new Promise((res, rej) => { const t = db.transaction(st, mode); const out = fn(t.objectStore(st)); t.oncomplete = () => res(out && out.result !== undefined ? out.result : undefined); t.onerror = () => rej(t.error); }); };
  const on = () => window.VAULT && window.VAULT.ready();
  const seal = async (bytes) => (on() ? await VAULT.encrypt(bytes) : bytes);
  const unseal = async (bytes) => (on() ? await VAULT.decryptBytes(bytes) : bytes);
  const enc = new TextEncoder(), dec = new TextDecoder();

  return {
    async putRec(rec) { const b = await seal(enc.encode(JSON.stringify(rec))); await tx('recs', 'readwrite', s => s.put({ id: rec.id, b })); },
    async allRecs() {
      const rows = await tx('recs', 'readonly', s => s.getAll());
      const out = [];
      for (const r of rows || []) { try { out.push(JSON.parse(dec.decode(await unseal(r.b)))); } catch (e) { console.warn('record unreadable', r.id); } }
      return out;
    },
    async delRec(id) { await tx('recs', 'readwrite', s => s.delete(id)); },
    async putFile(id, blob, meta) { const b = await seal(new Uint8Array(await blob.arrayBuffer())); await tx('files', 'readwrite', s => s.put({ id, b, meta })); },
    async getFile(id) {
      const r = await tx('files', 'readonly', s => s.get(id));
      if (!r) return null;
      return new Blob([await unseal(r.b)], { type: (r.meta && r.meta.mime) || 'application/octet-stream' });
    },
    async delFile(id) { await tx('files', 'readwrite', s => s.delete(id)); },
    async setSecret(k, v) { const b = await seal(enc.encode(v)); localStorage.setItem('sk_' + k, btoa(String.fromCharCode(...b))); },
    async getSecret(k) {
      const s = localStorage.getItem('sk_' + k); if (!s) return '';
      try { return dec.decode(await unseal(Uint8Array.from(atob(s), c => c.charCodeAt(0)))); } catch (e) { return ''; }
    },
    clearSecret(k) { localStorage.removeItem('sk_' + k); },
  };
})();

/* ===== SVG charts (fixed design size; never stretched) ===== */
function chartSVG(s, ax) {
  const W = 360, H = 190, L = 50, R = 22, T = 26, B = 30;
  const span = (ax.t1 - ax.t0) / 864e5;
  const X = d => L + ((dparse(d) - ax.t0) / 864e5) / span * (W - L - R);
  const refs = s.ref.filter(v => v != null), vals = s.pts.map(p => p.v).concat(refs);
  const mn = Math.min(...vals), mx = Math.max(...vals);
  let lo = (mn >= 0 && s.ref[0] == null && s.name === 'NT-proBNP') ? 0 : (mn >= 0 ? mn * 0.85 : mn * 1.15), hi = mx * 1.12;
  if (hi <= lo) hi = lo + 1;
  const Y = v => T + (hi - v) / (hi - lo) * (H - T - B);
  const o = [`<svg viewBox="0 0 ${W} ${H}" width="${W}" height="${H}" xmlns="http://www.w3.org/2000/svg" role="img" aria-label="${esc(s.name)} trend">`,
    `<text x="${L}" y="16" class="ct">${esc(s.name)} <tspan class="cu">(${esc(s.unit)})</tspan></text>`];
  const b0 = Math.max(s.ref[0] == null ? lo : s.ref[0], lo), b1 = Math.min(s.ref[1] == null ? hi : s.ref[1], hi);
  if (refs.length && b1 > b0) o.push(`<rect x="${L}" y="${Y(b1).toFixed(1)}" width="${W - L - R}" height="${(Y(b0) - Y(b1)).toFixed(1)}" class="refband"/>`);
  o.push(`<line x1="${L}" y1="${T}" x2="${L}" y2="${H - B}" class="ax"/><line x1="${L}" y1="${H - B}" x2="${W - R}" y2="${H - B}" class="ax"/>`);
  for (let y = ax.y0; y <= ax.y1; y++) { const x = X(y + '-01-01'); o.push(`<line x1="${x.toFixed(1)}" y1="${H - B}" x2="${x.toFixed(1)}" y2="${H - B + 4}" class="ax"/><text x="${x.toFixed(1)}" y="${H - B + 16}" class="tk" text-anchor="middle">${y}</text>`); }
  [lo, (lo + hi) / 2, hi].forEach(v => o.push(`<text x="${L - 4}" y="${(Y(v) + 3).toFixed(1)}" class="tk" text-anchor="end">${tick(v)}</text>`));
  const xy = s.pts.map(p => [X(p.d), Y(p.v)]);
  if (xy.length > 1) o.push(`<polyline points="${xy.map(p => p[0].toFixed(1) + ',' + p[1].toFixed(1)).join(' ')}" class="ln"/>`);
  s.pts.forEach((p, i) => {
    const [x, y] = xy[i], last = i === xy.length - 1, first = i === 0;
    o.push(`<circle cx="${x.toFixed(1)}" cy="${y.toFixed(1)}" r="4" class="${inRange(p.v, s.ref) ? 'pt ok' : 'pt'}"><title>${esc(dshow(p.d))}: ${fmt(p.v)} ${esc(s.unit)}</title></circle>`);
    const below = xy.length > 1 && ((!last && xy[i + 1][1] < y) || (last && xy[i - 1][1] < y));
    const ty = Math.min(below ? y + 16 : y - 8, H - B - 5);
    const anc = last && xy.length > 1 ? 'end' : (first && xy.length > 1 ? 'start' : 'middle');
    o.push(`<text x="${(x + (anc === 'end' ? -6 : anc === 'start' ? 6 : 0)).toFixed(1)}" y="${ty.toFixed(1)}" class="vl" text-anchor="${anc}">${fmt(p.v)}</text>`);
  });
  if (s.pts.length > 1) {
    const a = s.pts[0], z = s.pts[s.pts.length - 1], pct = a.v ? (z.v - a.v) / Math.abs(a.v) * 100 : 0;
    const da = distOut(a.v, s.ref), dz = distOut(z.v, s.ref);
    const cls = (da === 0 && dz === 0) ? 'neu' : (dz < da ? 'good' : (dz > da ? 'bad' : 'neu'));
    o.push(`<text x="${W - R}" y="16" text-anchor="end" class="chg ${cls}">${pct >= 0 ? '+' : ''}${pct.toFixed(0)}% since ${mshow(a.d)}</text>`);
  } else o.push(`<text x="${W - R}" y="16" text-anchor="end" class="chg neu">single result</text>`);
  return o.join('') + '</svg>';
}

/* ===== vitals chart + event strip ===== */
function vitalsSVG(vs, ax) {
  const W = 760, H = 250, L = 44, R = 20, T = 28, B = 34, lo = 40, hi = 140;
  const span = (ax.t1 - ax.t0) / 864e5, X = d => L + ((dparse(d) - ax.t0) / 864e5) / span * (W - L - R), Y = v => T + (hi - v) / (hi - lo) * (H - T - B);
  const o = [`<div class="vzwrap"><svg viewBox="0 0 ${W} ${H}" width="${W}" height="${H}" class="vz" role="img" aria-label="Vitals over time">`];
  for (let v = 40; v <= 140; v += 20) o.push(`<line x1="${L}" x2="${W - R}" y1="${Y(v).toFixed(0)}" y2="${Y(v).toFixed(0)}" class="gl"/><text x="${L - 6}" y="${(Y(v) + 4).toFixed(0)}" class="tk" text-anchor="end">${v}</text>`);
  for (let y = ax.y0; y <= ax.y1; y++) { const x = X(y + '-01-01'); o.push(`<line x1="${x.toFixed(0)}" x2="${x.toFixed(0)}" y1="${T}" y2="${H - B}" class="gl"/><text x="${x.toFixed(0)}" y="${H - B + 18}" class="tk" text-anchor="middle">${y}</text>`); }
  o.push(`<line x1="${L}" x2="${W - R}" y1="${Y(95).toFixed(0)}" y2="${Y(95).toFixed(0)}" class="thr"/><text x="${W - R}" y="${(Y(95) - 4).toFixed(0)}" class="tk" text-anchor="end">SpO2 95% lower limit</text>`);
  [['sys', 'c1'], ['dia', 'c2'], ['pulse', 'c3'], ['spo2', 'c4']].forEach(([k, c]) => {
    const pts = vs.filter(v => v[k] != null).map(v => [X(v.d), Y(v[k]), v[k]]);
    if (!pts.length) return;
    if (pts.length > 1) o.push(`<polyline class="ln ${c}" points="${pts.map(p => p[0].toFixed(0) + ',' + p[1].toFixed(0)).join(' ')}"/>`);
    pts.forEach((p, i) => { o.push(`<circle cx="${p[0].toFixed(0)}" cy="${p[1].toFixed(0)}" r="3.5" class="dot ${c}"/>`); if (i === 0 || i === pts.length - 1) o.push(`<text x="${p[0].toFixed(0)}" y="${(p[1] - 7).toFixed(0)}" class="vl ${c}t" text-anchor="middle">${p[2]}</text>`); });
  });
  return o.join('') + '</svg></div><div class="legend"><i class="c1b"></i>Systolic BP <i class="c2b"></i>Diastolic BP <i class="c3b"></i>Pulse /min <i class="c4b"></i>SpO2 %</div>';
}

function stripSVG(ax) {
  const W = 760, H = 150, L = 24, R = 24, span = (ax.t1 - ax.t0) / 864e5, X = d => L + ((dparse(d) - ax.t0) / 864e5) / span * (W - L - R);
  const lanes = { admit: 30, consult: 58, kit: 58, lab: 86, imaging: 112 }, col = { admit: '#1d7a3a', consult: '#0b5d7a', kit: '#0b5d7a', lab: '#b07d00', imaging: '#6a3cb5' };
  const o = [`<div class="vzwrap"><svg viewBox="0 0 ${W} ${H}" width="${W}" height="${H}" class="vz" role="img" aria-label="Events over time">`];
  [['Admission', 30], ['Consultations', 58], ['Labs', 86], ['Imaging', 112]].forEach(([n, y]) => o.push(`<line x1="${L}" x2="${W - R}" y1="${y}" y2="${y}" class="gl"/><text x="${L}" y="${y - 7}" class="tk">${n}</text>`));
  for (let y = ax.y0; y <= ax.y1; y++) { const x = X(y + '-01-01'); o.push(`<line x1="${x.toFixed(0)}" x2="${x.toFixed(0)}" y1="20" y2="124" class="gl2"/><text x="${x.toFixed(0)}" y="142" class="tk" text-anchor="middle">${y}</text>`); }
  $$('#timeline .ev[data-date]').forEach(e => {
    const k = lanes[e.dataset.kind] ? e.dataset.kind : 'consult';
    o.push(`<circle cx="${X(e.dataset.date).toFixed(0)}" cy="${lanes[k]}" r="${e.dataset.urgent ? 7 : 5}" fill="${col[k]}" opacity=".9" stroke="${e.classList.contains('user') ? '#000' : 'none'}" stroke-width="1.5"><title>${esc(e.querySelector('h3').textContent)}</title></circle>`);
  });
  return o.join('') + '</svg></div>';
}

/* ===== Gemini extraction (runs in the browser with the user's own free API key) ===== */
const AI = (() => {
  const MODELS = ['gemini-4-hydrogen', 'gemini-3.8-flash', 'gemini-3.5-flash-lite', 'gemini-flash-latest'];
  const PROMPT = `You are a careful medical-records data extractor for Indian clinic and hospital documents (printed or handwritten, English or Hindi): prescriptions, consultation notes, lab reports, X-ray / ultrasound / CT reports, discharge summaries, vaccination records.
You receive N files in order (file 0 .. file N-1). They may be PAGES OF THE SAME document (e.g. several photos of one report) or DIFFERENT documents, in any mix of PDFs and images.
Return ONLY valid JSON, no markdown: {"records":[ ... ]}. Create ONE record per distinct visit / report / date. Combine all pages of the same report into ONE record - do not duplicate it.
Each record has exactly these keys:
 "date": "YYYY-MM-DD" (use "YYYY-MM" if the day is missing, null if no date at all; Indian dates are DD/MM/YYYY),
 "kind": one of "consult","lab","imaging","admit","kit"  (prescription/visit=consult; blood/urine/pathology=lab; X-ray/USG/CT/Echo=imaging; hospital stay/discharge=admit; travel kit=kit),
 "title": short headline,  "doctor": name or null,  "facility": name or null,  "patient_name": as printed or null,
 "summary": 2-3 sentence plain-English summary,  "diagnosis": string or null,
 "findings": [short strings: key findings / impression / advice points],
 "vitals": {"sys":number|null,"dia":number|null,"pulse":number|null,"spo2":number|null,"rr":number|null},
 "lvef": number|null (ejection fraction % only if stated),
 "labs": [{"test":string,"value":number,"unit":string,"lo":number|null,"hi":number|null}]  (one entry per numeric result; lo/hi = printed reference range, null if one-sided or absent; skip non-numeric results),
 "medicines": [{"name":string,"composition":string|null,"dose":string|null,"frequency":string|null,"duration":string|null,"instructions":string|null}],
 "tests_ordered": [strings],  "followup": string|null,
 "ocr_text": full faithful transcription of the document text,
 "source_files": [indices of the files this record was read from, e.g. [0,1,2]],
 "patient_age": number|null, "patient_sex": "F"|"M"|null, "patient_dob": "YYYY-MM-DD"|null,
 "uncertain": [list anything illegible or doubtful - never guess a number].
Copy numbers exactly as printed. Use null rather than guessing.`;

  async function toBase64(blob) {
    const u = new Uint8Array(await blob.arrayBuffer()); let s = '';
    for (let i = 0; i < u.length; i += 0x8000) s += String.fromCharCode.apply(null, u.subarray(i, i + 0x8000));
    return btoa(s);
  }
  async function prepImage(file) {
    const bmp = await createImageBitmap(file, { imageOrientation: 'from-image' });
    const sc = Math.min(1, 2200 / Math.max(bmp.width, bmp.height));
    const c = document.createElement('canvas'); c.width = Math.round(bmp.width * sc); c.height = Math.round(bmp.height * sc);
    const g = c.getContext('2d'); g.fillStyle = '#fff'; g.fillRect(0, 0, c.width, c.height); g.drawImage(bmp, 0, 0, c.width, c.height);
    return new Promise(r => c.toBlob(r, 'image/jpeg', 0.9));
  }
  function parseJSON(t) {
    t = String(t || '').trim().replace(/^```(?:json)?/i, '').replace(/```$/, '').trim();
    try { return JSON.parse(t); } catch (e) { /* try to salvage the outermost object */ }
    const a = t.indexOf('{'), b = t.lastIndexOf('}');
    if (a >= 0 && b > a) return JSON.parse(t.slice(a, b + 1));
    throw new Error('Model did not return JSON');
  }
  async function call(model, key, parts) {
    const body = { contents: [{ role: 'user', parts: parts.concat([{ text: PROMPT }]) }], generationConfig: { responseMimeType: 'application/json', temperature: 0 } };
    const r = await fetch(`https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(model)}:generateContent`, { method: 'POST', headers: { 'Content-Type': 'application/json', 'x-goog-api-key': key }, body: JSON.stringify(body) });
    const j = await r.json().catch(() => ({}));
    if (!r.ok) { const e = new Error((j.error && j.error.message) || ('HTTP ' + r.status)); e.status = r.status; throw e; }
    const c = j.candidates && j.candidates[0];
    const txt = c && c.content && c.content.parts ? c.content.parts.map(p => p.text || '').join('') : '';
    if (!txt) throw new Error(j.promptFeedback && j.promptFeedback.blockReason ? 'Blocked: ' + j.promptFeedback.blockReason : 'Empty response');
    return parseJSON(txt);
  }
  /** Prepare every file once (images -> compressed JPEG, PDFs untouched) and keep them for storage. */
  async function prepare(files) {
    const out = [];
    for (const f of files) {
      const isPdf = f.type === 'application/pdf' || /\.pdf$/i.test(f.name);
      if (!isPdf && !(f.type || '').startsWith('image/') && !/\.(jpe?g|png|webp|heic|bmp)$/i.test(f.name)) throw new Error('Unsupported file type: ' + f.name + ' (use PDF or an image)');
      const blob = isPdf ? f : await prepImage(f);
      out.push({ name: f.name, isPdf, blob, mime: isPdf ? 'application/pdf' : 'image/jpeg' });
    }
    return out;
  }
  /** Send as few requests as possible: all files together; split into batches only if the size limit would be exceeded. */
  function batches(items, limit) {
    const out = []; let cur = [], size = 0;
    items.forEach((it, i) => { if (cur.length && size + it.blob.size > limit) { out.push(cur); cur = []; size = 0; } cur.push(i); size += it.blob.size; });
    if (cur.length) out.push(cur);
    return out;
  }
  /** Try the chosen model first, then fall back on 404 / 429 / 5xx. Returns {model, records:[{raw, files:[idx]}]}. */
  async function extractMany(items, key, preferred, log) {
    const records = []; let used = preferred;
    for (const idxs of batches(items, 14e6)) {
      if (idxs.length === 1 && items[idxs[0]].blob.size > 18e6) throw new Error(items[idxs[0]].name + ' is larger than 18 MB - split the PDF or use a smaller scan.');
      const parts = []; for (const i of idxs) parts.push({ text: 'file ' + (idxs.indexOf(i)) + ': ' + items[i].name }, { inline_data: { mime_type: items[i].mime, data: await toBase64(items[i].blob) } });
      const order = [preferred].concat(MODELS.filter(m => m !== preferred)); let last, got = null;
      for (const m of order) {
        try { log('Reading ' + idxs.length + ' file(s) with ' + m + ' ...'); got = { m, out: await call(m, key, parts) }; break; }
        catch (e) { last = e; if (e.status === 401 || e.status === 403 || (e.status === 400 && /api key/i.test(e.message))) throw new Error('API key rejected: ' + e.message); log(m + ' failed (' + e.message.slice(0, 90) + ') - trying next model'); }
      }
      if (!got) throw last || new Error('No model responded');
      used = got.m; const d = got.out, recs = (d && d.records ? d.records : (Array.isArray(d) ? d : [d])).filter(Boolean);
      recs.forEach(r => { let src = Array.isArray(r.source_files) ? r.source_files.map(Number).filter(n => n >= 0 && n < idxs.length).map(n => idxs[n]) : []; if (!src.length) src = idxs.slice(); records.push({ raw: r, files: src }); });
    }
    return { model: used, records };
  }
  return { MODELS, prepare, extractMany };
})();

/* ===== turn the model's JSON into a clean, validated record ===== */
const KINDS = ['consult', 'lab', 'imaging', 'admit', 'kit'];
function normaliseRecord(r, meta) {
  const A = x => Array.isArray(x) ? x : [];
  return {
    id: 'u' + Date.now().toString(36) + Math.random().toString(36).slice(2, 6), created: new Date().toISOString(), ...meta,
    date: /^\d{4}(-\d{2}){0,2}$/.test(r.date || '') ? r.date : '', kind: KINDS.includes(r.kind) ? r.kind : 'consult',
    title: String(r.title || 'Uploaded record'), doctor: r.doctor || '', facility: r.facility || '', patient: r.patient_name || '',
    summary: r.summary || '', diagnosis: r.diagnosis || '', findings: A(r.findings).map(String),
    vitals: r.vitals && typeof r.vitals === 'object' ? r.vitals : {}, lvef: num(r.lvef),
    labs: A(r.labs).map(l => ({ test: String(l.test || ''), value: num(l.value), unit: String(l.unit || ''), lo: num(l.lo), hi: num(l.hi) })).filter(l => l.test && l.value != null),
    medicines: A(r.medicines).map(m => ({ name: String(m.name || ''), composition: m.composition || '', dose: m.dose || '', frequency: m.frequency || '', duration: m.duration || '', instructions: m.instructions || '' })).filter(m => m.name),
    patientAge: num(r.patient_age), patientSex: r.patient_sex || '', patientDob: r.patient_dob || '',
    tests: A(r.tests_ordered).map(String), followup: r.followup || '', ocr: String(r.ocr_text || ''), uncertain: A(r.uncertain).map(String),
  };
}

/* ===== render part 1: uploaded records into the timeline ===== */
const KIND_LABEL = { consult: 'Consultation', lab: 'Laboratory', imaging: 'Imaging', admit: 'Hospital admission', kit: 'Travel kit' };
const objURLs = [];
async function blobURL(fileId) { const b = await Store.getFile(fileId); if (!b) return ''; const u = URL.createObjectURL(b); objURLs.push(u); return u; }

async function recFigures(r) {
  const ids = r.pageIds && r.pageIds.length ? r.pageIds : [r.fileId]; let h = '';
  for (let i = 0; i < ids.length; i++) {
    const u = await blobURL(ids[i]); if (!u) continue;
    h += `<figure><a href="${u}" target="_blank"><img src="${u}" alt="${esc(r.title)}"></a><figcaption>${esc(r.title)}${ids.length > 1 ? ' - page ' + (i + 1) + '/' + ids.length : ''} &middot; uploaded</figcaption></figure>`;
  }
  return h;
}

async function recHTML(r) {
  const li = a => a && a.length ? '<ul>' + a.map(x => `<li>${esc(x)}</li>`).join('') + '</ul>' : '';
  let h = `<div class="evhead"><span class="date">${esc(r.date ? dshow(r.date) : 'Date unknown')}</span><span class="tag">${KIND_LABEL[r.kind]}</span><span class="tag up">Uploaded</span></div>`;
  h += `<h3>${esc(r.title)}</h3><p class="meta">${esc(r.doctor || '-')} &middot; ${esc(r.facility || '-')}</p>`;
  if (r.summary) h += `<p>${esc(r.summary)}</p>`;
  if (r.diagnosis) h += `<p><b>Diagnosis:</b> ${esc(r.diagnosis)}</p>`;
  h += li(r.findings);
  const v = r.vitals || {}, vt = [['BP', v.sys != null && v.dia != null ? v.sys + '/' + v.dia : null], ['Pulse', v.pulse], ['SpO2', v.spo2 != null ? v.spo2 + '%' : null], ['RR', v.rr]].filter(x => x[1] != null && x[1] !== '');
  if (vt.length) h += `<p><b>Vitals:</b> ${vt.map(x => esc(x[0] + ' ' + x[1])).join(' &middot; ')}</p>`;
  if (r.lvef != null) h += `<p><b>LVEF:</b> ${esc(r.lvef)}%</p>`;
  if (r.labs.length) h += '<h4>Results</h4><div class="tw"><table><thead><tr><th>Test</th><th>Value</th><th>Unit</th><th>Reference</th></tr></thead><tbody>' + r.labs.map(l => { const bad = (l.lo != null || l.hi != null) && !inRange(l.value, [l.lo, l.hi]); return `<tr><td>${esc(l.test)}</td><td class="${bad ? 'flag' : ''}"><b>${fmt(l.value)}</b></td><td>${esc(l.unit)}</td><td>${l.lo == null && l.hi == null ? '-' : esc((l.lo ?? '') + ' - ' + (l.hi ?? ''))}</td></tr>`; }).join('') + '</tbody></table></div>';
  if (r.medicines.length) h += '<h4>Prescription</h4>' + li(r.medicines.map(m => [m.name, m.composition && '(' + m.composition + ')', m.dose, m.frequency, m.duration, m.instructions].filter(Boolean).join(' - ')));
  if (r.tests.length) h += '<h4>Tests ordered</h4>' + li(r.tests);
  if (r.followup) h += `<p><b>Follow-up:</b> ${esc(r.followup)}</p>`;
  if (r.uncertain.length) h += `<p class="note">AI flagged as unclear: ${esc(r.uncertain.join('; '))}</p>`;
  const figs = await recFigures(r);
  if (figs) h += `<div class="imgs">${figs}</div>`;
  if (r.ocr) h += `<details class="ocr"><summary>Transcribed text (AI)</summary><pre>${esc(r.ocr)}</pre><p class="small">Extracted by ${esc(r.model || 'AI')} - may contain errors.</p></details>`;
  return h + `<p class="no-print"><button class="mini" data-del="${esc(r.id)}">Remove this uploaded record</button></p>`;
}

async function renderTimeline() {
  $$('#timeline .ev.user').forEach(e => e.remove());
  const base = $$('#timeline .ev[data-date]');
  const recs = APP.recs.slice().sort((a, b) => dparse(a.date || '2100-01-01') - dparse(b.date || '2100-01-01'));
  for (const r of recs) {
    const a = document.createElement('article');
    a.className = `ev user ${r.kind}`; a.dataset.date = r.date || '2100-01-01'; a.dataset.kind = r.kind; a.id = 'ev-' + r.id;
    a.innerHTML = await recHTML(r);
    const t = dparse(a.dataset.date);
    const after = $$('#timeline .ev[data-date]').filter(e => dparse(e.dataset.date) <= t).pop();
    if (after) after.after(a); else base[0].before(a);
  }
}

/* ===== render part 2: charts, range bars, tables, KPIs ===== */
function renderCharts() {
  const ax = axisRange(), ser = allSeries().filter(s => s.pts.length && !(s.name === 'LVEF' && s.pts.length < 2));
  $('#charts-grid').innerHTML = ser.map(s => `<figure class="chart">${chartSVG(s, ax)}</figure>`).join('');
  $('#strip-host').innerHTML = stripSVG(ax) + '<p class="small">Hover a dot for details. Green = admission, blue = consultation, amber = lab, purple = imaging. Black outline = uploaded record.</p>';
  $('#vitals-host').innerHTML = vitalsSVG(allVitals(), ax);
}

function barHTML(name, v, unit, lo, hi, date) {
  const a = lo ?? 0, b = hi ?? Math.max(v, a) * 1.3, sp = (b - a) || 1; let vmin = a - sp * .9; const vmax = b + sp * 1.6; if (lo == null) vmin = Math.min(0, v - sp);
  const pos = Math.max(0, Math.min(1, (v - vmin) / (vmax - vmin))) * 100, g0 = lo == null ? 0 : (a - vmin) / (vmax - vmin) * 100, g1 = hi == null ? 100 : (b - vmin) / (vmax - vmin) * 100;
  const st = inRange(v, [lo, hi]) ? 'ok' : (lo != null && v < lo ? 'low' : 'high');
  return `<div class="rb ${st}"><span class="rn">${esc(name)}</span><span class="bar"><i class="zone" style="left:${g0.toFixed(1)}%;width:${(g1 - g0).toFixed(1)}%"></i><b class="mk" style="left:${pos.toFixed(1)}%"></b></span><span class="rv">${fmt(v)} <small>${esc(unit)}</small></span><span class="rr">${esc(dshow(date))}</span></div>`;
}

function renderExtras() {
  $$('.dyn').forEach(e => e.remove());
  const labs = []; APP.recs.forEach(r => r.labs.forEach(l => { if (r.date) labs.push({ ...l, d: r.date, t: r.title }); }));
  if (labs.length) {
    labs.sort((a, b) => dparse(a.d) - dparse(b.d));
    const latest = new Map(); labs.forEach(l => latest.set(canon(l.test), l));
    const bars = Array.from(latest.entries()).filter(([, l]) => l.lo != null || l.hi != null).map(([n, l]) => barHTML(n, l.value, l.unit, l.lo, l.hi, l.d)).join('');
    if (bars) $('#ranges .rgrid').insertAdjacentHTML('beforeend', `<div class="rg dyn"><h4>Uploaded records - latest per test</h4>${bars}</div>`);
    const dates = Array.from(new Set(labs.map(l => l.d))).sort((a, b) => dparse(a) - dparse(b)), names = Array.from(new Set(labs.map(l => canon(l.test))));
    const row = n => '<tr><td>' + esc(n) + '</td>' + dates.map(d => { const l = labs.find(x => x.d === d && canon(x.test) === n); const bad = l && (l.lo != null || l.hi != null) && !inRange(l.value, [l.lo, l.hi]); return `<td class="${bad ? 'flag' : ''}">${l ? fmt(l.value) + ' <small>' + esc(l.unit) + '</small>' : '-'}</td>`; }).join('') + '</tr>';
    $('#labs').insertAdjacentHTML('beforeend', `<div class="dyn"><h3>Uploaded results by date</h3><div class="tw"><table><thead><tr><th>Test</th>${dates.map(d => `<th>${esc(dshow(d))}</th>`).join('')}</tr></thead><tbody>${names.map(row).join('')}</tbody></table></div></div>`);
  }
  const rx = APP.recs.filter(r => r.medicines.length).sort((a, b) => dparse(b.date || '1900') - dparse(a.date || '1900'));
  if (rx.length) $('#meds').insertAdjacentHTML('beforeend', `<div class="dyn"><h3>Prescriptions from uploaded records (newest first)</h3><p class="small">Not merged into the 17-medicine summary above - compare with the doctor's latest advice.</p>${rx.map(r => `<h4>${esc(r.date ? dshow(r.date) : 'undated')} - ${esc(r.doctor || r.title)}</h4><ul>${r.medicines.map(m => `<li>${esc([m.name, m.dose, m.frequency, m.duration].filter(Boolean).join(' - '))}</li>`).join('')}</ul>`).join('')}</div>`);
  const KP = { 'NT-proBNP': 'NT-proBNP', 'HbA1c': 'HbA1c', 'TSH': 'TSH', 'Haemoglobin': 'Haemoglobin', 'Uric acid': 'Uric acid', 'LDL': 'LDL cholesterol', 'Vitamin D': 'Vitamin D', 'LVEF': 'LVEF' };
  const ser = allSeries();
  $$('.kpi').forEach(k => {
    const s = ser.find(x => x.name === KP[$('.kl', k).textContent]); if (!s) return;
    const z = s.pts[s.pts.length - 1]; if (z.src === 'record') return;
    $('.kv', k).firstChild.nodeValue = fmt(z.v) + (s.unit === '%' ? '%' : '');
    $('.kn', k).textContent = 'updated ' + dshow(z.d) + ' (uploaded); previous ' + fmt(s.pts[s.pts.length - 2] ? s.pts[s.pts.length - 2].v : z.v);
    k.classList.remove('bad', 'warn', 'good'); k.classList.add(inRange(z.v, s.ref) ? 'good' : 'bad');
  });
  if (APP.recs.length) $('#status h2').insertAdjacentHTML('afterend', `<p class="dyn small"><b>${APP.recs.length} uploaded record(s)</b> merged: ${APP.recs.slice().sort((a, b) => dparse(b.date || '1900') - dparse(a.date || '1900')).slice(0, 3).map(r => esc((r.date ? dshow(r.date) : 'undated') + ' ' + r.title)).join('; ')}</p>`);
}

async function renderAll() { await renderTimeline(); renderCharts(); renderExtras(); synthAll(); if (window.renderAI) renderAI(); }

/* ===== synthesis: make an upload update EVERY applicable section, not just the timeline ===== */
const norm = s => String(s || '').toLowerCase().replace(/[^a-z0-9 ]+/g, ' ').replace(/\s+/g, ' ').trim();
const toks = s => new Set(norm(s).split(' ').filter(w => w.length > 2 && !['and', 'the', 'with', 'for', 'report', 'test', 'tests', 'study'].includes(w)));
function overlap(a, b) { const A = toks(a), B = toks(b); if (!A.size || !B.size) return 0; let n = 0; A.forEach(x => { if (B.has(x)) n++; }); return n / Math.min(A.size, B.size); }
const byDateDesc = (a, b) => dparse(b.date || '1900') - dparse(a.date || '1900');
const sentence = r => { const f = (r.findings && r.findings.length ? r.findings : [r.summary]).filter(Boolean).slice(0, 3).join('; '); return f.length > 330 ? f.slice(0, 327) + '...' : f; };

function synthStatus() {
  const base = APP.seed.status || [];
  const ups = APP.recs.filter(r => r.date).sort(byDateDesc).slice(0, 6);
  const last = [APP.seed.asof ? 0 : 0];
  const li = ups.map(r => `<li class="dyn"><b>${esc(dshow(r.date))} (uploaded):</b> <b>${esc(r.title)}</b>${r.doctor ? ' - ' + esc(r.doctor) : ''}. ${esc(sentence(r))}</li>`);
  $('#status-list').innerHTML = li.join('') + base.map(s => `<li>${s}</li>`).join('');
  const newest = APP.recs.filter(r => r.date && /^\d{4}-\d{2}-\d{2}$/.test(r.date)).sort(byDateDesc)[0];
  $('#asof').textContent = newest && dparse(newest.date) > dparse('2026-12-03') ? dshow(newest.date) : APP.seed.asof;
}

function synthProblems() {
  const tb = $('#prob-table tbody'); if (!tb) return;
  $$('#prob-table tr.dyn').forEach(e => e.remove());
  const existing = APP.seed.problems.map(p => p.c);
  const seen = [];
  APP.recs.slice().sort(byDateDesc).forEach(r => {
    const dx = String(r.diagnosis || '').split(/[;\n]| and (?=[A-Z])/).map(x => x.trim()).filter(x => x.length > 3);
    dx.forEach(d => {
      if (existing.some(c => overlap(c, d) >= 0.6) || seen.some(c => overlap(c, d) >= 0.6)) return;
      seen.push(d);
      tb.insertAdjacentHTML('afterbegin', `<tr class="dyn"><td>${esc(d)}</td><td>${esc(r.doctor || r.facility || '-')}</td><td><span class="pill new">New (uploaded)</span></td><td>${esc(dshow(r.date || ''))}: ${esc(r.title)}. ${esc(sentence(r))}</td></tr>`);
    });
  });
}

function synthTests() {
  const tb = $('#tests-table tbody'); if (!tb) return;
  $$('#tests-table tr.dyn').forEach(e => e.remove());
  const rows = $$('#tests-table tbody tr:not(.dyn)');
  APP.recs.filter(r => ['lab', 'imaging'].includes(r.kind)).sort(byDateDesc).forEach(r => {
    const hit = rows.find(tr => overlap($('td', tr).textContent, r.title + ' ' + r.labs.map(l => l.test).join(' ')) >= 0.5);
    const res = (r.labs.length ? r.labs.slice(0, 4).map(l => l.test + ' ' + fmt(l.value)).join(', ') : sentence(r)) || '';
    if (hit) { const td = hit.querySelectorAll('td'); td[1].textContent = 'Done ' + dshow(r.date || ''); td[2].textContent = res + ' (uploaded)'; hit.classList.add('upd'); }
    else tb.insertAdjacentHTML('afterbegin', `<tr class="dyn"><td>${esc(r.title)}</td><td>Done ${esc(dshow(r.date || ''))}</td><td>${esc(res)} (uploaded)</td></tr>`);
  });
}

function synthTeam() {
  const g = $('#team-grid'); if (!g) return;
  $$('#team-grid .dyn').forEach(e => e.remove());
  const names = APP.seed.team.map(t => t[0] + ' ' + t[2]);
  const seen = new Set();
  APP.recs.forEach(r => {
    [r.doctor && [r.doctor, r.facility], !r.doctor && r.facility && [r.facility, '']].filter(Boolean).forEach(([n, f]) => {
      const key = norm(n); if (seen.has(key) || names.some(x => overlap(x, n) >= 0.7)) return; seen.add(key);
      g.insertAdjacentHTML('beforeend', `<div class="card dyn"><b>${esc(n)}</b><span>${esc(f || '')}</span><span><i>Seen in uploaded record: ${esc(r.title)} (${esc(dshow(r.date || ''))})</i></span></div>`);
    });
  });
}

function synthKpis() {
  const ser = allSeries(); const want = { 'LVEF': 'LVEF', 'SpO2': null, 'Blood pressure': null };
  const vs = allVitals(), z = vs[vs.length - 1];
  $$('.kpi').forEach(k => {
    const nm = $('.kl', k).textContent;
    if (z && z.src && !APP.seed.vitals.some(v => v.d === z.d) && (nm === 'SpO2' || nm === 'Blood pressure')) {
      if (nm === 'SpO2' && z.spo2 != null) { $('.kv', k).firstChild.nodeValue = z.spo2 + '%'; $('.kn', k).textContent = 'uploaded ' + dshow(z.d); k.classList.remove('bad', 'warn', 'good'); k.classList.add(z.spo2 >= 95 ? 'good' : 'bad'); }
      if (nm === 'Blood pressure' && z.sys != null) { $('.kv', k).firstChild.nodeValue = z.sys + '/' + z.dia; $('.kn', k).textContent = 'pulse ' + (z.pulse ?? '-') + ' (uploaded ' + dshow(z.d) + ')'; }
    }
  });
  return ser;
}

function synthAll() { synthStatus(); synthProblems(); synthTests(); synthTeam(); synthKpis(); }

/* ===== upload panel part 1: PDF page rendering + review cards ===== */
const Up = {};
Up.queue = [];
Up.log = m => { const l = $('#up-log'); if (l) { l.textContent += m + '\n'; l.scrollTop = l.scrollHeight; } };

Up.pdfPages = async function (file) {        // render each PDF page to a JPEG so it can be shown / printed as a full-page scan
  if (!window.pdfjsLib) return [];
  pdfjsLib.GlobalWorkerOptions.workerSrc = window.PDF_WORKER_URL;
  const doc = await pdfjsLib.getDocument({ data: new Uint8Array(await file.arrayBuffer()) }).promise, out = [];
  for (let i = 1; i <= Math.min(doc.numPages, 12); i++) {
    const pg = await doc.getPage(i), vp = pg.getViewport({ scale: 1.8 }), c = document.createElement('canvas');
    c.width = vp.width; c.height = vp.height; await pg.render({ canvasContext: c.getContext('2d'), viewport: vp }).promise;
    out.push(await new Promise(r => c.toBlob(r, 'image/jpeg', 0.88)));
  }
  return out;
};

Up.reviewCard = function (item, i) {
  const r = item.rec;
  const labRows = r.labs.map((l, j) => `<tr data-j="${j}"><td><input data-l="test" value="${esc(l.test)}"></td><td><input data-l="value" value="${esc(l.value)}" size="7"></td><td><input data-l="unit" value="${esc(l.unit)}" size="8"></td><td><input data-l="lo" value="${esc(l.lo ?? '')}" size="5"></td><td><input data-l="hi" value="${esc(l.hi ?? '')}" size="5"></td><td><button type="button" class="mini" data-rm="${j}">x</button></td></tr>`).join('');
  return `<div class="rv-card" data-i="${i}"><div class="rv-h"><b>${esc(item.name)}</b><span class="small">from ${esc(item.from)} &middot; read by ${esc(item.model)}</span></div>
    <div class="rv-grid">
      <label>Date<input data-k="date" value="${esc(r.date)}" placeholder="YYYY-MM-DD"></label>
      <label>Type<select data-k="kind">${KINDS.map(k => `<option value="${k}" ${k === r.kind ? 'selected' : ''}>${KIND_LABEL[k]}</option>`).join('')}</select></label>
      <label class="wide">Title<input data-k="title" value="${esc(r.title)}"></label>
      <label>Doctor<input data-k="doctor" value="${esc(r.doctor)}"></label>
      <label>Facility<input data-k="facility" value="${esc(r.facility)}"></label>
      <label class="wide">Summary<textarea data-k="summary" rows="2">${esc(r.summary)}</textarea></label></div>
    ${r.patient && !/sarla/i.test(r.patient) ? `<p class="note">Patient name on document is "${esc(r.patient)}" - check this is Sarla's record.</p>` : ''}
    ${!/^\d{4}-\d{2}-\d{2}$/.test(r.date) ? '<p class="note"><b>Date needed.</b> The document does not show a full date - enter it (YYYY-MM-DD, or YYYY-MM if only the month is known).</p>' : ''}
    ${r.uncertain.length ? `<p class="note">AI flagged as unclear: ${esc(r.uncertain.join('; '))}</p>` : ''}
    ${r.labs.length ? `<details open><summary>${r.labs.length} lab result(s) - check every number against the document</summary><div class="tw"><table class="edit"><thead><tr><th>Test</th><th>Value</th><th>Unit</th><th>Low</th><th>High</th><th></th></tr></thead><tbody>${labRows}</tbody></table></div></details>` : ''}
    ${r.medicines.length ? `<details><summary>${r.medicines.length} medicine(s)</summary><ul>${r.medicines.map(m => `<li>${esc([m.name, m.dose, m.frequency, m.duration].filter(Boolean).join(' - '))}</li>`).join('')}</ul></details>` : ''}
    ${r.findings.length ? `<details><summary>${r.findings.length} finding(s)</summary><ul>${r.findings.map(f => `<li>${esc(f)}</li>`).join('')}</ul></details>` : ''}
    <label class="keep"><input type="checkbox" data-k="_keep" checked> Save this record</label></div>`;
};

Up.collect = function (card, item) {
  const r = item.rec;
  $$('[data-k]', card).forEach(el => { const k = el.dataset.k; if (k !== '_keep') r[k] = el.value.trim(); });
  $$('tbody tr', card).forEach(tr => {
    const l = r.labs[+tr.dataset.j]; if (!l) return;
    $$('[data-l]', tr).forEach(el => { const k = el.dataset.l; l[k] = (k === 'test' || k === 'unit') ? el.value.trim() : num(el.value); });
  });
  r.labs = r.labs.filter(l => l && l.test && l.value != null && !l._rm);
  return $('[data-k="_keep"]', card).checked;
};

/* ===== upload panel part 2: analyse ALL files together, review, save & update every section ===== */
Up.assets = async function (it) {          // images shown/printed for a file: the photo itself, or each rendered PDF page
  if (it.isPdf) { it.pages = it.pages || await Up.pdfPages(it.blob); return it.pages; }
  return [it.blob];
};

Up.run = async function () {
  const files = Array.from($('#up-file').files), key = $('#up-key').value.trim();
  if (!files.length) return toast('Choose one or more PDFs / images first.');
  if (!key) return toast('Paste your free Gemini API key first.');
  if ($('#up-remember').checked) await Store.setSecret('gkey', key); else Store.clearSecret('gkey');
  $('#up-go').disabled = true; $('#up-log').textContent = ''; $('#up-review').innerHTML = ''; Up.queue = [];
  try {
    Up.log('Preparing ' + files.length + ' file(s) ...');
    const items = await AI.prepare(files);
    const res = await AI.extractMany(items, key, $('#up-model').value, Up.log);
    if (!res.records.length) throw new Error('No records found in these documents');
    Up.items = items; Up.batch = 'f' + Date.now().toString(36);
    for (let n = 0; n < res.records.length; n++) {
      const { raw, files: idx } = res.records[n];
      const rec = normaliseRecord(raw, { model: res.model, fileName: idx.map(i => items[i].name).join(', ') });
      Up.queue.push({ name: rec.title || ('Record ' + (n + 1)), from: idx.map(i => items[i].name).join(', '), model: res.model, rec, idx });
    }
    Up.log('Found ' + Up.queue.length + ' record(s) in ' + files.length + ' file(s).');
  } catch (e) { Up.log('! ' + e.message); }
  $('#up-go').disabled = false;
  $('#up-review').innerHTML = Up.queue.length
    ? '<h3>Review before saving</h3><p class="small">Dates are read from the documents. <b>A date is required</b> so each record sits correctly in the timeline - fill in any that are missing. AI can misread numbers: check them, untick records you do not want, then save.</p>' + Up.queue.map(Up.reviewCard).join('') + '<button type="button" id="up-save" class="primary">Save checked records &amp; update the whole report</button>' : '';
  $$('#up-review [data-rm]').forEach(b => b.onclick = () => { const tr = b.closest('tr'), it = Up.queue[+b.closest('.rv-card').dataset.i]; it.rec.labs[+tr.dataset.j]._rm = true; tr.remove(); });
  const sv = $('#up-save'); if (sv) sv.onclick = Up.save;
};

Up.save = async function () {
  const cards = $$('#up-review .rv-card'), keep = [];
  let missing = null;
  for (const card of cards) {
    const item = Up.queue[+card.dataset.i];
    if (!Up.collect(card, item)) continue;
    const di = $('[data-k="date"]', card); di.classList.remove('bad');
    if (!/^\d{4}-\d{2}(-\d{2})?$/.test(item.rec.date) || isNaN(dparse(item.rec.date))) { di.classList.add('bad'); if (!missing) missing = di; }
    keep.push(item);
  }
  if (!keep.length) return toast('Nothing ticked to save.');
  if (missing) { missing.scrollIntoView({ block: 'center' }); missing.focus(); return toast('A date (YYYY-MM-DD or YYYY-MM) is needed for every record so it can be placed in the timeline.', 7000); }
  $('#up-save').disabled = true; let n = 0; const saved = new Set();
  for (const item of keep) {
    const r = item.rec; r.pageIds = [];
    for (const i of item.idx) {
      const it = Up.items[i], assets = await Up.assets(it);
      for (let p = 0; p < assets.length; p++) {
        const id = Up.batch + '-' + i + ':p' + (p + 1); r.pageIds.push(id);
        if (!saved.has(id)) { await Store.putFile(id, assets[p], { mime: 'image/jpeg' }); saved.add(id); }
      }
    }
    r.fileId = r.pageIds[0]; await Store.putRec(r); n++;
  }
  APP.recs = await Store.allRecs(); await renderAll();
  $('#up-review').innerHTML = ''; $('#up-log').textContent = ''; $('#up-file').value = '';
  toast(n + ' record(s) saved - timeline, charts, tables and summary updated.', 5000);
  if (window.Sync) Sync.push(Up.log).catch(() => { });
  location.hash = '#timeline';
};
Up.init = function () { $('#up-go').onclick = Up.run; };

/* ===== GitHub sync: encrypted records/files are committed to data/ in the vault repo; pulled on login ===== */
const Sync = (() => {
  const CFG = () => window.SYNC_CFG || {};
  const API = 'https://api.github.com';
  const b64 = u => { let s = ''; for (let i = 0; i < u.length; i += 0x8000) s += String.fromCharCode.apply(null, u.subarray(i, i + 0x8000)); return btoa(s); };
  const safe = id => String(id).replace(/[^A-Za-z0-9_-]/g, '_');
  const hdr = (t, raw) => { const h = { Accept: raw ? 'application/vnd.github.raw' : 'application/vnd.github+json', 'X-GitHub-Api-Version': '2022-11-28' }; if (t) h.Authorization = 'Bearer ' + t; return h; };
  const token = () => Store.getSecret('ghtoken');
  const url = p => `${API}/repos/${CFG().repo}/contents/${p}`;

  async function put(path, bytes, tok, msg) {
    let sha; const ex = await fetch(url(path) + '?ref=' + CFG().branch, { headers: hdr(tok) }); if (ex.ok) sha = (await ex.json()).sha;
    const r = await fetch(url(path), { method: 'PUT', headers: { ...hdr(tok), 'Content-Type': 'application/json' }, body: JSON.stringify({ message: msg, content: b64(bytes), branch: CFG().branch, sha }) });
    if (!r.ok) throw new Error('GitHub ' + r.status + ': ' + ((await r.json().catch(() => ({}))).message || 'failed'));
  }
  async function del(path, tok) {
    const ex = await fetch(url(path) + '?ref=' + CFG().branch, { headers: hdr(tok) }); if (!ex.ok) return;
    await fetch(url(path), { method: 'DELETE', headers: { ...hdr(tok), 'Content-Type': 'application/json' }, body: JSON.stringify({ message: 'Remove record data', sha: (await ex.json()).sha, branch: CFG().branch }) });
  }
  async function list(tok) {
    const r = await fetch(url('data') + '?ref=' + CFG().branch, { headers: hdr(tok), cache: 'no-store' });
    if (r.status === 404) return []; if (!r.ok) throw new Error('GitHub list ' + r.status); return r.json();
  }
  async function getBytes(path, tok) { const r = await fetch(url(path) + '?ref=' + CFG().branch, { headers: hdr(tok, true), cache: 'no-store' }); if (!r.ok) throw new Error('GitHub get ' + r.status); return new Uint8Array(await r.arrayBuffer()); }

  return {
    async enabled() { return !!(CFG().repo && await token()); },
    /** Upload every not-yet-synced record plus its images. */
    async push(log) {
      const tok = await token(); if (!tok || !CFG().repo) { if (log) log('GitHub sync is off (add a token in "Sync to GitHub").'); return 0; }
      let n = 0;
      for (const r of APP.recs.filter(x => !x.synced)) {
        if (log) log('Syncing "' + r.title + '" to GitHub ...');
        const ids = (r.pageIds && r.pageIds.length ? r.pageIds : [r.fileId]).filter(Boolean);
        for (const id of ids) { const b = await Store.getFile(id); if (b) await put('data/file-' + safe(id) + '.bin', await VAULT.encrypt(new Uint8Array(await b.arrayBuffer())), tok, 'Add scan image (encrypted)'); }
        const copy = { ...r, synced: true };
        await put('data/rec-' + safe(r.id) + '.bin', await VAULT.encrypt(new TextEncoder().encode(JSON.stringify(copy))), tok, 'Add record "' + r.date + '" (encrypted)');
        r.synced = true; await Store.putRec(r); n++;
      }
      if (log && n) log('GitHub updated: ' + n + ' record(s) committed. The static site rebuilds in ~1 minute.');
      return n;
    },
    async remove(r) {
      const tok = await token(); if (!tok || !CFG().repo) return;
      const ids = (r.pageIds && r.pageIds.length ? r.pageIds : [r.fileId]).filter(Boolean);
      for (const id of ids) await del('data/file-' + safe(id) + '.bin', tok); await del('data/rec-' + safe(r.id) + '.bin', tok);
    },
    /** Download records that exist in the repo but not in this browser. Returns how many were added. */
    async pull() {
      if (!CFG().repo) return 0;
      const tok = await token(); let items; try { items = await list(tok); } catch (e) { console.warn(e.message); return 0; }
      const have = new Set(APP.recs.map(r => safe(r.id))); let n = 0;
      for (const it of items.filter(i => /^rec-.*\.bin$/.test(i.name))) {
        const id = it.name.slice(4, -4); if (have.has(id)) continue;
        try {
          const rec = JSON.parse(new TextDecoder().decode(await VAULT.decryptBytes(await getBytes(it.path, tok))));
          for (const fid of (rec.pageIds && rec.pageIds.length ? rec.pageIds : [rec.fileId]).filter(Boolean)) {
            if (await Store.getFile(fid)) continue;
            try { await Store.putFile(fid, new Blob([await VAULT.decryptBytes(await getBytes('data/file-' + safe(fid) + '.bin', tok))], { type: 'image/jpeg' }), { mime: 'image/jpeg' }); } catch (e) { console.warn('image', fid, e.message); }
          }
          rec.synced = true; await Store.putRec(rec); n++;
        } catch (e) { console.warn('record', it.name, e.message); }
      }
      return n;
    },
  };
})();

/* ===== boot: login gate -> decrypt page -> mount app ===== */
async function mountApp(first) {
  const pkg = await VAULT.loadApp();
  APP.manifest = pkg.manifest;
  const doc = new DOMParser().parseFromString(pkg.html, 'text/html');
  document.title = doc.title;
  const main = $('#app'); main.innerHTML = doc.body.innerHTML;
  // images / links point at encrypted blobs -> decrypt on demand
  const jobs = [];
  $$('#app [data-src]').forEach(el => jobs.push((async () => {
    const rel = el.dataset.src, name = APP.manifest[rel]; if (!name) return;
    try { const type = /\.pdf$/i.test(rel) ? 'application/pdf' : /\.txt$/i.test(rel) ? 'text/plain' : 'image/jpeg'; const u = URL.createObjectURL(new Blob([await VAULT.fetchDec(name)], { type })); objURLs.push(u); el.setAttribute(el.tagName === 'IMG' ? 'src' : 'href', u); } catch (e) { console.warn('asset', rel, e); }
  })()));
  await Promise.all(jobs);
  APP.seed = JSON.parse($('#seed', main).textContent);
  APP.recs = await Store.allRecs();
  await renderAll();
  Sync.pull().then(async n => { if (n) { APP.recs = await Store.allRecs(); await renderAll(); toast(n + ' record(s) loaded from GitHub.'); } }).catch(() => { });
  document.body.classList.remove('gate');
  $('#login').hidden = true; main.hidden = false; $('#logout').hidden = false;
  Up.init(); wireUI(); const gr = $('#gh-repo'); if (gr) gr.textContent = (window.SYNC_CFG || {}).repo || '';
  const k = await Store.getSecret('gkey'); if (k) { $('#up-key').value = k; $('#up-remember').checked = true; }
  const gt = await Store.getSecret('ghtoken'); if (gt) $('#gh-token').value = gt;
  $('#gh-save').onclick = async () => { const v = $('#gh-token').value.trim(); if (v) { await Store.setSecret('ghtoken', v); toast('GitHub token saved (encrypted). Syncing ...'); const n = await Sync.push(Up.log).catch(e => { Up.log('! ' + e.message); return 0; }); const m = await Sync.pull(); if (m) { APP.recs = await Store.allRecs(); await renderAll(); } toast('Sync done: ' + n + ' pushed, ' + m + ' pulled.'); } else { Store.clearSecret('ghtoken'); toast('GitHub token removed.'); } };
}

function wireUI() {
  document.addEventListener('click', async e => {
    const d = e.target.closest('[data-del]'); if (!d) return;
    if (!confirm('Remove this uploaded record from this browser?')) return;
    const r = APP.recs.find(x => x.id === d.dataset.del);
    if (r) { for (const id of (r.pageIds && r.pageIds.length ? r.pageIds : [r.fileId])) await Store.delFile(id); await Store.delRec(r.id); Sync.remove(r).catch(() => { }); }
    APP.recs = await Store.allRecs(); await renderAll();
  });
  $('#logout').onclick = () => { VAULT.logout(); location.reload(); };
  $('#up-export').onclick = async () => {
    const data = JSON.stringify({ exported: new Date().toISOString(), records: APP.recs }, null, 1);
    const a = document.createElement('a'); a.href = URL.createObjectURL(new Blob([data], { type: 'application/json' })); a.download = 'sarla-uploaded-records.json'; a.click();
  };
  $('#up-clear').onclick = async () => { const k = $('#up-key'); k.value = ''; Store.clearSecret('gkey'); $('#up-remember').checked = false; toast('API key removed from this browser.'); };
}

async function boot() {
  $('#login-form').onsubmit = async ev => {
    ev.preventDefault(); const b = $('#login-btn'), er = $('#login-err'); er.textContent = ''; b.disabled = true; b.textContent = 'Checking...';
    try {
      const ok = await VAULT.login($('#u').value, $('#p').value);
      if (!ok) { er.textContent = 'Incorrect username or password.'; $('#p').value = ''; return; }
      b.textContent = 'Opening...'; await mountApp(true);
    } catch (e) { er.textContent = 'Could not open: ' + e.message; } finally { b.disabled = false; b.textContent = 'Sign in'; }
  };
  if (await VAULT.restore()) { try { await mountApp(false); } catch (e) { console.error(e); } }
}
boot();
