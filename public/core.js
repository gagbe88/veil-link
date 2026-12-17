// VeilLink browser core. Same logic and wire format as src/core.js (Node),
// ported to WebCrypto so the deployed page runs the tested design, not a mock.
// A parity test (test/browser-core.test.js) pins both to identical commitments.
export const PAY_ADDRESS_BYTES = 135;
export const DEFAULT_LINK_BASE = 'https://gagbe88.github.io/veil-link/';

const TABLE = (() => { const t = new Uint32Array(256); for (let n = 0; n < 256; n++) { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1; t[n] = c >>> 0; } return t; })();
export function crc32(buf) { let c = 0xffffffff; for (const b of buf) c = TABLE[(c ^ b) & 0xff] ^ (c >>> 8); return (c ^ 0xffffffff) >>> 0; }

const b64url = (bytes) => btoa(String.fromCharCode(...bytes)).replaceAll('+', '-').replaceAll('/', '_').replaceAll('=', '');
const unb64url = (s) => Uint8Array.from(atob(s.replaceAll('-', '+').replaceAll('_', '/').padEnd(Math.ceil(s.length / 4) * 4, '=')), (c) => c.charCodeAt(0));
const canon = (o) => JSON.stringify(o, Object.keys(o).sort());
export async function sha256(s) {
  const h = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(s));
  return [...new Uint8Array(h)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

export function validatePayAddress(addr) {
  if (typeof addr !== 'string' || !/^[A-Za-z0-9_-]+$/.test(addr)) return { ok: false, reason: 'not base64url' };
  let raw; try { raw = unb64url(addr); } catch { return { ok: false, reason: 'decode failed' }; }
  if (b64url(raw) !== addr) return { ok: false, reason: 'non-canonical base64url encoding' };
  if (raw.length !== PAY_ADDRESS_BYTES) return { ok: false, reason: `expected ${PAY_ADDRESS_BYTES} bytes, got ${raw.length}` };
  const expected = new DataView(raw.buffer, raw.byteOffset).getUint32(PAY_ADDRESS_BYTES - 4);
  if (crc32(raw.subarray(0, PAY_ADDRESS_BYTES - 4)) !== expected) return { ok: false, reason: 'checksum mismatch — address was copied wrong or tampered with' };
  return { ok: true, bytes: raw.length };
}

/** DEMO ONLY address with correct shape/checksum. Not a real AnomaPay keyring; cannot receive funds. */
export async function makeDemoPayAddress(seed = 'veillink-demo') {
  const body = new Uint8Array(PAY_ADDRESS_BYTES - 4);
  let off = 0, i = 0;
  while (off < body.length) {
    const h = new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(`${seed}:${i++}`)));
    body.set(h.subarray(0, Math.min(h.length, body.length - off)), off); off += h.length;
  }
  const raw = new Uint8Array(PAY_ADDRESS_BYTES); raw.set(body);
  new DataView(raw.buffer).setUint32(PAY_ADDRESS_BYTES - 4, crc32(body));
  return b64url(raw);
}

export async function createInvoice({ payAddress, amount, token = 'USDT', chain = 'BNB Chain', memo = '', hideMemo = true, expiresAt = null, salt = null, baseUrl = DEFAULT_LINK_BASE }) {
  const v = validatePayAddress(payAddress);
  if (!v.ok) throw new Error(`Invalid pay address: ${v.reason}`);
  if (!/^\d+(\.\d{1,6})?$/.test(String(amount)) || !(Number(amount) > 0)) throw new Error('Amount must be a positive decimal (max 6 decimal places)');
  token = String(token).trim(); chain = String(chain).trim();
  if (!token || !chain) throw new Error('Token and chain are required');
  if (expiresAt !== null && Number.isNaN(Date.parse(expiresAt))) throw new Error('expiresAt must be a valid date');
  const s = salt ?? [...crypto.getRandomValues(new Uint8Array(16))].map((b) => b.toString(16).padStart(2, '0')).join('');
  const fields = { payAddress, amount: String(amount), token, chain, memo, expiresAt };
  const commitment = await sha256(canon(fields) + ':' + s);
  const payload = { v: 1, payAddress, amount: String(amount), token, chain, expiresAt, commitment, memo: hideMemo ? null : memo, memoHash: await sha256(memo) };
  return { payload, salt: s, link: `${baseUrl}#${b64url(new TextEncoder().encode(canon(payload)))}`, commitment };
}

export function parseInvoiceLink(link) {
  const frag = String(link).split('#')[1]; if (!frag) throw new Error('Link has no payload');
  let payload; try { payload = JSON.parse(new TextDecoder().decode(unb64url(frag))); } catch { throw new Error('Link payload is not valid VeilLink data'); }
  if (!payload || payload.v !== 1 || !/^[0-9a-f]{64}$/.test(payload.commitment ?? '') || !/^[0-9a-f]{64}$/.test(payload.memoHash ?? '')) throw new Error('Link payload is missing required fields');
  if (!/^\d+(\.\d{1,6})?$/.test(String(payload.amount)) || !(Number(payload.amount) > 0)) throw new Error('Link amount is invalid');
  const v = validatePayAddress(payload.payAddress); if (!v.ok) throw new Error(`Invalid pay address in link: ${v.reason}`);
  if (payload.expiresAt && Date.now() > Date.parse(payload.expiresAt)) throw new Error('Invoice expired');
  return payload;
}

export async function verifyDisclosure({ payload, revealed, salt }) {
  const fields = { payAddress: payload.payAddress, amount: payload.amount, token: payload.token, chain: payload.chain, memo: revealed.memo ?? '', expiresAt: payload.expiresAt };
  const recomputed = await sha256(canon(fields) + ':' + salt);
  return recomputed === payload.commitment && (await sha256(fields.memo)) === payload.memoHash;
}

export function privacyAudit({ method = 'shielded', reuseAddress = false, publicMemo = false, roundAmount = false, sameWalletFunding = false, postedOnSocial = false } = {}) {
  if (method !== 'shielded' && method !== 'public') throw new Error("method must be 'shielded' or 'public'");
  const leaks = [], strengths = [];
  let score = method === 'shielded' ? 92 : 28;
  if (method === 'shielded') strengths.push('Sender, recipient and amount are shielded inside AnomaPay resources; observers see a pool interaction, not who paid whom.');
  else leaks.push('Public transfer: sender, recipient, amount, token and exact time are permanently visible to anyone.');
  const penalise = (cond, pts, msg) => { if (cond) { score -= pts; leaks.push(msg); } };
  penalise(reuseAddress, 14, 'Reusing one pay address for every client links all your income to one identity. VeilLink issues a fresh link per invoice.');
  penalise(publicMemo, 16, 'A public memo ("March salary, 2,400") defeats shielding. VeilLink hashes the memo and reveals it only in your receipt.');
  penalise(roundAmount, 6, 'A distinctive round amount paid seconds after an invoice is posted can be fingerprinted by timing + amount.');
  penalise(sameWalletFunding, 12, 'Funding the shielded balance from a doxxed wallet and immediately paying out creates a timing correlation. Fund early, pay later.');
  penalise(postedOnSocial, 10, 'Posting the payment link publicly ties it to your social identity. Send links privately.');
  score = Math.max(0, Math.min(100, score));
  return { score, grade: score >= 85 ? 'Strong' : score >= 60 ? 'Fair' : score >= 35 ? 'Weak' : 'Exposed', leaks, strengths,
    publicSees: method === 'shielded' ? ['A shielded-pool transaction happened', 'Approximate time'] : ['Sender wallet', 'Recipient wallet', 'Exact amount', 'Token', 'Exact time', 'Full history of both wallets'] };
}

export function parseCsvLine(line) {
  const out = []; let cur = '', quoted = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (quoted) { if (ch === '"' && line[i + 1] === '"') { cur += '"'; i++; } else if (ch === '"') quoted = false; else cur += ch; }
    else if (ch === '"') quoted = true;
    else if (ch === ',') { out.push(cur.trim()); cur = ''; }
    else cur += ch;
  }
  out.push(cur.trim()); return out;
}

export async function payrollBatch(csv) {
  const lines = String(csv).trim().split(/\r?\n/).filter(Boolean);
  if (!lines.length) throw new Error('CSV is empty');
  const header = parseCsvLine(lines.shift()).map((h) => h.toLowerCase());
  const idx = (n) => header.indexOf(n);
  for (const required of ['name', 'payaddress', 'amount']) if (idx(required) === -1) throw new Error(`CSV header is missing "${required}" (expected name,payAddress,amount,token,memo)`);
  const rows = [], errors = []; let total = 0;
  for (let i = 0; i < lines.length; i++) {
    const c = parseCsvLine(lines[i]);
    try {
      const inv = await createInvoice({ payAddress: c[idx('payaddress')], amount: c[idx('amount')], token: c[idx('token')] || 'USDT', memo: c[idx('memo')] || '' });
      rows.push({ name: c[idx('name')], amount: Number(c[idx('amount')]), link: inv.link, commitment: inv.commitment });
      total += Number(c[idx('amount')]);
    } catch (e) { errors.push({ row: i + 2, error: e.message }); }
  }
  return { rows, errors, total, count: rows.length };
}
