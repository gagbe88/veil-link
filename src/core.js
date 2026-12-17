// VeilLink core — dependency-free, testable privacy logic.
// Real shielded transfers are delegated to AnomaPay via src/anomapay-adapter.js.
// Nothing here custodies funds or stores private keys.
import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';

export const PAY_ADDRESS_BYTES = 135; // AnomaPay pay address tuple incl. CRC32 (docs.anoma.net)

// --- CRC32 (IEEE) ---
const TABLE = (() => { const t = new Uint32Array(256); for (let n = 0; n < 256; n++) { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1; t[n] = c >>> 0; } return t; })();
export function crc32(buf) { let c = 0xffffffff; for (const b of buf) c = TABLE[(c ^ b) & 0xff] ^ (c >>> 8); return (c ^ 0xffffffff) >>> 0; }

const b64url = (buf) => Buffer.from(buf).toString('base64url');
const unb64url = (s) => Buffer.from(s, 'base64url');

/** Validate an AnomaPay pay address shape: 135 bytes, last 4 = CRC32 of first 131. */
export function validatePayAddress(addr) {
  if (typeof addr !== 'string' || !/^[A-Za-z0-9_-]+$/.test(addr)) return { ok: false, reason: 'not base64url' };
  let raw; try { raw = unb64url(addr); } catch { return { ok: false, reason: 'decode failed' }; }
  if (b64url(raw) !== addr) return { ok: false, reason: 'non-canonical base64url encoding' };
  if (raw.length !== PAY_ADDRESS_BYTES) return { ok: false, reason: `expected ${PAY_ADDRESS_BYTES} bytes, got ${raw.length}` };
  const expected = raw.readUInt32BE(PAY_ADDRESS_BYTES - 4);
  if (crc32(raw.subarray(0, PAY_ADDRESS_BYTES - 4)) !== expected) return { ok: false, reason: 'checksum mismatch — address was copied wrong or tampered with' };
  return { ok: true, bytes: raw.length };
}

/** DEMO ONLY address with correct shape/checksum. Not a real AnomaPay keyring; cannot receive funds. */
export function makeDemoPayAddress(seed = 'veillink-demo') {
  const body = Buffer.alloc(PAY_ADDRESS_BYTES - 4);
  let off = 0, i = 0;
  while (off < body.length) { const h = createHash('sha256').update(`${seed}:${i++}`).digest(); h.copy(body, off); off += h.length; }
  const raw = Buffer.alloc(PAY_ADDRESS_BYTES); body.copy(raw); raw.writeUInt32BE(crc32(body), PAY_ADDRESS_BYTES - 4);
  return b64url(raw);
}

const canon = (o) => JSON.stringify(o, Object.keys(o).sort());
export const sha256 = (s) => createHash('sha256').update(s).digest('hex');

/**
 * Create a private payment request. The shareable link carries the pay address,
 * amount and a commitment — never a private key, never the memo in clear if
 * `hideMemo` is set (only its hash travels; memo is revealed in the receipt).
 */
export const DEFAULT_LINK_BASE = 'https://gagbe88.github.io/veil-link/';
export function createInvoice({ payAddress, amount, token = 'USDT', chain = 'BNB Chain', memo = '', hideMemo = true, expiresAt = null, salt = null, baseUrl = DEFAULT_LINK_BASE }) {
  const v = validatePayAddress(payAddress);
  if (!v.ok) throw new Error(`Invalid pay address: ${v.reason}`);
  if (!/^\d+(\.\d{1,6})?$/.test(String(amount)) || !(Number(amount) > 0)) throw new Error('Amount must be a positive decimal (max 6 decimal places)');
  token = String(token).trim(); chain = String(chain).trim();
  if (!token || !chain) throw new Error('Token and chain are required');
  if (expiresAt !== null && Number.isNaN(Date.parse(expiresAt))) throw new Error('expiresAt must be a valid date');
  const s = salt ?? randomBytes(16).toString('hex');
  const fields = { payAddress, amount: String(amount), token, chain, memo, expiresAt };
  const commitment = sha256(canon(fields) + ':' + s);
  const payload = { v: 1, payAddress, amount: String(amount), token, chain, expiresAt, commitment, memo: hideMemo ? null : memo, memoHash: sha256(memo) };
  return { payload, salt: s, link: `${baseUrl}#${b64url(Buffer.from(canon(payload)))}`, commitment };
}

export function parseInvoiceLink(link) {
  const frag = String(link).split('#')[1]; if (!frag) throw new Error('Link has no payload');
  let payload; try { payload = JSON.parse(unb64url(frag).toString()); } catch { throw new Error('Link payload is not valid VeilLink data'); }
  if (!payload || payload.v !== 1 || !/^[0-9a-f]{64}$/.test(payload.commitment ?? '') || !/^[0-9a-f]{64}$/.test(payload.memoHash ?? '')) throw new Error('Link payload is missing required fields');
  if (!/^\d+(\.\d{1,6})?$/.test(String(payload.amount)) || !(Number(payload.amount) > 0)) throw new Error('Link amount is invalid');
  const v = validatePayAddress(payload.payAddress); if (!v.ok) throw new Error(`Invalid pay address in link: ${v.reason}`);
  if (payload.expiresAt && Date.now() > Date.parse(payload.expiresAt)) throw new Error('Invoice expired');
  return payload;
}

/** Selective disclosure: reveal fields+salt to one auditor; anyone can verify against the public commitment. */
export function verifyDisclosure({ payload, revealed, salt }) {
  const fields = { payAddress: payload.payAddress, amount: payload.amount, token: payload.token, chain: payload.chain, memo: revealed.memo ?? '', expiresAt: payload.expiresAt };
  const recomputed = sha256(canon(fields) + ':' + salt);
  const a = Buffer.from(recomputed), b = Buffer.from(payload.commitment);
  return a.length === b.length && timingSafeEqual(a, b) && sha256(fields.memo) === payload.memoHash;
}

/**
 * Privacy audit: the feature judges can play with. Scores how much a payment
 * leaks under (a) a plain public ERC-20 transfer vs (b) a shielded AnomaPay
 * payment, and flags user mistakes that re-identify them either way.
 */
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

/** Split one CSV line, honouring double-quoted fields ("" escapes a quote). */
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

/** Payroll batch: CSV rows name,payAddress,amount,token,memo -> one private link each + totals. Bad rows reported, never silently dropped. */
export function payrollBatch(csv) {
  const lines = String(csv).trim().split(/\r?\n/).filter(Boolean);
  if (!lines.length) throw new Error('CSV is empty');
  const header = parseCsvLine(lines.shift()).map((h) => h.toLowerCase());
  const idx = (n) => header.indexOf(n);
  for (const required of ['name', 'payaddress', 'amount']) if (idx(required) === -1) throw new Error(`CSV header is missing "${required}" (expected name,payAddress,amount,token,memo)`);
  const rows = [], errors = []; let total = 0;
  lines.forEach((line, i) => {
    const c = parseCsvLine(line);
    try {
      const inv = createInvoice({ payAddress: c[idx('payaddress')], amount: c[idx('amount')], token: c[idx('token')] || 'USDT', memo: c[idx('memo')] || '' });
      rows.push({ name: c[idx('name')], amount: Number(c[idx('amount')]), link: inv.link, commitment: inv.commitment });
      total += Number(c[idx('amount')]);
    } catch (e) { errors.push({ row: i + 2, error: e.message }); }
  });
  return { rows, errors, total, count: rows.length };
}
