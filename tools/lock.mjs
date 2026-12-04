// Encrypts the cockpit so it can only be read after login.
// Usage:
//   COCKPIT_USER=... COCKPIT_PASS=... node tools/lock.mjs lock   path/to/source.html  > index.html
//   COCKPIT_USER=... COCKPIT_PASS=... node tools/lock.mjs unlock index.html          > source.html
// The username and password are never written to the repo. Only the AES-GCM
// ciphertext is published; the key is derived in the browser with PBKDF2.
import { readFileSync } from 'node:fs';
import { webcrypto as crypto } from 'node:crypto';

const ITER = 250000;
const [mode, file] = process.argv.slice(2);
const user = (process.env.COCKPIT_USER || '').trim().toLowerCase();
const pass = process.env.COCKPIT_PASS || '';
if (!mode || !file || !user || !pass) {
  console.error('Set COCKPIT_USER and COCKPIT_PASS, then: node tools/lock.mjs lock|unlock <file>');
  process.exit(1);
}
const enc = new TextEncoder();
const b64 = (u8) => Buffer.from(u8).toString('base64');
const unb64 = (s) => new Uint8Array(Buffer.from(s, 'base64'));

async function deriveKey(salt) {
  const base = await crypto.subtle.importKey('raw', enc.encode(user + '\n' + pass), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'PBKDF2', salt, iterations: ITER, hash: 'SHA-256' },
    base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}

if (mode === 'lock') {
  const html = readFileSync(file, 'utf8');
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await deriveKey(salt);
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, enc.encode(html)));
  const tpl = readFileSync(new URL('./login.html', import.meta.url), 'utf8');
  const payload = JSON.stringify({ v: 1, iter: ITER, salt: b64(salt), iv: b64(iv), ct: b64(ct) });
  process.stdout.write(tpl.replace('"__PAYLOAD__"', () => payload));
} else if (mode === 'unlock') {
  const page = readFileSync(file, 'utf8');
  const m = page.match(/<script id="vault" type="application\/json">([\s\S]*?)<\/script>/);
  if (!m) { console.error('No encrypted payload found'); process.exit(1); }
  const p = JSON.parse(m[1]);
  const key = await deriveKey(unb64(p.salt));
  const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(p.iv) }, key, unb64(p.ct));
  process.stdout.write(new TextDecoder().decode(pt));
} else {
  console.error('Mode must be lock or unlock'); process.exit(1);
}
