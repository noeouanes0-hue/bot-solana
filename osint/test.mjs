// node osint/test.mjs
import assert from 'node:assert/strict';
import { detect, extract, phone, urlInfo, ibanOk, TYPES, suspicious, lookalikes, variants, crossCheck } from './detect.js';
import { readExif } from './exif.js';
import { SOURCES, links, rootDomain, analyseWallet } from './sources.js';
const T = { 'torvalds': 'username', '@noe.x': 'username', 'Marie Curie': 'name', 'a.b+x@gmail.com': 'email', '06 12 34 56 78': 'phone', '+33 (0)6 12 34 56 78': 'phone', '+1 415 555 2671': 'phone', 'github.com': 'domain', 'crêpe.fr': 'domain',
  '8.8.8.8': 'ip', '2001:4860:4860::8888': 'ip', 'https://x.com/a/status/1': 'url', '552100554': 'company', 'So11111111111111111111111111111111111111112': 'sol', '0xdAC17F958D2ee523a2206206994597C13D831ec7': 'eth',
  '1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa': 'btc', 'bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq': 'btc', '48.8584, 2.2945': 'geo', 'AS15169': 'asn', '1HGCM82633A004352': 'vin', 'FR14 2004 1010 0505 0001 3M02 606': 'iban', '490154203237518': 'imei',
  '00:1A:2b:3c:4d:5e': 'mac', 'd41d8cd98f00b204e9800998ecf8427e': 'hash', 'cve-2021-44228': 'cve', '10.1038/nature14539': 'doi', '978-2-07-061275-8': 'isbn', '0000-0002-1825-0097': 'orcid', '175928847299117063': 'snowflake', 'AB-123-CD': 'plate', '55 rue du Faubourg Saint-Honoré Paris': 'address' };
for (const [i, t] of Object.entries(T)) assert.equal(detect(i)[0]?.type, t, `${i} -> ${JSON.stringify(detect(i))}`);
assert.deepEqual(detect('  '), []);
for (const t of Object.keys(TYPES)) assert.ok(SOURCES[t]?.length, t);
for (const [i, t] of Object.entries(T)) for (const [, u] of links(t, detect(i)[0].value)) assert.equal(new URL(u).protocol, 'https:');
assert.equal(phone('0612345678').national, '06 12 34 56 78');
assert.equal(phone('0162345678').kind, 'Démarchage commercial');
assert.equal(phone('123'), null);
assert.ok(!ibanOk('FR1420041010050500013M02607'));
assert.equal(rootDomain('a.b.co.uk'), 'b.co.uk'); assert.equal(rootDomain('www.x.fr'), 'x.fr');
const u = urlInfo('https://x.com/jack/status/1445078208190291973?s=20&utm_source=a');
assert.equal(u.user, 'jack'); assert.equal(u.date.toISOString().slice(0, 10), '2021-10-04'); assert.ok(!u.clean.includes('utm'));
const x = extract('Received: from mail.evil.com [185.12.3.4] (192.168.1.1) by a@b.com, call 06 12 34 56 78 @pseudo https://t.me/abc hxxp://bad[.]com/x').map(o => o.type + ':' + o.value);
for (const w of ['domain:mail.evil.com', 'ip:185.12.3.4', 'email:a@b.com', 'phone:+33612345678', 'username:pseudo', 'url:https://t.me/abc', 'url:http://bad.com/x']) assert.ok(x.includes(w), w + ' ' + x);
assert.ok(!x.some(o => o.includes('192.168')));
// JPEG minimal avec marque et GPS
const b = Buffer.alloc(220); let o = 0; const w16 = v => { b.writeUInt16LE(v, o); o += 2; }, w32 = v => { b.writeUInt32LE(v, o); o += 4; };
b.write('II', 0); o = 2; w16(42); w32(8); w16(2); w16(0x10f); w16(2); w32(6); w32(100); w16(0x8825); w16(4); w32(1); w32(40); w32(0);
o = 40; w16(4); w16(1); w16(2); w32(2); b.write('N\0', o); o += 4; w16(2); w16(5); w32(3); w32(120); w16(3); w16(2); w32(2); b.write('W\0', o); o += 4; w16(4); w16(5); w32(3); w32(150);
b.write('Apple\0', 100); o = 120; [48, 1, 30, 1, 0, 1].forEach(w32); o = 150; [2, 1, 15, 1, 0, 1].forEach(w32);
const j = Buffer.concat([Buffer.from([0xff, 0xd8, 0xff, 0xe1, 0, 228]), Buffer.from('Exif\0\0'), b, Buffer.from([0xff, 0xda, 0, 2])]);
const r = readExif(j.buffer.slice(j.byteOffset, j.byteOffset + j.length));
assert.equal(r.tags.Marque, 'Apple'); assert.deepEqual(r.gps, { lat: 48.5, lon: -2.25 });
assert.deepEqual(readExif(new Uint8Array(20).buffer), { tags: {} });
for (const ok of ['https://www.paypal.com/x', 'https://www.impots.gouv.fr/a', 'https://github.com/a', 'amazon.de', 'https://discord.com/x', 'steampowered.com', 'jup.ag']) assert.deepEqual(suspicious(ok), [], ok);
for (const ko of ['https://paypal-login.top/', 'http://185.1.2.3/a', 'https://bit.ly/a', 'https://arnazon.com', 'https://phantom.app-wallet.io', 'https://a.fr/x.apk', 'https://google.com@evil.com/']) assert.ok(suspicious(ko).length, ko);
assert.ok(lookalikes('google.com').includes('g0ogle.com')); assert.ok(!lookalikes('google.com').includes('google.com'));
assert.ok(variants('noe.test42').includes('noe.test')); assert.ok(!variants('abc').includes('abc'));
const acc = (site, url, ...rows) => ({ site, url, rows });
assert.equal(crossCheck([acc('A', 'https://a.com/x', ['Nom', 'Jean Dupont']), acc('B', 'https://b.com/x', ['Nom', 'jean dupont']), acc('C', 'https://c.com/x', ['Nom', 'xavier'], ['Bio', 'voir a.com/x'])], 'x')[0].join(' : '), 'A, B, C : même nom, l’un cite l’autre');
assert.deepEqual(crossCheck([acc('A', 'https://a.com/x', ['Nom', 'pseudo'], ['Ville affichée', 'Paris']), acc('B', 'https://b.com/x', ['Nom', 'pseudo'], ['Ville affichée', 'Paris'])], 'pseudo'), []);
const tx = (time, src, dst, sol) => ({ blockTime: time, transaction: { message: { accountKeys: [{ pubkey: src, signer: true }, { pubkey: dst }], instructions: [{ program: 'system', programId: 'S', parsed: { type: 'transfer', info: { source: src, destination: dst, lamports: sol * 1e9 } } }] } }, meta: { err: null, preBalances: [5e9, 0], postBalances: [5e9 - sol * 1e9, sol * 1e9] } });
const wa = analyseWallet('W', [tx(100, 'F', 'W', 2), tx(110, 'W', 'X', 1)]);
assert.equal(wa.inn.get('F'), 2); assert.equal(wa.out.get('X'), 1); assert.equal(wa.delta, 1); assert.equal(wa.gap, 10);
console.log('OK');
