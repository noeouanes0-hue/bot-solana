// Reconnaît le type d'une information. Aucun accès réseau ici.
const CC = `1:États-Unis / Canada,7:Russie / Kazakhstan,20:Égypte,27:Afrique du Sud,30:Grèce,31:Pays-Bas,32:Belgique,33:France,34:Espagne,36:Hongrie,39:Italie,40:Roumanie,41:Suisse,43:Autriche,44:Royaume-Uni,45:Danemark,46:Suède,47:Norvège,48:Pologne,49:Allemagne,51:Pérou,52:Mexique,53:Cuba,54:Argentine,55:Brésil,56:Chili,57:Colombie,58:Venezuela,60:Malaisie,61:Australie,62:Indonésie,63:Philippines,64:Nouvelle-Zélande,65:Singapour,66:Thaïlande,81:Japon,82:Corée du Sud,84:Viêt Nam,86:Chine,90:Turquie,91:Inde,92:Pakistan,93:Afghanistan,94:Sri Lanka,95:Birmanie,98:Iran,211:Soudan du Sud,212:Maroc,213:Algérie,216:Tunisie,218:Libye,220:Gambie,221:Sénégal,222:Mauritanie,223:Mali,224:Guinée,225:Côte d’Ivoire,226:Burkina Faso,227:Niger,228:Togo,229:Bénin,230:Maurice,231:Liberia,232:Sierra Leone,233:Ghana,234:Nigeria,235:Tchad,236:Centrafrique,237:Cameroun,238:Cap-Vert,239:Sao Tomé-et-Principe,240:Guinée équatoriale,241:Gabon,242:Congo,243:RD Congo,244:Angola,245:Guinée-Bissau,248:Seychelles,249:Soudan,250:Rwanda,251:Éthiopie,252:Somalie,253:Djibouti,254:Kenya,255:Tanzanie,256:Ouganda,257:Burundi,258:Mozambique,260:Zambie,261:Madagascar,262:La Réunion / Mayotte,263:Zimbabwe,264:Namibie,265:Malawi,266:Lesotho,267:Botswana,268:Eswatini,269:Comores,297:Aruba,298:Îles Féroé,299:Groenland,350:Gibraltar,351:Portugal,352:Luxembourg,353:Irlande,354:Islande,355:Albanie,356:Malte,357:Chypre,358:Finlande,359:Bulgarie,370:Lituanie,371:Lettonie,372:Estonie,373:Moldavie,374:Arménie,375:Biélorussie,376:Andorre,377:Monaco,378:Saint-Marin,380:Ukraine,381:Serbie,382:Monténégro,383:Kosovo,385:Croatie,386:Slovénie,387:Bosnie-Herzégovine,389:Macédoine du Nord,420:Tchéquie,421:Slovaquie,423:Liechtenstein,501:Belize,502:Guatemala,503:Salvador,504:Honduras,505:Nicaragua,506:Costa Rica,507:Panama,508:Saint-Pierre-et-Miquelon,509:Haïti,590:Guadeloupe,591:Bolivie,592:Guyana,593:Équateur,594:Guyane,595:Paraguay,596:Martinique,597:Suriname,598:Uruguay,599:Curaçao,670:Timor oriental,673:Brunei,675:Papouasie-Nouvelle-Guinée,676:Tonga,677:Îles Salomon,678:Vanuatu,679:Fidji,685:Samoa,687:Nouvelle-Calédonie,689:Polynésie française,850:Corée du Nord,852:Hong Kong,853:Macao,855:Cambodge,856:Laos,870:Inmarsat (satellite),880:Bangladesh,881:Réseau satellite,886:Taïwan,960:Maldives,961:Liban,962:Jordanie,963:Syrie,964:Irak,965:Koweït,966:Arabie saoudite,967:Yémen,968:Oman,970:Palestine,971:Émirats arabes unis,972:Israël,973:Bahreïn,974:Qatar,975:Bhoutan,976:Mongolie,977:Népal,992:Tadjikistan,993:Turkménistan,994:Azerbaïdjan,995:Géorgie,996:Kirghizistan,998:Ouzbékistan`;
const COUNTRY = Object.fromEntries(CC.split(',').map(x => x.split(':')));

export const TYPES = {
  username: 'Pseudo', name: 'Nom', email: 'E-mail', phone: 'Téléphone', domain: 'Domaine', ip: 'Adresse IP',
  url: 'Lien', company: 'Entreprise', sol: 'Wallet Solana', soltx: 'Transaction Solana', eth: 'Adresse Ethereum',
  btc: 'Adresse Bitcoin', geo: 'Coordonnées', asn: 'Réseau (ASN)', vin: 'Châssis (VIN)', iban: 'IBAN', imei: 'IMEI',
  mac: 'Adresse MAC', hash: 'Empreinte de fichier', cve: 'Faille (CVE)', doi: 'DOI', isbn: 'ISBN', orcid: 'ORCID',
  snowflake: 'ID Discord / X', plate: 'Plaque française',
};

export function luhn(d) {
  let s = 0;
  for (let i = 0; i < d.length; i++) {
    let n = +d[d.length - 1 - i];
    if (i % 2) { n *= 2; if (n > 9) n -= 9; }
    s += n;
  }
  return s % 10 === 0;
}

const B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
export function b58len(s) {
  let n = 0n;
  for (const c of s) { const i = B58.indexOf(c); if (i < 0) return -1; n = n * 58n + BigInt(i); }
  let len = 0;
  while (n > 0n) { len++; n >>= 8n; }
  for (const c of s) { if (c !== '1') break; len++; }
  return len;
}

export function ibanOk(s) {
  s = s.replace(/\s/g, '').toUpperCase();
  if (!/^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$/.test(s)) return false;
  const digits = (s.slice(4) + s.slice(0, 4)).replace(/[A-Z]/g, c => c.charCodeAt(0) - 55);
  let r = 0;
  for (const c of digits) r = (r * 10 + +c) % 97;
  return r === 1;
}

export function vinOk(v) {
  if (!/^[A-HJ-NPR-Z0-9]{17}$/i.test(v)) return false;
  return /\d/.test(v) && /[a-z]/i.test(v);
}

export const isIPv4 = s => /^(\d{1,3}\.){3}\d{1,3}$/.test(s) && s.split('.').every(n => +n < 256);
export const isIPv6 = s => {
  if (!/^[0-9a-f:]+$/i.test(s) || (s.match(/:/g) || []).length < 2 || (s.match(/::/g) || []).length > 1) return false;
  const g = s.split(':').filter(Boolean);
  return g.every(x => x.length < 5) && (s.includes('::') ? g.length < 8 : g.length === 8);
};
export function isPrivateIP(s) {
  if (isIPv4(s)) {
    const [a, b] = s.split('.').map(Number);
    return a === 10 || a === 127 || a === 0 || a >= 224 || (a === 192 && b === 168) || (a === 172 && b > 15 && b < 32)
      || (a === 169 && b === 254) || (a === 100 && b > 63 && b < 128);
  }
  return /^(::1?$|f[cd]|fe[89ab]|ff)/i.test(s);
}

// Les numéros sans indicatif sont lus comme français.
export function phone(raw) {
  let s = raw.trim();
  if (!/^\+?[\d\s().\-/]+$/.test(s)) return null;
  s = s.replace(/^(\+\d+\s*)\(0\)/, '$1').replace(/[\s().\-/]/g, '');
  if (s.startsWith('00')) s = '+' + s.slice(2);
  if (/^0[1-9]\d{8}$/.test(s)) s = '+33' + s.slice(1);
  if (!/^\+[1-9]\d{6,14}$/.test(s)) return null;
  const d = s.slice(1), cc = [3, 2, 1].map(n => d.slice(0, n)).find(c => COUNTRY[c]);
  if (!cc) return null;
  const nat = d.slice(cc.length);
  const out = { e164: s, cc, country: COUNTRY[cc], national: nat };
  if (cc === '33') {
    if (nat.length !== 9) return null;
    const f = nat[0], zone = { 1: 'Île-de-France', 2: 'Nord-Ouest', 3: 'Nord-Est', 4: 'Sud-Est', 5: 'Sud-Ouest' }[f];
    out.national = ('0' + nat).replace(/(\d\d)(?=\d)/g, '$1 ');
    out.kind = zone ? 'Fixe' : f === '9' ? 'Box internet (VoIP)' : f === '8' ? 'Numéro spécial, parfois surtaxé' : 'Mobile';
    if (zone) out.zone = zone + ' (zone d’origine)';
    if (/^(162|163|270|271|377|378|424|425|568|569|948|949)/.test(nat)) { out.kind = 'Démarchage commercial'; delete out.zone; }
  }
  return out;
}

export function geo(s) {
  const m = s.trim().match(/^(-?\d{1,2}(?:\.\d+)?)\s*[,; ]\s*(-?\d{1,3}(?:\.\d+)?)$/);
  return m && /\./.test(s) && Math.abs(m[1]) <= 90 && Math.abs(m[2]) <= 180 ? { lat: +m[1], lon: +m[2] } : null;
}

const FILE_EXT = /\.(jpe?g|png|gif|webp|heic|pdf|docx?|xlsx?|zip|txt|html?|php|js|css|json|exe|mp[34]|mov)$/i;
export const isDomain = s => s.length < 254 && /^(?=.{4,})([a-z0-9_](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(xn--[a-z0-9-]+|[a-z]{2,24})$/i.test(s) && !FILE_EXT.test(s);

export function toASCII(s) { try { return new URL('http://' + s).hostname; } catch { return s; } }
const isbnOk = d => d.length === 13 ? /^97[89]\d{10}$/.test(d) && [...d].reduce((a, c, i) => a + c * (i % 2 ? 3 : 1), 0) % 10 === 0
  : /^\d{9}[\dX]$/.test(d) && [...d].reduce((a, c, i) => a + (c === 'X' ? 10 : +c) * (10 - i), 0) % 11 === 0;

// Renvoie les lectures possibles, la plus probable en premier : [{type, value}]
export function detect(input) {
  const s = input.trim().replace(/^[<"'«\s]+|[>"'»\s]+$/g, ''), out = [];
  const add = (type, value = s) => { if (!out.some(o => o.type === type)) out.push({ type, value }); };
  if (!s) return out;
  const c = s.replace(/[\s.\-]/g, ''), up = c.toUpperCase();

  if (/^https?:\/\/\S+$/i.test(s)) { try { new URL(s); add('url'); return out; } catch { /* pas un lien */ } }
  if (/^[^\s@]+@[^\s@]+$/.test(s) && isDomain(toASCII(s.split('@')[1]))) { add('email', s.toLowerCase()); return out; }
  if (/^@[\w.\-]{1,40}$/.test(s)) { add('username', s.slice(1)); return out; }
  if (isIPv4(s) || isIPv6(s)) { add('ip', s.toLowerCase()); return out; }
  if (/^CVE-\d{4}-\d{4,}$/i.test(s)) { add('cve', s.toUpperCase()); return out; }
  if (/^AS\d{1,10}$/i.test(s)) add('asn', s.toUpperCase());
  if (/^(https?:\/\/doi.org\/)?10\.\d{4,9}\/\S+$/i.test(s)) { add('doi'); return out; }
  if (/^(\d{4}-){3}\d{3}[\dX]$/i.test(s)) { add('orcid', s.toUpperCase()); return out; }
  if (/^([0-9a-f]{2}[:-]){5}[0-9a-f]{2}$/i.test(s)) { add('mac', s.toUpperCase().replace(/-/g, ':')); return out; }
  if (/^0x[0-9a-f]{40}$/i.test(s)) { add('eth'); return out; }
  if (/^([0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64})$/i.test(s)) { add('hash', s.toLowerCase()); return out; }
  if (geo(s)) { add('geo', `${geo(s).lat}, ${geo(s).lon}`); return out; }
  if (/^bc1[a-z0-9]{25,87}$/i.test(s)) { add('btc', s.toLowerCase()); return out; }
  if (/^[1-9A-HJ-NP-Za-km-z]{26,90}$/.test(s)) {
    const n = b58len(s);
    if (n === 32) { add('sol'); return out; }
    if (n === 64) { add('soltx'); return out; }
    if (n === 25 && /^[13]/.test(s)) { add('btc'); return out; }
  }
  if (ibanOk(s)) { add('iban', s.replace(/\s/g, '').toUpperCase()); return out; }
  if (vinOk(s)) add('vin', s.toUpperCase());
  if (/^[A-HJ-NP-TV-Z]{2}[- ]?\d{3}[- ]?[A-HJ-NP-TV-Z]{2}$/i.test(s)) add('plate', up.replace(/(..)(...)(..)/, '$1-$2-$3'));
  const p = phone(s);
  if (p) add('phone', p.e164);
  if (/^\d+$/.test(c)) {
    if (c.length === 15 && luhn(c)) add('imei', c);
    if ((c.length === 9 || c.length === 14) && (luhn(c) || c.startsWith('356000000'))) add('company', c);
    if (c.length >= 17 && c.length <= 20) add('snowflake', c);
  }
  if (/^[\dX\- ]+$/i.test(s) && isbnOk(up)) add('isbn', up);
  if (!/\s/.test(s) && isDomain(toASCII(s))) add('domain', toASCII(s).toLowerCase());
  if (/^[\p{L}\p{N}_.\-]{2,40}$/u.test(s)) add('username');
  if (/\p{L}/u.test(s)) { add('name'); add('company'); }
  return out;
}

// Repère toutes les informations exploitables dans un texte libre (en-têtes de mail, message, page copiée…)
export function extract(text) {
  const seen = new Map();
  const add = (type, value) => { if (seen.size < 200) seen.set(type + value, { type, value }); };
  let t = text.replace(/\[\.\]|\(\.\)/g, '.').replace(/hxxp/gi, 'http');
  const take = (re, fn) => { t = t.replace(re, m => fn(m) ? ' ' : m); };
  take(/https?:\/\/[^\s<>"')\]]+/gi, m => { try { new URL(m); add('url', m.replace(/[.,;]+$/, '')); return true; } catch { return false; } });
  take(/[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,24}/gi, m => { add('email', m.toLowerCase()); return true; });
  take(/\bCVE-\d{4}-\d{4,}\b/gi, m => { add('cve', m.toUpperCase()); return true; });
  take(/\b0x[0-9a-f]{40}\b/gi, m => { add('eth', m); return true; });
  take(/\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,4})?\b/g, m => ibanOk(m) && (add('iban', m.replace(/\s/g, '')), true));
  take(/\b[1-9A-HJ-NP-Za-km-z]{26,90}\b/g, m => {
    const d = detect(m)[0];
    return d && ['sol', 'soltx', 'btc'].includes(d.type) && (add(d.type, d.value), true);
  });
  take(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g, m => { if (isIPv4(m) && !isPrivateIP(m)) add('ip', m); return true; });
  take(/(?<![\w:])(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}(?![\w:])/gi, m => m.length > 6 && isIPv6(m) && !isPrivateIP(m) && (add('ip', m.toLowerCase()), true));
  take(/(?<!\d)(?:\+|00)?\d[\d\s().\-]{7,17}\d(?!\d)/g, m => { const p = phone(m); return p && (add('phone', p.e164), true); });
  take(/(?<![\w@.])@[a-z0-9_][a-z0-9_.]{1,29}/gi, m => { add('username', m.slice(1).replace(/\.$/, '')); return true; });
  take(/\b(?:[a-z0-9-]+\.)+[a-z]{2,24}\b/gi, m => isDomain(m) && (add('domain', m.toLowerCase()), true));
  return [...seen.values()];
}

// Dates cachées dans les identifiants de publications
export const snowflakeDate = (id, epoch) => new Date(Number(BigInt(id) >> 22n) + epoch);
export const tiktokDate = id => new Date(Number(BigInt(id) >> 32n) * 1000);
export function instagramDate(code) {
  const A = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
  let n = 0n;
  for (const c of code.slice(0, 11)) n = n * 64n + BigInt(A.indexOf(c));
  return new Date(Number(n >> 23n) + 1314220021721);
}
export function urlInfo(raw) {
  const u = new URL(raw), h = u.hostname.replace(/^(www|m|mobile)\./, ''), p = u.pathname, r = { host: u.hostname };
  let m;
  if (h === 'tiktok.com') {
    if (m = p.match(/^\/@([\w.]+)/)) r.user = m[1];
    if (m = p.match(/\/(?:video|photo)\/(\d{15,20})/)) r.date = tiktokDate(m[1]);
  } else if (h === 'x.com' || h === 'twitter.com') {
    if ((m = p.match(/^\/(\w{1,15})(?:\/|$)/)) && !['i', 'home', 'search', 'explore', 'hashtag'].includes(m[1])) r.user = m[1];
    if (m = p.match(/\/status\/(\d{17,20})/)) r.date = snowflakeDate(m[1], 1288834974657);
  } else if (h === 'instagram.com') {
    if (m = p.match(/\/(?:p|reel|tv)\/([\w-]{11})/)) r.date = instagramDate(m[1]);
    else if (m = p.match(/^\/([\w.]{1,30})\/?$/)) r.user = m[1];
  } else if (h === 'youtube.com' || h === 'youtu.be') {
    if (m = p.match(/^\/@([\w.\-]+)/)) r.user = m[1];
    r.video = u.searchParams.get('v') || (p.match(/^\/(?:shorts\/|live\/)([\w-]{11})/) || [])[1] || (h === 'youtu.be' ? p.slice(1) : undefined);
  } else if (['github.com', 'gitlab.com', 't.me', 'twitch.tv', 'reddit.com', 'snapchat.com', 'threads.net', 'threads.com'].includes(h)) {
    if (m = p.match(/^\/(?:@|u\/|user\/|add\/)?([\w.\-]{2,40})\/?/)) if (!['r', 'login', 'search', 'explore', 'topics', 'about'].includes(m[1])) r.user = m[1];
  }
  r.trackers = [...u.searchParams.keys()].filter(k => /^(utm_|fbclid|gclid|igsh|igshid|si$|_t$|_r$|msclkid|ttclid|mc_eid|ref$|share_)/i.test(k));
  if (r.trackers.length) { const c = new URL(raw); r.trackers.forEach(k => c.searchParams.delete(k)); r.clean = c.href; }
  return r;
}
