import { phone, geo, urlInfo, snowflakeDate, isPrivateIP, isIPv4, suspicious, lookalikes, variants } from './detect.js';

// Chaque source renvoie null (rien trouvé) ou {url, img, rows}. Une erreur signifie « source indisponible ».
// Une ligne : [libellé, valeur], ou [libellé, valeur(s), typePourRebondir, true] si l'enquête automatique doit la suivre.
// flags : points d'attention affichés en tête de page.
export async function getJSON(url, opt = {}) {
  const r = await fetch(url, { signal: AbortSignal.timeout(opt.timeout || 15000), ...opt, referrerPolicy: 'no-referrer' });
  if (r.status === 404 || (opt.none || []).includes(r.status)) return null;
  if (r.status === 429 || (r.status === 403 && url.includes('api.github.com'))) throw new Error('Limite de requêtes atteinte, réessaie plus tard');
  if (!r.ok) throw new Error('Le site a répondu ' + r.status);
  return r.json();
}
const e = encodeURIComponent;
const date = d => { const x = new Date(d); return isNaN(x) ? undefined : x.toLocaleDateString('fr-FR', { day: 'numeric', month: 'long', year: 'numeric' }); };
const dateTime = d => new Date(d).toLocaleString('fr-FR', { dateStyle: 'long', timeStyle: 'medium' });
const num = n => n == null ? undefined : Number(n).toLocaleString('fr-FR', { maximumFractionDigits: 6 });
const strip = s => new DOMParser().parseFromString(s || '', 'text/html').body.textContent.trim();
const dns = async (name, type) => (await getJSON(`https://dns.google/resolve?name=${e(name)}&type=${type}`)) || {};
const answers = (r, code) => (r.Answer || []).filter(a => a.type === code).map(a => a.data.replace(/\.$/, ''));
const hex = b => [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, '0')).join('');
export const digest = async (algo, data) => hex(await crypto.subtle.digest(algo, typeof data === 'string' ? new TextEncoder().encode(data) : data));
const webHost = s => { try { return new URL(/^https?:/.test(s) ? s : 'https://' + s).href; } catch { return undefined; } };
const rpc = async (url, method, params) => {
  const j = await getJSON(url, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }) });
  if (!j || j.error) throw new Error(j?.error?.message || 'Pas de réponse');
  return j.result;
};
const SOL = 'https://solana-rpc.publicnode.com', ETH = 'https://ethereum-rpc.publicnode.com';

const getText = async u => { const r = await fetch(u, { signal: AbortSignal.timeout(15000), referrerPolicy: 'no-referrer' }); if (!r.ok) throw new Error(r.status === 429 ? 'Quota du jour atteint' : 'Le site a répondu ' + r.status); return r.text(); };
const topKeys = (m, n = 5) => [...m].sort((a, b) => b[1] - a[1]).slice(0, n).map(x => x[0]);
const age = d => { const j = Math.floor((Date.now() - new Date(d)) / 864e5); return isNaN(j) ? undefined : j < 60 ? `${j} jours` : j < 730 ? `${Math.floor(j / 30.4)} mois` : `${Math.floor(j / 365.25)} ans`; };
const RISKY = { 21: 'FTP', 23: 'Telnet', 445: 'partage Windows', 1433: 'base SQL Server', 2375: 'Docker', 3306: 'base MySQL', 3389: 'bureau à distance', 5432: 'base PostgreSQL', 5900: 'VNC', 6379: 'base Redis', 9200: 'Elasticsearch', 11211: 'Memcached', 27017: 'base MongoDB' };
const archive = { name: 'Première archive', run: async u => {
  const c = (await getJSON('https://archive.org/wayback/available?timestamp=19960101&url=' + e(u)))?.archived_snapshots?.closest, t = c?.timestamp;
  return t ? { url: c.url.replace(/^http:/, 'https:'), rows: [['Vue le', date(`${t.slice(0, 4)}-${t.slice(4, 6)}-${t.slice(6, 8)}`)]] } : null;
} };

const PROGRAMS = { '6EF8rrecthR5Dkzon8Nwu78hRvfCKubJ14M5uBEwF6P': 'Pump.fun', pAMMBay6oceH9fJKBRHGP5D4bD4sWpmSwMn52FMfXEA: 'PumpSwap', JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4: 'Jupiter', '675kPX9MHTjS2zt1qfr1NYHuzeLXfQM9H24wFSUt1Mp8': 'Raydium', CAMMCzo5YL8w4VFF8KVHrK22GGUsp5VTaW7grrKgrWqK: 'Raydium CLMM', CPMMoo8L3F4NbTegBCKVNunggL7H1ZpdTHKxQB5qKP1C: 'Raydium CPMM', whirLbMiicVdio4qvUfM5KAg6Ct8VwpYzGff3uctyCc: 'Orca', LBUZKhRxPF3XUpBCjp4YzTKgLccjZhTSDM9YuVaPwxo: 'Meteora' };
const WSOL = 'So11111111111111111111111111111111111111112';
// Résume une liste de transactions Solana du point de vue d'un wallet
export function analyseWallet(w, txs) {
  const inn = new Map(), out = new Map(), mints = new Map(), apps = new Map(), hours = Array(24).fill(0), add = (m, k, v) => m.set(k, (m.get(k) || 0) + v);
  let delta = 0, failed = 0, signed = 0, buys = 0, sells = 0; const times = [];
  for (const t of txs) {
    const keys = t.transaction.message.accountKeys, me = keys.findIndex(k => k.pubkey === w);
    if (t.blockTime) { times.push(t.blockTime); hours[new Date(t.blockTime * 1000).getHours()]++; }
    if (t.meta.err) { failed++; continue; }
    if (me >= 0) delta += (t.meta.postBalances[me] - t.meta.preBalances[me]) / 1e9;
    if (me >= 0 && keys[me].signer) signed++;
    const all = [...t.transaction.message.instructions, ...(t.meta.innerInstructions || []).flatMap(i => i.instructions)];
    new Set(all.map(i => PROGRAMS[i.programId]).filter(Boolean)).forEach(p => add(apps, p, 1));
    const swap = all.some(i => PROGRAMS[i.programId]);
    if (!swap) for (const i of all) {
      const p = i.parsed;
      if (i.program !== 'system' || !/^transfer/.test(p?.type || '')) continue;
      if (p.info.source === w && p.info.destination !== w) add(out, p.info.destination, p.info.lamports / 1e9);
      if (p.info.destination === w && p.info.source !== w) add(inn, p.info.source, p.info.lamports / 1e9);
    }
    const bal = new Map();
    for (const [l, s] of [[t.meta.preTokenBalances, -1], [t.meta.postTokenBalances, 1]]) for (const b of l || []) if (b.owner === w && b.mint !== WSOL) add(bal, b.mint, s * (b.uiTokenAmount.uiAmount || 0));
    for (const [m, v] of bal) if (v) { add(mints, m, 1); if (swap) v > 0 ? buys++ : sells++; }
  }
  times.sort((a, b) => a - b);
  const gaps = times.slice(1).map((x, i) => x - times[i]).sort((a, b) => a - b), best = hours.reduce((b, _, h) => { const n = [0, 1, 2, 3, 4, 5].reduce((s, k) => s + hours[(h + k) % 24], 0); return n > b[1] ? [h, n] : b; }, [0, 0]);
  return { inn, out, mints, apps, delta, failed, signed, buys, sells, gap: gaps.length ? gaps[gaps.length >> 1] : null, peak: best[0], peakShare: times.length ? best[1] / times.length : 0, span: times.length > 1 ? times.at(-1) - times[0] : 0 };
}
async function walletReport(a) {
  const info = (await rpc(SOL, 'getAccountInfo', [a, { encoding: 'jsonParsed' }])).value;
  if (info && info.owner !== '11111111111111111111111111111111') return null;
  const sigs = await rpc(SOL, 'getSignaturesForAddress', [a, { limit: 1000 }]);
  if (!sigs.length) return null;
  const first = sigs.length < 1000 ? sigs.at(-1).signature : null, want = [...new Set([...sigs.slice(0, 60).map(s => s.signature), first].filter(Boolean))], got = [];
  const todo = [...want], worker = async () => { while (todo.length) { const t = await rpc(SOL, 'getTransaction', [todo.shift(), { encoding: 'jsonParsed', maxSupportedTransactionVersion: 0 }]).catch(() => null); if (t) got.push(t); } };
  await Promise.all(Array.from({ length: 5 }, worker));
  if (!got.length) throw new Error('Transactions indisponibles');
  const recent = got.filter(t => t.transaction.signatures[0] !== first || sigs.length <= 60), r = analyseWallet(a, recent), f = first && got.find(t => t.transaction.signatures[0] === first), fund = f && topKeys(analyseWallet(a, [f]).inn, 1);
  const robot = r.gap != null && r.gap < 20 && recent.length >= 40, tr = r.buys + r.sells;
  const gap = r.gap == null ? undefined : r.gap < 120 ? `${r.gap} secondes` : r.gap < 7200 ? `${Math.round(r.gap / 60)} minutes` : `${Math.round(r.gap / 3600)} heures`;
  return { note: `D’après les ${recent.length} dernières transactions.`, flags: [...(robot ? ['Rythme de robot : une transaction toutes les ' + gap] : []), ...(recent.length >= 20 && r.failed / recent.length > .4 ? [`${Math.round(r.failed / recent.length * 100)} % de transactions échouées`] : [])],
    rows: [['Premier versement reçu de', fund, 'sol', true], ['Temps habituel entre deux transactions', gap], ['Variation de SOL', (r.delta > 0 ? '+' : '') + num(+r.delta.toFixed(4)) + ' SOL'], ['Achats et ventes', tr ? `${r.buys} achats, ${r.sells} ventes` : undefined], ['Applications', [...r.apps].sort((x, y) => y[1] - x[1]).map(x => `${x[0]} (${x[1]})`)],
      ['Heures les plus actives', recent.length >= 20 ? `De ${r.peak} h à ${(r.peak + 6) % 24} h, heure de ton téléphone (${Math.round(r.peakShare * 100)} %)` : undefined], ['Échecs', r.failed || undefined], ['Reçoit du SOL de', topKeys(r.inn), 'sol', true], ['Envoie du SOL à', topKeys(r.out), 'sol', true], ['Jetons les plus échangés', topKeys(r.mints, 8), 'sol']] };
}

const SECOND = /^(co|com|org|net|gov|gouv|ac|edu|asso|or|ne|go)\.[a-z]{2}$/;
export const rootDomain = d => { const p = d.split('.'); return p.slice(SECOND.test(p.slice(-2).join('.')) ? -3 : -2).join('.'); };
const FREE_MAIL = /^(gmail|googlemail|outlook|hotmail|live|msn|yahoo|ymail|icloud|me|mac|proton|protonmail|pm|orange|wanadoo|free|sfr|laposte|gmx|aol|yandex|mail|tutanota|bbox)\./;
const TEMP_MAIL = /(yopmail|mailinator|guerrillamail|10minutemail|temp-?mail|trashmail|sharklasers|getnada|maildrop|dispostable|throwaway|moakt|mohmal|fakeinbox)/;
const TXT_HINTS = [[/google-site-verification/i, 'Google'], [/^MS=/i, 'Microsoft 365'], [/apple-domain/i, 'Apple'], [/facebook-domain/i, 'Meta'], [/stripe-verif/i, 'Stripe'],
  [/atlassian/i, 'Atlassian'], [/openai/i, 'OpenAI'], [/docusign/i, 'DocuSign'], [/zoom/i, 'Zoom'], [/hubspot/i, 'HubSpot'], [/sendgrid/i, 'SendGrid'],
  [/mailgun/i, 'Mailgun'], [/mailchimp|mcsv/i, 'Mailchimp'], [/brevo|sendinblue/i, 'Brevo'], [/shopify/i, 'Shopify'], [/_spf\.google/i, 'Google Workspace'], [/amazonses/i, 'Amazon SES'], [/zendesk/i, 'Zendesk'], [/ovh/i, 'OVH']];

const rdapRows = j => {
  const ev = a => (j.events || []).find(x => x.eventAction === a)?.eventDate;
  const who = role => (j.entities || []).filter(x => (x.roles || []).includes(role)).map(x => (x.vcardArray?.[1] || []).find(v => v[0] === 'fn')?.[3] || x.handle).filter(Boolean)[0];
  return { ev, who };
};
const companyRows = c => [
  ['Nom', c.nom_complet], ['SIREN', c.siren], ['Statut', c.etat_administratif === 'A' ? 'Active' : 'Cessée'], ['Créée le', date(c.date_creation)],
  ['Activité (NAF)', c.activite_principale], ['Siège', c.nature_juridique === '1000' ? c.siege?.libelle_commune : c.siege?.adresse],
  ['Établissements ouverts', c.nombre_etablissements_ouverts],
  ['Dirigeants', (c.dirigeants || []).filter(d => d.nom).slice(0, 15).map(d => `${(d.prenoms || '').split(/[ ,]/)[0]} ${d.nom}`.trim()), 'name'],
];
const gouv = q => getJSON(`https://recherche-entreprises.api.gouv.fr/search?per_page=5&q=${e(q)}`);
const registry = {
  name: 'Registre des entreprises', run: async q => {
    const j = await gouv(q);
    if (!j?.results?.length) return null;
    if (/^\d+$/.test(q) || j.total_results === 1) return { url: 'https://annuaire-entreprises.data.gouv.fr/entreprise/' + j.results[0].siren, rows: companyRows(j.results[0]) };
    return { url: `https://annuaire-entreprises.data.gouv.fr/rechercher?terme=${e(q)}`, note: `${num(j.total_results)} fiches correspondent. Un homonyme est possible.`,
      rows: j.results.map(c => [c.nom_complet, c.siren, 'company']) };
  },
};
const wikipedia = {
  name: 'Wikipédia', run: async q => {
    const j = await getJSON(`https://fr.wikipedia.org/w/api.php?action=query&list=search&srlimit=4&format=json&origin=*&srsearch=${e(`"${q}"`)}`);
    const r = j?.query?.search;
    return r?.length ? { url: 'https://fr.wikipedia.org/wiki/' + e(r[0].title), rows: r.map(x => [x.title, strip(x.snippet)]) } : null;
  },
};
const github = async u => {
  const j = await getJSON('https://api.github.com/users/' + e(u));
  return j && { url: j.html_url, img: j.avatar_url, rows: [['Nom', j.name, 'name'], ['Bio', j.bio], ['Ville affichée', j.location], ['Entreprise', j.company], ['Site', j.blog && webHost(j.blog), 'url'],
    ['E-mail public', j.email, 'email'], ['X', j.twitter_username, 'username'], ['Dépôts', j.public_repos], ['Abonnés', num(j.followers)], ['Inscrit le', date(j.created_at)]] };
};

export const SOURCES = {
  username: [
    { name: 'GitHub', run: github },
    { name: 'GitLab', run: async u => { const j = (await getJSON('https://gitlab.com/api/v4/users?username=' + e(u)))?.[0]; return j && { url: j.web_url, img: j.avatar_url, rows: [['Nom', j.name, 'name']] }; } },
    { name: 'Bluesky', run: async u => {
      const j = await getJSON(`https://public.api.bsky.app/xrpc/app.bsky.actor.getProfile?actor=${e(u.includes('.') ? u : u + '.bsky.social')}`, { none: [400] });
      return j && { url: 'https://bsky.app/profile/' + j.handle, img: j.avatar, rows: [['Nom', j.displayName], ['Bio', j.description], ['Abonnés', num(j.followersCount)], ['Publications', num(j.postsCount)], ['Inscrit le', date(j.createdAt)]] };
    } },
    { name: 'Mastodon', run: async u => {
      const j = await getJSON('https://mastodon.social/api/v1/accounts/lookup?acct=' + e(u));
      return j && { url: j.url, img: j.avatar_static, rows: [['Nom', j.display_name], ['Bio', strip(j.note)], ...(j.fields || []).map(f => [strip(f.name), strip(f.value)]), ['Abonnés', num(j.followers_count)], ['Inscrit le', date(j.created_at)]] };
    } },
    { name: 'Keybase', run: async u => {
      const j = (await getJSON('https://keybase.io/_/api/1.0/user/lookup.json?fields=basics,profile,proofs_summary&usernames=' + e(u)))?.them?.[0];
      return j && { url: 'https://keybase.io/' + u, rows: [['Nom', j.profile?.full_name, 'name'], ['Bio', j.profile?.bio], ['Ville affichée', j.profile?.location],
        ...(j.proofs_summary?.all || []).map(p => ['Compte vérifié ' + p.proof_type, p.nametag, p.proof_type === 'dns' || p.proof_type === 'generic_web_site' ? 'domain' : 'username'])] };
    } },
    { name: 'Hacker News', run: async u => { const j = await getJSON(`https://hacker-news.firebaseio.com/v0/user/${e(u)}.json`, { none: [400] }); return j && { url: 'https://news.ycombinator.com/user?id=' + e(u), rows: [['À propos', strip(j.about)], ['Karma', num(j.karma)], ['Inscrit le', date(j.created * 1000)]] }; } },
    { name: 'DEV', run: async u => { const j = await getJSON('https://dev.to/api/users/by_username?url=' + e(u)); return j && { url: 'https://dev.to/' + e(u), img: j.profile_image, rows: [['Nom', j.name, 'name'], ['Bio', j.summary], ['Ville affichée', j.location], ['GitHub', j.github_username, 'username'], ['X', j.twitter_username, 'username'], ['Site', j.website_url, 'url'], ['Inscrit le', j.joined_at]] }; } },
    { name: 'Lichess', run: async u => { const j = await getJSON('https://lichess.org/api/user/' + e(u)); return j && !j.disabled ? { url: j.url || 'https://lichess.org/@/' + e(u), rows: [['Nom', j.profile?.realName, 'name'], ['Bio', j.profile?.bio], ['Parties', num(j.count?.all)], ['Inscrit le', date(j.createdAt)], ['Dernière connexion', date(j.seenAt)]] } : null; } },
    { name: 'Twitch', run: async u => { const j = (await getJSON('https://api.ivr.fi/v2/twitch/user?login=' + e(u.toLowerCase()), { none: [400] }))?.[0]; return j && { url: 'https://www.twitch.tv/' + j.login, img: j.logo, rows: [['Nom', j.displayName], ['Bio', j.bio], ['Abonnés', num(j.followers)], ['Inscrit le', date(j.createdAt)], ['Dernier direct', j.lastBroadcast?.startedAt && date(j.lastBroadcast.startedAt)], ['Compte banni', j.banned ? 'Oui' : undefined]] }; } },
    { name: 'Steam', run: async u => { const j = (await getJSON('https://playerdb.co/api/player/steam/' + e(u), { none: [400, 500] }))?.data?.player; return j?.meta && { url: j.meta.profileurl, img: j.avatar, rows: [['Nom', j.meta.realname, 'name'], ['Pseudo affiché', j.meta.personaname], ['Pays', j.meta.loccountrycode], ['Inscrit le', j.meta.timecreated && date(j.meta.timecreated * 1000)], ['Identifiant', j.id]] }; } },
    { name: 'Minecraft', only: u => /^\w{3,16}$/.test(u), run: async u => { const j = (await getJSON('https://playerdb.co/api/player/minecraft/' + e(u), { none: [400, 500] }))?.data?.player; return j && { url: 'https://namemc.com/profile/' + j.id, img: j.avatar, rows: [['Joueur', j.username], ['UUID', j.id]] }; } },
    { name: 'Hugging Face', run: async u => { const j = await getJSON(`https://huggingface.co/api/users/${e(u)}/overview`, { none: [400] }); return j && { url: 'https://huggingface.co/' + e(u), img: j.avatarUrl, rows: [['Nom', j.fullname, 'name'], ['Modèles', j.numModels], ['Abonnés', num(j.numFollowers)], ['Organisations', (j.orgs || []).map(o => o.fullname || o.name)]] }; } },
    { name: 'npm', run: async u => { const o = (await getJSON('https://registry.npmjs.org/-/v1/search?size=20&text=maintainer:' + e(u)))?.objects?.filter(x => x.package.maintainers?.some(m => m.username?.toLowerCase() === u.toLowerCase())); return o?.length ? { url: 'https://www.npmjs.com/~' + e(u), rows: [['Paquets', o.map(x => x.package.name)]] } : null; } },
    { name: 'Codeforces', run: async u => { const j = (await getJSON('https://codeforces.com/api/user.info?handles=' + e(u), { none: [400] }))?.result?.[0]; return j && { url: 'https://codeforces.com/profile/' + e(u), img: j.titlePhoto, rows: [['Nom', [j.firstName, j.lastName].filter(Boolean).join(' '), 'name'], ['Ville affichée', [j.city, j.country].filter(Boolean).join(', ')], ['Organisation', j.organization], ['Inscrit le', date(j.registrationTimeSeconds * 1000)], ['Dernière connexion', date(j.lastOnlineTimeSeconds * 1000)]] }; } },
    { name: 'Speedrun', run: async u => { const j = (await getJSON('https://www.speedrun.com/api/v1/users?lookup=' + e(u)))?.data?.[0]; return j && { url: j.weblink, rows: [['Nom', j.names?.international], ['Pays', j.location?.country?.names?.international], ['Inscrit le', date(j.signup)], ...['twitch', 'youtube', 'twitter'].map(k => [k[0].toUpperCase() + k.slice(1), j[k]?.uri, 'url'])] }; } },
    { name: 'AniList', run: async u => { const j = (await getJSON('https://graphql.anilist.co', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ query: 'query($n:String){User(name:$n){name about siteUrl createdAt avatar{large} statistics{anime{count}}}}', variables: { n: u } }) }))?.data?.User; return j && { url: j.siteUrl, img: j.avatar?.large, rows: [['Bio', j.about], ['Animes vus', j.statistics?.anime?.count], ['Inscrit le', j.createdAt && date(j.createdAt * 1000)]] }; } },
    { name: 'Variantes à essayer', local: true, extra: true, run: async u => ({ rows: [['Pseudos proches', variants(u), 'username']] }) },
  ],
  name: [wikipedia, registry,
    { name: 'GitHub', run: async q => { const j = await getJSON(`https://api.github.com/search/users?per_page=6&q=${e(`"${q}" in:name type:user`)}`); return j?.items?.length ? { url: `https://github.com/search?type=users&q=${e(q)}`, note: 'Comptes affichant ce nom. Un homonyme est possible.', rows: [['Comptes', j.items.map(i => i.login), 'username']] } : null; } },
    { name: 'Publications scientifiques', run: async q => {
      const j = await getJSON(`https://api.openalex.org/authors?per-page=5&filter=display_name.search:${e(q.replace(/[,|:!]/g, ' '))}`);
      return j?.results?.length ? { url: `https://openalex.org/authors?search=${e(q)}`, note: 'Un homonyme est possible.', rows: j.results.flatMap(a => [[a.display_name, `${num(a.works_count)} publications${a.last_known_institutions?.[0] ? ', ' + a.last_known_institutions[0].display_name : ''}`], ['ORCID', a.orcid?.split('/').pop(), 'orcid']]) } : null;
    } }],
  company: [registry,
    { name: 'Annonces légales (BODACC)', only: q => /^\d{9}(\d{5})?$/.test(q), run: async q => {
      const j = await getJSON(`https://bodacc-datadila.opendatasoft.com/api/explore/v2.1/catalog/datasets/annonces-commerciales/records?limit=30&order_by=${e('dateparution desc')}&where=${e(`registre="${q.slice(0, 9)}"`)}`);
      if (!j?.total_count) return null;
      const bad = j.results.filter(x => x.familleavis === 'collective');
      return { url: `https://www.bodacc.fr/pages/annonces-commerciales/?q=${q.slice(0, 9)}`, flags: bad.length ? [`Procédure collective publiée le ${date(bad[0].dateparution)} (redressement, liquidation ou sauvegarde)`] : [], rows: [['Nombre', j.total_count], ...j.results.slice(0, 12).map(x => [date(x.dateparution), `${x.familleavis_lib}, ${x.tribunal}`])] };
    } },
    { name: 'Registre mondial (LEI)', only: q => /\D/.test(q), run: async q => {
      const j = await getJSON(`https://api.gleif.org/api/v1/lei-records?filter[entity.legalName]=${e(q)}&page[size]=5`);
      return j?.data?.length ? { url: 'https://search.gleif.org/#/search/simpleSearch=' + e(q), rows: j.data.map(x => [x.attributes.entity.legalName.name, `${x.attributes.entity.legalAddress.city}, ${x.attributes.entity.legalAddress.country}. LEI ${x.id}`]) } : null;
    } }, wikipedia],
  address: [{ name: 'Adresse officielle', run: async q => {
    const f = (await getJSON('https://data.geopf.fr/geocodage/search?limit=4&q=' + e(q)))?.features;
    return f?.length ? { rows: f.map(x => [x.properties.label, `${x.geometry.coordinates[1]}, ${x.geometry.coordinates[0]}`, 'geo']) } : null;
  } }],
  email: [
    { name: 'Adresse', local: true, run: async m => {
      const [user, d] = m.split('@'), base = user.split('+')[0];
      return { rows: [['Type', TEMP_MAIL.test(d) ? 'Adresse jetable' : FREE_MAIL.test(d) ? 'Messagerie grand public' : 'Domaine propre ou professionnel'], user !== base && ['Alias', user.slice(base.length)],
        ['Pseudo probable', base, 'username'], !FREE_MAIL.test(d) && ['Domaine', d, 'domain']].filter(Boolean) };
    } },
    { name: 'Serveur de messagerie', run: async m => {
      const d = m.split('@')[1], mx = answers(await dns(d, 'MX'), 15);
      return { rows: mx.length ? [['Reçoit des mails', 'Oui'], ['Serveurs', mx.map(x => x.split(' ').pop()).slice(0, 5)]] : [['Reçoit des mails', 'Non, aucun serveur déclaré. L’adresse est sans doute fausse.']] };
    } },
    { name: 'Fuites de données', run: async m => {
      const j = await getJSON('https://api.xposedornot.com/v1/check-email/' + e(m)), b = j?.breaches?.[0];
      return b?.length ? { url: 'https://haveibeenpwned.com/account/' + e(m), note: 'L’adresse figure dans ces fuites. Si c’est la tienne, change les mots de passe concernés.', rows: [['Nombre', b.length], ['Services', b]] } : null;
    } },
    { name: 'Gravatar', run: async m => { const j = await getJSON('https://api.gravatar.com/v3/profiles/' + await digest('SHA-256', m)); return j && { url: j.profile_url, img: j.avatar_url, rows: [['Nom', j.display_name], ['Ville affichée', j.location], ['Métier', j.job_title], ['Bio', j.description], ...(j.verified_accounts || []).map(a => [a.service_label, a.url, 'url'])] }; } },
    { name: 'Compte GitHub', run: async m => { const j = await getJSON(`https://api.github.com/search/users?q=${e(`"${m}" in:email type:user`)}`); return j?.items?.length ? { url: j.items[0].html_url, img: j.items[0].avatar_url, rows: [['Comptes', j.items.slice(0, 5).map(i => i.login), 'username']] } : null; } },
  ],
  phone: [{ name: 'Numéro', local: true, run: async s => {
    const p = phone(s);
    return p && { note: p.cc === '33' ? 'L’opérateur et le titulaire ne sont pas publics.' : undefined, rows: [['Pays', p.country], ['Type', p.kind], ['Zone', p.zone], ['Format national', p.national], ['Format international', p.e164]] };
  } }],
  domain: [
    { name: 'Propriétaire et dates', run: async d => {
      const j = await getJSON('https://rdap.org/domain/' + e(rootDomain(d)));
      if (!j) return null;
      const { ev, who } = rdapRows(j);
      return { flags: Date.now() - new Date(ev('registration')) < 90 * 864e5 ? ['Domaine créé il y a moins de 3 mois, fréquent dans les arnaques'] : [], url: 'https://lookup.icann.org/fr/lookup?name=' + e(rootDomain(d)), rows: [['Domaine', j.ldhName?.toLowerCase()], ['Titulaire', who('registrant')], ['Bureau d’enregistrement', who('registrar')], ['Créé le', date(ev('registration'))], ['Âge', age(ev('registration'))], ['Expire le', date(ev('expiration'))], ['Modifié le', date(ev('last changed'))], ['Statut', (j.status || []).join(', ')]] };
    } },
    { name: 'DNS', run: async d => {
      const [a, aaaa, mx, ns, txt, cn] = await Promise.all(['A', 'AAAA', 'MX', 'NS', 'TXT', 'CNAME'].map(t => dns(d, t)));
      if (a.Status === 3) return null;
      const t = answers(txt, 16), used = [...new Set(TXT_HINTS.filter(([re]) => t.some(x => re.test(x.replace(/^"/, '')))).map(x => x[1]))];
      return { rows: [['IPv4', answers(a, 1), 'ip', true], ['IPv6', answers(aaaa, 28), 'ip'], ['Alias de', answers(cn, 5), 'domain'], ['Mails', answers(mx, 15).map(x => x.split(' ').pop())], ['Serveurs DNS', answers(ns, 2)], ['Services utilisés', used], ['TXT', t]] };
    } },
    { name: 'Protection contre l’usurpation', run: async d => {
      const [t, m] = await Promise.all([dns(d, 'TXT'), dns('_dmarc.' + rootDomain(d), 'TXT')]), spf = answers(t, 16).find(x => /v=spf1/i.test(x)), dm = answers(m, 16).find(x => /v=DMARC1/i.test(x));
      const p = dm?.match(/[; ]p=(\w+)/)?.[1];
      return { flags: !dm || p === 'none' ? ['N’importe qui peut envoyer de faux mails à ce nom (DMARC absent ou inactif)'] : [], rows: [['SPF', spf || 'Absent'], ['DMARC', dm ? { none: 'Présent, sans blocage', quarantine: 'Met en indésirable', reject: 'Rejette les faux mails' }[p] || p : 'Absent, le domaine est facile à usurper']] };
    } },
    { name: 'Sous-domaines', run: async d => {
      const root = rootDomain(d), r = await Promise.allSettled([
        getJSON(`https://crt.sh/?output=json&q=${e('%.' + root)}`, { timeout: 25000 }).then(j => (j || []).flatMap(c => c.name_value.split('\n'))),
        getJSON(`https://api.certspotter.com/v1/issuances?domain=${e(root)}&include_subdomains=true&expand=dns_names`).then(j => (j || []).flatMap(c => c.dns_names)),
        getText('https://api.hackertarget.com/hostsearch/?q=' + e(root)).then(t => t.split('\n').filter(l => /^[^ ,]+,[\d.]+$/.test(l.trim())).map(l => l.split(',')[0])),
      ]), ok = r.filter(x => x.status === 'fulfilled');
      if (!ok.length) throw new Error('Les 3 annuaires sont muets');
      const s = [...new Set(ok.flatMap(x => x.value).map(x => x.toLowerCase()).filter(x => !/[*@\s]/.test(x) && (x === root || x.endsWith('.' + root))))].sort();
      const hot = s.filter(x => /(^|[.-])(admin|dev|test|staging|preprod|vpn|jenkins|git|gitlab|phpmyadmin|backup|old|intranet|internal)([.-])/.test(x));
      return s.length ? { url: 'https://crt.sh/?q=' + e(root), note: `D’après ${ok.length} annuaire${ok.length > 1 ? 's' : ''} sur 3.`, rows: [['Nombre', s.length], ['Sensibles', hot, 'domain', true], ['Noms', s, 'domain']] } : null;
    } },
    { name: 'Signes suspects', local: true, run: async d => { const f = suspicious(d); return f.length ? { flags: f, rows: [['Repérés', f]] } : null; } },
    { name: 'Imitations possibles', run: async d => {
      const l = lookalikes(rootDomain(d)), r = await Promise.allSettled(l.map(x => dns(x, 'A').then(j => answers(j, 1).length ? x : null)));
      if (r.every(x => x.status === 'rejected')) throw new Error('Le DNS ne répond pas');
      const hit = r.map(x => x.value).filter(Boolean);
      return hit.length ? { note: `Noms proches qui existent, sur ${l.length} testés. Beaucoup sont légitimes ou en vente.`, rows: [['Noms actifs', hit, 'domain']] } : null;
    } },
    { name: 'Outils de messagerie', run: async d => {
      const root = rootDomain(d), S = { google: 'Google Workspace', selector1: 'Microsoft 365', k1: 'Mailchimp', s1: 'SendGrid', mandrill: 'Mandrill', protonmail: 'Proton', zoho: 'Zoho', mail: 'Clé « mail »', default: 'Clé « default »', brevo1: 'Brevo', pm: 'Postmark', sig1: 'iCloud' };
      const r = await Promise.all(Object.entries(S).map(([k, n]) => dns(`${k}._domainkey.${root}`, 'TXT').then(j => (j.Answer || []).some(a => /p=[\w+/]{20}/.test(a.data.replace(/[" ]/g, ''))) ? n : null)));
      return r.some(Boolean) ? { note: 'Déduit des clés de signature DKIM.', rows: [['Envoie avec', r.filter(Boolean)]] } : null;
    } },
    archive,
  ],
  ip: [
    { name: 'Localisation', run: async ip => {
      if (isPrivateIP(ip)) return { rows: [['Type', 'Adresse privée ou réservée, invisible depuis internet']] };
      const j = await getJSON('https://ipwho.is/' + e(ip));
      if (!j?.success) throw new Error(j?.message || 'Pas de réponse');
      return { note: 'Position approximative du réseau, jamais une adresse postale.', rows: [['Pays', j.country], ['Ville', [j.city, j.region].filter(Boolean).join(', ')], ['Fournisseur', j.connection?.isp], ['Organisation', j.connection?.org], ['Réseau', j.connection?.asn && 'AS' + j.connection.asn, 'asn', true], ['Site du réseau', j.connection?.domain, 'domain'], ['Fuseau', j.timezone?.id]] };
    } },
    { name: 'Ports et failles', run: async ip => { const j = await getJSON('https://internetdb.shodan.io/' + e(ip)); const open = (j?.ports || []).filter(p => RISKY[p]); return j && { flags: [...(j.tags?.includes('tor') ? ['Serveur du réseau Tor : la personne derrière cette adresse est masquée'] : []), ...open.map(p => `Port ${p} ouvert sur internet (${RISKY[p]})`), ...(j.vulns?.length ? [`${j.vulns.length} faille${j.vulns.length > 1 ? 's' : ''} possible${j.vulns.length > 1 ? 's' : ''} d’après la version des logiciels`] : [])], url: 'https://www.shodan.io/host/' + e(ip), note: 'Relevé par Shodan, à confirmer.', rows: [['Ports ouverts', (j.ports || []).join(', ')], ['Noms', j.hostnames, 'domain'], ['Étiquettes', (j.tags || []).join(', ')], ['Logiciels', j.cpes], ['Failles possibles', j.vulns, 'cve']] }; } },
    { name: 'Nom inverse', run: async ip => {
      if (!isIPv4(ip)) return null;
      const n = answers(await dns(ip.split('.').reverse().join('.') + '.in-addr.arpa', 'PTR'), 12);
      return n.length ? { rows: [['Nom', n, 'domain']] } : null;
    } },
    { name: 'Réseau Tor', run: async ip => {
      const j = await getJSON('https://onionoo.torproject.org/details?fields=nickname,or_addresses,exit_addresses,first_seen,flags&limit=20&search=' + e(ip)), m = j?.relays?.find(x => [...(x.or_addresses || []).map(a => a.replace(/:\d+$/, '').replace(/[[\]]/g, '')), ...(x.exit_addresses || [])].includes(ip));
      return m ? { flags: ['Relais Tor : la personne derrière cette adresse est masquée'], url: 'https://metrics.torproject.org/rs.html#search/' + e(ip), rows: [['Relais', m.nickname], ['Sortie', m.flags?.includes('Exit') ? 'Oui' : 'Non'], ['Vu depuis', date(m.first_seen)]] } : null;
    } },
    { name: 'Sites sur ce serveur', only: ip => isIPv4(ip) && !isPrivateIP(ip), run: async ip => {
      const t = (await getText('https://api.hackertarget.com/reverseiplookup/?q=' + e(ip))).trim();
      if (/API count exceeded/i.test(t)) throw new Error('Quota du jour atteint');
      const l = t.split('\n').map(x => x.trim()).filter(x => /^[\w.-]+\.[a-z-]{2,}$/i.test(x));
      return l.length ? { note: 'Un hébergement partagé mélange des sites sans lien entre eux.', rows: [['Nombre', l.length], ['Sites', l, 'domain']] } : null;
    } },
    { name: 'Attribution', run: async ip => { const j = await getJSON('https://rdap.org/ip/' + e(ip)); if (!j) return null; const { ev, who } = rdapRows(j); return { rows: [['Bloc', j.name], ['Plage', j.startAddress && `${j.startAddress} – ${j.endAddress}`], ['Pays', j.country], ['Organisation', who('registrant')], ['Signalement', who('abuse')], ['Attribué le', date(ev('registration'))]] }; } },
  ],
  asn: [{ name: 'RIPEstat', run: async a => {
    const [o, p] = await Promise.all(['as-overview', 'announced-prefixes'].map(x => getJSON(`https://stat.ripe.net/data/${x}/data.json?resource=${e(a)}`)));
    return o?.data?.holder ? { url: 'https://bgp.he.net/' + a, rows: [['Titulaire', o.data.holder], ['Visible', o.data.announced ? 'Oui' : 'Non'], ['Plages annoncées', (p?.data?.prefixes || []).map(x => x.prefix)]] } : null;
  } }],
  url: [
    { name: 'Lecture du lien', local: true, run: async u => { const i = urlInfo(u); const f = suspicious(u); return { flags: f, rows: [['Site', i.host, isIPv4(i.host) ? 'ip' : 'domain', true], ['Compte', i.user, 'username'], ['Publié le', i.date && dateTime(i.date)], ['Traceurs', i.trackers], ['Lien propre', i.clean]] }; } },
    { name: 'Vidéo', only: u => /tiktok\.com\/.*video|youtube\.com|youtu\.be/.test(u), run: async u => {
      const v = urlInfo(u).video;
      const j = await getJSON(/tiktok/.test(u) ? 'https://www.tiktok.com/oembed?url=' + e(u) : 'https://www.youtube.com/oembed?format=json&url=' + e('https://www.youtube.com/watch?v=' + v), { none: [400, 401] });
      return j?.title || j?.author_name ? { url: u, rows: [['Titre', j.title], ['Auteur', j.author_name], ['Compte', j.author_url?.split('/').pop().replace('@', ''), 'username']] } : null;
    } },
    archive,
  ],
  sol: [
    { name: 'Compte', run: async a => {
      const [i, s] = await Promise.all([rpc(SOL, 'getAccountInfo', [a, { encoding: 'jsonParsed' }]), rpc(SOL, 'getSignaturesForAddress', [a, { limit: 1000 }])]);
      const v = i.value, inf = v?.data?.parsed?.info, mint = v?.data?.parsed?.type === 'mint', old = s.at(-1);
      if (!v && !s.length) return null;
      return { url: 'https://solscan.io/account/' + a, rows: [['Type', mint ? 'Jeton' : v?.executable ? 'Programme' : v?.owner === '11111111111111111111111111111111' || !v ? 'Wallet' : 'Compte de programme'], ['Solde', v && num(v.lamports / 1e9) + ' SOL'],
        mint && ['Quantité émise', num(inf.supply / 10 ** inf.decimals)], mint && ['Création de jetons', inf.mintAuthority ? 'Encore possible' : 'Bloquée'], mint && ['Gel des comptes', inf.freezeAuthority ? 'Possible' : 'Bloqué'], mint && ['Autorité', inf.mintAuthority || inf.freezeAuthority, 'sol'],
        ['Transactions', s.length === 1000 ? '1 000 ou plus' : s.length], ['Dernière activité', s[0]?.blockTime && dateTime(s[0].blockTime * 1000)], [s.length === 1000 ? 'Actif au moins depuis' : 'Première activité', old?.blockTime && dateTime(old.blockTime * 1000)], ['Dernières transactions', s.slice(0, 5).map(x => x.signature), 'soltx']].filter(Boolean) };
    } },
    { name: 'Comportement du wallet', run: walletReport },
    { name: 'Risques du jeton (Rugcheck)', run: async a => {
      const j = await getJSON(`https://api.rugcheck.xyz/v1/tokens/${a}/report`, { none: [400] });
      if (!j?.token) return null;
      const top = (j.topHolders || []).slice(0, 10), sum = top.reduce((x, y) => x + (y.pct || 0), 0), risks = (j.risks || []).filter(r => r.level !== 'none');
      return { url: 'https://rugcheck.xyz/tokens/' + a, flags: [...(j.rugged ? ['Jeton signalé comme arnaque (rug)'] : []), ...risks.filter(r => r.level === 'danger').map(r => 'Rugcheck : ' + r.name)], rows: [['Risque', j.score_normalised != null ? `${j.score_normalised} / 100` : undefined], ['Alertes', risks.map(r => r.name)], ['Créateur', j.creator, 'sol', true], ['Part des 10 premiers', top.length ? num(+sum.toFixed(1)) + ' %' : undefined], ['Plus gros détenteurs', top.map(t => t.owner), 'sol'], ['Détenteurs', num(j.totalHolders)], ['Liquidité bloquée', j.markets?.[0]?.lp?.lpLockedPct != null ? num(+j.markets[0].lp.lpLockedPct.toFixed(1)) + ' %' : undefined]] };
    } },
    { name: 'Marché', run: async a => market('solana', a) },
  ],
  soltx: [{ name: 'Transaction', run: async s => {
    const t = await rpc(SOL, 'getTransaction', [s, { encoding: 'jsonParsed', maxSupportedTransactionVersion: 0 }]);
    if (!t) return null;
    const k = t.transaction.message.accountKeys, d = k.map((x, i) => [x.pubkey, (t.meta.postBalances[i] - t.meta.preBalances[i]) / 1e9]).filter(x => Math.abs(x[1]) > 1e-5);
    return { url: 'https://solscan.io/tx/' + s, rows: [['Date', dateTime(t.blockTime * 1000)], ['Résultat', t.meta.err ? 'Échouée' : 'Réussie'], ['Frais', num(t.meta.fee / 1e9) + ' SOL'], ['Signée par', k.filter(x => x.signer).map(x => x.pubkey), 'sol'], ...d.slice(0, 10).map(x => [(x[1] > 0 ? '+' : '') + num(x[1]) + ' SOL', x[0], 'sol'])] };
  } }],
  eth: [
    { name: 'Compte', run: async a => { const [b, n, c] = await Promise.all([rpc(ETH, 'eth_getBalance', [a, 'latest']), rpc(ETH, 'eth_getTransactionCount', [a, 'latest']), rpc(ETH, 'eth_getCode', [a, 'latest'])]); return { url: 'https://etherscan.io/address/' + a, rows: [['Type', c === '0x' || c.startsWith('0xef0100') ? 'Wallet' : 'Contrat'], ['Solde', num(Number(BigInt(b)) / 1e18) + ' ETH'], ['Transactions envoyées', num(parseInt(n, 16))]] }; } },
    { name: 'Identité', run: async a => {
      const j = await getJSON('https://eth.blockscout.com/api/v2/addresses/' + e(a));
      return j && (j.ens_domain_name || j.name || j.token || j.creator_address_hash || j.public_tags?.length || j.is_scam) ? { flags: j.is_scam ? ['Adresse signalée comme arnaque'] : [], url: 'https://eth.blockscout.com/address/' + a, rows: [['Nom ENS', j.ens_domain_name], ['Contrat', j.name], ['Code vérifié', j.is_verified ? 'Oui' : undefined], ['Jeton', j.token && `${j.token.name} (${j.token.symbol})`], ['Détenteurs', num(j.token?.holders_count ?? j.token?.holders)], ['Créé par', j.creator_address_hash, 'eth', true], ['Étiquettes', (j.public_tags || []).map(t => t.display_name || t.label)]] } : null;
    } },
    { name: 'Marché', run: async a => market('ethereum', a) },
  ],
  btc: [{ name: 'Compte', run: async a => {
    const [j, t] = await Promise.all([getJSON('https://blockstream.info/api/address/' + e(a)), getJSON(`https://blockstream.info/api/address/${e(a)}/txs`)]), c = j?.chain_stats;
    const inn = new Map(), outt = new Map(), add = (m, k, v) => k && k !== a && m.set(k, (m.get(k) || 0) + v); for (const x of t || []) { const mine = x.vin.some(v => v.prevout?.scriptpubkey_address === a); if (mine) x.vout.forEach(v => add(outt, v.scriptpubkey_address, v.value)); else x.vin.forEach(v => add(inn, v.prevout?.scriptpubkey_address, v.prevout?.value || 0)); } return c && { url: 'https://mempool.space/address/' + a, rows: [['Reçoit de', topKeys(inn), 'btc', true], ['Envoie à', topKeys(outt), 'btc', true], ['Solde', num((c.funded_txo_sum - c.spent_txo_sum) / 1e8) + ' BTC'], ['Total reçu', num(c.funded_txo_sum / 1e8) + ' BTC'], ['Transactions', num(c.tx_count)], ['Dernière activité', t?.[0]?.status?.block_time && dateTime(t[0].status.block_time * 1000)]] };
  } }],
  geo: [{ name: 'Lieu', run: async s => { const g = geo(s), j = await getJSON(`https://nominatim.openstreetmap.org/reverse?format=jsonv2&accept-language=fr&lat=${g.lat}&lon=${g.lon}`); return j?.display_name ? { rows: [['Adresse', j.display_name], ['Catégorie', j.type]] } : null; } }],
  vin: [{ name: 'Constructeur', run: async v => { const j = (await getJSON(`https://vpic.nhtsa.dot.gov/api/vehicles/DecodeVinValues/${e(v)}?format=json`))?.Results?.[0]; return j?.Make || j?.Manufacturer ? { note: 'Base américaine, souvent partielle pour les modèles européens.', rows: [['Marque', j.Make], ['Modèle', j.Model], ['Année', j.ModelYear], ['Constructeur', j.Manufacturer], ['Usine', [j.PlantCity, j.PlantCountry].filter(Boolean).join(', ')], ['Carburant', j.FuelTypePrimary], ['Carrosserie', j.BodyClass]] } : null; } }],
  iban: [{ name: 'IBAN', local: true, run: async s => ({ note: 'Le titulaire d’un compte n’est jamais public.', rows: [['Clé de contrôle', 'Valide'], ['Pays', new Intl.DisplayNames(['fr'], { type: 'region' }).of(s.slice(0, 2))], s.startsWith('FR') && ['Code banque', s.slice(4, 9)], s.startsWith('FR') && ['Code guichet', s.slice(9, 14)]].filter(Boolean) }) }],
  imei: [{ name: 'IMEI', local: true, run: async s => ({ rows: [['Clé de contrôle', 'Valide'], ['Code modèle (TAC)', s.slice(0, 8)], ['Numéro de série', s.slice(8, 14)]] }) }],
  mac: [{ name: 'Adresse MAC', local: true, run: async s => { const b = parseInt(s.slice(0, 2), 16); return { rows: [['Préfixe fabricant', s.slice(0, 8)], ['Type', b & 2 ? 'Aléatoire ou virtuelle, le fabricant est masqué' : 'Attribuée par le fabricant']] }; } }],
  hash: [{ name: 'Empreinte', local: true, run: async s => ({ rows: [['Format probable', { 32: 'MD5', 40: 'SHA-1', 64: 'SHA-256' }[s.length]]] }) }],
  cve: [{ name: 'Fiche officielle', run: async c => {
    const j = await getJSON('https://cveawg.mitre.org/api/cve/' + e(c)), n = j?.containers?.cna;
    if (!n) return null;
    const m = [...(n.metrics || []), ...(j.containers.adp || []).flatMap(a => a.metrics || [])].map(x => x.cvssV4_0 || x.cvssV3_1 || x.cvssV3_0).find(Boolean);
    const x = (await getJSON('https://api.first.org/data/v1/epss?cve=' + e(c)).catch(() => null))?.data?.[0];
    return { flags: x && x.epss > .5 ? ['Très probablement exploitée par des pirates'] : [], url: 'https://nvd.nist.gov/vuln/detail/' + c, rows: [['Titre', n.title], ['Description', n.descriptions?.[0]?.value], ['Gravité', m && `${m.baseScore} / 10`], ['Risque d’exploitation sous 30 jours', x && num(+(x.epss * 100).toFixed(1)) + ' %'], ['Produits', [...new Set((n.affected || []).map(a => `${a.vendor} ${a.product}`))]], ['Publiée le', date(j.cveMetadata.datePublished)]] };
  } }],
  doi: [{ name: 'Crossref', run: async d => { const m = (await getJSON('https://api.crossref.org/works/' + e(d.replace(/^https?:\/\/doi.org\//i, ''))))?.message; return m && { url: m.URL, rows: [['Titre', m.title?.[0]], ['Auteurs', (m.author || []).slice(0, 20).map(a => `${a.given || ''} ${a.family || ''}`.trim()), 'name'], ['Revue', m['container-title']?.[0]], ['Éditeur', m.publisher], ['Année', m.issued?.['date-parts']?.[0]?.[0]]] }; } }],
  isbn: [{ name: 'Open Library', run: async i => { const b = (await getJSON(`https://openlibrary.org/api/books?format=json&jscmd=data&bibkeys=ISBN:${e(i)}`))?.['ISBN:' + i]; return b && { url: b.url, rows: [['Titre', b.title], ['Auteurs', (b.authors || []).map(a => a.name), 'name'], ['Éditeur', b.publishers?.[0]?.name], ['Parution', b.publish_date]] }; } }],
  orcid: [{ name: 'ORCID', run: async o => { const j = await getJSON(`https://pub.orcid.org/v3.0/${e(o)}/person`, { headers: { accept: 'application/json' } }); return j && { url: 'https://orcid.org/' + o, rows: [['Nom', [j.name?.['given-names']?.value, j.name?.['family-name']?.value].filter(Boolean).join(' '), 'name'], ['Bio', j.biography?.content], ...(j['researcher-urls']?.['researcher-url'] || []).map(u => [u['url-name'] || 'Site', u.url.value, 'url'])] }; } }],
  snowflake: [{ name: 'Date cachée dans l’identifiant', local: true, run: async s => ({ note: 'Une seule des deux est la bonne, selon le site d’où vient l’identifiant.', rows: [['Si Discord', dateTime(snowflakeDate(s, 1420070400000))], ['Si X', dateTime(snowflakeDate(s, 1288834974657))]] }) }],
  plate: [{ name: 'Plaque', local: true, run: async () => ({ note: 'Le propriétaire n’est accessible qu’aux autorités.', rows: [['Format', 'SIV, utilisé depuis 2009'], ['Département', 'Non lié au numéro lui-même']] }) }],
};
async function market(chain, a) {
  const p = (await getJSON('https://api.dexscreener.com/latest/dex/tokens/' + e(a)))?.pairs?.filter(x => x.chainId === chain && x.baseToken.address.toLowerCase() === a.toLowerCase()).sort((x, y) => (y.liquidity?.usd || 0) - (x.liquidity?.usd || 0))[0];
  return p ? { url: p.url, img: p.info?.imageUrl, rows: [['Jeton', `${p.baseToken.name} (${p.baseToken.symbol})`], ['Prix', p.priceUsd + ' $'], ['Liquidité', num(Math.round(p.liquidity?.usd || 0)) + ' $'], ['Volume 24 h', num(Math.round(p.volume?.h24 || 0)) + ' $'], ['Variation 24 h', p.priceChange?.h24 != null ? p.priceChange.h24 + ' %' : undefined], ['Marché ouvert le', p.pairCreatedAt && date(p.pairCreatedAt)], ...(p.info?.websites || []).map(w => ['Site', w.url, 'url']), ...(p.info?.socials || []).map(w => [w.type, w.url, 'url'])] } : null;
}

// Sites qui ne répondent pas aux applications : liens préremplis à ouvrir soi-même.
const g = q => 'https://www.google.com/search?q=' + e(q);
const web = q => [['Google', g(q)], ['Bing', 'https://www.bing.com/search?q=' + e(q)], ['DuckDuckGo', 'https://duckduckgo.com/?q=' + e(q)]];
const PROFILES = { Instagram: 'instagram.com/{}', TikTok: 'www.tiktok.com/@{}', X: 'x.com/{}', Snapchat: 'www.snapchat.com/add/{}', YouTube: 'www.youtube.com/@{}', Facebook: 'www.facebook.com/{}', Threads: 'www.threads.com/@{}', Telegram: 't.me/{}', Reddit: 'www.reddit.com/user/{}', LinkedIn: 'www.linkedin.com/in/{}', Pinterest: 'www.pinterest.com/{}', Roblox: 'www.roblox.com/search/users?keyword={}', Spotify: 'open.spotify.com/user/{}', SoundCloud: 'soundcloud.com/{}', Medium: 'medium.com/@{}', Linktree: 'linktr.ee/{}', Kick: 'kick.com/{}', 'Chess.com': 'www.chess.com/member/{}', Tumblr: 'www.tumblr.com/{}', Flickr: 'www.flickr.com/people/{}', Behance: 'www.behance.net/{}', Dribbble: 'dribbble.com/{}', Vimeo: 'vimeo.com/{}', Patreon: 'www.patreon.com/{}', 'Ko-fi': 'ko-fi.com/{}', Letterboxd: 'letterboxd.com/{}', 'Last.fm': 'www.last.fm/user/{}', Duolingo: 'www.duolingo.com/profile/{}', 'Product Hunt': 'www.producthunt.com/@{}', 'Docker Hub': 'hub.docker.com/u/{}', Replit: 'replit.com/@{}', Kaggle: 'www.kaggle.com/{}', VK: 'vk.com/{}' };
export function links(type, v) {
  const q = `"${v}"`;
  switch (type) {
    case 'username': return [...Object.entries(PROFILES).map(([n, u]) => [n, 'https://' + u.replace('{}', e(v))]), ...web(q), ['Google, documents', g(`${q} filetype:pdf`)]];
    case 'name': return [...web(q), ['LinkedIn', g(`${q} site:linkedin.com/in`)], ['Actualités', 'https://news.google.com/search?hl=fr&gl=FR&ceid=FR:fr&q=' + e(q)], ['Documents PDF', g(`${q} filetype:pdf`)], ['Annonces légales (BODACC)', 'https://www.bodacc.fr/pages/annonces-commerciales/?q=' + e(v)], ['Journal officiel', 'https://www.legifrance.gouv.fr/search/all?tab_selection=all&query=' + e(v)], ['Google Scholar', 'https://scholar.google.com/scholar?q=' + e(q)]];
    case 'company': return [...web(q), ['Pappers', 'https://www.pappers.fr/recherche?q=' + e(v)], ['BODACC', 'https://www.bodacc.fr/pages/annonces-commerciales/?q=' + e(v)], ['OpenCorporates', 'https://opencorporates.com/companies?q=' + e(v)], ['Sanctions (OpenSanctions)', 'https://www.opensanctions.org/search/?q=' + e(v)], ['Marques (INPI)', 'https://data.inpi.fr/search?q=' + e(v)]];
    case 'email': return [...web(q), ['Have I Been Pwned', 'https://haveibeenpwned.com/account/' + e(v)], ['Google, documents', g(`${q} filetype:pdf`)], ['Clé PGP', 'https://keys.openpgp.org/search?q=' + e(v)]];
    case 'phone': { const p = phone(v), all = [...new Set([p.e164, p.national, p.national.replace(/\s/g, '')])].map(x => `"${x}"`).join(' OR '); return [...web(all), ['Avis de spam (Tellows)', 'https://www.tellows.fr/num/' + e(p.cc === '33' ? p.national.replace(/\s/g, '') : p.e164)], ['Tranche ARCEP', 'https://www.arcep.fr/demarches-et-services/professionnels/base-numerotation.html']]; }
    case 'domain': return [['Archives du site', `https://web.archive.org/web/*/${v}`], ['VirusTotal', 'https://www.virustotal.com/gui/domain/' + e(v)], ['Captures et analyses (urlscan)', 'https://urlscan.io/search/#' + e('page.domain:' + v)], ['Technologies', 'https://builtwith.com/' + e(v)], ['Certificat', 'https://www.ssllabs.com/ssltest/analyze.html?hideResults=on&d=' + e(v)], ['En-têtes de sécurité', 'https://securityheaders.com/?hide=on&q=' + e(v)], ['Pages indexées', g('site:' + v)], ['Documents publics', g(`site:${v} filetype:pdf OR filetype:xlsx OR filetype:docx`)], ['Shodan', 'https://www.shodan.io/search?query=' + e('hostname:' + v)]];
    case 'ip': return [['Signalements (AbuseIPDB)', 'https://www.abuseipdb.com/check/' + e(v)], ['VirusTotal', 'https://www.virustotal.com/gui/ip-address/' + e(v)], ['GreyNoise', 'https://viz.greynoise.io/ip/' + e(v)], ['Censys', 'https://search.censys.io/hosts/' + e(v)], ['Shodan', 'https://www.shodan.io/host/' + e(v)]];
    case 'url': return [['Archives', `https://web.archive.org/web/*/${v}`], ['Archive.today', 'https://archive.ph/' + v], ['Analyser le lien', 'https://urlscan.io/'], ['VirusTotal', 'https://www.virustotal.com/gui/search/' + e(e(v))], ['Google', g(q)]];
    case 'sol': return [['Solscan', 'https://solscan.io/account/' + v], ['Rugcheck', 'https://rugcheck.xyz/tokens/' + v], ['GMGN', 'https://gmgn.ai/sol/address/' + v], ['Google', g(q)]];
    case 'eth': return [['Etherscan', 'https://etherscan.io/address/' + v], ['DeBank', 'https://debank.com/profile/' + v], ['Arkham', 'https://intel.arkm.com/explorer/address/' + v], ['Google', g(q)]];
    case 'btc': return [['Mempool', 'https://mempool.space/address/' + v], ['Signalements d’arnaque', 'https://www.chainabuse.com/address/' + v], ['Google', g(q)]];
    case 'geo': { const { lat, lon } = geo(v); return [['Plans', `https://maps.apple.com/?ll=${lat},${lon}&q=${lat},${lon}`], ['Google Maps', `https://www.google.com/maps?q=${lat},${lon}`], ['Street View', `https://www.google.com/maps/@?api=1&map_action=pano&viewpoint=${lat},${lon}`], ['OpenStreetMap', `https://www.openstreetmap.org/?mlat=${lat}&mlon=${lon}#map=17/${lat}/${lon}`], ['Remonter le temps (IGN)', `https://remonterletemps.ign.fr/comparer?lon=${lon}&lat=${lat}&z=17`], ['Position du soleil', `https://www.suncalc.org/#/${lat},${lon},17`]]; }
    case 'plate': return [['Historique officiel (HistoVec)', 'https://histovec.interieur.gouv.fr/'], ['Google', g(q)]];
    case 'mac': return [['Fabricant', 'https://maclookup.app/search/result?mac=' + e(v)]];
    case 'imei': return [['Modèle (IMEI.info)', 'https://www.imei.info/?imei=' + e(v)]];
    case 'hash': return [['VirusTotal', 'https://www.virustotal.com/gui/search/' + v], ['MalwareBazaar', 'https://bazaar.abuse.ch/browse.php?search=' + e(v.length === 64 ? 'sha256:' + v : 'md5:' + v)], ['Google', g(q)]];
    case 'cve': return [['NVD', 'https://nvd.nist.gov/vuln/detail/' + v], ['Avis du CERT-FR', g(`${v} site:cert.ssi.gouv.fr`)]];
    case 'iban': case 'snowflake': return [];
    case 'address': return [['Google Maps', 'https://www.google.com/maps/search/' + e(v)], ['Prix des ventes (DVF)', 'https://app.dvf.etalab.gouv.fr/'], ['Risques du lieu (Géorisques)', 'https://www.georisques.gouv.fr/']];
    default: return web(q);
  }
}
