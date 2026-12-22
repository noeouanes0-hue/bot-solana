import { phone, geo, urlInfo, snowflakeDate, isPrivateIP, isIPv4 } from './detect.js';

// Chaque source renvoie null (rien trouvé) ou {url, img, rows}. Une erreur signifie « source indisponible ».
// Une ligne : [libellé, valeur] ou [libellé, valeur(s), typePourRebondir].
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
    { name: 'Hacker News', run: async u => { const j = await getJSON(`https://hacker-news.firebaseio.com/v0/user/${e(u)}.json`); return j && { url: 'https://news.ycombinator.com/user?id=' + e(u), rows: [['À propos', strip(j.about)], ['Karma', num(j.karma)], ['Inscrit le', date(j.created * 1000)]] }; } },
    { name: 'DEV', run: async u => { const j = await getJSON('https://dev.to/api/users/by_username?url=' + e(u)); return j && { url: 'https://dev.to/' + e(u), img: j.profile_image, rows: [['Nom', j.name, 'name'], ['Bio', j.summary], ['Ville affichée', j.location], ['GitHub', j.github_username, 'username'], ['X', j.twitter_username, 'username'], ['Site', j.website_url, 'url'], ['Inscrit le', j.joined_at]] }; } },
    { name: 'Chess.com', run: async u => { const j = await getJSON('https://api.chess.com/pub/player/' + e(u.toLowerCase())); return j && { url: j.url, img: j.avatar, rows: [['Nom', j.name, 'name'], ['Pays', j.country?.split('/').pop()], ['Inscrit le', date(j.joined * 1000)], ['Dernière connexion', date(j.last_online * 1000)]] }; } },
    { name: 'Lichess', run: async u => { const j = await getJSON('https://lichess.org/api/user/' + e(u)); return j && !j.disabled ? { url: j.url || 'https://lichess.org/@/' + e(u), rows: [['Nom', j.profile?.realName, 'name'], ['Bio', j.profile?.bio], ['Parties', num(j.count?.all)], ['Inscrit le', date(j.createdAt)], ['Dernière connexion', date(j.seenAt)]] } : null; } },
  ],
  name: [wikipedia, registry,
    { name: 'GitHub', run: async q => { const j = await getJSON(`https://api.github.com/search/users?per_page=6&q=${e(`"${q}" in:name`)}`); return j?.items?.length ? { url: `https://github.com/search?type=users&q=${e(q)}`, note: 'Comptes affichant ce nom. Un homonyme est possible.', rows: [['Comptes', j.items.map(i => i.login), 'username']] } : null; } },
    { name: 'Publications scientifiques', run: async q => {
      const j = await getJSON(`https://api.openalex.org/authors?per-page=5&search=${e(q)}`);
      return j?.results?.length ? { url: `https://openalex.org/authors?search=${e(q)}`, note: 'Un homonyme est possible.', rows: j.results.flatMap(a => [[a.display_name, `${num(a.works_count)} publications${a.last_known_institutions?.[0] ? ', ' + a.last_known_institutions[0].display_name : ''}`], ['ORCID', a.orcid?.split('/').pop(), 'orcid']]) } : null;
    } }],
  company: [registry, wikipedia],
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
    { name: 'Compte GitHub', run: async m => { const j = await getJSON(`https://api.github.com/search/users?q=${e(m + ' in:email')}`); return j?.items?.length ? { url: j.items[0].html_url, img: j.items[0].avatar_url, rows: [['Comptes', j.items.slice(0, 5).map(i => i.login), 'username']] } : null; } },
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
      return { url: 'https://lookup.icann.org/fr/lookup?name=' + e(rootDomain(d)), rows: [['Domaine', j.ldhName?.toLowerCase()], ['Titulaire', who('registrant')], ['Bureau d’enregistrement', who('registrar')], ['Créé le', date(ev('registration'))], ['Expire le', date(ev('expiration'))], ['Modifié le', date(ev('last changed'))], ['Statut', (j.status || []).join(', ')]] };
    } },
    { name: 'DNS', run: async d => {
      const [a, aaaa, mx, ns, txt, cn] = await Promise.all(['A', 'AAAA', 'MX', 'NS', 'TXT', 'CNAME'].map(t => dns(d, t)));
      if (a.Status === 3) return null;
      const t = answers(txt, 16), used = [...new Set(TXT_HINTS.filter(([re]) => t.some(x => re.test(x.replace(/^"/, '')))).map(x => x[1]))];
      return { rows: [['IPv4', answers(a, 1), 'ip'], ['IPv6', answers(aaaa, 28), 'ip'], ['Alias de', answers(cn, 5), 'domain'], ['Mails', answers(mx, 15).map(x => x.split(' ').pop())], ['Serveurs DNS', answers(ns, 2)], ['Services utilisés', used], ['TXT', t]] };
    } },
    { name: 'Protection contre l’usurpation', run: async d => {
      const [t, m] = await Promise.all([dns(d, 'TXT'), dns('_dmarc.' + rootDomain(d), 'TXT')]), spf = answers(t, 16).find(x => /v=spf1/i.test(x)), dm = answers(m, 16).find(x => /v=DMARC1/i.test(x));
      const p = dm?.match(/[; ]p=(\w+)/)?.[1];
      return { rows: [['SPF', spf || 'Absent'], ['DMARC', dm ? { none: 'Présent, sans blocage', quarantine: 'Met en indésirable', reject: 'Rejette les faux mails' }[p] || p : 'Absent, le domaine est facile à usurper']] };
    } },
    { name: 'Sous-domaines', run: async d => {
      const j = await getJSON(`https://crt.sh/?output=json&q=${e('%.' + rootDomain(d))}`, { timeout: 45000 });
      const s = [...new Set((j || []).flatMap(c => c.name_value.toLowerCase().split('\n')).filter(x => !x.includes('*') && !x.includes('@')))].sort();
      return s.length ? { url: 'https://crt.sh/?q=' + e(rootDomain(d)), note: 'Vus dans les certificats publics.', rows: [['Nombre', s.length], ['Noms', s, 'domain']] } : null;
    } },
    { name: 'Analyses urlscan', run: async d => {
      const j = await getJSON(`https://urlscan.io/api/v1/search/?size=20&q=${e('page.domain:' + d)}`), r = j?.results;
      return r?.length ? { url: r[0].result, rows: [['Dernière analyse', date(r[0].task.time)], ['Titre', r[0].page.title], ['Serveur', r[0].page.server], ['Pays', r[0].page.country], ['Hébergeur', r[0].page.asnname], ['IP vues', [...new Set(r.map(x => x.page.ip).filter(Boolean))], 'ip']] } : null;
    } },
  ],
  ip: [
    { name: 'Localisation', run: async ip => {
      if (isPrivateIP(ip)) return { rows: [['Type', 'Adresse privée ou réservée, invisible depuis internet']] };
      const j = await getJSON('https://ipwho.is/' + e(ip));
      if (!j?.success) throw new Error(j?.message || 'Pas de réponse');
      return { note: 'Position approximative du réseau, jamais une adresse postale.', rows: [['Pays', j.country], ['Ville', [j.city, j.region].filter(Boolean).join(', ')], ['Fournisseur', j.connection?.isp], ['Organisation', j.connection?.org], ['Réseau', j.connection?.asn && 'AS' + j.connection.asn, 'asn'], ['Site du réseau', j.connection?.domain, 'domain'], ['Fuseau', j.timezone?.id]] };
    } },
    { name: 'Ports et failles', run: async ip => { const j = await getJSON('https://internetdb.shodan.io/' + e(ip)); return j && { url: 'https://www.shodan.io/host/' + e(ip), note: 'Relevé par Shodan, à confirmer.', rows: [['Ports ouverts', (j.ports || []).join(', ')], ['Noms', j.hostnames, 'domain'], ['Étiquettes', (j.tags || []).join(', ')], ['Logiciels', j.cpes], ['Failles possibles', j.vulns, 'cve']] }; } },
    { name: 'Nom inverse', run: async ip => {
      if (!isIPv4(ip)) return null;
      const n = answers(await dns(ip.split('.').reverse().join('.') + '.in-addr.arpa', 'PTR'), 12);
      return n.length ? { rows: [['Nom', n, 'domain']] } : null;
    } },
    { name: 'Attribution', run: async ip => { const j = await getJSON('https://rdap.org/ip/' + e(ip)); if (!j) return null; const { ev, who } = rdapRows(j); return { rows: [['Bloc', j.name], ['Plage', j.startAddress && `${j.startAddress} – ${j.endAddress}`], ['Pays', j.country], ['Organisation', who('registrant')], ['Signalement', who('abuse')], ['Attribué le', date(ev('registration'))]] }; } },
  ],
  asn: [{ name: 'RIPEstat', run: async a => {
    const [o, p] = await Promise.all(['as-overview', 'announced-prefixes'].map(x => getJSON(`https://stat.ripe.net/data/${x}/data.json?resource=${e(a)}`)));
    return o?.data?.holder ? { url: 'https://bgp.he.net/' + a, rows: [['Titulaire', o.data.holder], ['Visible', o.data.announced ? 'Oui' : 'Non'], ['Plages annoncées', (p?.data?.prefixes || []).map(x => x.prefix)]] } : null;
  } }],
  url: [
    { name: 'Lecture du lien', local: true, run: async u => { const i = urlInfo(u); return { rows: [['Site', i.host, isIPv4(i.host) ? 'ip' : 'domain'], ['Compte', i.user, 'username'], ['Publié le', i.date && dateTime(i.date)], ['Traceurs', i.trackers], ['Lien propre', i.clean]] }; } },
    { name: 'Vidéo', only: u => /tiktok\.com\/.*video|youtube\.com|youtu\.be/.test(u), run: async u => {
      const v = urlInfo(u).video;
      const j = await getJSON(/tiktok/.test(u) ? 'https://www.tiktok.com/oembed?url=' + e(u) : 'https://www.youtube.com/oembed?format=json&url=' + e('https://www.youtube.com/watch?v=' + v), { none: [400, 401] });
      return j && !j.error ? { url: u, rows: [['Titre', j.title], ['Auteur', j.author_name], ['Compte', j.author_url?.split('/').pop().replace('@', ''), 'username']] } : null;
    } },
    { name: 'Analyses urlscan', run: async u => { const r = (await getJSON(`https://urlscan.io/api/v1/search/?size=5&q=${e(`page.url:"${u.replace(/["\\]/g, '')}"`)}`))?.results; return r?.length ? { url: r[0].result, rows: [['Dernière analyse', date(r[0].task.time)], ['Titre', r[0].page.title], ['Adresse finale', r[0].page.url], ['IP', r[0].page.ip, 'ip']] } : null; } },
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
    { name: 'Marché', run: async a => market('solana', a) },
  ],
  soltx: [{ name: 'Transaction', run: async s => {
    const t = await rpc(SOL, 'getTransaction', [s, { encoding: 'jsonParsed', maxSupportedTransactionVersion: 0 }]);
    if (!t) return null;
    const k = t.transaction.message.accountKeys, d = k.map((x, i) => [x.pubkey, (t.meta.postBalances[i] - t.meta.preBalances[i]) / 1e9]).filter(x => Math.abs(x[1]) > 1e-5);
    return { url: 'https://solscan.io/tx/' + s, rows: [['Date', dateTime(t.blockTime * 1000)], ['Résultat', t.meta.err ? 'Échouée' : 'Réussie'], ['Frais', num(t.meta.fee / 1e9) + ' SOL'], ['Signée par', k.filter(x => x.signer).map(x => x.pubkey), 'sol'], ...d.slice(0, 10).map(x => [(x[1] > 0 ? '+' : '') + num(x[1]) + ' SOL', x[0], 'sol'])] };
  } }],
  eth: [
    { name: 'Compte', run: async a => { const [b, n, c] = await Promise.all([rpc(ETH, 'eth_getBalance', [a, 'latest']), rpc(ETH, 'eth_getTransactionCount', [a, 'latest']), rpc(ETH, 'eth_getCode', [a, 'latest'])]); return { url: 'https://etherscan.io/address/' + a, rows: [['Type', c === '0x' ? 'Wallet' : 'Contrat'], ['Solde', num(Number(BigInt(b)) / 1e18) + ' ETH'], ['Transactions envoyées', num(parseInt(n, 16))]] }; } },
    { name: 'Marché', run: async a => market('ethereum', a) },
  ],
  btc: [{ name: 'Compte', run: async a => {
    const [j, t] = await Promise.all([getJSON('https://blockstream.info/api/address/' + e(a)), getJSON(`https://blockstream.info/api/address/${e(a)}/txs`)]), c = j?.chain_stats;
    return c && { url: 'https://mempool.space/address/' + a, rows: [['Solde', num((c.funded_txo_sum - c.spent_txo_sum) / 1e8) + ' BTC'], ['Total reçu', num(c.funded_txo_sum / 1e8) + ' BTC'], ['Transactions', num(c.tx_count)], ['Dernière activité', t?.[0]?.status?.block_time && dateTime(t[0].status.block_time * 1000)]] };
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
    return { url: 'https://nvd.nist.gov/vuln/detail/' + c, rows: [['Titre', n.title], ['Description', n.descriptions?.[0]?.value], ['Gravité', m && `${m.baseScore} / 10`], ['Produits', [...new Set((n.affected || []).map(a => `${a.vendor} ${a.product}`))]], ['Publiée le', date(j.cveMetadata.datePublished)]] };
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
const PROFILES = { Instagram: 'instagram.com/{}', TikTok: 'www.tiktok.com/@{}', X: 'x.com/{}', Snapchat: 'www.snapchat.com/add/{}', YouTube: 'www.youtube.com/@{}', Facebook: 'www.facebook.com/{}', Threads: 'www.threads.com/@{}', Telegram: 't.me/{}', Twitch: 'www.twitch.tv/{}', Reddit: 'www.reddit.com/user/{}', LinkedIn: 'www.linkedin.com/in/{}', Pinterest: 'www.pinterest.com/{}', Steam: 'steamcommunity.com/id/{}', Roblox: 'www.roblox.com/search/users?keyword={}', Spotify: 'open.spotify.com/user/{}', SoundCloud: 'soundcloud.com/{}', Medium: 'medium.com/@{}', Linktree: 'linktr.ee/{}', Kick: 'kick.com/{}', Tumblr: 'www.tumblr.com/{}', Flickr: 'www.flickr.com/people/{}', Behance: 'www.behance.net/{}', Dribbble: 'dribbble.com/{}', Vimeo: 'vimeo.com/{}', Patreon: 'www.patreon.com/{}', 'Ko-fi': 'ko-fi.com/{}', Letterboxd: 'letterboxd.com/{}', 'Last.fm': 'www.last.fm/user/{}', Duolingo: 'www.duolingo.com/profile/{}', 'Product Hunt': 'www.producthunt.com/@{}', npm: 'www.npmjs.com/~{}', 'Docker Hub': 'hub.docker.com/u/{}', Replit: 'replit.com/@{}', Kaggle: 'www.kaggle.com/{}', 'Hugging Face': 'huggingface.co/{}', VK: 'vk.com/{}' };
export function links(type, v) {
  const q = `"${v}"`;
  switch (type) {
    case 'username': return [...Object.entries(PROFILES).map(([n, u]) => [n, 'https://' + u.replace('{}', e(v))]), ...web(q), ['Google, documents', g(`${q} filetype:pdf`)]];
    case 'name': return [...web(q), ['LinkedIn', g(`${q} site:linkedin.com/in`)], ['Actualités', 'https://news.google.com/search?hl=fr&gl=FR&ceid=FR:fr&q=' + e(q)], ['Documents PDF', g(`${q} filetype:pdf`)], ['Annonces légales (BODACC)', 'https://www.bodacc.fr/pages/annonces-commerciales/?q=' + e(v)], ['Journal officiel', 'https://www.legifrance.gouv.fr/search/all?tab_selection=all&query=' + e(v)], ['Google Scholar', 'https://scholar.google.com/scholar?q=' + e(q)]];
    case 'company': return [...web(q), ['Pappers', 'https://www.pappers.fr/recherche?q=' + e(v)], ['BODACC', 'https://www.bodacc.fr/pages/annonces-commerciales/?q=' + e(v)], ['OpenCorporates', 'https://opencorporates.com/companies?q=' + e(v)], ['Sanctions (OpenSanctions)', 'https://www.opensanctions.org/search/?q=' + e(v)], ['Marques (INPI)', 'https://data.inpi.fr/search?q=' + e(v)]];
    case 'email': return [...web(q), ['Have I Been Pwned', 'https://haveibeenpwned.com/account/' + e(v)], ['Google, documents', g(`${q} filetype:pdf`)], ['Clé PGP', 'https://keys.openpgp.org/search?q=' + e(v)]];
    case 'phone': { const p = phone(v), all = [...new Set([p.e164, p.national, p.national.replace(/\s/g, '')])].map(x => `"${x}"`).join(' OR '); return [...web(all), ['Avis de spam (Tellows)', 'https://www.tellows.fr/num/' + e(p.cc === '33' ? p.national.replace(/\s/g, '') : p.e164)], ['Tranche ARCEP', 'https://www.arcep.fr/demarches-et-services/professionnels/base-numerotation.html']]; }
    case 'domain': return [['Archives du site', `https://web.archive.org/web/*/${v}`], ['VirusTotal', 'https://www.virustotal.com/gui/domain/' + e(v)], ['Technologies', 'https://builtwith.com/' + e(v)], ['Certificat', 'https://www.ssllabs.com/ssltest/analyze.html?hideResults=on&d=' + e(v)], ['En-têtes de sécurité', 'https://securityheaders.com/?hide=on&q=' + e(v)], ['Pages indexées', g('site:' + v)], ['Documents publics', g(`site:${v} filetype:pdf OR filetype:xlsx OR filetype:docx`)], ['Shodan', 'https://www.shodan.io/search?query=' + e('hostname:' + v)]];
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
    default: return web(q);
  }
}
