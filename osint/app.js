import { detect, extract, TYPES } from './detect.js';
import { SOURCES, links, getJSON, digest } from './sources.js';
import { readExif } from './exif.js';

const view = document.getElementById('view');
// Tout le contenu venu d'internet passe par textContent, jamais par innerHTML.
function h(tag, props = {}, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (v == null || v === false) continue;
    if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else if (k === 'class') el.className = v;
    else if (k === 'style') el.style.cssText = v; // un attribut style serait bloqué par la CSP
    else el.setAttribute(k, v === true ? '' : v);
  }
  el.append(...kids.flat().filter(x => x != null && x !== false));
  return el;
}
let toastTimer;
function toast(t) { const el = document.getElementById('toast'); el.textContent = t; el.classList.add('on'); clearTimeout(toastTimer); toastTimer = setTimeout(() => el.classList.remove('on'), 2400); }
const safe = u => /^https?:\/\//i.test(u || '') ? u : null;
const out = (url, ...kids) => h('a', { href: safe(url), target: '_blank', rel: 'noopener noreferrer' }, ...kids);
const path = (type, value) => `#/s/${type}/${encodeURIComponent(value)}`;

// ---------- Dossiers, gardés sur le téléphone ----------
const KEY = 'piste.v1';
let db;
try { db = JSON.parse(localStorage.getItem(KEY)); } catch { /* stockage illisible */ }
if (!db?.cases?.length) db = { cur: 1, cases: [{ id: 1, name: 'Premier dossier', notes: '', items: [] }] };
const cur = () => db.cases.find(c => c.id === db.cur) || db.cases[0];
function save() { try { localStorage.setItem(KEY, JSON.stringify(db)); } catch { toast('Stockage plein, rien n’a été enregistré'); } }
let from = null; // résultat d'où part la recherche suivante
function record(type, value) {
  const c = cur(), key = type + ':' + value;
  if (!c.items.some(i => i.key === key)) {
    c.items.push({ key, type, value, parent: c.items.some(i => i.key === from) ? from : null, at: Date.now() });
    save();
  }
  from = null;
}
const go = (type, value, parent) => { from = parent || null; const p = path(type, value); if (location.hash === p) route(); else location.hash = p; };

// ---------- Accueil ----------
const EXAMPLES = [['username', 'torvalds'], ['domain', 'wikipedia.org'], ['ip', '1.1.1.1'], ['company', 'Decathlon'], ['geo', '48.8584, 2.2945'], ['cve', 'CVE-2021-44228']];
let draft = '';
function submit(text) {
  const t = text.trim();
  if (!t) return toast('Écris ou colle une information');
  const long = t.length > 70 || /\n/.test(t), found = detect(t);
  if ((long && !['url', 'soltx', 'btc', 'hash', 'email', 'doi'].includes(found[0]?.type)) || !found.length) { draft = t; from = null; location.hash = '#/text'; return; }
  go(found[0].type, found[0].value);
}
function home() {
  const box = h('textarea', { rows: 2, 'aria-label': 'Information à rechercher', placeholder: 'Pseudo, nom, e-mail, numéro, site, IP, wallet…', autocapitalize: 'off', autocorrect: 'off', spellcheck: 'false', enterkeyhint: 'search',
    onkeydown: ev => { if (ev.key === 'Enter' && !ev.shiftKey) { ev.preventDefault(); box.blur(); submit(box.value); } } });
  const recent = cur().items.slice(-8).reverse();
  return [h('h1', {}, 'Qu’est-ce que tu as ?'), box,
    h('div', { class: 'row2' },
      h('button', { class: 'btn alt', onclick: async () => { try { box.value = await navigator.clipboard.readText(); if (box.value) submit(box.value); } catch { box.focus(); toast('Colle avec un appui long dans le champ'); } } }, 'Coller'),
      h('button', { class: 'btn', onclick: () => submit(box.value) }, 'Chercher')),
    h('p', { class: 'mute' }, 'Le type est reconnu tout seul. Un texte entier fonctionne aussi : Piste en sort les adresses, numéros, liens et wallets.'),
    recent.length ? [h('h2', {}, 'Dernières recherches'), h('div', { class: 'list' }, recent.map(i => row(i.type, i.value)))]
      : [h('h2', {}, 'Pour essayer'), h('div', { class: 'list' }, EXAMPLES.map(x => row(...x)))]];
}
const row = (type, value, parent) => h('button', { onclick: () => go(type, value, parent) }, h('span', { class: 'k' }, TYPES[type]), h('span', { class: 'v' }, value));

// ---------- Résultats ----------
let run = 0;
const cache = new Map();
function ask(s, value, key) {
  if (!cache.has(key)) { const p = Promise.resolve().then(() => s.run(value)); cache.set(key, p); p.catch(() => cache.delete(key)); }
  return cache.get(key);
}
function rowsOf(rows, key) {
  return h('dl', {}, rows.map(([k, v, t]) => {
    const list = (Array.isArray(v) ? v : [v]).filter(x => x != null && x !== '').map(String);
    if (!list.length) return null;
    const draw = x => {
      if (t && TYPES[t]) return h('button', { class: 'hit', onclick: () => go(t, x, key) }, x);
      return safe(x) ? h('div', {}, out(x, x)) : h('div', {}, x);
    };
    const dd = h('dd', {}, list.slice(0, 10).map(draw));
    if (list.length > 10) dd.append(h('button', { class: 'more', onclick: ev => { ev.target.remove(); dd.append(...list.slice(10, 1000).map(draw)); } }, `Afficher les ${list.length}`));
    return h('div', {}, h('dt', {}, k), dd);
  }));
}
function card(name, r, key) {
  const img = safe(r.img) && h('img', { src: r.img, alt: '', referrerpolicy: 'no-referrer', onerror: ev => ev.target.remove() });
  return h('section', { class: 'card' }, h('div', { class: 'src' }, img, h('h3', {}, name), safe(r.url) && out(r.url, 'Ouvrir')), r.note && h('p', { class: 'mute' }, r.note), rowsOf(r.rows, key));
}
function results(type, value) {
  const id = ++run, key = type + ':' + value;
  record(type, value);
  const alts = detect(value);
  if (!alts.some(a => a.type === type)) alts.unshift({ type, value });
  const src = SOURCES[type].filter(s => !s.only || s.only(value));
  const bar = h('i'), state = h('p', { class: 'mute', role: 'status' }), found = h('div'), none = h('p', { class: 'mute' }), bad = h('div', { class: 'list' }), badBox = h('div', { hidden: true }, h('h2', {}, 'Pas de réponse'), bad);
  let done = 0, hits = 0; const empty = [];
  const slots = src.map(() => { const d = h('div'); found.append(d); return d; });
  const tick = () => {
    bar.style.transform = `scaleX(${done / src.length})`;
    const failed = bad.children.length;
    state.textContent = done < src.length ? `${done} source${done > 1 ? 's' : ''} sur ${src.length}…`
      : `${hits} résultat${hits > 1 ? 's' : ''} sur ${src.length} source${src.length > 1 ? 's' : ''}` + (failed ? `, ${failed} sans réponse` : '');
    none.textContent = empty.length ? 'Rien trouvé : ' + empty.join(', ') + '.' : '';
    badBox.hidden = !failed;
  };
  const start = (s, i) => ask(s, value, key + '|' + s.name).then(r => {
    const rows = r?.rows?.filter(x => x && (Array.isArray(x[1]) ? x[1].length : x[1] != null && x[1] !== ''));
    if (r && (rows?.length || r.url)) { hits++; slots[i].replaceChildren(card(s.name, { ...r, rows: rows || [] }, key)); } else empty.push(s.name);
  }, err => {
    const why = err.name === 'TimeoutError' ? 'Trop long à répondre' : err instanceof TypeError ? (navigator.onLine ? 'Site injoignable depuis l’app' : 'Pas de connexion internet') : err.message;
    const b = h('button', { class: 'fail', onclick: () => { b.remove(); done--; tick(); start(s, i); } }, h('span', { class: 'v' }, h('b', {}, s.name), h('span', {}, why)), 'Réessayer');
    bad.append(b);
  }).finally(() => { if (id === run) { done++; tick(); } });
  tick(); src.forEach(start);
  const l = links(type, value);
  return [h('div', { class: 'what' + (value.length > 34 ? ' long' : '') }, value),
    h('div', { class: 'chips', role: 'group', 'aria-label': 'Type d’information' }, alts.map(a => h('button', { 'aria-pressed': String(a.type === type), onclick: () => go(a.type, a.value) }, TYPES[a.type]))),
    h('div', { class: 'bar' }, bar), state, type === 'username' && h('p', { class: 'mute' }, 'Un même pseudo peut appartenir à des personnes différentes. Compare photo, bio et dates.'), found, none, badBox,
    l.length ? [h('h2', {}, 'À ouvrir toi-même'), h('p', { class: 'mute' }, type === 'username' ? 'Ces sites bloquent les vérifications automatiques. Le lien ne prouve pas que le compte existe, ni qu’il appartient à la même personne.' : 'La recherche est déjà remplie.'),
      h('div', { class: 'list' }, l.map(([n, u]) => out(u, n)))] : null];
}

// ---------- Analyser ----------
function tools() {
  const photo = h('div'), file = h('input', { type: 'file', id: 'file', accept: 'image/*', onchange: async () => {
    const f = file.files[0]; if (!f) return;
    photo.replaceChildren(h('p', { class: 'mute' }, 'Lecture de la photo…'));
    try {
      const buf = await f.arrayBuffer(), x = readExif(buf), url = URL.createObjectURL(f), tags = Object.entries(x.tags);
      const rows = [['Position', x.gps ? [`${x.gps.lat}, ${x.gps.lon}`] : 'Absente', x.gps && 'geo'], ...tags, ['Fichier', `${f.name}, ${(f.size / 1024).toFixed(0)} Ko`], ['Empreinte SHA-256', [await digest('SHA-256', buf)], 'hash']];
      photo.replaceChildren(card('Photo', { rows, note: tags.length || x.gps ? null : 'Aucune métadonnée. Les réseaux sociaux et messageries les effacent. Dans le sélecteur de photos, vérifie que la position est incluse (Options).' }),
        h('p', { class: 'mute' }, 'Pour retrouver l’origine de l’image, envoie-la à un de ces sites :'), h('div', { class: 'list' }, out('https://lens.google.com/upload', 'Google Lens'), out('https://tineye.com/', 'TinEye'), out('https://www.bing.com/visualsearch', 'Bing Images')));
      photo.querySelector('.src').prepend(h('img', { src: url, alt: '' }));
    } catch { photo.replaceChildren(h('p', {}, 'Cette photo est illisible. Essaie avec un autre fichier.')); }
    file.value = '';
  } });
  const pass = h('input', { type: 'password', autocomplete: 'off', 'aria-label': 'Mot de passe à vérifier', placeholder: 'Mot de passe' }), res = h('p', { role: 'status' });
  const check = async () => {
    if (!pass.value) return;
    res.textContent = 'Vérification…';
    try {
      const d = (await digest('SHA-1', pass.value)).toUpperCase(), r = await fetch('https://api.pwnedpasswords.com/range/' + d.slice(0, 5));
      if (!r.ok) throw 0;
      const n = +((await r.text()).split('\n').find(l => l.startsWith(d.slice(5)))?.split(':')[1] || 0);
      res.textContent = n ? `Ce mot de passe apparaît ${n.toLocaleString('fr-FR')} fois dans des fuites. Ne l’utilise plus.` : 'Absent des fuites connues.';
    } catch { res.textContent = 'Le service ne répond pas. Réessaie dans un instant.'; }
  };
  return [h('h1', {}, 'Analyser'), h('h2', {}, 'Une photo'), h('p', { class: 'mute' }, 'Lieu, date, appareil et logiciel cachés dans le fichier. La photo reste sur ton téléphone.'), file, h('label', { class: 'btn', for: 'file' }, 'Choisir une photo'), h('div', { style: 'height:12px' }), photo,
    h('h2', {}, 'Un texte'), h('p', { class: 'mute' }, 'Message suspect, en-têtes d’un mail, page copiée : toutes les pistes en sortent.'), h('a', { class: 'btn alt', href: '#/text' }, 'Coller un texte'),
    h('h2', {}, 'Un mot de passe'), h('p', { class: 'mute' }, 'Seuls 5 caractères de son empreinte sont envoyés, jamais le mot de passe.'), pass, h('div', { class: 'row2' }, h('button', { class: 'btn alt', onclick: check }, 'Vérifier s’il a fuité')), res];
}
function textTool() {
  const list = h('div'), box = h('textarea', { rows: 8, 'aria-label': 'Texte à analyser', placeholder: 'Colle le texte ici', autocapitalize: 'off', spellcheck: 'false', oninput: () => { draft = box.value; show(); } });
  box.value = draft;
  const show = () => {
    const x = extract(box.value);
    list.replaceChildren(...(!box.value.trim() ? [] : x.length ? [h('h2', {}, `${x.length} piste${x.length > 1 ? 's' : ''}`), h('div', { class: 'list' }, x.map(i => row(i.type, i.value)))] : [h('p', { class: 'mute' }, 'Aucune adresse, aucun numéro ni lien dans ce texte.')]));
  };
  show();
  return [h('h1', {}, 'Pistes dans un texte'), box, h('div', { style: 'height:12px' }), list];
}

// ---------- Dossiers ----------
function tree(c) {
  const r = [], seen = new Set();
  const walk = (p, d) => c.items.filter(i => (i.parent || null) === p && !seen.has(i.key)).forEach(i => { seen.add(i.key); r.push([i, d]); walk(i.key, d + 1); });
  walk(null, 0);
  return r;
}
function report(c) {
  return `# ${c.name}\n\n${c.notes ? c.notes + '\n\n' : ''}## Piste\n\n` + tree(c).map(([i, d]) => `${'  '.repeat(d)}- ${TYPES[i.type]} : ${i.value} (${new Date(i.at).toLocaleString('fr-FR')})`).join('\n') + '\n';
}
function cases() {
  const c = cur(), redraw = () => { save(); route(); };
  const name = h('input', { type: 'text', 'aria-label': 'Nom du dossier', onchange: () => { c.name = name.value.trim() || 'Sans nom'; redraw(); } }); name.value = c.name;
  const notes = h('textarea', { rows: 4, 'aria-label': 'Notes', placeholder: 'Notes', oninput: () => { c.notes = notes.value; save(); } }); notes.value = c.notes;
  const t = tree(c);
  return [h('h1', {}, 'Dossiers'),
    h('div', { class: 'chips', role: 'group', 'aria-label': 'Dossier actif' }, db.cases.map(x => h('button', { 'aria-pressed': String(x === c), onclick: () => { db.cur = x.id; redraw(); } }, x.name)),
      h('button', { onclick: () => { const id = Date.now(); db.cases.push({ id, name: 'Dossier ' + (db.cases.length + 1), notes: '', items: [] }); db.cur = id; redraw(); } }, 'Nouveau')),
    name, h('div', { style: 'height:10px' }), notes,
    h('h2', {}, 'La piste'),
    t.length ? h('ul', { class: 'trail' }, t.map(([i, d]) => h('li', { style: `--d:${Math.min(d, 6)}` }, h('a', { href: path(i.type, i.value) }, h('small', {}, TYPES[i.type]), i.value),
      h('button', { 'aria-label': `Retirer ${i.value}`, onclick: () => { c.items.forEach(x => { if (x.parent === i.key) x.parent = i.parent; }); c.items = c.items.filter(x => x !== i); redraw(); } }, '×'))))
      : h('p', { class: 'mute' }, 'Tes recherches s’ajoutent ici, reliées entre elles quand tu passes d’un résultat à l’autre.'),
    h('div', { class: 'row2' }, h('button', { class: 'btn', disabled: !t.length, onclick: async () => {
      const text = report(c);
      try { if (navigator.share) await navigator.share({ title: c.name, text }); else { await navigator.clipboard.writeText(text); toast('Dossier copié'); } } catch (x) { if (x.name !== 'AbortError') toast('Le partage a échoué'); }
    } }, 'Partager'), h('button', { class: 'btn alt', onclick: () => { if (!confirm(`Supprimer « ${c.name} » ?`)) return; db.cases = db.cases.filter(x => x !== c); if (!db.cases.length) db.cases = [{ id: Date.now(), name: 'Premier dossier', notes: '', items: [] }]; db.cur = db.cases[0].id; redraw(); } }, 'Supprimer')),
    h('p', { class: 'mute' }, 'Les dossiers restent sur ce téléphone. Chaque recherche est envoyée aux sites interrogés, qui voient ton adresse IP.')];
}

// ---------- Navigation ----------
function route() {
  const p = location.hash.split('/'); let tab = 'search', body;
  run++;
  if (p[1] === 's' && SOURCES[p[2]] && p[3]) { let v; try { v = decodeURIComponent(p.slice(3).join('/')); } catch { v = p[3]; } body = results(p[2], v); }
  else if (p[1] === 'tools') { tab = 'tools'; body = tools(); }
  else if (p[1] === 'text') { tab = 'tools'; body = textTool(); }
  else if (p[1] === 'case') { tab = 'case'; body = cases(); }
  else body = home();
  view.replaceChildren(...body.flat(3).filter(Boolean));
  document.querySelectorAll('nav a').forEach(a => a.dataset.tab === tab ? a.setAttribute('aria-current', 'page') : a.removeAttribute('aria-current'));
  scrollTo(0, 0);
}
addEventListener('hashchange', route);
route();
if ('serviceWorker' in navigator) navigator.serviceWorker.register('sw.js').catch(() => {});
