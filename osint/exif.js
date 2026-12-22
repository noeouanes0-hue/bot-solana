// Lecture des métadonnées d'une photo (JPEG, PNG, HEIC), entièrement sur l'appareil.
const TAGS = {
  0x010f: 'Marque', 0x0110: 'Modèle', 0x0131: 'Logiciel', 0x013b: 'Auteur', 0x8298: 'Copyright', 0x0132: 'Modifiée le', 0x010e: 'Description',
  0x9003: 'Prise le', 0x9010: 'Fuseau horaire', 0xa434: 'Objectif', 0xa431: 'Numéro de série', 0xa430: 'Propriétaire', 0x829a: 'Exposition',
  0x829d: 'Ouverture', 0x8827: 'ISO', 0xa405: 'Focale (éq. 35 mm)',
};
function findTiff(b) {
  if (b[0] === 0xff && b[1] === 0xd8) {
    for (let i = 2; i + 4 < b.length && b[i] === 0xff;) {
      const len = b[i + 2] << 8 | b[i + 3];
      if (b[i + 1] === 0xe1 && String.fromCharCode(...b.slice(i + 4, i + 8)) === 'Exif') return i + 10;
      if (b[i + 1] === 0xda || len < 2) break;
      i += 2 + len;
    }
    return -1;
  }
  if (b[0] === 0x89 && b[1] === 0x50) {
    const v = new DataView(b.buffer, b.byteOffset, b.byteLength);
    for (let i = 8; i + 12 <= b.length;) {
      const len = v.getUint32(i);
      if (String.fromCharCode(...b.slice(i + 4, i + 8)) === 'eXIf') return i + 8;
      i += 12 + len;
    }
    return -1;
  }
  for (let i = 0; i + 14 < b.length; i++)
    if (b[i] === 0x45 && b[i + 1] === 0x78 && b[i + 2] === 0x69 && b[i + 3] === 0x66 && !b[i + 4] && !b[i + 5]
      && (b[i + 6] === 0x4d || b[i + 6] === 0x49) && b[i + 6] === b[i + 7]) return i + 6;
  return -1;
}
export function readExif(buffer) {
  const b = new Uint8Array(buffer), base = findTiff(b), out = { tags: {} };
  if (base < 0) return out;
  try {
    const v = new DataView(b.buffer, b.byteOffset + base), le = v.getUint16(0) === 0x4949;
    const u16 = o => v.getUint16(o, le), u32 = o => v.getUint32(o, le);
    const SIZE = [0, 1, 1, 2, 4, 8, 1, 1, 2, 4, 8, 4, 8];
    const ifd = off => {
      const r = {}, n = u16(off);
      for (let i = 0; i < n; i++) {
        const e = off + 2 + i * 12, type = u16(e + 2), cnt = u32(e + 4), sz = (SIZE[type] || 1) * cnt;
        if (cnt > 4096) continue;
        const p = sz > 4 ? u32(e + 8) : e + 8;
        try {
          if (type === 2) r[u16(e)] = new TextDecoder().decode(b.slice(base + p, base + p + cnt)).replace(/\0.*$/s, '').trim();
          else {
            const a = [];
            for (let k = 0; k < cnt; k++) {
              if (type === 3) a.push(u16(p + k * 2));
              else if (type === 4) a.push(u32(p + k * 4));
              else if (type === 5) a.push(u32(p + k * 8) / u32(p + k * 8 + 4));
              else if (type === 10) a.push(v.getInt32(p + k * 8, le) / v.getInt32(p + k * 8 + 4, le));
              else a.push(v.getUint8(p + k));
            }
            r[u16(e)] = cnt === 1 ? a[0] : a;
          }
        } catch { /* champ tronqué */ }
      }
      return r;
    };
    const main = ifd(u32(4)), exif = main[0x8769] ? ifd(main[0x8769]) : {}, g = main[0x8825] ? ifd(main[0x8825]) : {};
    const all = { ...main, ...exif };
    for (const [id, label] of Object.entries(TAGS)) {
      let x = all[id];
      if (x === undefined || x === '' || (Array.isArray(x) && !x.length)) continue;
      if (id == 0x829a) x = x < 1 ? `1/${Math.round(1 / x)} s` : `${x} s`;
      if (id == 0x829d) x = 'f/' + (+x).toFixed(1);
      if (id == 0xa405) x += ' mm';
      if (id == 0x9003 || id == 0x0132) x = String(x).replace(/^(\d{4}):(\d\d):(\d\d)/, '$3/$2/$1');
      out.tags[label] = String(x);
    }
    if (Array.isArray(g[2]) && Array.isArray(g[4])) {
      const d = a => a[0] + (a[1] || 0) / 60 + (a[2] || 0) / 3600;
      const lat = d(g[2]) * (g[1] === 'S' ? -1 : 1), lon = d(g[4]) * (g[3] === 'W' ? -1 : 1);
      if (isFinite(lat) && isFinite(lon) && (lat || lon)) out.gps = { lat: +lat.toFixed(6), lon: +lon.toFixed(6) };
      if (typeof g[6] === 'number' && isFinite(g[6])) out.tags['Altitude'] = Math.round(g[6]) * (g[5] === 1 ? -1 : 1) + ' m';
      if (typeof g[17] === 'number' && isFinite(g[17])) out.tags['Direction visée'] = Math.round(g[17]) + '°';
    }
  } catch { /* métadonnées illisibles */ }
  return out;
}
