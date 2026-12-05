/* ADC Lab — compteur d'usage sans donnée personnelle.
   Reçoit uniquement { t: 'chapitre'|'cours'|'outil', id } : aucune adresse IP, aucun cookie, aucun identifiant de personne n'est lu ni stocké.
   Les compteurs sont des totaux par mois, dans un Durable Object « Compteur » (les anciens totaux du KV « STATS » restent lus). Seuls les chapitres de la référence officielle et les outils connus sont comptés. */
const OUTILS = ['ciqual', 'calculateur', 'ration', 'tableaux', 'competences'];
let REF = { t: 0, chap: null };

const chapId = p => { const s = p.split('/'); return s.length >= 3 ? s[0] + '/' + s[1] : null; };

/* ===== Référence officielle des fichiers (outil « Vérification ») =====
   Enregistrée dans le KV « STATS » sous les clés « ref|... » (jamais lues par les statistiques).
   Lecture publique ; écriture réservée aux éditeurs (code d'accès = secret EDITOR_KEY, à défaut STATS_TOKEN). */
const REF_HIST = 10;
const cleEditeur = env => env.EDITOR_KEY || env.STATS_TOKEN || '';
async function sha256(t) { return new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(t))); }
/* Cloudflare Access (v1.0) : quand ACCESS_TEAM (nom d'équipe Zero Trust) et ACCESS_AUD (identifiant de l'application) sont définis,
   une personne connectée par Access (cookie CF_Authorization ou en-tête) est reconnue ; la signature du jeton est vérifiée ici.
   Rôle « admin » si son adresse figure dans ADMIN_EMAILS (séparées par des virgules), sinon « editeur ». */
let JWKS = { t: 0, k: null };
const b64u = s => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/').padEnd(Math.ceil(s.length / 4) * 4, '=')), c => c.charCodeAt(0));
async function acces(req, env) {
  if (!env.ACCESS_TEAM || !env.ACCESS_AUD) return null;
  let tok = req.headers.get('cf-access-jwt-assertion');
  if (!tok) { const m = /(?:^|;\s*)CF_Authorization=([^;]+)/.exec(req.headers.get('cookie') || ''); tok = m && m[1]; }
  if (!tok) return null;
  const p = tok.split('.'); if (p.length !== 3) return null;
  try {
    const dec = x => JSON.parse(new TextDecoder().decode(b64u(x)));
    const h = dec(p[0]), c = dec(p[1]);
    if (h.alg !== 'RS256') return null;
    const iss = 'https://' + env.ACCESS_TEAM + '.cloudflareaccess.com';
    if (c.iss !== iss || !(Array.isArray(c.aud) ? c.aud : [c.aud]).includes(env.ACCESS_AUD) || !c.exp || c.exp * 1000 < Date.now()) return null;
    if (!JWKS.k || Date.now() - JWKS.t > 3600000) { const r = await fetch(iss + '/cdn-cgi/access/certs'); if (!r.ok) return null; JWKS = { t: Date.now(), k: (await r.json()).keys }; }
    const jwk = JWKS.k.find(x => x.kid === h.kid); if (!jwk) return null;
    const key = await crypto.subtle.importKey('jwk', jwk, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']);
    if (!await crypto.subtle.verify('RSASSA-PKCS1-v1_5', key, b64u(p[2]), new TextEncoder().encode(p[0] + '.' + p[1]))) return null;
    const email = String(c.email || '').toLowerCase();
    const adm = (env.ADMIN_EMAILS || '').toLowerCase().split(/[\s,;]+/).filter(Boolean);
    return { email, role: adm.includes(email) ? 'admin' : 'editeur' };
  } catch (e) { return null; }
}
/* Routes /api/ed/... : « etat » (publique : Access est-il actif ?), « whoami » (qui suis-je ?), « connexion » (protégée par Access : renvoie vers le site). */
async function edRoute(req, env, u) {
  const sub = u.pathname.slice('/api/ed/'.length);
  if (sub === 'etat') return json({ access: !!(env.ACCESS_TEAM && env.ACCESS_AUD) });
  if (sub === 'whoami') { const a = await acces(req, env); return json(a ? { ok: true, email: a.email, role: a.role } : { ok: false }); }
  if (sub === 'connexion') { const a = await acces(req, env); return a ? new Response(null, { status: 302, headers: { Location: '/#editeur' } }) : new Response('Connexion requise', { status: 403 }); }
  return new Response(null, { status: 404 });
}
async function editeurOk(req, env) {
  const ac = await acces(req, env);
  if (ac && ac.role === 'admin') return true;
  const k = cleEditeur(env);
  const a = (req.headers.get('authorization') || '').replace(/^Bearer\s+/i, '');
  if (!k || !a) { await new Promise(r => setTimeout(r, 400)); return false; }
  const [x, y] = [await sha256(a), await sha256(k)];
  let d = 0; for (let i = 0; i < x.length; i++) d |= x[i] ^ y[i];
  if (d !== 0) await new Promise(r => setTimeout(r, 400));
  return d === 0;
}
const refValide = j => {
  if (!j || typeof j !== 'object' || !j.fichiers || typeof j.fichiers !== 'object') return false;
  const e = Object.entries(j.fichiers);
  if (e.length > 5000) return false;
  const hex = /^[0-9a-f]{8,64}$/;
  return e.every(([p, o]) => typeof p === 'string' && p.length <= 300 && o && hex.test(o.h) && Array.isArray(o.a || []) && (o.a || []).length <= 10 && (o.a || []).every(x => hex.test(x)));
};
async function refCourante(env) {
  if (!env.STATS) return null;
  const t = await env.STATS.get('ref|cur');
  return t ? JSON.parse(t) : null;
}
async function refRoute(req, env, u) {
  if (!env.STATS) return json({ err: 'off' }, 503);
  const sub = u.pathname.slice('/api/ref'.length);
  if (sub === '' && req.method === 'GET') {
    const r = await refCourante(env);
    return r ? json(r) : json({ err: 'absente' }, 404);
  }
  if (!await editeurOk(req, env)) return json({ err: 'auth' }, 401);
  if (sub === '/hist' && req.method === 'GET') {
    const l = await env.STATS.list({ prefix: 'ref|h|' });
    const out = [];
    for (const k of l.keys) { const j = JSON.parse(await env.STATS.get(k.name) || 'null'); if (j) out.push({ id: k.name.slice(6), date: j.date, n: Object.keys(j.fichiers).length }); }
    return json({ hist: out.sort((a, b) => b.date - a.date), cur: (await refCourante(env) || {}).date || null });
  }
  if (sub === '' && req.method === 'POST') {
    if (+(req.headers.get('content-length') || 0) > 1500000) return json({ err: 'taille' }, 413);
    let b; try { b = await req.json(); } catch (e) { return json({ err: 'json' }, 400); }
    if (!refValide(b)) return json({ err: 'format' }, 400);
    const nouvelle = JSON.stringify({ version: 1, date: Date.now(), fichiers: b.fichiers });
    const date = JSON.parse(nouvelle).date;
    await env.STATS.put('ref|h|' + String(date), nouvelle);
    await env.STATS.put('ref|cur', nouvelle);
    const l = (await env.STATS.list({ prefix: 'ref|h|' })).keys.map(k => k.name).sort();
    for (const n of l.slice(0, Math.max(0, l.length - REF_HIST))) await env.STATS.delete(n);
    REF = { t: 0, chap: null };
    return json({ ok: 1, date, n: Object.keys(b.fichiers).length });
  }
  if (sub === '/restaurer' && req.method === 'POST') {
    let b; try { b = await req.json(); } catch (e) { return json({ err: 'json' }, 400); }
    const t = typeof b.id === 'string' && /^\d{10,}$/.test(b.id) ? await env.STATS.get('ref|h|' + b.id) : null;
    if (!t) return json({ err: 'absente' }, 404);
    await env.STATS.put('ref|cur', t);
    REF = { t: 0, chap: null };
    return json({ ok: 1, date: JSON.parse(t).date });
  }
  return json({ err: 'route' }, 404);
}

async function chapitresOfficiels(env, origin) {
  if (REF.chap && Date.now() - REF.t < 600000) return REF.chap;
  try {
    let j = await refCourante(env);
    if (!j) {
      const r = await env.ASSETS.fetch(new Request(origin + '/reference.json'));
      if (!r.ok) throw 0;
      j = await r.json();
    }
    REF = { t: Date.now(), chap: new Set(Object.keys(j.fichiers || {}).map(chapId).filter(Boolean)) };
  } catch (e) { REF = { t: Date.now(), chap: new Set() }; }
  return REF.chap;
}


/* ===== Protection (v0.16) =====
   - Limites de débit en mémoire seulement : une empreinte de l'adresse IP (jamais l'adresse) est gardée au plus une heure, sans écriture sur disque.
   - En-têtes de sécurité sur toutes les réponses. */
const ipHash = async req => {
  const ip = req.headers.get('cf-connecting-ip') || 'local';
  return Array.from((await sha256('adc|' + ip)).slice(0, 8), b => b.toString(16).padStart(2, '0')).join('');
};
const SEC = {
  'x-content-type-options': 'nosniff',
  'referrer-policy': 'strict-origin-when-cross-origin',
  'strict-transport-security': 'max-age=31536000',
  'permissions-policy': 'camera=(), microphone=(), geolocation=(), payment=()',
  'x-frame-options': 'SAMEORIGIN',
  'content-security-policy': "frame-ancestors 'self'; base-uri 'self'; form-action 'self'; object-src 'self' blob:"
};
const securise = res => {
  const r = new Response(res.body, res);
  for (const k in SEC) r.headers.set(k, SEC[k]);
  return r;
};
const LOCAL = new Map(); // limiteur local à l'instance : { clé -> [horodatages] }
const limite = (cle, max, fenetre) => {
  const now = Date.now();
  if (LOCAL.size > 5000) for (const [k, v] of LOCAL) if (!v.length || now - v[v.length - 1] > 3600000) LOCAL.delete(k);
  const l = (LOCAL.get(cle) || []).filter(t => now - t < fenetre);
  if (l.length >= max) { LOCAL.set(cle, l); return false; }
  l.push(now); LOCAL.set(cle, l); return true;
};
const trop = () => new Response(JSON.stringify({ err: 'rate' }), { status: 429, headers: { 'content-type': 'application/json', 'cache-control': 'no-store', 'retry-after': '60' } });

const json = (o, s = 200) => new Response(JSON.stringify(o), { status: s, headers: { 'content-type': 'application/json', 'cache-control': 'no-store' } });


/* ===== Sessions de groupe (exercice de ration) =====
   Un Durable Object par session. Données conservées 7 jours puis effacées (alarme).
   Aucune adresse IP ni cookie : seulement pseudo, sujet, temps, score et copie. */
const DUREE = 7 * 24 * 3600 * 1000, MAXP = 60, MAXCOPY = 300000;
const ALPHA = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789';
const rnd = n => { const a = new Uint8Array(n); crypto.getRandomValues(a); return a; };
const mkCode = () => Array.from(rnd(6), b => ALPHA[b % ALPHA.length]).join('');
const mkId = n => Array.from(rnd(n), b => ALPHA[b % ALPHA.length]).join('');
const cleanPseudo = p => {
  p = String(p == null ? '' : p).replace(/[\u0000-\u001f<>]/g, '').replace(/\s+/g, ' ').trim().slice(0, 20);
  if (!p || /https?:|www\.|@|\.(com|fr|net|org|io|eu|me)\b/i.test(p)) return null;
  return p;
};

/* ===== Compteur d'usage (Durable Object, remplace les écritures KV limitées à 1 000 par jour) ===== */
export class Compteur {
  constructor(ctx) { this.ctx = ctx; }
  async fetch(req) {
    const u = new URL(req.url);
    if (u.pathname === '/inc') {
      const k = u.searchParams.get('k') || '';
      if (!k || k.length > 300) return new Response(null, { status: 400 });
      const n = (await this.ctx.storage.get(k)) || 0;
      await this.ctx.storage.put(k, n + 1);
      return new Response(null, { status: 204 });
    }
    if (u.pathname === '/dump') return json(Object.fromEntries(await this.ctx.storage.list()));
    return new Response(null, { status: 404 });
  }
}

/* ===== Limiteur de création de sessions : en mémoire, sans stockage (une instance unique) ===== */
export class Limiteur {
  constructor(ctx) { this.ctx = ctx; this.m = new Map(); }
  async fetch(req) {
    const u = new URL(req.url), k = u.searchParams.get('k') || '', max = +u.searchParams.get('max') || 10, w = +u.searchParams.get('w') || 3600000, now = Date.now();
    if (this.m.size > 5000) for (const [a, v] of this.m) if (!v.length || now - v[v.length - 1] > 3600000) this.m.delete(a);
    const l = (this.m.get(k) || []).filter(t => now - t < w);
    if (l.length >= max) { this.m.set(k, l); return new Response(null, { status: 429 }); }
    l.push(now); this.m.set(k, l); return new Response(null, { status: 204 });
  }
}

export class Session {
  constructor(ctx, env) { this.ctx = ctx; }
  async fetch(req) {
    const u = new URL(req.url), act = u.pathname.slice(1);
    let b = {}; if (req.method === 'POST') { try { b = await req.json(); } catch (e) { return json({ err: 'json' }, 400); } }
    const st = this.ctx.storage;
    let m = await st.get('m');
    if (act === 'init') {
      if (m) return json({ err: 'exists' }, 409);
      const p = cleanPseudo(b.pseudo); if (!p) return json({ err: 'pseudo' }, 400);
      const pid = mkId(8), key = mkId(16), now = Date.now();
      m = { created: now, status: 'lobby', org: pid, parts: { [pid]: { p, k: key } }, opts: null, t0: 0 };
      await st.put('m', m); await st.setAlarm(now + DUREE);
      return json({ pid, key, now, exp: now + DUREE });
    }
    if (!m) return json({ err: 'absent' }, 404);
    const now = Date.now(), pub = () => Object.entries(m.parts).map(([pid, x]) => ({ pid, p: x.h ? '(pseudo masqué)' : x.p, s: !!x.s, t: x.t || '', c: x.c || '', n: x.n == null ? -1 : x.n }));
    const auth = pid => m.parts[pid] && m.parts[pid].k === b.key;
    const isOrg = () => auth(m.org);
    if (act === 'state') {
      const pid = u.searchParams.get('pid');
      if (pid && !m.parts[pid]) return json({ err: 'kicked' }, 403);
      return json({ status: m.status, now, t0: m.t0, opts: m.opts, org: m.org, parts: pub(), exp: m.created + DUREE });
    }
    if (act === 'join') {
      if (b.pid && m.parts[b.pid] && m.parts[b.pid].k === b.key) return json({ pid: b.pid, key: b.key, now, exp: m.created + DUREE });
      if (m.status === 'ended') return json({ err: 'ended' }, 410);
      if (Object.keys(m.parts).length >= MAXP) return json({ err: 'full' }, 429);
      let p = cleanPseudo(b.pseudo); if (!p) return json({ err: 'pseudo' }, 400);
      const used = new Set(Object.values(m.parts).map(x => x.p.toLowerCase()));
      if (used.has(p.toLowerCase())) { let k = 2; while (used.has((p.slice(0, 16) + ' (' + k + ')').toLowerCase())) k++; p = p.slice(0, 16) + ' (' + k + ')'; }
      const pid = mkId(8), key = mkId(16);
      m.parts[pid] = { p, k: key }; await st.put('m', m);
      return json({ pid, key, now, pseudo: p, exp: m.created + DUREE });
    }
    if (act === 'start') {
      if (!isOrg()) return json({ err: 'auth' }, 403);
      if (m.status !== 'lobby') return json({ now, t0: m.t0, status: m.status });
      const o = { cfg: b.cfg, chrono: ['down', 'up', 'none'].includes(b.chrono) ? b.chrono : 'down', dur: Math.max(60, Math.min(14400, +b.dur || 1800)), h100: !!b.h100 };
      if (!o.cfg || typeof o.cfg !== 'object' || JSON.stringify(o.cfg).length > 20000) return json({ err: 'cfg' }, 400);
      m.opts = o; m.status = 'running'; m.t0 = now; await st.put('m', m);
      return json({ now, t0: m.t0, status: m.status });
    }
    if (act === 'end') {
      if (!isOrg()) return json({ err: 'auth' }, 403);
      if (m.status !== 'ended') { m.status = 'ended'; m.tend = now; await st.put('m', m); }
      return json({ now, status: m.status });
    }
    if (act === 'kick') {
      if (!isOrg()) return json({ err: 'auth' }, 403);
      if (b.pid && b.pid !== m.org && m.parts[b.pid]) { delete m.parts[b.pid]; await st.delete('r:' + b.pid); await st.put('m', m); }
      return json({ ok: 1 });
    }
    if (act === 'result') {
      if (!auth(b.pid)) return json({ err: 'auth' }, 403);
      if (m.status === 'lobby') return json({ err: 'lobby' }, 409);
      const copy = JSON.stringify(b.copy || null);
      if (copy.length > MAXCOPY) return json({ err: 'size' }, 413);
      const x = m.parts[b.pid];
      x.s = 1; x.t = String(b.t || '').slice(0, 20); x.c = String(b.c || '').slice(0, 10); x.n = Number.isFinite(+b.n) ? +b.n : -1;
      await st.put('r:' + b.pid, copy); await st.put('m', m);
      return json({ ok: 1 });
    }
    if (act === 'report') {
      if (!auth(b.pid)) return json({ err: 'auth' }, 403);
      const t = b.target, motif = ['pseudo', 'contenu', 'autre'].includes(b.motif) ? b.motif : 'autre';
      if (!t || t === b.pid || !m.parts[t]) return json({ err: 'cible' }, 404);
      m.rep = m.rep || {}; const r = (m.rep[t] = m.rep[t] || {});
      const nouveau = !r[b.pid]; r[b.pid] = motif;
      const n = Object.keys(r).length;
      if (n >= 3) m.parts[t].h = 1; // 3 signalements distincts : le pseudo est masqué
      await st.put('m', m);
      return json({ ok: 1, nouveau, n, p: m.parts[t].p, motifs: Object.values(r) });
    }
    if (act === 'purge') { await st.deleteAlarm(); await st.deleteAll(); return json({ ok: 1 }); }
    if (act === 'copy') {
      const pid = u.searchParams.get('pid');
      if (!m.parts[pid] || !m.parts[pid].s) return json({ err: 'absent' }, 404);
      if (m.parts[pid].h) return json({ err: 'masque' }, 403);
      const c = await st.get('r:' + pid);
      return new Response('{"p":' + JSON.stringify(m.parts[pid].p) + ',"copy":' + (c || 'null') + '}', { headers: { 'content-type': 'application/json', 'cache-control': 'no-store' } });
    }
    return json({ err: 'act' }, 404);
  }
  async alarm() { await this.ctx.storage.deleteAll(); }
}

async function groupe(req, env, u) {
  if (!env.SESSIONS) return json({ err: 'off' }, 503);
  const seg = u.pathname.split('/').filter(Boolean); // api, g, [CODE, action]
  const call = (code, act, init) => env.SESSIONS.get(env.SESSIONS.idFromName(code)).fetch(new Request('https://do/' + act + u.search, init));
  const ih = await ipHash(req);
  if (seg.length === 2) {
    if (req.method !== 'POST') return new Response(null, { status: 405 });
    if (!limite('g|' + ih, 3000, 60000)) return trop();
    if (env.LIMITEUR) { const lr = await env.LIMITEUR.get(env.LIMITEUR.idFromName('creation')).fetch(new Request('https://do/x?k=c|' + ih + '&max=10&w=3600000')); if (lr.status === 429) return trop(); }
    const body = await req.text();
    for (let i = 0; i < 6; i++) {
      const code = mkCode(), r = await call(code, 'init', { method: 'POST', body });
      if (r.status === 409) continue;
      if (!r.ok) return new Response(r.body, { status: r.status, headers: r.headers });
      const j = await r.json(); j.code = code; return json(j);
    }
    return json({ err: 'code' }, 500);
  }
  const code = (seg[2] || '').toUpperCase(), act = seg[3];
  if (!/^[A-Z2-9]{6}$/.test(code) || !['state', 'join', 'start', 'end', 'kick', 'result', 'copy', 'report', 'purge'].includes(act)) return json({ err: 'route' }, 404);
  const post = req.method === 'POST';
  if (act === 'purge') {
    if (!post) return new Response(null, { status: 405 });
    if (!await editeurOk(req, env)) return new Response(null, { status: 401 });
    const rp = await call(code, 'purge', { method: 'POST', body: '{}' });
    return new Response(rp.body, { status: rp.status, headers: { 'content-type': 'application/json', 'cache-control': 'no-store' } });
  }
  if (!limite('g|' + ih, 3000, 60000)) return trop();
  if (post && (act === 'join' || act === 'report') && !limite(act + '|' + ih, act === 'join' ? 240 : 20, 3600000)) return trop();
  if (post && act === 'result' && +(req.headers.get('content-length') || 0) > 400000) return json({ err: 'size' }, 413);
  const txt = post ? await req.text() : '';
  const r = await call(code, act, post ? { method: 'POST', body: txt } : { method: 'GET' });
  if (act === 'report' && r.ok) {
    const j = await r.json();
    if (j.nouveau && env.STATS) {
      let b = {}; try { b = JSON.parse(txt); } catch (e) {}
      const t = Date.now();
      await env.STATS.put('sig|' + code + '|' + String(b.target || '').slice(0, 12), JSON.stringify({ code, p: j.p, n: j.n, motifs: j.motifs, t }), { expirationTtl: 30 * 86400 });
    }
    return json({ ok: 1, n: j.n });
  }
  return new Response(r.body, { status: r.status, headers: { 'content-type': 'application/json', 'cache-control': 'no-store' } });
}

/* ===== Diagnostics envoyés par les utilisateurs (v0.19) =====
   Dépôt public limité (5 par heure et par adresse, empreinte en mémoire seulement ; 200 Ko au plus).
   Stockage KV « STATS », clés « diag|<date>|<ref> », effacées au bout de 60 jours. Lecture et effacement réservés aux éditeurs. */
const DIAG_TTL = 60 * 86400, DIAG_MAX = 200000;
async function diagRoute(req, env, u) {
  if (!env.STATS) return json({ err: 'off' }, 503);
  const sub = u.pathname.slice('/api/diag'.length);
  if (sub === '' && req.method === 'POST') {
    const ih = await ipHash(req);
    if (!limite('d|' + ih, 5, 3600000)) return trop();
    if (env.LIMITEUR) { const lr = await env.LIMITEUR.get(env.LIMITEUR.idFromName('creation')).fetch(new Request('https://do/x?k=d|' + ih + '&max=5&w=3600000')); if (lr.status === 429) return trop(); }
    if (+(req.headers.get('content-length') || 0) > DIAG_MAX + 2000) return json({ err: 'taille' }, 413);
    let b; try { b = await req.json(); } catch (e) { return json({ err: 'json' }, 400); }
    const txt = typeof b.txt === 'string' ? b.txt : '';
    if (!txt || txt.length > DIAG_MAX || !txt.startsWith('ADC Lab')) return json({ err: 'format' }, 400);
    const resume = String(b.resume || '').replace(/[\u0000-\u001f<>]/g, '').slice(0, 160);
    const id = 'D-' + mkId(6), t = Date.now();
    await env.STATS.put('diag|' + t + '|' + id, txt, { expirationTtl: DIAG_TTL, metadata: { t, id, resume, n: txt.length } });
    return json({ ok: 1, id });
  }
  if (!await editeurOk(req, env)) return json({ err: 'auth' }, 401);
  if (sub === '' && req.method === 'GET') {
    const out = []; let cursor;
    do { const l = await env.STATS.list({ prefix: 'diag|', cursor }); for (const k of l.keys) if (k.metadata) out.push(k.metadata); cursor = l.list_complete ? null : l.cursor; } while (cursor);
    return json({ diagnostics: out.sort((a, b) => b.t - a.t) });
  }
  const cle = async id => { if (!/^D-[A-Z2-9]{6}$/.test(id || '')) return null; const l = await env.STATS.list({ prefix: 'diag|' }); const k = l.keys.find(x => x.name.endsWith('|' + id)); return k ? k.name : null; };
  if (sub === '/effacer' && req.method === 'POST') {
    let b = {}; try { b = await req.json(); } catch (e) {}
    const k = await cle(b.id); if (k) await env.STATS.delete(k);
    return json({ ok: 1 });
  }
  if (sub.startsWith('/') && req.method === 'GET') {
    const k = await cle(decodeURIComponent(sub.slice(1)));
    const v = k ? await env.STATS.get(k) : null;
    if (v == null) return json({ err: 'absent' }, 404);
    return new Response(v, { headers: { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store' } });
  }
  return json({ err: 'route' }, 404);
}

async function traite(req, env) {
    const u = new URL(req.url);
    if (u.pathname === '/api/c') {
      if (req.method !== 'POST') return new Response(null, { status: 405 });
      let b; try { b = await req.json(); } catch (e) { return new Response(null, { status: 400 }); }
      const t = b && b.t, id = b && b.id;
      if (!['chapitre', 'cours', 'outil'].includes(t) || typeof id !== 'string' || id.length > 150) return new Response(null, { status: 400 });
      if (t === 'outil' ? !OUTILS.includes(id) : !(await chapitresOfficiels(env, u.origin)).has(id)) return new Response(null, { status: 204 });
      const key = new Date().toISOString().slice(0, 7) + '|' + t + '|' + id;
      if (!limite('c|' + await ipHash(req), 600, 60000)) return new Response(null, { status: 204 });
      if (env.COMPTEUR) await env.COMPTEUR.get(env.COMPTEUR.idFromName('total')).fetch(new Request('https://do/inc?k=' + encodeURIComponent(key)));
      else if (env.STATS) { const n = parseInt(await env.STATS.get(key), 10) || 0; await env.STATS.put(key, String(n + 1)); }
      return new Response(null, { status: 204 });
    }
    if (u.pathname === '/api/g' || u.pathname.startsWith('/api/g/')) return groupe(req, env, u);
    if (u.pathname.startsWith('/api/ed/')) return edRoute(req, env, u);
    if (u.pathname === '/api/ref' || u.pathname.startsWith('/api/ref/')) return refRoute(req, env, u);
    if (u.pathname === '/api/diag' || u.pathname.startsWith('/api/diag/')) return diagRoute(req, env, u);
    if (u.pathname === '/api/stats') {
      if (!cleEditeur(env) || !env.STATS) return new Response(null, { status: 404 });
      if (!await editeurOk(req, env)) return new Response(null, { status: 401 });
      const out = {}; let cursor;
      do {
        const l = await env.STATS.list({ cursor, prefix: '20' });
        for (const k of l.keys) {
          const [m, t, ...r] = k.name.split('|');
          const v = parseInt(await env.STATS.get(k.name), 10) || 0;
          ((out[m] = out[m] || {})[t] = out[m][t] || {})[r.join('|')] = v;
        }
        cursor = l.list_complete ? null : l.cursor;
      } while (cursor);
      if (env.COMPTEUR) {
        const d = await (await env.COMPTEUR.get(env.COMPTEUR.idFromName('total')).fetch(new Request('https://do/dump'))).json();
        for (const [k, v] of Object.entries(d)) {
          const [m, t, ...r] = k.split('|'), nom = r.join('|');
          ((out[m] = out[m] || {})[t] = out[m][t] || {})[nom] = (out[m][t][nom] || 0) + (+v || 0);
        }
      }
      return json({ mois: out });
    }
    if (u.pathname === '/api/sig' || u.pathname === '/api/sig/effacer') {
      if (!cleEditeur(env) || !env.STATS) return new Response(null, { status: 404 });
      if (!await editeurOk(req, env)) return new Response(null, { status: 401 });
      if (u.pathname === '/api/sig/effacer') {
        if (req.method !== 'POST') return new Response(null, { status: 405 });
        let b = {}; try { b = await req.json(); } catch (e) {}
        if (typeof b.id === 'string' && b.id.startsWith('sig|')) await env.STATS.delete(b.id);
        return json({ ok: 1 });
      }
      const l = await env.STATS.list({ prefix: 'sig|' }), out = [];
      for (const k of l.keys) { try { out.push(Object.assign({ id: k.name }, JSON.parse(await env.STATS.get(k.name)))); } catch (e) {} }
      return json({ signalements: out.sort((x, y) => (y.t || 0) - (x.t || 0)) });
    }
    return env.ASSETS.fetch(req);
}

export default {
  async fetch(req, env) {
    // Ancienne adresse (workers.dev) : redirection permanente vers le site officiel.
    const u = new URL(req.url);
    if (u.hostname.endsWith('.workers.dev')) return Response.redirect('https://adc-lab.app' + u.pathname + u.search, 308);
    return securise(await traite(req, env));
  }
};
