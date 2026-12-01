// Smoczek API — accounts, sync, admin, rating. Node http + pg + bcryptjs.
import http from 'node:http';
import crypto from 'node:crypto';
import pg from 'pg';
import bcrypt from 'bcryptjs';

const PORT = process.env.PORT || 10000;
const ORIGINS = (process.env.ALLOWED_ORIGINS || 'https://tender-castle-x6b9.here.now,http://127.0.0.1:8765,http://localhost:8765').split(',');
const ADMIN_EMAIL = (process.env.ADMIN_EMAIL || '').toLowerCase();
const ADMIN_PW_HASH = process.env.ADMIN_PW_HASH || '';
const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL, max: 5, ssl: process.env.DATABASE_URL?.includes('sslmode') ? { rejectUnauthorized: false } : undefined });
const SCH = process.env.DB_SCHEMA || 'smoczek';
const sq = t => SCH === 'smoczek' ? t : t.replace(/\bsmoczek\b/g, SCH);
const q = (text, params) => pool.query(sq(text), params);

const SCHEMA = `
create schema if not exists smoczek;
create table if not exists smoczek.users (
  id serial primary key, email text unique not null, pw_hash text not null, nick text unique not null,
  is_admin boolean not null default false, nick_changes int not null default 0, avatar text, glow text default '#ff8fab',
  created_at timestamptz not null default now(), last_seen timestamptz);
create table if not exists smoczek.sessions (token_hash text primary key, user_id int not null references smoczek.users(id) on delete cascade, created_at timestamptz not null default now());
create table if not exists smoczek.reg_keys (key text primary key, created_at timestamptz not null default now(), created_by int, used_by int references smoczek.users(id) on delete set null, used_at timestamptz, revoked boolean not null default false);
create table if not exists smoczek.progress (user_id int primary key references smoczek.users(id) on delete cascade, data jsonb not null default '{}'::jsonb,
  earned int not null default 0, balance int not null default 0, level text default 'A1', topics_done int not null default 0, babies int not null default 0,
  streak int not null default 0, words int not null default 0, updated_at timestamptz not null default now(), client_rev bigint not null default 0);
create table if not exists smoczek.nick_requests (id serial primary key, user_id int not null references smoczek.users(id) on delete cascade, from_nick text not null, to_nick text not null,
  status text not null default 'pending', created_at timestamptz not null default now(), decided_at timestamptz);
create table if not exists smoczek.activity (user_id int not null references smoczek.users(id) on delete cascade, day date not null, section text not null, seconds int not null default 0, primary key(user_id, day, section));
create table if not exists smoczek.events (id bigserial primary key, user_id int not null references smoczek.users(id) on delete cascade, at timestamptz not null default now(), type text not null, detail text);
create index if not exists events_user_at on smoczek.events(user_id, at desc);
`;

async function init() {
  await q(SCHEMA);
  if (ADMIN_EMAIL && ADMIN_PW_HASH) {
    const r = await q('select id from smoczek.users where email=$1', [ADMIN_EMAIL]);
    if (!r.rowCount) {
      const u = await q('insert into smoczek.users(email,pw_hash,nick,is_admin,nick_changes) values($1,$2,$3,true,1) returning id', [ADMIN_EMAIL, ADMIN_PW_HASH, 'Деспнайт']);
      await q('insert into smoczek.progress(user_id) values($1)', [u.rows[0].id]);
      console.log('admin seeded');
    } else await q('update smoczek.users set is_admin=true where email=$1', [ADMIN_EMAIL]);
  }
  await ensureKey();
}
const newKey = () => { const a = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'; let s = ''; for (const b of crypto.randomBytes(12)) s += a[b % a.length]; return `${s.slice(0, 4)}-${s.slice(4, 8)}-${s.slice(8, 12)}`; };
async function ensureKey(by = null) {
  const r = await q('select key, created_at from smoczek.reg_keys where used_by is null and not revoked order by created_at desc limit 1');
  if (r.rowCount) return r.rows[0];
  const k = newKey(); const ins = await q('insert into smoczek.reg_keys(key, created_by) values($1,$2) returning key, created_at', [k, by]); return ins.rows[0];
}

// --- helpers
const sha = s => crypto.createHash('sha256').update(s).digest('hex');
function send(res, code, obj, origin) {
  const h = { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' };
  if (origin && ORIGINS.includes(origin)) Object.assign(h, { 'Access-Control-Allow-Origin': origin, Vary: 'Origin' });
  res.writeHead(code, h); res.end(JSON.stringify(obj));
}
class HttpErr extends Error { constructor(code, msg) { super(msg); this.code = code; } }
const fail = (code, msg) => { throw new HttpErr(code, msg); };
async function body(req, max = 400_000) {
  let size = 0; const chunks = [];
  for await (const c of req) { size += c.length; if (size > max) fail(413, 'Запит завеликий'); chunks.push(c); }
  if (!chunks.length) return {};
  try { return JSON.parse(Buffer.concat(chunks).toString('utf8')); } catch { fail(400, 'Некоректний JSON'); }
}
const hits = new Map();
function limit(key, n, windowMs) {
  const now = Date.now(), arr = (hits.get(key) || []).filter(t => now - t < windowMs);
  if (arr.length >= n) fail(429, 'Забагато спроб, зачекай трохи'); arr.push(now); hits.set(key, arr);
}
async function auth(req, required = true) {
  const h = req.headers.authorization || ''; const tok = h.startsWith('Bearer ') ? h.slice(7) : '';
  if (!tok) { if (required) fail(401, 'Потрібен вхід'); return null; }
  const r = await q('select u.* from smoczek.sessions s join smoczek.users u on u.id=s.user_id where s.token_hash=$1', [sha(tok)]);
  if (!r.rowCount) { if (required) fail(401, 'Сесія закінчилась, увійди ще раз'); return null; }
  q('update smoczek.users set last_seen=now() where id=$1', [r.rows[0].id]).catch(() => {});
  return r.rows[0];
}
const admin = async req => { const u = await auth(req); if (!u.is_admin) fail(403, 'Тільки для адміна'); return u; };
async function session(userId) { const tok = crypto.randomBytes(32).toString('base64url'); await q('insert into smoczek.sessions(token_hash,user_id) values($1,$2)', [sha(tok), userId]); return tok; }
const EMAIL_RE = /^[^\s@]{1,64}@[^\s@]{1,190}\.[^\s@]{2,}$/;
const NICK_RE = /^[\p{L}\p{N}_.\-]{3,16}$/u;
const pubUser = u => ({ id: u.id, email: u.email, nick: u.nick, isAdmin: u.is_admin, nickChanges: u.nick_changes, avatar: u.avatar, glow: u.glow, createdAt: u.created_at });
async function logEvent(uid, type, detail) { await q('insert into smoczek.events(user_id,type,detail) values($1,$2,$3)', [uid, type, (detail || '').slice(0, 300)]); }

function statsFrom(d) {
  const topics = d?.progress?.topics || {};
  const done = Object.values(topics).filter(t => t && t.completedAt).length;
  const days = new Set(Array.isArray(d?.activity?.lessonDays) ? d.activity.lessonDays : []);
  // client days are local dates (Europe etc.): accept "tomorrow" in UTC terms, then walk back
  let streak = 0; const dt = new Date(); const fmt = x => x.toISOString().slice(0, 10);
  dt.setUTCDate(dt.getUTCDate() + 1);
  for (let k = 0; k < 2 && !days.has(fmt(dt)); k++) dt.setUTCDate(dt.getUTCDate() - 1);
  while (days.has(fmt(dt))) { streak++; dt.setUTCDate(dt.getUTCDate() - 1); }
  const int = v => Math.max(0, Math.min(1e9, Math.floor(Number(v) || 0)));
  return { earned: int(d?.earned), balance: int(d?.points), level: String(d?.user?.level || 'A1').slice(0, 3), topics_done: done,
    babies: Array.isArray(d?.babies) ? d.babies.length : 0, streak: d?.streakOverride ?? streak, words: int(d?.wordsLearned) };
}

// --- routes
const routes = [];
const route = (m, p, fn) => routes.push({ m, re: new RegExp('^' + p.replace(/:(\w+)/g, '(?<$1>[^/]+)') + '$'), fn });

route('GET', '/healthz', async () => ({ ok: true }));

route('POST', '/auth/register', async (req) => {
  limit('reg:' + req.ip, 10, 3600_000);
  const b = await body(req); const email = String(b.email || '').trim().toLowerCase(), pw = String(b.password || ''), nick = String(b.nick || '').trim(), key = String(b.key || '').trim().toUpperCase();
  if (!EMAIL_RE.test(email)) fail(400, 'Некоректна пошта');
  if (pw.length < 6 || pw.length > 100) fail(400, 'Пароль: від 6 символів');
  if (!NICK_RE.test(nick)) fail(400, 'Нік: 3–16 символів, літери, цифри, _ . -');
  if (!key) fail(400, 'Потрібен ключ реєстрації');
  const hash = await bcrypt.hash(pw, 11);
  const c0 = await pool.connect(); const c = { query: (t, p) => c0.query(sq(t), p), release: () => c0.release() };
  try {
    await c.query('begin');
    const k = await c.query('select key from smoczek.reg_keys where key=$1 and used_by is null and not revoked for update', [key]);
    if (!k.rowCount) fail(400, 'Ключ недійсний або вже використаний');
    if ((await c.query('select 1 from smoczek.users where email=$1', [email])).rowCount) fail(409, 'Ця пошта вже зареєстрована');
    if ((await c.query('select 1 from smoczek.users where lower(nick)=lower($1)', [nick])).rowCount) fail(409, 'Цей нік уже зайнятий');
    const u = (await c.query('insert into smoczek.users(email,pw_hash,nick) values($1,$2,$3) returning *', [email, hash, nick])).rows[0];
    await c.query('insert into smoczek.progress(user_id) values($1)', [u.id]);
    await c.query('update smoczek.reg_keys set used_by=$1, used_at=now() where key=$2', [u.id, key]);
    await c.query('commit');
    await ensureKey(); await logEvent(u.id, 'register', nick);
    return { token: await session(u.id), user: pubUser(u), progress: null };
  } catch (e) { await c.query('rollback').catch(() => {}); throw e; } finally { c.release(); }
});

route('POST', '/auth/login', async (req) => {
  limit('login:' + req.ip, 20, 600_000);
  const b = await body(req); const email = String(b.email || '').trim().toLowerCase();
  const r = await q('select * from smoczek.users where email=$1', [email]);
  const ok = r.rowCount && await bcrypt.compare(String(b.password || ''), r.rows[0].pw_hash);
  if (!ok) fail(401, 'Неправильна пошта або пароль');
  const u = r.rows[0]; const p = await q('select data, client_rev from smoczek.progress where user_id=$1', [u.id]);
  await logEvent(u.id, 'login', '');
  return { token: await session(u.id), user: pubUser(u), progress: p.rows[0]?.data && Object.keys(p.rows[0].data).length ? p.rows[0].data : null, rev: Number(p.rows[0]?.client_rev || 0) };
});
route('POST', '/auth/logout', async (req) => { const h = req.headers.authorization || ''; if (h.startsWith('Bearer ')) await q('delete from smoczek.sessions where token_hash=$1', [sha(h.slice(7))]); return { ok: true }; });

route('GET', '/me', async (req) => {
  const u = await auth(req); const p = await q('select data, client_rev from smoczek.progress where user_id=$1', [u.id]);
  const d = p.rows[0]?.data; const pending = await q("select id, from_nick, to_nick, created_at from smoczek.nick_requests where user_id=$1 and status='pending' order by created_at desc", [u.id]);
  return { user: pubUser(u), progress: d && Object.keys(d).length ? d : null, rev: Number(p.rows[0]?.client_rev || 0), nickRequests: pending.rows };
});
route('PUT', '/progress', async (req) => {
  const u = await auth(req); const b = await body(req, 600_000); const d = b.data;
  if (!d || typeof d !== 'object') fail(400, 'Немає даних');
  delete d.avatar; const s = statsFrom(d); const rev = Math.floor(Number(b.rev) || Date.now());
  await q(`insert into smoczek.progress(user_id,data,earned,balance,level,topics_done,babies,streak,words,updated_at,client_rev) values($1,$2,$3,$4,$5,$6,$7,$8,$9,now(),$10)
    on conflict(user_id) do update set data=$2,earned=$3,balance=$4,level=$5,topics_done=$6,babies=$7,streak=$8,words=$9,updated_at=now(),client_rev=$10`,
    [u.id, d, s.earned, s.balance, s.level, s.topics_done, s.babies, s.streak, s.words, rev]);
  return { ok: true, rev, streak: s.streak };
});
route('POST', '/activity', async (req) => {
  const u = await auth(req); const b = await body(req);
  for (const [day, secs] of Object.entries(b.sections || {}).slice(0, 10)) {
    if (!/^\d{4}-\d{2}-\d{2}$/.test(day)) continue;
    for (const [sec, n] of Object.entries(secs || {}).slice(0, 20)) {
      const v = Math.max(0, Math.min(86400, Math.floor(Number(n) || 0))); if (!v) continue;
      await q(`insert into smoczek.activity(user_id,day,section,seconds) values($1,$2,$3,$4) on conflict(user_id,day,section) do update set seconds=smoczek.activity.seconds+$4`, [u.id, day, String(sec).slice(0, 20), v]);
    }
  }
  for (const e of (b.events || []).slice(0, 50)) await q('insert into smoczek.events(user_id,at,type,detail) values($1,$2,$3,$4)', [u.id, new Date(Number(e.at) || Date.now()), String(e.type || '').slice(0, 30), String(e.detail || '').slice(0, 300)]);
  return { ok: true };
});
route('POST', '/me/password', async (req) => {
  const u = await auth(req); const b = await body(req); limit('pw:' + u.id, 10, 3600_000);
  if (!await bcrypt.compare(String(b.oldPassword || ''), u.pw_hash)) fail(400, 'Старий пароль неправильний');
  const np = String(b.newPassword || ''); if (np.length < 6 || np.length > 100) fail(400, 'Новий пароль: від 6 символів');
  await q('update smoczek.users set pw_hash=$1 where id=$2', [await bcrypt.hash(np, 11), u.id]); await logEvent(u.id, 'password', '');
  return { ok: true };
});
route('POST', '/me/profile', async (req) => {
  const u = await auth(req); const b = await body(req, 200_000);
  if (b.avatar !== undefined) { const a = b.avatar; if (a !== null && (typeof a !== 'string' || !a.startsWith('data:image/') || a.length > 150_000)) fail(400, 'Аватарка завелика'); await q('update smoczek.users set avatar=$1 where id=$2', [a, u.id]); }
  if (b.glow && /^#[0-9a-f]{6}$/i.test(b.glow)) await q('update smoczek.users set glow=$1 where id=$2', [b.glow, u.id]);
  return { ok: true };
});
route('POST', '/me/nick', async (req) => {
  const u = await auth(req); const b = await body(req); const nick = String(b.nick || '').trim();
  if (!NICK_RE.test(nick)) fail(400, 'Нік: 3–16 символів, літери, цифри, _ . -');
  if (nick === u.nick) fail(400, 'Це твій поточний нік');
  if ((await q('select 1 from smoczek.users where lower(nick)=lower($1) and id<>$2', [nick, u.id])).rowCount) fail(409, 'Цей нік уже зайнятий');
  if (u.nick_changes === 0 || u.is_admin) {
    await q('update smoczek.users set nick=$1, nick_changes=nick_changes+1 where id=$2', [nick, u.id]); await logEvent(u.id, 'nick', `${u.nick} → ${nick}`);
    return { applied: true, nick };
  }
  if ((await q("select 1 from smoczek.nick_requests where user_id=$1 and status='pending' and lower(to_nick)=lower($2)", [u.id, nick])).rowCount) fail(409, 'Запит на цей нік уже надіслано — чекай рішення адміна');
  const r = await q('insert into smoczek.nick_requests(user_id,from_nick,to_nick) values($1,$2,$3) returning id, from_nick, to_nick, created_at', [u.id, u.nick, nick]);
  await logEvent(u.id, 'nick_request', `${u.nick} → ${nick}`);
  return { applied: false, request: r.rows[0] };
});

const RATING_COLS = 'u.id, u.nick, u.avatar, u.glow, p.earned, p.level, p.topics_done, p.babies, p.streak, p.words';
route('GET', '/rating', async (req) => {
  await auth(req);
  const r = await q(`select ${RATING_COLS} from smoczek.users u join smoczek.progress p on p.user_id=u.id order by p.earned desc, p.topics_done desc, u.id asc limit 200`);
  return { players: r.rows };
});
route('GET', '/users/:id', async (req, m) => {
  await auth(req);
  const r = await q(`select ${RATING_COLS}, p.data from smoczek.users u join smoczek.progress p on p.user_id=u.id where u.id=$1`, [Number(m.id) || 0]);
  if (!r.rowCount) fail(404, 'Гравця не знайдено');
  const x = r.rows[0], d = x.data || {};
  const topics = Object.fromEntries(Object.entries(d?.progress?.topics || {}).map(([k, v]) => [k, { completedAt: v?.completedAt || null, started: true }]));
  delete x.data;
  return { player: { ...x, babies: d.babies || [], wardrobe: d.wardrobe || {}, topics, bg: d?.user?.bg || null } };
});

// --- admin
route('GET', '/admin/key', async (req) => { await admin(req); return ensureKey(); });
route('POST', '/admin/key/regenerate', async (req) => {
  const a = await admin(req);
  await q('update smoczek.reg_keys set revoked=true where used_by is null and not revoked');
  return ensureKey(a.id);
});
route('GET', '/admin/requests', async (req) => {
  await admin(req);
  const r = await q(`select r.id, r.user_id, r.from_nick, r.to_nick, r.status, r.created_at, u.nick as current_nick, u.avatar, u.glow,
     (select count(*) from smoczek.nick_requests x where x.user_id=r.user_id and x.status='pending')::int as pending_count
     from smoczek.nick_requests r join smoczek.users u on u.id=r.user_id order by (r.status='pending') desc, r.created_at desc limit 200`);
  return { requests: r.rows };
});
route('POST', '/admin/requests/:id', async (req, m) => {
  const a = await admin(req); const b = await body(req);
  const r = await q("select * from smoczek.nick_requests where id=$1 and status='pending'", [Number(m.id) || 0]);
  if (!r.rowCount) fail(404, 'Запит не знайдено або вже розглянуто');
  const rq = r.rows[0];
  if (b.approve) {
    if ((await q('select 1 from smoczek.users where lower(nick)=lower($1) and id<>$2', [rq.to_nick, rq.user_id])).rowCount) fail(409, 'Цей нік уже зайнятий іншим гравцем');
    await q('update smoczek.users set nick=$1, nick_changes=nick_changes+1 where id=$2', [rq.to_nick, rq.user_id]);
    await q("update smoczek.nick_requests set status='rejected', decided_at=now() where user_id=$1 and status='pending' and id<>$2", [rq.user_id, rq.id]);
  }
  await q('update smoczek.nick_requests set status=$1, decided_at=now() where id=$2', [b.approve ? 'approved' : 'rejected', rq.id]);
  await logEvent(rq.user_id, b.approve ? 'nick_approved' : 'nick_rejected', `${rq.from_nick} → ${rq.to_nick} (by ${a.nick})`);
  return { ok: true };
});
route('GET', '/admin/users', async (req) => {
  await admin(req);
  const r = await q(`select u.id, u.nick, u.email, u.is_admin, u.avatar, u.glow, u.created_at, u.last_seen, p.earned, p.balance, p.level, p.topics_done, p.words, p.streak, p.babies,
     coalesce((select sum(seconds) from smoczek.activity a where a.user_id=u.id),0)::int as seconds,
     coalesce((select json_object_agg(section, s) from (select section, sum(seconds)::int s from smoczek.activity a where a.user_id=u.id group by section) z), '{}'::json) as sections,
     (select count(distinct day) from smoczek.activity a where a.user_id=u.id)::int as active_days
     from smoczek.users u join smoczek.progress p on p.user_id=u.id order by u.last_seen desc nulls last`);
  return { users: r.rows };
});
route('POST', '/admin/users/:id/delete', async (req, m) => {
  const a = await admin(req); const b = await body(req); const id = Number(m.id) || 0;
  const r = await q('select id, nick, is_admin from smoczek.users where id=$1', [id]);
  if (!r.rowCount) fail(404, 'Гравця не знайдено');
  const u = r.rows[0];
  if (u.is_admin || u.id === a.id) fail(400, 'Адміністратора видалити не можна');
  if (String(b.confirm || '') !== u.nick) fail(400, 'Підтверди нік гравця');
  await q('delete from smoczek.users where id=$1', [id]);
  console.log('admin', a.id, 'deleted user', id);
  return { ok: true };
});
route('GET', '/admin/users/:id/events', async (req, m) => {
  await admin(req);
  const r = await q('select at, type, detail from smoczek.events where user_id=$1 order by at desc limit 100', [Number(m.id) || 0]);
  const d = await q("select to_char(day,'YYYY-MM-DD') as day, section, seconds from smoczek.activity where user_id=$1 order by day desc limit 100", [Number(m.id) || 0]);
  return { events: r.rows, days: d.rows };
});

const server = http.createServer(async (req, res) => {
  const origin = req.headers.origin;
  req.ip = (req.headers['x-forwarded-for'] || '').split(',')[0].trim() || req.socket.remoteAddress;
  if (req.method === 'OPTIONS') {
    const h = { 'Access-Control-Allow-Methods': 'GET,POST,PUT,DELETE,OPTIONS', 'Access-Control-Allow-Headers': 'Content-Type, Authorization', 'Access-Control-Max-Age': '86400' };
    if (origin && ORIGINS.includes(origin)) Object.assign(h, { 'Access-Control-Allow-Origin': origin, Vary: 'Origin' });
    res.writeHead(204, h); return res.end();
  }
  const url = new URL(req.url, 'http://x');
  for (const r of routes) {
    const m = r.m === req.method && url.pathname.match(r.re);
    if (m) {
      try { return send(res, 200, await r.fn(req, m.groups || {}, url), origin); }
      catch (e) { if (e instanceof HttpErr) return send(res, e.code, { error: e.message }, origin); console.error(e); return send(res, 500, { error: 'Помилка сервера' }, origin); }
    }
  }
  send(res, 404, { error: 'Not found' }, origin);
});
init().then(() => server.listen(PORT, () => console.log('smoczek-api on', PORT))).catch(e => { console.error('init failed', e); process.exit(1); });
