#!/usr/bin/env node
// Кабинет репетитора: сервер. Node.js 22+, без сторонних пакетов.
// Отдаёт сайт, хранит данные (SQLite), проверяет домашки, передаёт сообщения урока
// (WebSocket, совместим с клиентом Supabase Realtime), выдаёт пароли к TURN для видео,
// хранит данные репетитора для входа с любого устройства и делает ежедневные копии базы.
'use strict';
process.removeAllListeners('warning');
const http = require('node:http');
const fs = require('node:fs');
const fsp = require('node:fs/promises');
const path = require('node:path');
const crypto = require('node:crypto');
const { DatabaseSync } = require('node:sqlite');

const VERSION = '1.0.0';
const env = process.env;
const PORT = +env.KAB_PORT || 8080;
const HOST = env.KAB_HOST || '127.0.0.1';
const SITE = path.resolve(env.KAB_SITE || path.join(__dirname, '..'));
const DATA = path.resolve(env.KAB_DATA || path.join(__dirname, 'data'));
const PY_DIR = path.join(DATA, 'py');
const BACKUPS = path.join(DATA, 'backups');
const KEEP_BACKUPS = +env.KAB_KEEP_BACKUPS || 14;
const TRUST_PROXY = env.KAB_TRUST_PROXY !== '0';
const TURN_SECRET = env.KAB_TURN_SECRET || '';
const TURN_HOST = env.KAB_TURN_HOST || '';
const TURN_PORT = +env.KAB_TURN_PORT || 3478;
const CF_ID = env.CF_TURN_KEY_ID || '';
const CF_TOKEN = env.CF_TURN_KEY_TOKEN || '';
const PUBLIC_KEY = 'self';

fs.mkdirSync(DATA, { recursive: true });
fs.mkdirSync(BACKUPS, { recursive: true });

/* ---------------- база ---------------- */
const db = new DatabaseSync(path.join(DATA, 'kabinet.db'));
db.exec(`
pragma journal_mode = wal;
pragma synchronous = normal;
pragma busy_timeout = 5000;
pragma foreign_keys = on;
create table if not exists owner (token text primary key, key_hash text not null);
create table if not exists data (token text not null, item text not null, body text not null,
  updated integer not null, primary key (token, item));
create table if not exists vault (k text primary key, body text, u integer not null, size integer not null default 0);
create table if not exists session (id text primary key, exp integer not null, ip text, ua text, created integer not null);
create table if not exists meta (k text primary key, v text);
create table if not exists practice (token text not null, id text not null, ok integer not null, last integer not null,
  tries integer not null, at integer not null, primary key (token, id));
`);
const Q = {
  ownerGet: db.prepare('select key_hash from owner where token = ?'),
  ownerAdd: db.prepare('insert into owner (token, key_hash) values (?, ?)'),
  ownerDel: db.prepare('delete from owner where token = ?'),
  put: db.prepare(`insert into data (token, item, body, updated) values (?, ?, ?, ?)
    on conflict (token, item) do update set body = excluded.body, updated = excluded.updated`),
  get: db.prepare('select body from data where token = ? and item = ?'),
  delOne: db.prepare('delete from data where token = ? and item = ?'),
  delAll: db.prepare('delete from data where token = ?'),
  delPrefix: db.prepare('delete from data where token = ? and substr(item, 1, ?) = ?'),
  vList: db.prepare('select k, u, size, body is null as d from vault order by k'),
  vGet: db.prepare('select body, u from vault where k = ?'),
  vPut: db.prepare(`insert into vault (k, body, u, size) values (?, ?, ?, ?)
    on conflict (k) do update set body = excluded.body, u = excluded.u, size = excluded.size`),
  sGet: db.prepare('select exp from session where id = ?'),
  sAdd: db.prepare('insert into session (id, exp, ip, ua, created) values (?, ?, ?, ?, ?)'),
  sDel: db.prepare('delete from session where id = ?'),
  sClean: db.prepare('delete from session where exp < ?'),
  sAll: db.prepare('delete from session'),
  mGet: db.prepare('select v from meta where k = ?'),
  mSet: db.prepare('insert into meta (k, v) values (?, ?) on conflict (k) do update set v = excluded.v'),
};
function tx(fn) {
  db.exec('begin immediate');
  try { const r = fn(); db.exec('commit'); return r; } catch (e) { db.exec('rollback'); throw e; }
}

/* ---------------- пароль репетитора ---------------- */
// В базе хранится scrypt-хеш. Задаётся командой: node kabinet.js passwd
function hashPass(p) {
  const salt = crypto.randomBytes(16);
  const h = crypto.scryptSync(p, salt, 32, { N: 16384, r: 8, p: 1 });
  return 'scrypt$' + salt.toString('hex') + '$' + h.toString('hex');
}
function checkPass(p) {
  const row = Q.mGet.get('pass');
  if (!row || !row.v) return false;
  const [kind, s, h] = row.v.split('$');
  if (kind !== 'scrypt') return false;
  const got = crypto.scryptSync(String(p || ''), Buffer.from(s, 'hex'), 32, { N: 16384, r: 8, p: 1 });
  const want = Buffer.from(h, 'hex');
  return got.length === want.length && crypto.timingSafeEqual(got, want);
}

/* ---------------- команды из консоли ---------------- */
if (process.argv[2] === 'passwd') {
  const p = process.argv[3] || env.KAB_NEW_PASS || '';
  if (p.length < 8) { console.error('Пароль должен быть не короче 8 символов'); process.exit(1); }
  Q.mSet.run('pass', hashPass(p));
  Q.sAll.run();
  console.log('Пароль репетитора сохранён. Все входы на других устройствах сброшены.');
  process.exit(0);
}
if (process.argv[2] === 'backup') {
  console.log('Копия: ' + backupNow());
  process.exit(0);
}
if (process.argv[2] === 'check') {
  console.log(JSON.stringify({ ok: true, version: VERSION, pass: !!(Q.mGet.get('pass') || {}).v }));
  process.exit(0);
}

/* ---------------- ограничители частоты ---------------- */
const buckets = new Map();
function allow(key, rate, burst) {
  const now = Date.now();
  let b = buckets.get(key);
  if (!b) { b = { t: burst, at: now }; buckets.set(key, b); }
  b.t = Math.min(burst, b.t + (now - b.at) / 1000 * rate);
  b.at = now;
  if (b.t < 1) return false;
  b.t -= 1;
  return true;
}
setInterval(() => { const old = Date.now() - 600000; for (const [k, b] of buckets) if (b.at < old) buckets.delete(k); }, 60000).unref();

/* ---------------- HTTP-помощники ---------------- */
function clientIp(req) {
  const ra = req.socket.remoteAddress || '';
  if (TRUST_PROXY && (ra === '127.0.0.1' || ra === '::1' || ra === '::ffff:127.0.0.1')) {
    const x = String(req.headers['x-forwarded-for'] || '').split(',')[0].trim();
    if (x) return x;
  }
  return ra;
}
const CORS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers': 'authorization, apikey, content-type, x-client-info, x-updated',
  'Access-Control-Allow-Methods': 'GET, POST, PUT, DELETE, OPTIONS',
  'Access-Control-Expose-Headers': 'x-updated',
};
function send(res, code, body, type, extra) {
  const buf = Buffer.isBuffer(body) ? body : Buffer.from(body == null ? '' : String(body));
  res.writeHead(code, { 'Content-Type': type || 'application/json; charset=utf-8', 'Content-Length': buf.length,
    'Cache-Control': 'no-store', ...CORS, ...(extra || {}) });
  res.end(buf);
}
const sendJson = (res, code, obj, extra) => send(res, code, JSON.stringify(obj), null, extra);
const fail = (res, code, msg) => sendJson(res, code, { message: msg, code: String(code) });
class HttpErr extends Error { constructor(code, msg) { super(msg); this.code = code; } }

function readBody(req, limit) {
  return new Promise((resolve, reject) => {
    const len = +req.headers['content-length'];
    if (len > limit) { reject(new HttpErr(413, 'too large')); req.resume(); return; }
    const parts = []; let n = 0; let done = false;
    req.on('data', c => {
      if (done) return;
      n += c.length;
      if (n > limit) { done = true; reject(new HttpErr(413, 'too large')); req.destroy(); return; }
      parts.push(c);
    });
    req.on('end', () => { if (!done) { done = true; resolve(Buffer.concat(parts).toString('utf8')); } });
    req.on('error', e => { if (!done) { done = true; reject(e); } });
  });
}
async function readJson(req, limit) {
  const t = await readBody(req, limit);
  try { return t ? JSON.parse(t) : {}; } catch (e) { throw new HttpErr(400, 'bad json'); }
}

/* ---------------- RPC (те же функции, что в supabase.sql) ---------------- */
const sha = s => crypto.createHash('sha256').update(String(s == null ? '' : s), 'utf8').digest('hex');
const isStr = v => typeof v === 'string';
function ownerOk(token, key) {
  const r = Q.ownerGet.get(token);
  return !!r && isStr(key) && crypto.timingSafeEqual(Buffer.from(r.key_hash), Buffer.from(sha(key)));
}
function need(cond, code, msg) { if (!cond) throw new HttpErr(code, msg); }
const knorm = x => String(x == null ? '' : x).trim().toLowerCase().replace(/[−–—]/g, '-').replace(/,/g, '.').replace(/\s+/g, '');
const NUM = /^-?(0|[1-9][0-9]*)(\.[0-9]+)?$/;
// выбор вариантов: буквы в любом порядке, кириллица и латиница считаются одинаково
const LAT = { 'а': 'a', 'в': 'b', 'с': 'c', 'д': 'd', 'е': 'e', 'ф': 'f', 'б': 'b', 'г': 'g' };
const cnorm = x => [...String(x == null ? '' : x).toLowerCase().replace(/[^a-zа-яё]/g, '')].map(c => LAT[c] || c).sort().join('');

// «110°», «14 км/ч», «5 000 000 рублей» — это число: единицы в ключе и в ответе ученика не мешают. «897 тыс. рублей» сюда не входит
const UNIT = /^(-?\d+(?:\.\d+)?)(?:°|∘|%|градус[а-я]*|руб(?:\.|л[а-я]*)?|км\/ч|км|м\/с|кг|г|см|мм|м|дм|литр[а-я]*|л|час[а-я]*|ч|мин(?:ут[а-я]*|\.)?|сек(?:унд[а-я]*|\.)?|дн[а-я]*|день|детал[а-я]*|штук[а-я]*|шт\.?|процент[а-я]*)$/;
const bare = x => { const m = UNIT.exec(x); return m ? m[1] : x; };
// несколько чисел через «;»: порядок и пробелы не важны
const listOf = v => String(v == null ? '' : v).replace(/[()]/g, '').split(/;|\s+и\s+/).map(x => bare(knorm(x).replace(/^[a-zа-я]\d?=/, ''))).filter(Boolean);
function checkOne(kind, key, given) {
  for (const alt of String(key == null ? '' : key).split('|')) {
    const x = kind === 'choice' ? cnorm(alt) : knorm(alt), y = kind === 'choice' ? cnorm(given) : knorm(given);
    if (kind !== 'choice' && /\n/.test(alt)) { const nums = v => String(v == null ? '' : v).split(/[\s,;]+/).filter(Boolean).join(' '); if (nums(alt) === nums(given)) return true; }
    if (x !== '' && (x === y || (NUM.test(x) && NUM.test(y) && Number(x) === Number(y)))) return true;
    if (kind !== 'choice' && /\d/.test(x)) {
      const bx = bare(x), by = bare(y), ux = x.slice(bx.length, bx.length + 2), uy = y.slice(by.length, by.length + 2);
      if (ux && uy && ux !== uy && !/[°∘г]/.test(ux[0] + uy[0])) continue; // метры вместо километров — ошибка
      if ((bx !== x || by !== y) && NUM.test(bx) && NUM.test(by) && Number(bx) === Number(by)) return true;
      if (/;/.test(alt) && !/[()]/.test(alt)) { const a = listOf(alt), b = listOf(given); if (a.length > 1 && a.length === b.length && a.concat(b).every(v => NUM.test(v)) && a.map(Number).sort((p, q) => p - q).join() === b.map(Number).sort((p, q) => p - q).join()) return true; }
    }
  }
  return false;
}

// соответствие: «1 4», «1,4» и «A1 B4» — это один и тот же ответ 14 (и в тренажёре, и в домашней работе)
const matchGiven = (t, given) => t && t.sub === 'Соответствие' && /^\d+$/.test(String(t.ans || '')) ? String(given).replace(/\D/g, '') : given;

// домашка сдана: ученик нажал «Сдать» или закрыл все задания, а проверять руками нечего
function hwDone(sb, key, force) {
  const ids = Object.keys(key.ans || {}), hand = ids.some(n => ((key.kind || {})[n]) === 'photo' || !String(key.ans[n] == null ? '' : key.ans[n]).trim());
  const all = !hand && ids.every(n => sb.res[n] === true || (sb.open || {})[n]);
  if (!force && !(sb.part && all)) return;
  delete sb.part; sb.tries = (+sb.tries || 0) + 1; sb.hist = (sb.hist || []).concat([{ at: sb.at, score: sb.score, total: sb.total }]).slice(-30);
}
// первая часть экзамена и тест: нужен только ответ, решение на листе не просим
const P1_MAX = { oge_math: 19, ege_prof: 12, oge_inf: 12, ege_inf: 27 };
const firstPart = (ex, num) => ex === 'ent_inf' || (P1_MAX[ex] > 0 && /^\d/.test(String(num)) && parseInt(num, 10) <= P1_MAX[ex]);

const RPC = {
  kab_put(a) {
    const { p_token: t, p_key: k, p_item: it, p_data: d } = a;
    need(isStr(t) && t.length >= 16 && t.length <= 80 && isStr(k) && k.length >= 16 &&
      isStr(it) && it.length > 0 && it.length <= 120 && d !== undefined && d !== null, 400, 'bad request');
    const body = JSON.stringify(d);
    need(body.length <= 9e6, 413, 'too large');
    tx(() => {
      const r = Q.ownerGet.get(t);
      if (!r) Q.ownerAdd.run(t, sha(k));
      else need(ownerOk(t, k), 403, 'forbidden');
      Q.put.run(t, it, body, Date.now());
    });
    return '';
  },
  kab_get(a) {
    const { p_token: t, p_item: it } = a;
    if (!isStr(t) || !isStr(it) || it.startsWith('key:')) return 'null';
    const r = Q.get.get(t, it);
    return r ? r.body : 'null';
  },
  kab_get_own(a) {
    const { p_token: t, p_key: k, p_item: it } = a;
    need(isStr(t) && ownerOk(t, k), 403, 'forbidden');
    const r = isStr(it) ? Q.get.get(t, it) : null;
    return r ? r.body : 'null';
  },
  kab_del(a) {
    const { p_token: t, p_key: k, p_item: it } = a;
    need(isStr(t) && ownerOk(t, k), 403, 'forbidden');
    tx(() => {
      if (it == null) { Q.delAll.run(t); Q.ownerDel.run(t); }
      else if (isStr(it) && it.endsWith('*')) { const p = it.slice(0, -1); Q.delPrefix.run(t, p.length, p); }
      else if (isStr(it)) Q.delOne.run(t, it);
    });
    return '';
  },
  kab_photo(a) {
    const { p_token: t, p_item: it, p_data: d } = a;
    need(isStr(t) && !!Q.ownerGet.get(t), 403, 'forbidden');
    need(isStr(it) && /^ph:[A-Za-z0-9_-]{1,40}:[A-Za-z0-9_-]{1,40}:[0-9]{1,2}$/.test(it), 400, 'bad item');
    if (d === null) { Q.delOne.run(t, it); return ''; } // ученик убрал фото
    need(isStr(d) && d.length <= 2000000 && /^data:image\/(jpeg|png|webp);base64,/.test(d), 400, 'bad photo');
    Q.put.run(t, it, JSON.stringify(d), Date.now());
    return '';
  },
  kab_submit(a) {
    const { p_token: t, p_asg: asg, p_answers: ans } = a;
    need(isStr(asg) && /^[A-Za-z0-9_-]{1,40}$/.test(asg) && ans && typeof ans === 'object' && !Array.isArray(ans), 400, 'bad request');
    need(isStr(t), 400, 'bad request');
    const kr = Q.get.get(t, 'key:' + asg);
    need(kr, 400, 'no assignment');
    const k = JSON.parse(kr.body) || {};
    const pr = Q.get.get(t, 'sub:' + asg);
    const prev = pr ? JSON.parse(pr.body) : null;
    const gr = (() => { try { const r = Q.get.get(t, 'grade:' + asg); return r ? JSON.parse(r.body) || {} : {}; } catch (e) { return {}; } })();
    const mark = gr.mark || {};
    // p_only — ученик нажал «Проверить» у одного задания: проверяется только оно, домашка ещё не сдана (part).
    // Без p_only — сдача целиком. Верно решённые (и отмеченные репетитором как верные) закрыты, открытое решение тоже закрывает задание.
    // Каждая попытка пишется в журнал и засчитывается в тренажёре — ДЗ и тренажёр связаны.
    const only = Array.isArray(a.p_only) ? new Set(a.p_only.slice(0, 300).map(String)) : null;
    const pres = (prev && prev.res) || {}, pans = (prev && prev.answers) || {}, pright = (prev && prev.right) || {}, open = { ...((prev && prev.open) || {}) };
    const fresh = !prev || prev.part === true || prev.by === 't';
    const res = {}, right = {}, att = { ...((prev && prev.att) || {}) }, first = { ...((prev && prev.first) || {}) };
    let score = 0, total = 0;
    const show = k.show === true || k.show === 'true', now = Date.now(), student = practiceData().tokens.has(t);
    const clean = {};
    for (const n of Object.keys(k.ans || {})) {
      const kind = (k.kind && k.kind[n]) || 'short', given = String(ans[n] == null ? '' : ans[n]).slice(0, 300).trim();
      if (kind === 'photo') { res[n] = null; continue; }
      if (pans[n] != null) clean[n] = pans[n];
      // в базе нет ответа — проверит репетитор
      if (!String(k.ans[n] == null ? '' : k.ans[n]).trim() && mark[n] === undefined) { if (given !== '' && (!only || only.has(n))) clean[n] = given; if (clean[n] != null) res[n] = null; continue; }
      total++;
      if (pres[n] === true || mark[n] === true) { res[n] = true; score++; if (show) right[n] = k.ans[n] == null ? null : String(k.ans[n]); continue; }
      if (open[n]) { res[n] = false; right[n] = String(k.ans[n]); continue; }
      const same = given !== '' && pres[n] === false && given === pans[n];
      if (same || (only && (!only.has(n) || given === ''))) { if (pres[n] !== undefined) res[n] = pres[n]; if (pright[n] != null) right[n] = pright[n]; continue; }
      const good = checkOne(kind, k.ans[n], matchGiven(PK.byId.get(n), given));
      if (good) score++;
      res[n] = good;
      clean[n] = given === '' && pans[n] != null ? pans[n] : given;
      if (given !== '' || (fresh && !att[n])) {
        att[n] = (att[n] || 0) + 1;
        if (good && !first[n]) first[n] = att[n];
        if (student && given !== '') practiceMark(t, n, good, now, given, 'hw:' + asg);
      }
      if (show && good) right[n] = String(k.ans[n]); else if (pright[n] != null) right[n] = pright[n];
    }
    const out = { answers: clean, res, score, total, right, att, first, open, hist: (prev && prev.hist) || (prev && !prev.part && prev.by !== 't' ? [{ at: prev.at, score: prev.score, total: prev.total }] : []),
      at: new Date(now).toISOString(), tries: (prev && +prev.tries) || 0 };
    if (only && fresh) out.part = true;
    hwDone(out, k, !only);
    Q.put.run(t, 'sub:' + asg, JSON.stringify(out), now);
    return JSON.stringify(out);
  },
};

/* ---------------- тренажёр для учеников ---------------- */
// Задания берутся из базы репетитора (его данные на сервере). Ответы ученику не отдаются, проверка — здесь.
// повторение ошибок: rv — этап (0 — ждём повтор через 2 дня, 1 — через неделю, 2 — освоено), due — когда повторить
for (const c of ['rv integer not null default 0', 'due integer not null default 0', 'pts integer']) { try { db.exec('alter table practice add column ' + c); } catch (e) {} }
const DAY = 864e5, RV_EARLY = 12 * 36e5;
const PQ = {
  get: db.prepare('select ok, last, tries, at from practice where token = ? and id = ?'),
  put: db.prepare(`insert into practice (token, id, ok, last, tries, at) values (?, ?, ?, ?, 1, ?)
    on conflict (token, id) do update set ok = max(practice.ok, excluded.ok), last = excluded.last, tries = practice.tries + 1, at = excluded.at`),
  all: db.prepare('select id, ok, last, tries, at, rv, due from practice where token = ?'),
  rvGet: db.prepare('select rv, due from practice where token = ? and id = ?'),
  ptsSet: db.prepare('update practice set pts = ? where token = ? and id = ?'),
  ptsAll: db.prepare('select id, pts, ok, at from practice where token = ?'),
  rvSet: db.prepare('update practice set rv = ?, due = ? where token = ? and id = ?'),
  asg: db.prepare("select item, body from data where token = ? and substr(item, 1, 4) = 'asg:'"),
  sub: db.prepare("select body from data where token = ? and item = ?"),
};
// задания из несданных домашек ученика в тренажёре не показываются, чтобы нельзя было подсмотреть ответ
function hwIds(token) {
  const s = new Set();
  for (const r of PQ.asg.all(token)) {
    const sb = PQ.sub.get(token, 'sub:' + r.item.slice(4)); if (sb && !/"part":true/.test(sb.body)) continue;
    try { for (const t of JSON.parse(r.body).tasks || []) s.add(t.id); } catch (e) {}
  }
  return s;
}
/* готовая база: файлы packs/<экзамен>.json на сервере, загружает репетитор */
const PACK_DIR = path.join(DATA, 'packs');
fs.mkdirSync(PACK_DIR, { recursive: true });
const PK = { v: 0, byExam: new Map(), byId: new Map() };
// ответ, который не набрать с клавиатуры (серии корней, π, ∈, промежутки, «а) … б) …») — это развёрнутый ответ:
// ученик решает на листе, открывает решение и оценивает себя по критериям
function longAnswer(t) {
  if (t.kind === 'photo') return true;
  // вторая часть по математике: в поле можно вписать только одно число (хоть с единицами), остальное — решение на листе
  if ((t.exam === 'ege_prof' && +t.num >= 13 || t.exam === 'oge_math' && +t.num >= 20) && t.kind !== 'choice' && !String(t.ans || '').split('|').every(a => NUM.test(bare(knorm(a))))) return true;
  return /[π∈ℤℝ√∞∪∩≤≥]|(^|\s)[аб]\)|\bk\b/.test(String(t.ans || ''));
}
// починка готовых баз после загрузки (не трогает файлы на диске):
// · задания 20/21 ЕГЭ «Для игры, описанной в задании 19…» получают условие игры из своего задания 19;
// · задания, которым нужен файл, а файла нет, и задания с потерянными числами — убираются из выдачи;
// · «ответ», который не набрать (многострочный, словами) в математике — развёрнутый.
const PACK_BAD = new Set(['sk-6084', 'sk-6092']);
// неверные ключи в базе ЕНТ (проверено пересчётом): сравнение чисел — верная буква; SQL по пустой выборке — NULL, а не 0
const ENT_KEY = { 'e2-ns-0158': 'D', 'e2-ns-0160': 'C', 'e2-ns-0161': 'B', 'e2-ns-0162': 'B', 'e2-ns-0164': 'C', 'e2-ns-0165': 'A', 'e2-ns-0166': 'C', 'e2-ns-0169': 'C', 'e2-ns-0172': 'B', 'e2-ns-0180': 'C', 'e2-ns-0183': 'B', 'e2-ns-0184': 'D', 'e2-ns-0185': 'D', 'e2-ns-0186': 'D', 'e2-ns-0187': 'D' };
const ENT_NULL = new Set(['e2-db-0170', 'e2-db-0185', 'e2-db-0192', 'e2-db-0211']);
const DIG = '₀₁₂₃₄₅₆₇₈₉';
function entFix(t) {
  if (ENT_KEY[t.id]) {
    const o = [...String(t.text || '').matchAll(/(?:^|\n)([A-F])\) ([0-9A-F]+)([₀-₉]+)/g)].map(m => [m[1], m[2] + m[3], parseInt(m[2], +[...m[3]].map(c => DIG.indexOf(c)).join(''))]);
    const best = o.slice().sort((x, y) => y[2] - x[2])[0];
    if (best && best[0] === ENT_KEY[t.id]) { t.ans = best[0]; t.sol = `Ответ: ${best[0]}. Переводим в десятичную: ${o.map(x => x[1] + ' = ' + x[2]).join(', ')}. Наибольшее: ${best[1]}.`; }
  } else if (ENT_NULL.has(t.id)) {
    t.text = String(t.text || '').replace(new RegExp('(^|\\n)' + t.ans + '\\) 0(?=\\n|$)'), '$1' + t.ans + ') NULL');
    t.sol = `Ответ: ${t.ans}. Под условие не подходит ни одна запись. SUM, MIN и MAX по пустой выборке возвращают NULL («нет значения»), а не 0.`;
  }
}
const FILE_NUMS = new Set(['3', '9', '10', '14', '17', '18', '22', '24', '26', '27']);
const FILE_RX = /(откройте|в файле|файл[еа]?\s|файлов|прилагаем|электронн\w+ таблиц)/i;
function packFix(cur, byId) {
  const skn = t => /^sk-\d+$/.test(t.id) ? +t.id.slice(3) : NaN;
  const g19 = cur.tasks.filter(t => t.num === '19' && /игр/i.test(t.text || '') && !isNaN(skn(t))).sort((a, b) => skn(a) - skn(b));
  const drop = new Set(); let fixed = 0;
  for (const t of cur.tasks) {
    if (PACK_BAD.has(t.id)) { drop.add(t.id); continue; }
    if (cur.exam === 'ent_inf') entFix(t);
    if (/_inf$/.test(cur.exam) && FILE_NUMS.has(t.num) && !(t.files && t.files.length) && !t.file && FILE_RX.test(t.text || '')) { drop.add(t.id); continue; }
    if (firstPart(t.exam, t.num)) {
      // «23\n32» — любой из этих ответов верный; доказательства и ответы, которые не набрать, в первой части не нужны
      const alt = String(t.ans || '').split('\n').map(x => x.trim()).filter(Boolean);
      // (в 25–27 ЕГЭ по информатике ответ — таблица чисел, там нужны все строки)
      if (alt.length > 1 && (/_inf$/.test(t.exam) ? parseInt(t.num, 10) < 25 : t.num !== '6' && alt.every(x => /^-?\d+([.,]\d+)?$/.test(x)))) { t.ans = alt.join('|'); if (t.kind === 'photo') t.kind = 'short'; }
      if (t.kind === 'photo' || /_(math|prof)$/.test(cur.exam) && /\n/.test(String(t.ans || ''))) { drop.add(t.id); continue; }
    }
    if (/_(math|prof|base)$/.test(cur.exam) && t.kind === 'short' && /\n|[а-яё]{4,}\s+[а-яё]/i.test(String(t.ans || ''))) t.kind = 'photo';
    if ((t.num === '20' || t.num === '21') && /описанн\w* в задани\w* 19|для игры, описанной/i.test(t.text || '')) {
      const x = skn(t); let q = null;
      for (const c of g19) { const d = x - skn(c); if (d > 0 && d <= 2) q = c; }
      if (!q || !q.html) { drop.add(t.id); continue; }
      const base = t.html0 || t.html || '';
      t.html0 = base;
      t.html = '<div class="ctx19"><b>Условие игры (из задания 19)</b>' + q.html + '</div>' + base;
      t.text = ((q.text || '') + '\n\n' + (t.text || '')).slice(0, 6000);
      fixed++;
    }
  }
  if (drop.size) { cur.tasks = cur.tasks.filter(t => !drop.has(t.id)); }
  if (drop.size || fixed) console.log('pack fix', cur.exam, 'убрано', drop.size, 'дополнено', fixed);
}
// Базы заданий большие (десятки мегабайт). Раньше при любом изменении все файлы перечитывались разом и синхронно —
// сервер на это время «замирал», а на слабом сервере мог и упасть по памяти. Теперь: читается только изменившийся файл,
// файлы читаются без блокировки, между ними сервер успевает отвечать, а до конца загрузки работает прежняя версия базы.
// задания, которые в базе стояли не под своим номером (сверено с каталогом Школково 23.12.2026)
const NUM_FIX = { 'sk-137588': 5, 'sk-137594': 5, 'sk-144243': 5 };
const PKF = new Map(); // файл → { mt, size, tasks, name, made }
const tick = () => new Promise(r => setImmediate(r));
function packsLoad() {
  if (PK.loading) { PK.again = true; return PK.loading; }
  PK.loading = (async () => {
    let mt = 0; try { mt = fs.statSync(PACK_DIR).mtimeMs; } catch (e) {}
    let files = []; try { files = (await fsp.readdir(PACK_DIR)).filter(f => /^[a-z_]+(\.[a-z0-9_]+)?\.json$/.test(f)).sort(); } catch (e) {}
    for (const f of [...PKF.keys()]) if (!files.includes(f)) PKF.delete(f);
    for (const f of files) {
      try {
        const st = await fsp.stat(path.join(PACK_DIR, f)); const c = PKF.get(f);
        if (c && c.mt === st.mtimeMs && c.size === st.size) continue;
        const raw = await fsp.readFile(path.join(PACK_DIR, f), 'utf8'); await tick();
        const d = JSON.parse(raw); const ex = f.split('.')[0]; await tick();
        const tasks = (d.tasks || []).filter(t => t && t.id && t.exam === ex).map(t => ({ ...t, pack: true, kind: longAnswer(t) ? 'photo' : t.kind, ...(NUM_FIX[t.id] ? { num: NUM_FIX[t.id] } : {}) }));
        PKF.set(f, { mt: st.mtimeMs, size: st.size, tasks, name: d.name || 'Готовая база', made: d.made || '' }); await tick();
      } catch (e) { console.error('pack', f, e.message); }
    }
    const byExam = new Map(), byId = new Map();
    for (const f of files) { const c = PKF.get(f); if (!c) continue; const ex = f.split('.')[0], tag = f.split('.').length > 2 ? f.split('.')[1] : '';
      const tasks = c.tasks.filter(t => !byId.has(t.id));
      const cur = byExam.get(ex) || { exam: ex, name: c.name, made: c.made, tasks: [], parts: [] };
      if (!tag) { cur.name = c.name; cur.made = c.made; } // название базы — от основного файла, а не от дополнения
      cur.tasks = cur.tasks.concat(tasks); cur.parts.push({ tag, name: c.name, n: tasks.length, made: c.made }); byExam.set(ex, cur);
      for (const t of tasks) byId.set(t.id, t); }
    for (const cur of byExam.values()) { packFix(cur, byId); await tick(); }
    PK.byExam = byExam; PK.byId = byId; PK.mt = mt; PK.v++;
    try { hwRepair(); } catch (e) { console.error('hw repair', e.message); }
  })().finally(() => { PK.loading = null; if (PK.again) { PK.again = false; packsLoad(); } });
  return PK.loading;
}
// уже выданные домашки: задания первой части, выданные как «решение на фото», становятся обычными, а исправленные ключи ЕНТ обновляются
function hwRepair() {
  for (const row of db.prepare("select token, item, body from data where substr(item, 1, 4) = 'asg:'").all()) {
    let a; try { a = JSON.parse(row.body); } catch (e) { continue; } if (!a || !Array.isArray(a.tasks)) continue;
    const kr = Q.get.get(row.token, 'key:' + row.item.slice(4)); if (!kr) continue; const k = JSON.parse(kr.body) || {}; k.ans = k.ans || {}; k.kind = k.kind || {};
    const ch = [];
    let nn = false; for (const t of a.tasks) { const p = PK.byId.get(t.id); if (p && t.exam === p.exam && t.num !== p.num) { t.num = p.num; nn = true; } } // номера экзамена поменялись
    if (nn) { Q.put.run(row.token, row.item, JSON.stringify(a), Date.now()); console.log('hw renum', row.item); }
    // вторая часть с ответом словами («Доказательство»): в домашке, к которой ещё не приступали, это решение на листе
    if (!Q.get.get(row.token, 'sub:' + row.item.slice(4))) { let pn = 0; for (const t of a.tasks) { const p = PK.byId.get(t.id); if (p && p.kind === 'photo' && t.kind !== 'photo' && !firstPart(p.exam, p.num)) { t.kind = 'photo'; k.kind[t.id] = 'photo'; pn++; } }
      if (pn) { const now = Date.now(); Q.put.run(row.token, 'key:' + row.item.slice(4), JSON.stringify(k), now); Q.put.run(row.token, row.item, JSON.stringify(a), now); console.log('hw photo', row.item, pn); } }
    for (const t of a.tasks) { const p = PK.byId.get(t.id); if (!p || !p.ans || p.kind === 'photo') continue;
      const ph = t.kind === 'photo' && firstPart(p.exam, p.num), key = !!ENT_KEY[t.id] && k.ans[t.id] !== p.ans, nul = ENT_NULL.has(t.id) && t.text && t.text !== p.text;
      if (!ph && !key && !nul) continue;
      if (ph) { t.kind = p.kind; k.kind[t.id] = p.kind; } if (nul) t.text = p.text; k.ans[t.id] = p.ans; ch.push(t.id); }
    if (!ch.length) continue;
    const now = Date.now(), sr = Q.get.get(row.token, 'sub:' + row.item.slice(4));
    if (sr) { const sb = JSON.parse(sr.body) || {}; sb.res = sb.res || {}; let sc = 0, tot = 0;
      for (const n of ch) { const g = (sb.answers || {})[n]; if (g && checkOne(k.kind[n] || 'short', k.ans[n], g)) sb.res[n] = true; else if (sb.res[n] === null) delete sb.res[n]; }
      for (const n of Object.keys(k.ans)) { if (k.kind[n] === 'photo') continue; tot++; if (sb.res[n] === true) sc++; }
      sb.score = sc; sb.total = tot; Q.put.run(row.token, 'sub:' + row.item.slice(4), JSON.stringify(sb), now); }
    Q.put.run(row.token, 'key:' + row.item.slice(4), JSON.stringify(k), now); Q.put.run(row.token, row.item, JSON.stringify(a), now);
    console.log('hw repair', row.item, ch.length);
  }
}
// готовые наборы из репозитория (папка packs/, только файлы с тегом: ege_prof.prob.json) — сами копируются в базы сервера
function packsSeed() {
  const dir = path.join(SITE, 'packs'); let files = [];
  try { files = fs.readdirSync(dir).filter(f => /^[a-z_]+\.[a-z0-9_]+\.json$/.test(f)); } catch (e) { return; }
  for (const f of files) {
    try {
      const src = fs.readFileSync(path.join(dir, f)), dst = path.join(PACK_DIR, f);
      let same = false; try { same = fs.readFileSync(dst).equals(src); } catch (e) {}
      if (!same) { fs.writeFileSync(dst + '.tmp', src); fs.renameSync(dst + '.tmp', dst); console.log('pack seed', f); }
    } catch (e) { console.error('pack seed', f, e.message); }
  }
}
try { packsSeed(); } catch (e) {}
setInterval(() => { try { packsSeed(); packsFresh(); } catch (e) {} }, 5 * 60 * 1000).unref();
function packsFresh() { try { if (fs.statSync(PACK_DIR).mtimeMs !== PK.mt && !PK.loading) packsLoad(); } catch (e) {} }
packsLoad();
// в списке для «Базы заданий» — только лёгкая карточка: без разметки и решений, текст укорочен.
// Полное задание отдаётся отдельно (/api/packs/full), когда его открывают или выдают.
const packMeta = t => { const { img, solh, sol, html, files, ansh, ...rest } = t;
  const m = { ...rest, img: img ? true : false, sol: !!(sol || solh) };
  if (html) { m.rich = true; m.text = String(t.text || '').slice(0, 400); }
  if (files) m.nfiles = files.length;
  return m; };
const PKM = new Map(); // кэш готового JSON списка по экзамену
function packsMetaJson(ex) { const p = PK.byExam.get(ex); const key = ex + ':' + PK.v;
  let c = PKM.get(ex); if (!c || c.key !== key) { const body = Buffer.from(JSON.stringify(p ? p.tasks.map(packMeta) : [])); c = { key, body, etag: '"' + crypto.createHash('sha1').update(body).digest('base64').slice(0, 20) + '"' }; PKM.set(ex, c); }
  return c; }

let PC = { bu: -1, su: -1, pv: -1, tasks: [], byId: new Map(), tokens: new Set(), off: false };
// журнал всех попыток: где решал (тренажёр / ДЗ / отметил репетитор), что ответил, верно ли, баллы
db.exec(`create table if not exists pat (rid integer primary key autoincrement, token text not null, id text not null, at integer not null, ok integer not null, ans text, src text not null default 'tr', pts integer);
create index if not exists pat_t on pat (token, id);`);
const PL = { add: db.prepare('insert into pat (token, id, at, ok, ans, src, pts) values (?, ?, ?, ?, ?, ?, ?)'),
  all: db.prepare('select id, at, ok, ans, src, pts from pat where token = ? order by rid'),
  delSrc: db.prepare('delete from pat where token = ? and id = ? and src = ?') };
function practiceMark(token, id, ok, now, ans, src, pts) {
  PL.add.run(token, id, now, +!!ok, ans == null ? null : String(ans).slice(0, 300), src || 'tr', Number.isInteger(pts) ? pts : null);
  const before = PQ.rvGet.get(token, id);
  PQ.put.run(token, id, +ok, +ok, now);
  let rv = before ? before.rv : 0, due = before ? before.due : 0;
  if (!ok) { rv = 0; due = now + 2 * DAY; }
  else if (due && now >= due - RV_EARLY) { if (rv === 0) { rv = 1; due = now + 7 * DAY; } else { rv = 2; due = 0; } }
  PQ.rvSet.run(rv, due, token, id);
}
function practiceData() {
  packsFresh();
  const b = Q.vGet.get('bank'), st = Q.vGet.get('state');
  const bu = b ? b.u : 0, su = st ? st.u : 0;
  if (bu === PC.bu && su === PC.su && PK.v === PC.pv) return PC;
  let tasks = [], tokens = new Set(), off = false, phide = new Set(), vhide = new Set();
  try { const a = b && b.body ? JSON.parse(b.body) : []; if (Array.isArray(a)) tasks = a.filter(t => t && t.id && t.exam && !t.hide); } catch (e) {}
  try { const sj = st && st.body ? JSON.parse(st.body) : null; if (sj) { for (const x of sj.students || []) if (x && x.token) tokens.add(x.token); off = !!(sj.settings && sj.settings.practiceOff); for (const id of (sj.settings && sj.settings.packHide) || []) phide.add(id); for (const k of (sj.settings && sj.settings.varHide) || []) vhide.add(k); } } catch (e) {}
  for (const p of PK.byExam.values()) for (const t of p.tasks) if (!phide.has(t.id)) tasks.push(t);
  const byId = new Map(tasks.map(t => [t.id, t]));
  PC = { bu, su, pv: PK.v, tasks, byId, tokens, off, vhide };
  return PC;
}
// варианты: свои — от 2 заданий по 2+ номерам; из готовой базы — только похожие на настоящий вариант
// (покрывают не меньше 60% номеров экзамена). Репетитор может скрыть любой.
function variantsOf(D) {
  const vars = {}, examNums = {};
  for (const t of D.tasks) {
    (examNums[t.exam] = examNums[t.exam] || new Set()).add(t.num);
    if (t.mock) continue;
    const vn = t.pack ? t.var : (t.src && t.src !== 'Своя база' ? t.src : ''); if (!vn) continue;
    const k = t.exam + '|' + vn; const v = vars[k] = vars[k] || { exam: t.exam, name: vn, n: 0, nums: new Set(), pack: !!t.pack }; v.n++; v.nums.add(t.num);
  }
  return Object.entries(vars).map(([k, v]) => { const need = v.pack ? Math.max(4, Math.ceil(0.6 * (examNums[v.exam] || new Set()).size)) : 2;
    return { key: k, exam: v.exam, name: v.name, n: v.n, nums: v.nums.size, pack: v.pack, real: v.nums.size >= need && v.n >= 2, hidden: D.vhide.has(k) }; });
}
/* пробники: только готовые варианты из достоверных источников — задания пакетов с полем mock (название варианта) */
let MC = { v: -1 };
// варианты Школково и ФИПИ, собранные из заданий базы по номерам (packs/mocks.json в папке сайта)
function mockDefs() { try { const f = path.join(SITE, 'packs', 'mocks.json'), st = fs.statSync(f); if (MD.t !== st.mtimeMs) { MD.t = st.mtimeMs; MD.list = JSON.parse(fs.readFileSync(f, 'utf8')).mocks || []; } } catch (e) { MD.list = MD.list || []; } return MD.list; }
const MD = { t: 0, list: null };
function mocksAll(D) {
  const defs = mockDefs();
  if (MC.v === PK.v && MC.D === D && MC.defs === defs) return MC.list;
  const fixed = new Map();
  for (const t of D.tasks) if (t.pack && t.mock) { const k = t.exam + '|' + t.mock; if (!fixed.has(k)) fixed.set(k, { key: t.mock, exam: t.exam, name: t.mock, src: t.src || '', ts: [] }); fixed.get(k).ts.push(t); }
  const list = [...fixed.values()].map(m => ({ key: m.key, exam: m.exam, name: m.name, src: m.src, ids: m.ts.sort((a, b) => numKey(a.vn || a.num) - numKey(b.vn || b.num)).map(t => t.id) }))
    .sort((a, b) => a.exam < b.exam ? -1 : a.exam > b.exam ? 1 : a.name.localeCompare(b.name, 'ru', { numeric: true }));
  // вариант из базы показываем, только если в базе есть все его задания
  for (const d of defs) { if (!d || !Array.isArray(d.ids) || !d.ids.length) continue; const ids = d.ids.map(String); if (!ids.every(id => D.byId.has(id))) continue;
    const vns = {}; ids.forEach((id, i) => { vns[id] = String((d.vn || [])[i] || i + 1); });
    list.push({ key: String(d.key || d.name), exam: String(d.exam), name: String(d.name), src: String(d.src || ''), ids, vns, grp: String(d.grp || ''), ord: +d.ord || 0, stub: String(d.stub || ''), cap: String(d.cap || '') }); }
  MC = { v: PK.v, D, defs, list }; return list;
}
db.exec(`create table if not exists pmock (token text not null, aid text not null, ex text not null, mkey text not null, name text not null, at integer not null, body text not null, primary key (token, aid));`);
const PMK = { put: db.prepare(`insert into pmock (token, aid, ex, mkey, name, at, body) values (?, ?, ?, ?, ?, ?, ?) on conflict (token, aid) do update set body = excluded.body`),
  all: db.prepare('select aid, ex, mkey, name, at, body from pmock where token = ? order by at desc limit 200'),
  del: db.prepare('delete from pmock where token = ? and aid = ?') };
// откуда задание: реальный экзамен (основная волна, досрок, резерв, демоверсия ФИПИ), пробник / СтатГрад или тренировочное
const SRC_STAT = /статград|пробн|тренировочн(?!ое)/i, SRC_REAL = /прошлых лет|досрок|основн|резерв|демо|егкр|апробац|волн|фипи|(егэ|огэ)\s*[-–—]?\s*20\d\d|20\d\d\s*(год|г\.)|нцт\s*·|ент-20\d\d\s*\(itest/i;
function srcKind(t) { const s = String(t.var || '') + ' ' + String(t.src || '').replace(/^Своя база$/, ''); if (SRC_STAT.test(s)) return 'stat'; if (SRC_REAL.test(s)) return 'real'; return 'train'; }
const pub = t => ({ id: t.id, exam: t.exam, num: t.num, kind: t.kind || 'short', text: t.img === false || t.fig || (t.pack && !t.img) ? (t.text || '') : '', img: t.pack ? !!t.img : t.img !== false, fig: !!t.fig, file: t.file || null, src: t.src || '', sub: t.sub || '', ...(t.grp ? { grp: t.grp } : {}), ...(t.html ? { html: t.html } : {}), ...(t.files ? { files: t.files } : {}) });
const numKey = n => { const m = /^(\d+)(?:\.(\d+))?/.exec(n || ''); return m ? +m[1] * 100 + (+m[2] || 0) : 1e6; };
/* решения из тренажёра: ученик прикладывает фото или файл к заданию, репетитор видит их у себя */
db.exec(`create table if not exists patt (rid integer primary key autoincrement, token text not null, id text not null, name text not null, file text not null, type text not null, size integer not null, at integer not null);
create index if not exists patt_t on patt (token, id);`);
try { db.exec("alter table patt add column by text not null default ''"); } catch (e) {}
// проверка репетитором решений из тренажёра: баллы, комментарий, верно/неверно; фото с пометками — файлы patt с by = 't'
db.exec(`create table if not exists pgrade (token text not null, id text not null, pts integer, ok integer, com text, at integer not null, primary key (token, id));`);
const PG = { get: db.prepare('select pts, ok, com, at from pgrade where token = ? and id = ?'), all: db.prepare('select id, pts, ok, com, at from pgrade where token = ?'),
  put: db.prepare(`insert into pgrade (token, id, pts, ok, com, at) values (?, ?, ?, ?, ?, ?) on conflict (token, id) do update set pts = excluded.pts, ok = excluded.ok, com = excluded.com, at = excluded.at`),
  seen: db.prepare(`insert into pgrade (token, id, at) values (?, ?, ?) on conflict (token, id) do update set at = excluded.at`) };
const PA = { add: db.prepare('insert into patt (token, id, name, file, type, size, at, by) values (?, ?, ?, ?, ?, ?, ?, ?)'), list: db.prepare("select rid, id, name, type, size, at, by from patt where token = ? order by rid desc limit 400"),
  byTask: db.prepare('select rid, id, name, type, size, at, by from patt where token = ? and id = ? order by rid'), get: db.prepare('select * from patt where rid = ? and token = ?'),
  cnt: db.prepare("select count(*) n from patt where token = ? and id = ? and by = ''"), del: db.prepare('delete from patt where rid = ? and token = ?') };
const ATT_DIR = path.join(DATA, 'attach');
const ATT_TYPES = { 'image/jpeg': 'jpg', 'image/png': 'png', 'image/webp': 'webp', 'application/pdf': 'pdf', 'text/plain': 'txt', 'text/x-python': 'py',
  'application/vnd.openxmlformats-officedocument.wordprocessingml.document': 'docx', 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet': 'xlsx', 'application/msword': 'doc' };
async function practiceAttach(req, res, url, D) {
  const q = url.searchParams, tutor = !!session(req);
  if (req.method === 'POST') {
    if (!allow('patt:' + clientIp(req), 1, 30)) return fail(res, 429, 'Слишком много файлов подряд, подождите минуту');
    const a = await readJson(req, 16e6); const token = String(a.t || ''), id = String(a.id || '');
    if (!D.tokens.has(token) || D.off) return fail(res, 403, 'forbidden');
    if (!D.byId.has(id)) return fail(res, 404, 'Задание не найдено');
    const ext = ATT_TYPES[a.type]; if (!ext) return fail(res, 400, 'Можно прикладывать фото, PDF, Word, Excel, текст или .py');
    const m = /^data:[\w/.+-]+;base64,([A-Za-z0-9+/=]+)$/.exec(String(a.data || '')); if (!m) return fail(res, 400, 'Пустой файл');
    const buf = Buffer.from(m[1], 'base64'); if (!buf.length || buf.length > 12e6) return fail(res, 400, 'Файл больше 12 МБ');
    if (PA.cnt.get(token, id).n >= 10) return fail(res, 400, 'К одному заданию можно приложить не больше 10 файлов');
    const dir = path.join(ATT_DIR, sha(token).slice(0, 24)); fs.mkdirSync(dir, { recursive: true });
    const file = crypto.randomBytes(12).toString('hex') + '.' + ext; fs.writeFileSync(path.join(dir, file), buf);
    const name = String(a.name || ('решение.' + ext)).replace(/[\\/\r\n"]/g, '_').slice(0, 120);
    const r = PA.add.run(token, id, name, file, a.type, buf.length, Date.now(), '');
    return sendJson(res, 200, { rid: Number(r.lastInsertRowid), id, name, type: a.type, size: buf.length, at: Date.now() });
  }
  const token = String(q.get('t') || '');
  if (!tutor && (!D.tokens.has(token) || D.off)) return fail(res, 403, 'forbidden');
  if (url.pathname === '/api/practice/attfile') {
    const r = PA.get.get(+q.get('f') || 0, token); if (!r) return fail(res, 404, 'not found');
    const buf = (() => { try { return fs.readFileSync(path.join(ATT_DIR, sha(token).slice(0, 24), r.file)); } catch (e) { return null; } })(); if (!buf) return fail(res, 404, 'not found');
    res.writeHead(200, { 'Content-Type': r.type, 'Content-Length': buf.length, 'Cache-Control': 'private, max-age=86400', 'X-Content-Type-Options': 'nosniff',
      'Content-Disposition': (/^image\//.test(r.type) ? 'inline' : 'attachment') + `; filename*=UTF-8''${encodeURIComponent(r.name)}`, ...CORS }); return res.end(buf);
  }
  if (req.method === 'DELETE') { if (tutor && !D.tokens.has(token)) return fail(res, 403, 'forbidden'); const r = PA.get.get(+q.get('f') || 0, token); if (r && r.by === 't' && !tutor) return fail(res, 403, 'Пометки репетитора удалить нельзя'); if (r) { try { fs.unlinkSync(path.join(ATT_DIR, sha(token).slice(0, 24), r.file)); } catch (e) {} PA.del.run(r.rid, token); } return sendJson(res, 200, { ok: true }); }
  if (q.get('id')) return sendJson(res, 200, PA.byTask.all(token, String(q.get('id'))));
  // для репетитора: последние решения с заданием и самооценкой ученика
  const pts = new Map(PQ.ptsAll.all(token).map(r => [r.id, r]));
  const by = new Map();
  for (const a of PA.list.all(token)) { const g = by.get(a.id) || { id: a.id, files: [], marks: [], at: 0 }; if (a.by === 't') g.marks.unshift(a); else { g.files.unshift(a); g.at = Math.max(g.at, a.at); } by.set(a.id, g); }
  const grades = new Map(PG.all.all(token).map(r => [r.id, r]));
  return sendJson(res, 200, [...by.values()].filter(g => g.files.length).sort((a, b) => b.at - a.at).map(g => { const t = D.byId.get(g.id) || {}; const pr = pts.get(g.id) || {}; const tg = grades.get(g.id) || null;
    return { ...g, exam: t.exam || '', num: t.num || '', text: String(t.text || '').slice(0, 300), sub: t.sub || '', pts: pr.pts ?? null, ok: pr.ok ?? null,
      tg: tg && (tg.pts != null || tg.ok != null || tg.com) ? { pts: tg.pts, ok: tg.ok, com: tg.com || '', at: tg.at } : null, fresh: !tg || g.at > tg.at }; }).slice(0, 80));
}
/* ---------------- материалы для учеников: файлы и ссылки от репетитора ---------------- */
// to = токен ученика или '*' (всем ученикам). Файлы лежат в DATA/materials, в базе — описание.
db.exec(`create table if not exists mat (rid integer primary key autoincrement, dest text not null, title text not null, note text not null default '',
  url text not null default '', name text not null default '', file text not null default '', type text not null default '', size integer not null default 0, at integer not null);
create index if not exists mat_d on mat (dest);`);
const MT = { add: db.prepare('insert into mat (dest, title, note, url, name, file, type, size, at) values (?, ?, ?, ?, ?, ?, ?, ?, ?)'),
  forTok: db.prepare("select rid, dest, title, note, url, name, type, size, at from mat where dest = ? or dest = '*' order by rid desc limit 500"),
  all: db.prepare('select rid, dest, title, note, url, name, type, size, at from mat order by rid desc limit 2000'),
  get: db.prepare('select * from mat where rid = ?'), del: db.prepare('delete from mat where rid = ?') };
const MAT_DIR = path.join(DATA, 'materials');
const MAT_EXT = { pdf: 'application/pdf', doc: 'application/msword', docx: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
  xls: 'application/vnd.ms-excel', xlsx: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet', ppt: 'application/vnd.ms-powerpoint',
  pptx: 'application/vnd.openxmlformats-officedocument.presentationml.presentation', odt: 'application/vnd.oasis.opendocument.text', ods: 'application/vnd.oasis.opendocument.spreadsheet',
  odp: 'application/vnd.oasis.opendocument.presentation', txt: 'text/plain; charset=utf-8', csv: 'text/csv; charset=utf-8', py: 'text/plain; charset=utf-8', cpp: 'text/plain; charset=utf-8', pas: 'text/plain; charset=utf-8',
  png: 'image/png', jpg: 'image/jpeg', jpeg: 'image/jpeg', gif: 'image/gif', webp: 'image/webp', zip: 'application/zip', rar: 'application/vnd.rar', '7z': 'application/x-7z-compressed',
  mp3: 'audio/mpeg', mp4: 'video/mp4', djvu: 'image/vnd.djvu', epub: 'application/epub+zip', kum: 'text/plain; charset=utf-8', ggb: 'application/octet-stream' };
const MAT_MAX = 200e6;
const matPub = r => ({ id: r.rid, all: r.dest === '*', to: r.dest === '*' ? '' : r.dest, title: r.title, note: r.note, url: r.url, name: r.name, type: r.type, size: r.size, at: r.at, file: !!r.size });
async function materials(req, res, url) {
  const q = url.searchParams, tutor = !!session(req), D = practiceData();
  if (url.pathname === '/api/mat/file') {
    const r = MT.get.get(+q.get('id') || 0); if (!r || !r.file) return fail(res, 404, 'not found');
    if (!tutor && (D.off || !D.tokens.has(String(q.get('t') || '')) || (r.dest !== '*' && r.dest !== String(q.get('t'))))) return fail(res, 403, 'forbidden');
    const f = path.join(MAT_DIR, r.file); let st; try { st = fs.statSync(f); } catch (e) { return fail(res, 404, 'not found'); }
    const inline = /^(image\/(png|jpeg|gif|webp)|application\/pdf|video\/mp4|audio\/mpeg)$/.test(r.type) && q.get('dl') !== '1';
    res.writeHead(200, { 'Content-Type': r.type, 'Content-Length': st.size, 'Cache-Control': 'private, max-age=86400', 'X-Content-Type-Options': 'nosniff',
      'Content-Security-Policy': "default-src 'none'; img-src 'self'; media-src 'self'; style-src 'unsafe-inline'; sandbox",
      'Content-Disposition': (inline ? 'inline' : 'attachment') + `; filename*=UTF-8''${encodeURIComponent(r.name)}` });
    return fs.createReadStream(f).pipe(res);
  }
  if (req.method === 'GET') {
    if (tutor && !q.get('t')) return sendJson(res, 200, MT.all.all().map(matPub));
    const t = String(q.get('t') || ''); if (!tutor && (D.off || !D.tokens.has(t))) return fail(res, 403, 'forbidden');
    return sendJson(res, 200, MT.forTok.all(t).map(matPub));
  }
  if (!tutor) return fail(res, 401, 'Нужно войти');
  if (req.method === 'DELETE') { const r = MT.get.get(+q.get('id') || 0); if (r) { MT.del.run(r.rid); if (r.file) fs.unlink(path.join(MAT_DIR, r.file), () => {}); } return sendJson(res, 200, { ok: true }); }
  if (req.method !== 'POST') return fail(res, 405, 'method');
  const dest = String(q.get('to') || ''); if (dest !== '*' && !D.tokens.has(dest)) return fail(res, 400, 'Нет такого ученика');
  const title = String(q.get('title') || '').trim().slice(0, 200), note = String(q.get('note') || '').trim().slice(0, 2000);
  // ссылка: тело пустое, адрес в параметре
  const link = String(q.get('url') || '').trim();
  if (link) { let u; try { u = new URL(link); } catch (e) { return fail(res, 400, 'Неверная ссылка'); } if (!/^https?:$/.test(u.protocol)) return fail(res, 400, 'Нужна ссылка http(s)://');
    req.resume(); const r = MT.add.run(dest, title || u.hostname, note, u.href, '', '', '', 0, Date.now()); return sendJson(res, 200, matPub(MT.get.get(Number(r.lastInsertRowid)))); }
  // файл: тело — сам файл (без base64), пишем потоком прямо на диск
  const name = String(q.get('name') || 'файл').replace(/[\\/\r\n"]/g, '_').slice(0, 160); const ext = (/\.([a-z0-9]{1,5})$/i.exec(name) || [])[1];
  const type = ext && MAT_EXT[ext.toLowerCase()]; if (!type) { req.resume(); return fail(res, 400, 'Такой тип файла нельзя: можно PDF, Word, Excel, PowerPoint, картинки, архивы, текст, видео mp4'); }
  const len = +req.headers['content-length'] || 0; if (len > MAT_MAX) { req.resume(); return fail(res, 413, 'Файл больше 200 МБ'); }
  fs.mkdirSync(MAT_DIR, { recursive: true });
  const file = crypto.randomBytes(12).toString('hex') + '.' + ext.toLowerCase(), f = path.join(MAT_DIR, file);
  const size = await new Promise((resolve, reject) => { const out = fs.createWriteStream(f); let n = 0, bad = false;
    req.on('data', c => { n += c.length; if (n > MAT_MAX && !bad) { bad = true; req.unpipe(out); out.destroy(); fs.unlink(f, () => {}); reject(new HttpErr(413, 'Файл больше 200 МБ')); } });
    out.on('error', e => { if (!bad) { bad = true; reject(e); } }); out.on('finish', () => { if (!bad) resolve(n); }); req.pipe(out); });
  if (!size) { fs.unlink(f, () => {}); return fail(res, 400, 'Пустой файл'); }
  const r = MT.add.run(dest, title || name.replace(/\.[^.]+$/, ''), note, '', name, file, type, size, Date.now());
  return sendJson(res, 200, matPub(MT.get.get(Number(r.lastInsertRowid))));
}
/* для репетитора: журнал попыток ученика, проверка ДЗ и решений из тренажёра, что ждёт проверки */
const PX = { subs: db.prepare("select item, body from data where token = ? and substr(item, 1, 4) = 'sub:'"),
  attNew: db.prepare("select id, max(at) at from patt where token = ? and by = '' group by id"),
  acts: db.prepare("select at, ok from pat where token = ? and at > ? order by rid desc limit 4000"),
  // дни, когда ученик решал (номер дня по часам смотрящего: сдвиг tz в мс), — для серии дней
  days: db.prepare("select distinct cast((at - ?) / 86400000 as integer) d from pat where token = ? and at > ? and src not like 'tm%' and src != 'tg' order by d") };
const tzOf = q => { const v = parseInt(q.get('tz'), 10); return Number.isFinite(v) && Math.abs(v) <= 900 ? v * 60000 : 0; };
const daysOf = (tk, tz, now) => PX.days.all(tz, tk, now - 400 * DAY).map(r => r.d);
const jget = (t, item) => { try { const r = Q.get.get(t, item); return r ? JSON.parse(r.body) : null; } catch (e) { return null; } };
function practiceTutor(req, res, p, q, body, token, D) {
  const now = Date.now();
  if (p === '/api/practice/inbox') {
    const out = {}, tz = tzOf(q);
    for (const tk of D.tokens) {
      const hw = [], auto = [];
      for (const r of PX.subs.all(tk)) { let sb; try { sb = JSON.parse(r.body); } catch (e) { continue; } if (!sb || sb.by === 't' || sb.part) continue;
        const aid = r.item.slice(4); const a = jget(tk, 'asg:' + aid); if (!a) continue; const g = jget(tk, 'grade:' + aid) || {};
        if (!(Date.parse(sb.at) > (g.seen || 0))) continue;
        // домашка только из заданий с автопроверкой (первая часть) — проверять нечего, репетитору достаточно знать результат
        const tasks = Array.isArray(a.tasks) ? a.tasks : [];
        const ka = (jget(tk, 'key:' + aid) || {}).ans || {};
        if (tasks.length && tasks.every(t => t.kind !== 'photo' && String(ka[t.id] || '').trim())) auto.push({ id: aid, title: String(a.title || 'Домашка').slice(0, 120), score: +sb.score || 0, total: +sb.total || tasks.length, tries: +sb.tries || 1, at: Date.parse(sb.at) || 0 });
        else hw.push(aid); }
      // домашки, которые не сданы в срок (за последние две недели)
      const late = [], day = d => new Date(d - tz).toISOString().slice(0, 10), td = day(now), from = day(now - 14 * DAY);
      for (const r of PQ.asg.all(tk)) { const m = /"due":"(\d{4}-\d\d-\d\d)"/.exec(r.body.slice(0, 600) + r.body.slice(-60)); if (!m || m[1] >= td || m[1] < from) continue;
        const aid = r.item.slice(4), sb = jget(tk, 'sub:' + aid), g = jget(tk, 'grade:' + aid); if ((sb && !sb.part) || (g && g.done)) continue;
        try { const a = JSON.parse(r.body); late.push({ id: aid, title: String(a.title || 'Домашка').slice(0, 120), due: m[1], n: (a.tasks || []).length, ok: sb ? Object.values(sb.res || {}).filter(v => v === true).length : 0 }); } catch (e) {} }
      let tr = 0; for (const a of PX.attNew.all(tk)) { const g = PG.get.get(tk, a.id); if (!g || a.at > g.at) tr++; }
      const days = daysOf(tk, tz, now);
      if (hw.length || auto.length || late.length || tr || days.length) out[tk] = { hw, auto, late, tr, days };
    }
    return sendJson(res, 200, out);
  }
  if (!D.tokens.has(token)) return p === '/api/practice/history' ? sendJson(res, 200, { att: {}, tasks: {}, tg: {} }) : fail(res, 404, 'Ученик не найден');
  if (p === '/api/practice/history') {
    const att = {};
    for (const r of PL.all.all(token)) (att[r.id] = att[r.id] || []).push([r.at, r.ok, r.ans, r.src, r.pts]);
    // решения до появления журнала: известны только итог и число попыток
    for (const r of PQ.all.all(token)) if (!att[r.id]) att[r.id] = [[r.at, r.ok, null, 'old', null, r.tries]];
    const tasks = {};
    for (const id of Object.keys(att)) { const t = D.byId.get(id); if (t) tasks[id] = { exam: t.exam, num: t.num, sub: t.sub || '', kind: t.kind || 'short', text: String(t.text || '').slice(0, 260), ans: t.ans || '' }; }
    const tg = {}; for (const g of PG.all.all(token)) if (g.pts != null || g.ok != null || g.com) tg[g.id] = { pts: g.pts, ok: g.ok, com: g.com || '' };
    return sendJson(res, 200, { att, tasks, tg });
  }
  if (req.method !== 'POST') return fail(res, 405, 'method not allowed');
  if (p === '/api/practice/hwgrade') {
    const asg = String(body.asg || ''); if (!/^[A-Za-z0-9_-]{1,40}$/.test(asg)) return fail(res, 400, 'bad request');
    const key = jget(token, 'key:' + asg); if (!key) return fail(res, 404, 'Задание не найдено');
    const old = jget(token, 'grade:' + asg) || {}; const ids = Object.keys(key.ans || {});
    const g = { pts: { ...(old.pts || {}) }, com: { ...(old.com || {}) }, mark: { ...(old.mark || {}) }, done: !!old.done, at: old.at || 0, seen: now };
    let changed = false;
    if (body.pts && typeof body.pts === 'object') { g.pts = {}; for (const n of ids) { const v = body.pts[n]; if (v !== undefined && v !== null && v !== '' && Number.isFinite(+v) && +v >= 0 && +v <= 100) g.pts[n] = +v; } changed = true; }
    if (body.com && typeof body.com === 'object') { g.com = {}; for (const n of ids) { const v = String(body.com[n] || '').trim().slice(0, 1000); if (v) g.com[n] = v; } changed = true; }
    if (body.mark && typeof body.mark === 'object') { g.mark = {}; for (const n of ids) { const v = body.mark[n]; if (v === true || v === false) g.mark[n] = v; } changed = true; }
    if ('done' in body) { g.done = !!body.done; changed = true; }
    if (body.chk && typeof body.chk === 'object') {
      for (const n of ids) { const L = body.chk[n]; if (!Array.isArray(L)) continue; const pre = 'chk:' + asg + ':' + n + ':'; Q.delPrefix.run(token, pre.length, pre);
        L.filter(d => typeof d === 'string' && /^data:image\/(jpeg|png|webp);base64,/.test(d) && d.length < 8e6).slice(0, 6).forEach((d, i) => Q.put.run(token, pre + i, JSON.stringify(d), now));
        g.chk = { ...(old.chk || {}), [n]: Math.min(L.length, 6) }; changed = true; }
      if (old.chk && !g.chk) g.chk = old.chk;
    } else if (old.chk) g.chk = old.chk;
    if (changed) g.at = now;
    // отметки репетитора попадают в журнал попыток и в тренажёр
    const src = 'tm:' + asg, kind = n => (key.kind && key.kind[n]) || 'short';
    for (const n of ids) {
      const om = (old.mark || {})[n], nm = g.mark[n];
      if (nm !== undefined && nm !== om) practiceMark(token, n, nm, now, null, src);
      const op = (old.pts || {})[n], np = g.pts[n];
      if (kind(n) === 'photo' && np !== undefined && np !== op) practiceMark(token, n, np > 0, now, null, src, Math.round(np));
    }
    // отметки «верно/неверно» и «выполнено» видны в сданной работе
    if (Object.keys(g.mark).length || g.done) {
      const sb = jget(token, 'sub:' + asg) || { answers: {}, res: {}, right: {}, att: {}, first: {}, tries: 0, by: 't', at: new Date(now).toISOString() };
      sb.res = sb.res || {}; let sc = 0, tot = 0;
      for (const n of ids) { if (kind(n) === 'photo') { sb.res[n] = null; continue; } if (g.mark[n] === undefined && !String(key.ans[n] || '').trim()) continue; tot++; if (g.mark[n] !== undefined) sb.res[n] = g.mark[n]; if (sb.res[n] === true) sc++; }
      sb.score = sc; sb.total = tot; Q.put.run(token, 'sub:' + asg, JSON.stringify(sb), now);
    }
    Q.put.run(token, 'grade:' + asg, JSON.stringify(g), now);
    return sendJson(res, 200, g);
  }
  if (p === '/api/practice/tgrade') {
    const id = String(body.id || ''); if (!id || id.length > 120) return fail(res, 400, 'bad request');
    if (body.seen && !('pts' in body) && !('ok' in body) && !('com' in body)) { PG.seen.run(token, id, now); return sendJson(res, 200, { ok: true }); }
    const old = PG.get.get(token, id) || {};
    const pts = Number.isInteger(body.pts) && body.pts >= 0 && body.pts <= 100 ? body.pts : null;
    const ok = body.ok === true || body.ok === false ? +body.ok : (pts != null ? +(pts > 0) : null);
    const com = String(body.com || '').trim().slice(0, 1000);
    const dir = path.join(ATT_DIR, sha(token).slice(0, 24));
    for (const rid of (Array.isArray(body.drop) ? body.drop : []).slice(0, 20)) { const r = PA.get.get(+rid || 0, token); if (r && r.by === 't') { try { fs.unlinkSync(path.join(dir, r.file)); } catch (e) {} PA.del.run(r.rid, token); } }
    for (const d of (Array.isArray(body.marks) ? body.marks : []).slice(0, 6)) {
      const m = /^data:image\/jpeg;base64,([A-Za-z0-9+/=]+)$/.exec(String(d || '')); if (!m) continue; const buf = Buffer.from(m[1], 'base64'); if (!buf.length || buf.length > 8e6) continue;
      fs.mkdirSync(dir, { recursive: true }); const file = crypto.randomBytes(12).toString('hex') + '.jpg'; fs.writeFileSync(path.join(dir, file), buf);
      PA.add.run(token, id, 'проверено.jpg', file, 'image/jpeg', buf.length, now, 't');
    }
    if ((ok != null && ok !== old.ok) || (pts != null && pts !== old.pts)) practiceMark(token, id, !!ok, now, null, 'tg', pts);
    PG.put.run(token, id, pts, ok, com, now);
    return sendJson(res, 200, { pts, ok, com, at: now, marks: PA.byTask.all(token, id).filter(r => r.by === 't') });
  }
  return fail(res, 404, 'not found');
}
// решение задания из ДЗ для ученика — только после сдачи: сразу для решённых верно, для ошибок — если репетитор
// разрешил показывать ответы или отметил ДЗ выполненным; развёрнутые — после проверки
function hwSol(res, q, D) {
  const token = String(q.get('t') || ''), asg = String(q.get('asg') || ''), id = String(q.get('id') || '');
  if (!/^[A-Za-z0-9_-]{1,40}$/.test(asg)) return fail(res, 400, 'bad request');
  const key = jget(token, 'key:' + asg), sub = jget(token, 'sub:' + asg); if (!key || !sub || !Object.hasOwn(key.ans || {}, id)) return fail(res, 403, 'Решение откроется после сдачи');
  const g = jget(token, 'grade:' + asg) || {}, photo = ((key.kind || {})[id]) === 'photo', show = key.show === true || key.show === 'true';
  const ok = (sub.res || {})[id] === true || (g.mark || {})[id] === true || g.done || (photo ? (g.pts || {})[id] != null : !!(sub.open || {})[id] || (show && ((sub.att || {})[id] || 0) >= 3 && (sub.right || {})[id] != null));
  let give = false;
  if (!ok && !photo && show && q.get('give') === '1' && (sub.res || {})[id] === false && ((sub.att || {})[id] || 0) >= 1) {
    // ученик ошибся и решил посмотреть решение — задание закрывается как нерешённое
    give = true; (sub.open = sub.open || {})[id] = 1; (sub.right = sub.right || {})[id] = String(key.ans[id] || ''); sub.at = new Date().toISOString(); hwDone(sub, key, false);
    Q.put.run(token, 'sub:' + asg, JSON.stringify(sub), Date.now());
  }
  if (!ok && !give) return fail(res, 403, 'Решение откроется, когда исправите ошибку или репетитор проверит работу');
  const t = D.byId.get(id) || PK.byId.get(id); if (!t) return sendJson(res, 200, { ans: String(key.ans[id] || ''), sol: '', solh: '', ...(give ? { sub } : {}) });
  return sendJson(res, 200, { ...(give ? { sub } : {}), ans: t.ans || String(key.ans[id] || ''), ansh: t.ansh || '', sol: t.sol || '', solh: t.solh || '' });
}
/* доска урока: ученик вписал ответ под заданием. Возвращаем только «верно/неверно»; сам ответ — отдельной просьбой */
async function boardCheck(req, res) {
  if (!allow('pr:' + clientIp(req), 15, 300)) return fail(res, 429, 'Слишком часто, подождите немного');
  const b = await readJson(req, 8 * 1024), D = practiceData(), tutor = !!session(req), token = String(b.t || '');
  if (!tutor && !D.tokens.has(token)) return fail(res, 403, 'Ссылка больше не работает');
  const t = D.byId.get(String(b.id || '')) || PK.byId.get(String(b.id || ''));
  if (!t || (t.kind || 'short') === 'photo' || !String(t.ans || '').trim()) return fail(res, 404, 'У этого задания нет ответа для проверки');
  if (b.reveal) {
    if (!tutor && hwIds(token).has(t.id)) return fail(res, 403, 'Это задание есть в несданной домашке, ответ откроется там');
    return sendJson(res, 200, { ans: String(t.ans).slice(0, 300) });
  }
  const a = String(b.answer == null ? '' : b.answer).slice(0, 300); if (!a.trim()) return fail(res, 400, 'Пустой ответ');
  const r = { ok: checkOne(t.kind || 'short', t.ans, matchGiven(t, a)) === true };
  if (!r.ok && t.exam === 'ege_inf' && (t.num === '26' || t.num === '27')) {
    const k = String(t.ans).split('|')[0].trim().split(/\s+/), g = a.trim().split(/[\s,;]+/).filter(Boolean);
    if (k.length === 2 && g.length === 2) { r.max = 2; r.pts = (knorm(k[0]) === knorm(g[0])) + (knorm(k[1]) === knorm(g[1])); }
  }
  if (!tutor) practiceMark(token, t.id, r.ok, Date.now(), a, 'tr', t.exam === 'ege_inf' && (t.num === '26' || t.num === '27') ? (r.ok ? 2 : r.pts || 0) : null);
  return sendJson(res, 200, r);
}
async function practice(req, res, url) {
  if (/^\/api\/practice\/(attach|attfile)$/.test(url.pathname)) { if (!allow('pr:' + clientIp(req), 15, 300)) return fail(res, 429, 'slow down'); return practiceAttach(req, res, url, practiceData()); }
  const ip = clientIp(req);
  if (!allow('pr:' + ip, 15, 300)) return fail(res, 429, 'slow down');
  const q = url.searchParams;
  const big = /^\/api\/practice\/(tgrade|hwgrade)$/.test(url.pathname);
  const body = req.method === 'POST' ? await readJson(req, big ? 40e6 : 64 * 1024) : {};
  const token = String(body.t || q.get('t') || '');
  const D = practiceData();
  // доступ: ученик по своей ссылке или репетитор после входа
  const tutor = !!session(req);
  if (url.pathname === '/api/practice/hwsol') return hwSol(res, q, D);
  if (!tutor && url.pathname === '/api/practice/inbox') return sendJson(res, 200, {}); // вход устарел — просто нечего показать
  if (!tutor && (!D.tokens.has(token) || D.off)) return fail(res, 403, D.off ? 'Тренажёр выключен репетитором' : 'forbidden');
  const p = url.pathname;
  if (/^\/api\/practice\/(history|hwgrade|tgrade|inbox)$/.test(p)) { if (!tutor) return fail(res, 403, 'forbidden'); return practiceTutor(req, res, p, q, body, token, D); }
  const hide = tutor ? new Set() : hwIds(token);
  const T = D.tasks.filter(t => !hide.has(t.id) && !t.mock);
  if (p === '/api/practice/mocks') {
    const results = token ? PMK.all.all(token).map(r => ({ aid: r.aid, ex: r.ex, key: r.mkey, name: r.name, at: r.at, ...JSON.parse(r.body) })) : [];
    // оценки репетитора за развёрнутые ответы — пересчитывают балл пробника
    const need = new Set(); for (const r of results) for (const [id, v] of Object.entries(r.items || {})) if (v && v.k === 'p') need.add(id);
    const tg = {}; if (need.size) for (const g of PG.all.all(token)) if (need.has(g.id) && (g.pts != null || g.ok != null)) tg[g.id] = { pts: g.pts, ok: g.ok, at: g.at };
    return sendJson(res, 200, { mocks: mocksAll(D).map(m => ({ key: m.key, exam: m.exam, name: m.name, src: m.src, n: m.ids.length, ...(m.grp ? { grp: m.grp, ord: m.ord, stub: m.stub, cap: m.cap } : {}) })), results, tg });
  }
  if (p === '/api/practice/mockdel' && req.method === 'POST') {
    if (!tutor) return fail(res, 403, 'forbidden');
    PMK.del.run(token, String(body.aid || '')); return sendJson(res, 200, { ok: true });
  }
  if (p === '/api/practice/mock') {
    const m = mocksAll(D).find(x => x.exam === q.get('ex') && x.key === q.get('key'));
    if (!m) return fail(res, 404, 'Пробник не найден');
    return sendJson(res, 200, m.ids.map(id => D.byId.get(id)).filter(Boolean).map(t => ({ ...pub(t), vn: String((m.vns && m.vns[t.id]) || t.vn || t.num) })));
  }
  if (p === '/api/practice/mockres' && req.method === 'POST') {
    if (!D.tokens.has(token)) return fail(res, 400, 'no student');
    const aid = String(body.aid || '');
    if (!/^[\w-]{6,40}$/.test(aid)) return fail(res, 400, 'bad id');
    const o = {}; for (const k of ['prim', 'max', 'score', 'grade', 'dur', 'n', 'ok', 'p2', 'p2max', 'p2done']) if (body[k] != null && Number.isFinite(+body[k])) o[k] = +body[k];
    o.items = {}; for (const [id, v] of Object.entries(body.items || {}).slice(0, 60)) if (v && typeof v === 'object') o.items[String(id).slice(0, 60)] = { ok: v.ok === true ? 1 : v.ok === false ? 0 : null, pts: Number.isFinite(+v.pts) && v.pts !== null ? +v.pts : null, max: Number.isFinite(+v.max) ? +v.max : 1, vn: String(v.vn || '').slice(0, 6), g: String(v.g || '').slice(0, 60), ...(v.k === 'p' ? { k: 'p' } : {}), ...(v.via === 'self' || v.via === 'tutor' ? { via: v.via } : {}) };
    PMK.put.run(token, aid, String(body.ex || '').slice(0, 20), String(body.key || '').slice(0, 120), String(body.name || '').slice(0, 120), Number(body.at) || Date.now(), JSON.stringify(o));
    return sendJson(res, 200, { ok: true });
  }
  if (p === '/api/practice/catalog') {
    const ex = {};
    const src = {};
    for (const t of T) { (ex[t.exam] = ex[t.exam] || {})[t.num] = (ex[t.exam][t.num] || 0) + 1; const k = srcKind(t), e = src[t.exam] = src[t.exam] || { real: {}, stat: {}, train: {} }; e[k][t.num] = (e[k][t.num] || 0) + 1; }
    const prog = {}, review = {}, now = Date.now();
    for (const r of PQ.all.all(token)) { const t = D.byId.get(r.id); if (!t) continue; prog[r.id] = [r.ok, r.last, r.tries, r.at, t.exam, t.num];
      if (r.due) { const v = review[t.exam] = review[t.exam] || { due: 0, next: 0, wait: 0 }; if (r.due - RV_EARLY <= now) v.due++; else { v.wait++; if (!v.next || r.due < v.next) v.next = r.due; } } }
    const fb = {}; for (const g of PG.all.all(token)) if (g.pts != null || g.ok != null || g.com) fb[g.id] = { pts: g.pts, ok: g.ok, com: g.com || '', at: g.at };
    // для мотивации ученика: когда и как решал за последние 60 дней (серия дней, неделя)
    const acts = []; if (token) for (const r of PX.acts.all(token, now - 60 * DAY)) acts.push([r.at, r.ok]);
    const days = token ? daysOf(token, tzOf(q), now) : [];
    return sendJson(res, 200, { fb, src, acts, days, exams: ex, variants: variantsOf(D).filter(v => v.real && !v.hidden).map(v => ({ exam: v.exam, name: v.name, n: v.pack ? v.nums : v.n })), progress: prog, review });
  }
  if (p === '/api/practice/list') {
    const ex = q.get('ex'), num = q.get('num');
    return sendJson(res, 200, T.filter(t => t.exam === ex && t.num === num).sort((a, b) => String(a.id) < String(b.id) ? -1 : 1).map(pub));
  }
  if (p === '/api/practice/variant') {
    const ex = q.get('ex'), name = q.get('name');
    let list;
    if (name) {
      list = T.filter(t => t.exam === ex && (t.pack ? t.var === name : t.src === name));
      // вариант прошлых лет из готовой базы: по одному заданию на номер, как на экзамене
      if (list.length && list.every(t => t.pack)) { const by = new Map(); for (const t of list.sort((a, b) => String(a.id) < String(b.id) ? -1 : 1)) if (!by.has(t.num)) by.set(t.num, t); list = [...by.values()]; }
    }
    else {
      // свой вариант: какие номера, сколько заданий на номер, какие задания брать (новые / с ошибками / любые)
      const rows = PQ.all.all(token), done = new Set(rows.filter(r => r.ok).map(r => r.id)), wrong = new Set(rows.filter(r => !r.ok && r.tries > 0).map(r => r.id)), due = new Set(rows.filter(r => r.due && r.due - RV_EARLY <= Date.now()).map(r => r.id));
      const want = q.get('nums') ? new Set(q.get('nums').split(',').map(x => x.trim()).filter(Boolean)) : null;
      const per = Math.max(1, Math.min(10, +q.get('per') || 1)), pick = q.get('pick') || 'new';
      const from = q.get('from') || '';
      const by = {}; for (const t of T) if (t.exam === ex && (!want || want.has(t.num)) && (!from || from === 'mix' || srcKind(t) === from)) (by[t.num] = by[t.num] || []).push(t);
      // «реальные, где есть»: в номере берём задания с экзаменов, а если их нет — любые
      if (from === 'mix') for (const n of Object.keys(by)) { const r = by[n].filter(t => srcKind(t) === 'real'); if (r.length) by[n] = r; }
      const shuffle = a => { a = a.slice(); for (let i = a.length - 1; i > 0; i--) { const j = crypto.randomInt(i + 1); [a[i], a[j]] = [a[j], a[i]]; } return a; };
      list = [];
      if (q.get('fmt') === 'ent') {
        // пробный ЕНТ как настоящий: 25 заданий с одним ответом, 5 по одному контексту, 5 на соответствие, 5 с несколькими ответами
        const all = Object.values(by).flat(), fresh = a => shuffle(a.filter(t => !done.has(t.id))).concat(shuffle(a.filter(t => done.has(t.id))));
        const isMulti = t => t.sub === 'Несколько ответов', isMatch = t => t.sub === 'Соответствие';
        const singles = all.filter(t => !t.grp && !isMulti(t) && !isMatch(t) && t.kind !== 'photo' && /^[A-F]$/.test(String(t.ans || '')));
        // равномерно по темам: по кругу берём из каждой темы следующее новое задание
        const byNum = new Map(); for (const t of fresh(singles)) { if (!byNum.has(t.num)) byNum.set(t.num, []); byNum.get(t.num).push(t); }
        const order = shuffle([...byNum.keys()]); let k = 0;
        while (list.length < 25 && order.some(n => byNum.get(n).length)) { const n = order[k++ % order.length]; const L = byNum.get(n); if (L.length) list.push(L.shift()); }
        const groups = new Map(); for (const t of all) if (t.grp) { if (!groups.has(t.grp)) groups.set(t.grp, []); groups.get(t.grp).push(t); }
        const G5 = [...groups.values()].filter(g => g.length >= 5);
        const G = shuffle(G5.length ? G5 : [...groups.values()].filter(g => g.length >= 4)).sort((x, y) => x.filter(t => done.has(t.id)).length / x.length - y.filter(t => done.has(t.id)).length / y.length);
        if (G.length) list.push(...G[0].sort((x, y) => String(x.id) < String(y.id) ? -1 : 1).slice(0, 5));
        // текст короче пяти вопросов — добираем до 40 заданием с одним ответом
        { const n = 30 - list.length; if (n > 0) { const rest = Object.values(Object.fromEntries([...byNum].map(([k, v]) => [k, v]))).flat(); list.splice(25, 0, ...rest.slice(0, n)); } }
        // на ЕНТ в соответствии две пары (A и B): такие берём первыми
        const match = fresh(all.filter(isMatch)), two = t => String(t.ans || '').length === 2;
        list.push(...match.filter(two).concat(match.filter(t => !two(t))).slice(0, 5), ...fresh(all.filter(isMulti)).slice(0, 5));
        return sendJson(res, 200, list.map(pub));
      }
      for (const a of Object.values(by)) {
        let pool;
        if (pick === 'review') pool = shuffle(a.filter(t => due.has(t.id)));
        else if (pick === 'wrong') pool = shuffle(a.filter(t => wrong.has(t.id)));
        else if (pick === 'any') pool = shuffle(a);
        else pool = shuffle(a.filter(t => !done.has(t.id))).concat(shuffle(a.filter(t => done.has(t.id))));
        list.push(...pool.slice(0, pick === 'wrong' || pick === 'review' ? Math.max(per, 10) : per));
      }
    }
    list.sort((a, b) => numKey(a.num) - numKey(b.num) || (a.at || 0) - (b.at || 0));
    return sendJson(res, 200, list.slice(0, 120).map(pub));
  }
  if (p === '/api/practice/img') {
    const id = q.get('id') || '';
    const pk = PK.byId.get(id);
    if (!D.byId.has(id) && !(tutor && pk)) return fail(res, 404, 'not found');
    let d;
    if (pk) d = pk.img; else { const r = Q.vGet.get('timg:' + id); if (!r || !r.body) return fail(res, 404, 'not found'); d = JSON.parse(r.body); }
    const m = /^data:([\w/+.-]+);base64,(.*)$/s.exec(String(d || ''));
    if (!m) return fail(res, 404, 'not found');
    const buf = Buffer.from(m[2], 'base64');
    res.writeHead(200, { 'Content-Type': m[1], 'Content-Length': buf.length, 'Cache-Control': 'private, max-age=86400', ...CORS });
    return res.end(buf);
  }
  if (p === '/api/practice/check' && req.method === 'POST') {
    if (tutor && !token) { const out = {}; for (const it of (Array.isArray(body.items) ? body.items : [])) { const t = PK.byId.get(String(it.id || '')); if (t) out[t.id] = { ans: t.ans || '', ansh: t.ansh || '', sol: t.sol || '', solh: t.solh || '' }; } return sendJson(res, 200, out); }
    const out = {};
    const items = Array.isArray(body.items) ? body.items.slice(0, 120) : [];
    for (const it of items) {
      const t = D.byId.get(String(it.id || ''));
      if (!t || hide.has(t.id)) continue;
      const kind = t.kind || 'short';
      const r = { ans: t.ans || '', ansh: t.ansh || '', sol: t.sol || '', solh: t.solh || '' };
      if (kind === 'photo' || it.reveal) {
        if (typeof it.self === 'boolean' && token && !tutor) { const pts = Number.isInteger(it.pts) && it.pts >= 0 && it.pts <= 10 ? it.pts : null; practiceMark(token, t.id, it.self, Date.now(), null, 'tr', pts); if (pts != null) PQ.ptsSet.run(pts, token, t.id); }
      } else {
        r.ok = checkOne(kind, t.ans, matchGiven(t, String(it.answer == null ? '' : it.answer).slice(0, 300)));
        // ЕГЭ информатика 26 и 27: ответ из двух чисел, за одно верное — 1 балл из 2, как на экзамене
        if (t.exam === 'ege_inf' && (t.num === '26' || t.num === '27')) {
          const k = String(t.ans || '').split('|')[0].trim().split(/\s+/), g = String(it.answer || '').trim().split(/[\s,;]+/).filter(Boolean);
          r.max = 2; r.pts = r.ok ? 2 : (k.length === 2 && g.length === 2 ? (knorm(k[0]) === knorm(g[0])) + (knorm(k[1]) === knorm(g[1])) : 0);
        }
        if (token && D.tokens.has(token)) practiceMark(token, t.id, r.ok, Date.now(), String(it.answer == null ? '' : it.answer).slice(0, 300), 'tr', r.max ? r.pts : null);
      }
      out[t.id] = r;
    }
    return sendJson(res, 200, out);
  }
  return fail(res, 404, 'not found');
}

async function packsApi(req, res, url) {
  if (!session(req)) return fail(res, 401, 'Нужно войти');
  packsFresh();
  const ex = url.searchParams.get('exam') || '';
  if (url.pathname === '/api/packs' && req.method === 'GET') {
    return sendJson(res, 200, [...PK.byExam.values()].map(p => { const nums = {}, subs = {}; for (const t of p.tasks) { nums[t.num] = (nums[t.num] || 0) + 1; } return { exam: p.exam, name: p.name, made: p.made, n: p.tasks.length, nums, parts: p.parts }; }));
  }
  if (url.pathname === '/api/packs/tasks') {
    const c = packsMetaJson(ex);
    if (req.headers['if-none-match'] === c.etag) { res.writeHead(304, { ETag: c.etag, 'Cache-Control': 'private, no-cache', ...CORS }); return res.end(); }
    return send(res, 200, c.body, null, { ETag: c.etag, 'Cache-Control': 'private, no-cache' });
  }
  if (url.pathname === '/api/packs/vars') return sendJson(res, 200, variantsOf(practiceData()).filter(v => v.pack).sort((a, b) => b.real - a.real || b.nums - a.nums));
  if (url.pathname === '/api/packs/full' && req.method === 'POST') {
    const a = await readJson(req, 200000); const ids = (Array.isArray(a.ids) ? a.ids : []).slice(0, 500);
    const out = {}; for (const id of ids) { const t = PK.byId.get(String(id)); if (t) { const { img, ...rest } = t; out[t.id] = { ...rest, img: img ? true : false }; } }
    return sendJson(res, 200, out);
  }
  if (url.pathname === '/api/packs/upload' && req.method === 'POST') {
    if (!/^[a-z_]{2,20}$/.test(ex)) return fail(res, 400, 'bad exam');
    const body = await readBody(req, 90e6);
    let d; try { d = JSON.parse(body); } catch (e) { return fail(res, 400, 'Файл повреждён'); }
    const tasks = (Array.isArray(d) ? d : d.tasks || []).filter(t => t && t.id && t.exam === ex);
    if (!tasks.length) return fail(res, 400, 'В файле нет заданий этого экзамена');
    const tag = url.searchParams.get('tag') || '';
    if (tag && !/^[a-z0-9_]{1,20}$/.test(tag)) return fail(res, 400, 'bad tag');
    const fn = ex + (tag ? '.' + tag : '') + '.json', tmp = path.join(PACK_DIR, fn + '.tmp');
    await fsp.writeFile(tmp, JSON.stringify({ v: 2, exam: ex, name: d.name || 'Готовая база', made: d.made || '', tasks }));
    await fsp.rename(tmp, path.join(PACK_DIR, fn));
    await packsLoad();
    return sendJson(res, 200, { ok: true, n: tasks.length });
  }
  if (url.pathname === '/api/packs' && req.method === 'DELETE') {
    if (!/^[a-z_]{2,20}$/.test(ex)) return fail(res, 400, 'bad exam');
    const tag = url.searchParams.get('tag') || '';
    if (tag && !/^[a-z0-9_]{1,20}$/.test(tag)) return fail(res, 400, 'bad tag');
    try { fs.unlinkSync(path.join(PACK_DIR, ex + (tag ? '.' + tag : '') + '.json')); } catch (e) {}
    await packsLoad(); return sendJson(res, 200, { ok: true });
  }
  return fail(res, 404, 'not found');
}

/* ---------------- картинки и файлы заданий Школково ---------------- */
// Формулы и рисунки из базы Школково подгружаются через наш сервер и кэшируются на диске.
const SK_DIR = path.join(DATA, 'shkolkovo', 'cache');
// любые файлы с сайтов Школково и хранилищ, откуда он берёт картинки; только безопасные типы файлов
const SK_PATH = /^\/api\/sk(\/(?:x\/([a-z0-9.-]{3,80})\/)?[\w.\-%~()+,@!$/]{1,400})$/i;
const SK_HOSTS = /(^|\.)(shkolkovo\.(online|net|ru)|storage\.yandexcloud\.net|s3\.[a-z0-9-]+\.[a-z.]+)$/;
const SK_TYPES = { svg: 'image/svg+xml', png: 'image/png', jpg: 'image/jpeg', jpeg: 'image/jpeg', gif: 'image/gif', webp: 'image/webp', txt: 'text/plain; charset=utf-8', csv: 'text/csv; charset=utf-8', xlsx: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet', xls: 'application/vnd.ms-excel', ods: 'application/vnd.oasis.opendocument.spreadsheet', docx: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document', doc: 'application/msword', zip: 'application/zip', pdf: 'application/pdf', py: 'text/plain; charset=utf-8', odt: 'application/vnd.oasis.opendocument.text', rar: 'application/vnd.rar', '7z': 'application/x-7z-compressed', pas: 'text/plain; charset=utf-8', cpp: 'text/plain; charset=utf-8', tsv: 'text/plain; charset=utf-8' };
const skWait = new Map();
// постоянные соединения к Школково: картинки формул грузятся параллельно и без повторных рукопожатий.
// (встроенный fetch в Node 22 иногда падает внутренней ошибкой — здесь обычный модуль https)
const skAgents = { 'https:': new (require('https').Agent)({ keepAlive: true, maxSockets: 12 }), 'http:': new (require('http').Agent)({ keepAlive: true, maxSockets: 12 }) };
function skFetch(url, hops = 0) {
  return new Promise((resolve, reject) => {
    const U = new URL(url); const mod = U.protocol === 'http:' ? require('http') : require('https');
    const rq = mod.get(U, { agent: skAgents[U.protocol], headers: { 'User-Agent': 'Mozilla/5.0 (kabinet tutor)', 'Accept-Encoding': 'gzip, deflate, br' }, timeout: 20000 }, r => {
      if (r.statusCode >= 300 && r.statusCode < 400 && r.headers.location && hops < 3) { r.resume(); return resolve(skFetch(new URL(r.headers.location, U).href, hops + 1)); }
      if (r.statusCode !== 200) { r.resume(); return reject(new Error('HTTP ' + r.statusCode)); }
      const enc = String(r.headers['content-encoding'] || ''); const zl = require('zlib');
      const b = enc === 'gzip' ? r.pipe(zl.createGunzip()) : enc === 'br' ? r.pipe(zl.createBrotliDecompress()) : enc === 'deflate' ? r.pipe(zl.createInflate()) : r;
      const parts = []; let n = 0;
      b.on('data', c => { n += c.length; if (n > 30e6) { rq.destroy(new Error('too big')); return; } parts.push(c); });
      b.on('end', () => resolve(Buffer.concat(parts))); b.on('error', reject); r.on('error', reject);
    });
    const dl = setTimeout(() => rq.destroy(new Error('slow')), 45000); rq.on('close', () => clearTimeout(dl));
    rq.on('timeout', () => rq.destroy(new Error('timeout'))); rq.on('error', reject);
  });
}
function skStreamFile(req, res, f, type, host, rel, key) {
  const name = decodeURIComponent((key.split('/').pop() || 'file').replace(/__[a-z0-9]{4,6}(\.[a-z0-9]+)$/i, '$1'));
  const head = len => ({ 'Content-Type': type, ...(len ? { 'Content-Length': len } : {}), 'Cache-Control': 'public, max-age=2592000, immutable', 'X-Content-Type-Options': 'nosniff',
    'Content-Disposition': "attachment; filename*=UTF-8''" + encodeURIComponent(name) });
  // уже скачан — отдаём с диска
  try { const st = fs.statSync(f); if (st.size > 0) { fsp.utimes(f, new Date(), new Date()).catch(() => {}); res.writeHead(200, head(st.size)); fs.createReadStream(f).pipe(res); return; } } catch (e) {}
  const go = (url, hops) => {
    const U = new URL(url); const mod = U.protocol === 'http:' ? require('http') : require('https');
    // свой коннект (не общий пул картинок) и жёсткий срок ожидания ответа: Школково иногда отвечает по 20+ секунд
    const rq = mod.get(U, { agent: false, headers: { 'User-Agent': 'Mozilla/5.0 (kabinet tutor)' }, timeout: 60000 }, r => {
      clearTimeout(dl);
      if (r.statusCode >= 300 && r.statusCode < 400 && r.headers.location && hops < 3) { r.resume(); return go(new URL(r.headers.location, U).href, hops + 1); }
      if (r.statusCode !== 200) { r.resume(); if (!res.headersSent) fail(res, 502, 'Не удалось получить файл'); return; }
      const len = +r.headers['content-length'] || 0;
      res.writeHead(200, head(len));
      const tmp = f + '.' + process.pid + '.' + Date.now() + '.part'; const out = fs.createWriteStream(tmp); let n = 0, bad = false, gone = false;
      out.on('error', () => { bad = true; });
      r.on('data', c => { n += c.length; if (!bad) out.write(c); if (!gone && !res.write(c)) { r.pause(); res.once('drain', () => r.resume()); } });
      r.on('end', () => { if (!gone) res.end(); out.end(() => { if (!bad && (!len || n === len)) fs.rename(tmp, f, () => {}); else fs.unlink(tmp, () => {}); }); });
      r.on('error', () => { res.destroy(); out.destroy(); fs.unlink(tmp, () => {}); });
      res.on('close', () => { if (!res.writableEnded) { gone = true; r.resume(); } }); // отменили скачивание — докачаем в кэш сами
    });
    const dl = setTimeout(() => rq.destroy(new Error('slow')), 50000);
    rq.on('timeout', () => rq.destroy(new Error('timeout')));
    rq.on('error', () => { clearTimeout(dl); if (!res.headersSent) fail(res, 504, 'Школково долго не отдаёт файл — попробуйте ещё раз через минуту'); else res.destroy(); });
  };
  go((host ? 'https://' + host : (process.env.SK_BASE || 'https://3.shkolkovo.online')) + rel, 0);
}
async function skProxy(req, res, url) {
  if (!allow('sk:' + clientIp(req), 60, 600)) return fail(res, 429, 'slow down');
  const m = SK_PATH.exec(url.pathname); if (!m || m[1].includes('..') || m[1].includes('//')) return fail(res, 404, 'not found');
  const host = m[2] ? m[2].toLowerCase() : null; if (host && !SK_HOSTS.test(host)) return fail(res, 404, 'not found');
  const rel = host ? m[1].slice(3 + host.length) : m[1];
  const ext = (/\.([a-z0-9]{1,5})$/i.exec(m[1]) || [])[1]; const type = SK_TYPES[(ext || '').toLowerCase()];
  if (!type) return fail(res, 404, 'not found');
  fs.mkdirSync(SK_DIR, { recursive: true });
  const f = path.join(SK_DIR, crypto.createHash('sha1').update(m[1]).digest('hex') + '.' + ext.toLowerCase());
  const send = buf => { res.writeHead(200, { 'Content-Type': type, 'Content-Length': buf.length, 'Cache-Control': 'public, max-age=2592000, immutable', 'X-Content-Type-Options': 'nosniff', ...(type === 'image/svg+xml' ? { 'Content-Security-Policy': "default-src 'none'; style-src 'unsafe-inline'" } : {}), ...(/^image\//.test(type) ? {} : { 'Content-Disposition': 'attachment' }) }); res.end(buf); };
  // файлы к заданиям (архивы, таблицы, документы) бывают по десятки мегабайт: отдаём потоком, не держа в памяти,
  // и параллельно сохраняем в кэш. Картинки формул маленькие — для них прежний путь.
  if (!/^image\//.test(type)) return skStreamFile(req, res, f, type, host, rel, m[1]);
  try { const buf = fs.readFileSync(f); fsp.utimes(f, new Date(), new Date()).catch(() => {}); return send(buf); } catch (e) {}
  try {
    if (!skWait.has(f)) skWait.set(f, (async () => {
      const buf = await skFetch((host ? 'https://' + host : (process.env.SK_BASE || 'https://3.shkolkovo.online')) + rel);
      fs.writeFileSync(f + '.tmp', buf); fs.renameSync(f + '.tmp', f); return buf;
    })().finally(() => setTimeout(() => skWait.delete(f), 1000)));
    return send(await skWait.get(f));
  } catch (e) { return fail(res, 502, 'Не удалось получить файл'); }
}

/* ---------------- материалы ФИПИ для репетитора ---------------- */
// Сервер скачивает страницу или файл с сайта ФИПИ по просьбе репетитора (браузер сам не может из-за CORS).
const FIPI_HOSTS = /^(www\.)?(fipi\.ru|doc\.fipi\.ru|oge\.fipi\.ru|ege\.fipi\.ru)$/i;
async function fetchFipi(u, limit) {
  let url; try { url = new URL(u); } catch (e) { throw new HttpErr(400, 'Неверная ссылка'); }
  if (!/^https?:$/.test(url.protocol) || !FIPI_HOSTS.test(url.hostname)) throw new HttpErr(400, 'Можно только ссылки с сайта fipi.ru');
  const ctl = new AbortController(); const tm = setTimeout(() => ctl.abort(), 60000);
  try {
    const r = await fetch(url, { signal: ctl.signal, redirect: 'follow', headers: { 'User-Agent': 'Mozilla/5.0 (kabinet)' } });
    if (!r.ok) throw new HttpErr(502, 'ФИПИ ответил ошибкой ' + r.status);
    const fin = new URL(r.url); if (!FIPI_HOSTS.test(fin.hostname)) throw new HttpErr(400, 'Ссылка ведёт не на fipi.ru');
    const buf = Buffer.from(await r.arrayBuffer());
    if (buf.length > limit) throw new HttpErr(413, 'Файл слишком большой');
    return { buf, type: r.headers.get('content-type') || '', url: r.url };
  } catch (e) { if (e instanceof HttpErr) throw e; throw new HttpErr(502, 'Сайт ФИПИ не отвечает'); } finally { clearTimeout(tm); }
}
function unzipList(buf) {
  let e = buf.length - 22; while (e >= 0 && buf.readUInt32LE(e) !== 0x06054b50) e--;
  if (e < 0) throw new HttpErr(400, 'Архив повреждён');
  const n = buf.readUInt16LE(e + 10); let o = buf.readUInt32LE(e + 16); const out = [];
  const dec866 = new TextDecoder('ibm866');
  for (let i = 0; i < n; i++) {
    if (buf.readUInt32LE(o) !== 0x02014b50) break;
    const flags = buf.readUInt16LE(o + 8), method = buf.readUInt16LE(o + 10), csize = buf.readUInt32LE(o + 20), size = buf.readUInt32LE(o + 24);
    const nl = buf.readUInt16LE(o + 28), xl = buf.readUInt16LE(o + 30), cl = buf.readUInt16LE(o + 32), lo = buf.readUInt32LE(o + 42);
    const raw = buf.subarray(o + 46, o + 46 + nl);
    const name = flags & 0x800 ? raw.toString('utf8') : dec866.decode(raw);
    out.push({ name, method, csize, size, lo });
    o += 46 + nl + xl + cl;
  }
  return out;
}
function unzipGet(buf, ent) {
  const lo = ent.lo; if (buf.readUInt32LE(lo) !== 0x04034b50) throw new HttpErr(400, 'Архив повреждён');
  const start = lo + 30 + buf.readUInt16LE(lo + 26) + buf.readUInt16LE(lo + 28);
  const data = buf.subarray(start, start + ent.csize);
  if (ent.method === 0) return Buffer.from(data);
  if (ent.method === 8) return require('node:zlib').inflateRawSync(data);
  throw new HttpErr(400, 'Неизвестное сжатие в архиве');
}
const fipiCache = new Map();
async function fipi(req, res, url) {
  if (!session(req)) return fail(res, 401, 'Нужно войти');
  if (!allow('fipi', 2, 30)) return fail(res, 429, 'slow down');
  const u = url.searchParams.get('url') || '';
  if (url.pathname === '/api/fipi/links') {
    const { buf, url: fin } = await fetchFipi(u, 8e6);
    const html = buf.toString('utf8'); const links = []; const seen = new Set();
    const re = /<a\b[^>]*href\s*=\s*["']([^"']+)["'][^>]*>([\s\S]*?)<\/a>/gi; let m;
    while ((m = re.exec(html))) {
      let href; try { href = new URL(m[1].replace(/&amp;/g, '&'), fin).href; } catch (e) { continue; }
      if (!/\.(zip|pdf)(\?|$)/i.test(href) || seen.has(href)) continue; seen.add(href);
      const text = m[2].replace(/<[^>]+>/g, ' ').replace(/&nbsp;/g, ' ').replace(/&quot;/g, '"').replace(/\s+/g, ' ').trim();
      links.push({ url: href, text: text || decodeURIComponent(href.split('/').pop()) });
    }
    return sendJson(res, 200, { links });
  }
  if (url.pathname === '/api/fipi/file') {
    let got = fipiCache.get(u);
    if (!got) { got = await fetchFipi(u, 120e6); fipiCache.set(u, got); if (fipiCache.size > 6) fipiCache.delete(fipiCache.keys().next().value); }
    const isZip = got.buf.readUInt32LE(0) === 0x04034b50;
    if (!isZip) { res.writeHead(200, { 'Content-Type': 'application/pdf', 'Content-Length': got.buf.length, ...CORS }); return res.end(got.buf); }
    const list = unzipList(got.buf);
    const entry = url.searchParams.get('entry');
    if (entry == null) return sendJson(res, 200, { zip: true, files: list.filter(f => /\.pdf$/i.test(f.name)).map(f => ({ name: f.name, size: f.size })) });
    const ent = list.find(f => f.name === entry); if (!ent) return fail(res, 404, 'Нет такого файла в архиве');
    const out = unzipGet(got.buf, ent);
    res.writeHead(200, { 'Content-Type': 'application/pdf', 'Content-Length': out.length, ...CORS }); return res.end(out);
  }
  return fail(res, 404, 'not found');
}

/* ---------------- вход репетитора и его данные ---------------- */
const SESSION_DAYS = 120;
function session(req) {
  const m = /^Bearer\s+(\S+)$/.exec(String(req.headers.authorization || ''));
  if (!m || m[1] === PUBLIC_KEY) return null;
  const r = Q.sGet.get(sha(m[1]));
  return r && r.exp > Date.now() ? m[1] : null;
}
const VKEY = /^(state|bank|board:[A-Za-z0-9_-]{1,60}|timg:[A-Za-z0-9_-]{1,60})$/;

async function api(req, res, url) {
  const ip = clientIp(req);
  const p = url.pathname;
  if (p === '/api/health') return sendJson(res, 200, { ok: true, version: VERSION, pass: !!(Q.mGet.get('pass') || {}).v });
  if (p === '/api/login' && req.method === 'POST') {
    if (!allow('login:' + ip, 5 / 900, 8) || !allow('login', 1, 20)) return fail(res, 429, 'Слишком много попыток. Подождите 15 минут.');
    const b = await readJson(req, 4096);
    if (!(Q.mGet.get('pass') || {}).v) return fail(res, 503, 'Пароль репетитора ещё не задан на сервере');
    if (!checkPass(b.password)) return fail(res, 401, 'Неверный пароль');
    const id = crypto.randomBytes(32).toString('base64url');
    const exp = Date.now() + SESSION_DAYS * 864e5;
    Q.sClean.run(Date.now());
    Q.sAdd.run(sha(id), exp, ip, String(req.headers['user-agent'] || '').slice(0, 200), Date.now());
    return sendJson(res, 200, { token: id, exp });
  }
  const sid = session(req);
  if (!allow(sid ? 'apit' : 'api:' + ip, sid ? 300 : 20, sid ? 3000 : 100)) return fail(res, 429, 'slow down');
  if (!sid) return fail(res, 401, 'Нужно войти');
  if (p === '/api/logout' && req.method === 'POST') { Q.sDel.run(sha(sid)); return sendJson(res, 200, { ok: true }); }
  if (p === '/api/passwd' && req.method === 'POST') {
    // смена пароля из настроек: нужен текущий пароль; остальные устройства выходят, это остаётся
    if (!allow('pw:' + ip, 5 / 900, 5)) return fail(res, 429, 'Слишком много попыток. Подождите 15 минут.');
    const b = await readJson(req, 4096);
    if (!checkPass(b.old)) return fail(res, 403, 'Текущий пароль неверный');
    const np = String(b.new || '');
    if (np.length < 8) return fail(res, 400, 'Новый пароль должен быть не короче 8 символов');
    Q.mSet.run('pass', hashPass(np)); Q.sAll.run();
    const id = crypto.randomBytes(32).toString('base64url'), exp = Date.now() + SESSION_DAYS * 864e5;
    Q.sAdd.run(sha(id), exp, ip, String(req.headers['user-agent'] || '').slice(0, 200), Date.now());
    return sendJson(res, 200, { token: id, exp });
  }
  if (p === '/api/student/retoken' && req.method === 'POST') {
    // новая ссылка ученика: всё, что хранилось под старой, переезжает под новую; старая перестаёт работать
    const b = await readJson(req, 4096); const old = String(b.old || '');
    if (!/^[A-Za-z0-9_-]{16,80}$/.test(old)) return fail(res, 400, 'bad token');
    const nt = crypto.randomBytes(18).toString('base64url');
    tx(() => { for (const t of ['data', 'owner', 'practice', 'pat', 'patt', 'pgrade']) db.prepare(`update ${t} set token = ? where token = ?`).run(nt, old); db.prepare('update mat set dest = ? where dest = ?').run(nt, old); });
    try { const a = path.join(DATA, 'attach', sha(old).slice(0, 24)); if (fs.existsSync(a)) fs.renameSync(a, path.join(DATA, 'attach', sha(nt).slice(0, 24))); } catch (e) { console.error('retoken attach', e.message); }
    return sendJson(res, 200, { token: nt });
  }
  if (p === '/api/vault' && req.method === 'GET') {
    return sendJson(res, 200, { now: Date.now(), items: Q.vList.all().map(r => ({ k: r.k, u: r.u, n: r.size, d: r.d ? 1 : 0 })) });
  }
  if (p === '/api/vault/item') {
    const k = url.searchParams.get('k') || '';
    if (!VKEY.test(k)) return fail(res, 400, 'bad key');
    if (req.method === 'GET') {
      const r = Q.vGet.get(k);
      if (!r || r.body == null) return sendJson(res, 404, { message: 'not found', u: r ? r.u : 0 }, { 'x-updated': String(r ? r.u : 0) });
      return send(res, 200, r.body, null, { 'x-updated': String(r.u) });
    }
    // base — версия, от которой клиент делал изменения. Если на сервере уже другая, отвечаем 409,
    // клиент сливает изменения и присылает снова. Без base запись принимается как есть.
    const bp = url.searchParams.get('base');
    const base = bp == null || bp === '' ? null : Math.floor(+bp);
    if (req.method === 'PUT' || req.method === 'DELETE') {
      const body = req.method === 'PUT' ? await readBody(req, 40e6) : null;
      if (body != null) { try { JSON.parse(body); } catch (e) { return fail(res, 400, 'bad json'); } }
      const out = tx(() => {
        const cur = Q.vGet.get(k);
        const cu = cur ? cur.u : 0;
        if (base != null && base !== cu) return { conflict: cu };
        const u = Math.max(Date.now(), cu + 1);
        Q.vPut.run(k, body, u, body ? body.length : 0);
        return { u };
      });
      if (out.conflict != null) return sendJson(res, 409, { message: 'conflict', u: out.conflict });
      return sendJson(res, 200, { ok: true, u: out.u });
    }
  }
  return fail(res, 404, 'not found');
}

/* ---------------- TURN ---------------- */
let cfCache = null;
async function cloudflareIce() {
  if (!CF_ID || !CF_TOKEN) return [];
  if (cfCache && cfCache.exp > Date.now()) return cfCache.list;
  try {
    const ctl = new AbortController(); const tm = setTimeout(() => ctl.abort(), 6000);
    const r = await fetch(`https://rtc.live.cloudflare.com/v1/turn/keys/${CF_ID}/credentials/generate-ice-servers`, {
      method: 'POST', signal: ctl.signal,
      headers: { Authorization: `Bearer ${CF_TOKEN}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ ttl: 86400 }) });
    clearTimeout(tm);
    const j = await r.json();
    const list = Array.isArray(j.iceServers) ? j.iceServers : (j.iceServers ? [j.iceServers] : []);
    cfCache = { exp: Date.now() + 6 * 36e5, list };
    return list;
  } catch (e) { console.warn('cloudflare turn:', e.message); return []; }
}
async function turn(req, res) {
  const ip = clientIp(req);
  if (!allow('turn:' + ip, 1, 20)) return fail(res, 429, 'slow down');
  const ice = [];
  if (TURN_SECRET && TURN_HOST) {
    const user = Math.floor(Date.now() / 1000 + 86400) + ':kab';
    const cred = crypto.createHmac('sha1', TURN_SECRET).update(user).digest('base64');
    ice.push({ urls: [`stun:${TURN_HOST}:${TURN_PORT}`] });
    ice.push({ urls: [`turn:${TURN_HOST}:${TURN_PORT}?transport=udp`, `turn:${TURN_HOST}:${TURN_PORT}?transport=tcp`],
      username: user, credential: cred });
  }
  ice.push(...await cloudflareIce());
  return sendJson(res, 200, { iceServers: ice });
}

/* ---------------- сайт ---------------- */
const TYPES = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.mjs': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8', '.json': 'application/json', '.woff': 'font/woff', '.woff2': 'font/woff2',
  '.png': 'image/png', '.jpg': 'image/jpeg', '.jpeg': 'image/jpeg', '.svg': 'image/svg+xml', '.ico': 'image/x-icon',
  '.webp': 'image/webp', '.wasm': 'application/wasm', '.txt': 'text/plain; charset=utf-8', '.zip': 'application/zip',
  '.whl': 'application/zip', '.tar': 'application/x-tar', '.data': 'application/octet-stream', '.pdf': 'application/pdf' };
function configJs() {
  const py = fs.existsSync(path.join(PY_DIR, 'pyodide.js'));
  return `// Создано сервером кабинета, править не нужно.
window.KABINET_CLOUD = { url: location.origin, key: ${JSON.stringify(PUBLIC_KEY)} };
window.KABINET_SERVER = { version: ${JSON.stringify(VERSION)} };
${py ? 'window.KABINET_PYODIDE = location.origin + "/py/";' : ''}
`;
}
async function serveFile(req, res, root, rel, cache) {
  const full = path.join(root, rel);
  if (!full.startsWith(root + path.sep) && full !== root) return fail(res, 404, 'not found');
  let st;
  try { st = await fsp.stat(full); } catch (e) { return null; }
  if (!st.isFile()) return null;
  const etag = '"' + st.size.toString(36) + '-' + Math.floor(st.mtimeMs).toString(36) + '"';
  const h = { 'Content-Type': TYPES[path.extname(full).toLowerCase()] || 'application/octet-stream', ETag: etag,
    'Cache-Control': cache, ...CORS };
  if (req.headers['if-none-match'] === etag) { res.writeHead(304, h); return res.end(); }
  h['Content-Length'] = st.size;
  res.writeHead(200, h);
  if (req.method === 'HEAD') return res.end();
  fs.createReadStream(full).on('error', () => res.destroy()).pipe(res);
  return true;
}
// манифест «приложения»: у ученика значок открывает сразу его кабинет (#/join/<ссылка>), у репетитора — главную
function sendManifest(res, url) {
  let h = url.searchParams.get('h') || '#/'; if (!/^#\/(join\/[A-Za-z0-9_-]{4,120})?$/.test(h)) h = '#/';
  const st = h !== '#/';
  const m = { name: st ? 'Кабинет ученика' : 'Кабинет репетитора', short_name: 'Кабинет', lang: 'ru', dir: 'ltr',
    id: st ? '/?s=' + crypto.createHash('sha256').update(h).digest('hex').slice(0, 12) : '/', start_url: '/' + (st ? h : ''), scope: '/',
    display: 'standalone', orientation: 'any', background_color: '#F3F2F8', theme_color: '#F3F2F8',
    icons: [{ src: '/icon-192.png', sizes: '192x192', type: 'image/png', purpose: 'any' }, { src: '/icon-512.png', sizes: '512x512', type: 'image/png', purpose: 'any' },
      { src: '/icon-maskable.png', sizes: '512x512', type: 'image/png', purpose: 'maskable' }] };
  res.writeHead(200, { 'Content-Type': 'application/manifest+json; charset=utf-8', 'Cache-Control': 'no-cache', ...CORS });
  res.end(JSON.stringify(m));
}
async function site(req, res, url) {
  let rel;
  try { rel = decodeURIComponent(url.pathname); } catch (e) { return fail(res, 400, 'bad path'); }
  if (rel.includes('\0')) return fail(res, 400, 'bad path');
  if (rel === '/config.js') return send(res, 200, configJs(), 'text/javascript; charset=utf-8');
  if (rel === '/manifest.webmanifest') return sendManifest(res, url);
  if (rel.startsWith('/py/')) {
    const r = await serveFile(req, res, PY_DIR, path.normalize(rel.slice(4)), 'public, max-age=2592000, immutable');
    return r === null ? fail(res, 404, 'not found') : r;
  }
  if (rel === '/' || rel === '') rel = '/index.html';
  const parts = rel.split('/').filter(Boolean);
  // закрытые места репозитория
  if (parts.some(x => x.startsWith('.')) || ['server', 'node_modules', 'kabinet.js', 'shkolkovo.js', 'packs'].includes(parts[0]) ||
      /\.(sql|ts|sh|md|txt|env|db)$/i.test(rel)) return fail(res, 404, 'not found');
  const cache = /\.(woff2?|mjs|wasm)$/i.test(rel) ? 'public, max-age=604800' : 'no-cache';
  const r = await serveFile(req, res, SITE, path.normalize(parts.join('/')), cache);
  if (r === null) return fail(res, 404, 'not found');
}

/* ---------------- загрузка базы Школково из кабинета ---------------- */
// Кнопка в «Базе заданий» запускает shkolkovo.js в фоне; ход виден в кабинете.
// Если сервер перезапустился посреди загрузки, она продолжится сама (скачанное кэшируется).
const SKJ = { proc: null, lines: [], started: 0, mode: '', code: null };
const SKJ_FILE = path.join(DATA, 'shkolkovo', 'job.json');
function skjLog(t) { for (const l of String(t).split('\n')) if (l.trim()) { SKJ.lines.push(l.slice(0, 300)); if (SKJ.lines.length > 300) SKJ.lines.shift(); } }
function skjStart(args, mode, again) {
  const js = path.join(__dirname, 'shkolkovo.js');
  if (!fs.existsSync(js)) throw new HttpErr(400, 'На сервере нет файла shkolkovo.js. Загрузите его в репозиторий рядом с kabinet.js.');
  if (SKJ.proc || (SKJ.timer && !again)) throw new HttpErr(409, 'Загрузка уже идёт');
  if (!again) { SKJ.retries = 0; SKJ.stopped = false; if (SKJ.timer) { clearTimeout(SKJ.timer); SKJ.timer = null; } }
  SKJ.lines = []; SKJ.started = Date.now(); SKJ.mode = mode; SKJ.code = null;
  const ch = require('child_process').spawn(process.execPath, [js, ...args], { env: { ...process.env, KAB_DATA: DATA }, stdio: ['ignore', 'pipe', 'pipe'] });
  SKJ.proc = ch; ch.stdout.on('data', skjLog); ch.stderr.on('data', skjLog);
  ch.on('error', e => skjLog('ошибка запуска: ' + e.message));
  ch.on('close', (code, sig) => { SKJ.proc = null; SKJ.code = code;
    if (mode !== 'run') return;
    // упала не по нашей команде — через 20 секунд продолжаем с того же места (до 30 раз подряд)
    if (code !== 0 && !SKJ.stopped && (SKJ.retries = (SKJ.retries || 0) + 1) <= 30) {
      skjLog('Загрузка прервалась, продолжу через 20 секунд (попытка ' + SKJ.retries + ')…');
      SKJ.timer = setTimeout(() => { SKJ.timer = null; const keep = SKJ.lines.slice(); try { skjStart(args, 'run', true); SKJ.lines = keep.concat(SKJ.lines); } catch (e) { skjLog(e.message); } }, 20000);
      return;
    }
    try { fs.writeFileSync(SKJ_FILE, JSON.stringify({ running: false, code, at: Date.now() })); } catch (e) {} packsFresh(); });
  if (mode === 'run') { fs.mkdirSync(path.dirname(SKJ_FILE), { recursive: true }); fs.writeFileSync(SKJ_FILE, JSON.stringify({ running: true, args, at: Date.now() })); }
}
async function skjApi(req, res, url) {
  if (!session(req)) return fail(res, 401, 'Нужно войти');
  const p = url.pathname;
  if (p === '/api/shkolkovo/status') {
    let raw = 0; try { raw = fs.readdirSync(path.join(DATA, 'shkolkovo', 'raw')).filter(f => f.endsWith('.json')).length; } catch (e) {}
    return sendJson(res, 200, { running: !!SKJ.proc || !!SKJ.timer, mode: SKJ.mode, code: SKJ.code, started: SKJ.started, lines: SKJ.lines.slice(-80), themes: raw });
  }
  if (req.method !== 'POST') return fail(res, 405, 'method not allowed');
  if (p === '/api/shkolkovo/probe') { skjStart(['probe'], 'probe'); return sendJson(res, 200, { ok: true }); }
  if (p === '/api/shkolkovo/start') {
    const a = await readJson(req, 2000); const ex = (Array.isArray(a.exams) ? a.exams : []).filter(x => /^[a-z_]{2,20}$/.test(x));
    skjStart(ex, 'run'); return sendJson(res, 200, { ok: true });
  }
  if (p === '/api/shkolkovo/stop') { SKJ.stopped = true; if (SKJ.timer) { clearTimeout(SKJ.timer); SKJ.timer = null; } if (SKJ.proc) SKJ.proc.kill(); try { fs.writeFileSync(SKJ_FILE, JSON.stringify({ running: false, stopped: true, at: Date.now() })); } catch (e) {} return sendJson(res, 200, { ok: true }); }
  return fail(res, 404, 'not found');
}
setTimeout(() => { try { const j = JSON.parse(fs.readFileSync(SKJ_FILE, 'utf8')); if (j.running) { skjStart(j.args || [], 'run'); skjLog('Сервер перезапускался — продолжаю загрузку с того же места.'); } } catch (e) {} }, 5000).unref();

/* ---------------- маршрутизация ---------------- */
const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://x');
  try {
    if (req.method === 'OPTIONS') return send(res, 204, '', 'text/plain');
    const p = url.pathname;
    if (p.startsWith('/rest/v1/rpc/') && req.method === 'POST') {
      const fn = p.slice(13);
      if (!Object.hasOwn(RPC, fn)) return fail(res, 404, 'no function');
      const ip = clientIp(req);
      const heavy = fn === 'kab_photo' || fn === 'kab_submit';
      if (!allow('rpc:' + ip, 40, 400) || (heavy && !allow('rpch:' + ip, 2, 60))) return fail(res, 429, 'slow down');
      const a = await readJson(req, 12e6);
      return send(res, 200, RPC[fn](a));
    }
    if (p === '/functions/v1/turn') return await turn(req, res);
    if (p === '/api/mat' || p === '/api/mat/file') { if (!allow('mat:' + clientIp(req), 60, 300)) return fail(res, 429, 'slow down'); return await materials(req, res, url); }
    if (p === '/api/board/check' && req.method === 'POST') return await boardCheck(req, res);
    if (p.startsWith('/api/practice/')) return await practice(req, res, url);
    if (p.startsWith('/api/fipi/')) return await fipi(req, res, url);
    if (p === '/api/packs' || p.startsWith('/api/packs/')) return await packsApi(req, res, url);
    if (p.startsWith('/api/sk/')) return await skProxy(req, res, url);
    if (p.startsWith('/api/shkolkovo/')) return await skjApi(req, res, url);
    if (p.startsWith('/api/backup/')) return await backupApi(req, res, url);
    if (p.startsWith('/api/')) return await api(req, res, url);
    if (req.method === 'GET' || req.method === 'HEAD') return await site(req, res, url);
    return fail(res, 405, 'method not allowed');
  } catch (e) {
    if (e instanceof HttpErr) return res.headersSent ? res.destroy() : fail(res, e.code, e.message);
    console.error(e);
    if (!res.headersSent) fail(res, 500, 'server error'); else res.destroy();
  }
});
server.requestTimeout = 120000;
server.headersTimeout = 20000;
server.keepAliveTimeout = 65000;

/* ---------------- WebSocket: каналы урока ---------------- */
// Протокол Phoenix v1 (как у Supabase Realtime): phx_join, heartbeat, broadcast, phx_leave.
const MAX_MSG = 4 * 1024 * 1024;
const topics = new Map();
let wsCount = 0;
class Ws {
  constructor(sock) {
    this.s = sock; this.buf = Buffer.alloc(0); this.frag = null; this.fragOp = 0; this.dead = false;
    this.topics = new Set(); this.last = Date.now(); this.tok = 300; this.tokAt = Date.now();
    sock.on('data', d => this.feed(d));
    sock.on('close', () => this.gone());
    sock.on('error', () => this.gone());
    sock.setNoDelay(true);
    sock.setTimeout(0);
  }
  feed(d) {
    if (this.dead) return;
    this.last = Date.now();
    this.buf = this.buf.length ? Buffer.concat([this.buf, d]) : d;
    for (;;) {
      const b = this.buf;
      if (b.length < 2) return;
      const fin = b[0] & 0x80, op = b[0] & 0x0f, masked = b[1] & 0x80;
      let len = b[1] & 0x7f, off = 2;
      if (len === 126) { if (b.length < 4) return; len = b.readUInt16BE(2); off = 4; }
      else if (len === 127) { if (b.length < 10) return; const hi = b.readUInt32BE(2); if (hi) return this.close(1009); len = b.readUInt32BE(6); off = 10; }
      if (!masked) return this.close(1002);
      if (len > MAX_MSG) return this.close(1009);
      if (b.length < off + 4 + len) return;
      const mask = b.subarray(off, off + 4);
      const pl = Buffer.from(b.subarray(off + 4, off + 4 + len));
      for (let i = 0; i < pl.length; i++) pl[i] ^= mask[i & 3];
      this.buf = b.subarray(off + 4 + len);
      if (op === 8) return this.close(1000);
      if (op === 9) { this.frame(10, pl); continue; }
      if (op === 10) continue;
      if (op === 0) {
        if (!this.frag) return this.close(1002);
        this.frag.push(pl);
        if (this.frag.reduce((a, x) => a + x.length, 0) > MAX_MSG) return this.close(1009);
        if (fin) { const m = Buffer.concat(this.frag); this.frag = null; if (this.fragOp === 1) this.msg(m.toString('utf8')); }
        continue;
      }
      if (op === 1 || op === 2) {
        if (!fin) { this.frag = [pl]; this.fragOp = op; continue; }
        if (op === 1) this.msg(pl.toString('utf8'));
        continue;
      }
      return this.close(1002);
    }
  }
  frame(op, data) {
    if (this.dead) return;
    const pl = Buffer.isBuffer(data) ? data : Buffer.from(data, 'utf8');
    let h;
    if (pl.length < 126) h = Buffer.from([0x80 | op, pl.length]);
    else if (pl.length < 65536) { h = Buffer.alloc(4); h[0] = 0x80 | op; h[1] = 126; h.writeUInt16BE(pl.length, 2); }
    else { h = Buffer.alloc(10); h[0] = 0x80 | op; h[1] = 127; h.writeUInt32BE(0, 2); h.writeUInt32BE(pl.length, 6); }
    if (this.s.writableLength > 16 * 1024 * 1024) return this.close(1008);
    this.s.write(Buffer.concat([h, pl]));
  }
  send(obj) { this.frame(1, typeof obj === 'string' ? obj : JSON.stringify(obj)); }
  close(code) {
    if (this.dead) return;
    const b = Buffer.alloc(2); b.writeUInt16BE(code || 1000, 0);
    try { this.frame(8, b); } catch (e) {}
    this.gone();
    try { this.s.end(); } catch (e) {}
    setTimeout(() => { try { this.s.destroy(); } catch (e) {} }, 2000).unref();
  }
  gone() {
    if (this.dead) return;
    this.dead = true; wsCount--;
    for (const t of this.topics) { const set = topics.get(t); if (set) { set.delete(this); if (!set.size) topics.delete(t); } }
    this.topics.clear();
  }
  msg(text) {
    const now = Date.now();
    this.tok = Math.min(600, this.tok + (now - this.tokAt) / 1000 * 200); this.tokAt = now;
    if (this.tok < 1) return;
    this.tok--;
    let m; try { m = JSON.parse(text); } catch (e) { return; }
    if (!m || typeof m !== 'object') return;
    const topic = typeof m.topic === 'string' ? m.topic : '';
    const ok = r => this.send({ topic, event: 'phx_reply', payload: { status: 'ok', response: r || {} }, ref: m.ref ?? null });
    if (m.event === 'heartbeat') return ok();
    if (!topic || topic.length > 200) return;
    if (m.event === 'phx_join') {
      if (!this.topics.has(topic)) {
        if (this.topics.size >= 50) return this.send({ topic, event: 'phx_reply', payload: { status: 'error', response: { reason: 'too many' } }, ref: m.ref ?? null });
        this.topics.add(topic);
        let set = topics.get(topic); if (!set) { set = new Set(); topics.set(topic, set); }
        set.add(this);
      }
      return ok({ postgres_changes: [] });
    }
    if (m.event === 'phx_leave') {
      this.topics.delete(topic);
      const set = topics.get(topic); if (set) { set.delete(this); if (!set.size) topics.delete(topic); }
      return ok();
    }
    if (m.event === 'broadcast' && this.topics.has(topic)) {
      const out = JSON.stringify({ topic, event: 'broadcast', payload: m.payload, ref: null });
      for (const c of topics.get(topic) || []) if (c !== this) c.frame(1, out);
    }
  }
}
server.on('upgrade', (req, sock, head) => {
  const url = new URL(req.url, 'http://x');
  const key = req.headers['sec-websocket-key'];
  if (url.pathname !== '/realtime/v1/websocket' || !key || String(req.headers.upgrade).toLowerCase() !== 'websocket') {
    sock.end('HTTP/1.1 400 Bad Request\r\n\r\n'); return;
  }
  const ip = clientIp(req);
  if (!allow('ws:' + ip, 1, 30) || wsCount > 5000) { sock.end('HTTP/1.1 429 Too Many Requests\r\n\r\n'); return; }
  const acc = crypto.createHash('sha1').update(key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest('base64');
  sock.write('HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ' + acc + '\r\n\r\n');
  wsCount++;
  const c = new Ws(sock);
  if (head && head.length) c.feed(head);
});
// закрываем молчащие соединения (клиент шлёт heartbeat раз в 25 секунд)
setInterval(() => {
  const old = Date.now() - 90000;
  for (const set of topics.values()) for (const c of set) if (c.last < old) c.close(1001);
}, 30000).unref();

/* ---------------- ежедневные копии базы ---------------- */
function backupNow() {
  const d = new Date();
  const name = 'kabinet-' + d.toISOString().slice(0, 10) + '.db';
  const file = path.join(BACKUPS, name);
  try { fs.unlinkSync(file); } catch (e) {}
  db.exec(`vacuum into '${file.replace(/'/g, "''")}'`);
  const all = fs.readdirSync(BACKUPS).filter(f => /^kabinet-\d{4}-\d\d-\d\d\.db$/.test(f)).sort();
  for (const f of all.slice(0, Math.max(0, all.length - KEEP_BACKUPS))) fs.unlinkSync(path.join(BACKUPS, f));
  Q.mSet.run('backup', d.toISOString());
  return file;
}
/* ---------- полная копия: база + фото решений + готовые базы заданий (zip) ---------- */
const CRCT = (() => { const t = new Uint32Array(256); for (let n = 0; n < 256; n++) { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xEDB88320 ^ (c >>> 1) : c >>> 1; t[n] = c >>> 0; } return t; })();
const crc32 = b => { if (require('node:zlib').crc32) return require('node:zlib').crc32(b) >>> 0; let c = 0xFFFFFFFF; for (let i = 0; i < b.length; i++) c = CRCT[(c ^ b[i]) & 255] ^ (c >>> 8); return (c ^ 0xFFFFFFFF) >>> 0; };
function listFiles(dir, base, out) { let L = []; try { L = fs.readdirSync(dir, { withFileTypes: true }); } catch (e) { return out; }
  for (const d of L) { const f = path.join(dir, d.name), n = base + '/' + d.name; if (d.isDirectory()) listFiles(f, n, out); else if (d.isFile() && !/\.tmp$/.test(d.name)) out.push({ name: n, file: f }); } return out; }
// zip без сжатия, файл за файлом: память не растёт даже при больших архивах
async function zipTo(write, entries) { const cen = []; let off = 0;
  for (const e of entries) { let buf; try { buf = e.buf || await fsp.readFile(e.file); } catch (er) { continue; } const nb = Buffer.from(e.name, 'utf8'), crc = crc32(buf);
    const h = Buffer.alloc(30); h.writeUInt32LE(0x04034b50, 0); h.writeUInt16LE(20, 4); h.writeUInt16LE(0x800, 6); h.writeUInt32LE(crc, 14); h.writeUInt32LE(buf.length, 18); h.writeUInt32LE(buf.length, 22); h.writeUInt16LE(nb.length, 26);
    await write(Buffer.concat([h, nb])); await write(buf);
    const c = Buffer.alloc(46); c.writeUInt32LE(0x02014b50, 0); c.writeUInt16LE(20, 4); c.writeUInt16LE(20, 6); c.writeUInt16LE(0x800, 8); c.writeUInt32LE(crc, 16); c.writeUInt32LE(buf.length, 20); c.writeUInt32LE(buf.length, 24); c.writeUInt16LE(nb.length, 28); c.writeUInt32LE(off, 42);
    cen.push(c, nb); off += 30 + nb.length + buf.length; }
  const cd = Buffer.concat(cen), e = Buffer.alloc(22); e.writeUInt32LE(0x06054b50, 0); e.writeUInt16LE(cen.length / 2, 8); e.writeUInt16LE(cen.length / 2, 10); e.writeUInt32LE(cd.length, 12); e.writeUInt32LE(off, 16);
  await write(cd); await write(e); }
function fullEntries(dbFile) { return [{ name: 'kabinet.db', file: dbFile }, ...listFiles(path.join(DATA, 'attach'), 'attach', []), ...listFiles(path.join(DATA, 'materials'), 'materials', []), ...listFiles(path.join(DATA, 'packs'), 'packs', [])]; }
// раз в неделю — архив с фото решений и базами заданий (их нет в ежедневной копии базы); хранятся два последних
let filesBusy = false;
async function filesBackup() { if (filesBusy) return; filesBusy = true; const d = new Date().toISOString().slice(0, 10), out = path.join(BACKUPS, 'kabinet-files-' + d + '.zip'), tmp = out + '.tmp';
  try { const fd = await fsp.open(tmp, 'w'); try { await zipTo(b => fd.write(b), [...listFiles(path.join(DATA, 'attach'), 'attach', []), ...listFiles(path.join(DATA, 'materials'), 'materials', []), ...listFiles(path.join(DATA, 'packs'), 'packs', [])]); } finally { await fd.close(); }
    await fsp.rename(tmp, out); Q.mSet.run('fbackup', new Date().toISOString());
    const all = fs.readdirSync(BACKUPS).filter(f => /^kabinet-files-\d{4}-\d\d-\d\d\.zip$/.test(f)).sort(); for (const f of all.slice(0, Math.max(0, all.length - 2))) fs.unlinkSync(path.join(BACKUPS, f));
    console.log('files backup:', out); } catch (e) { console.error('files backup failed:', e.message); try { fs.unlinkSync(tmp); } catch (_) {} } finally { filesBusy = false; } }
const DL = new Map(); // одноразовые ссылки на скачивание полной копии (10 минут)
async function backupApi(req, res, url) {
  if (url.pathname === '/api/backup/link' && req.method === 'POST') { if (!session(req)) return fail(res, 401, 'Нужно войти'); const k = crypto.randomBytes(24).toString('base64url'); DL.set(k, Date.now() + 600000); return sendJson(res, 200, { url: '/api/backup/get?k=' + k }); }
  if (url.pathname === '/api/backup/get') { const k = url.searchParams.get('k') || '', exp = DL.get(k); DL.delete(k); if (!exp || exp < Date.now()) return fail(res, 403, 'Ссылка устарела — нажмите «Скачать полную копию» ещё раз');
    const tmp = path.join(BACKUPS, 'snap-' + crypto.randomBytes(6).toString('hex') + '.db'); db.exec(`vacuum into '${tmp.replace(/'/g, "''")}'`);
    res.writeHead(200, { 'Content-Type': 'application/zip', 'Content-Disposition': `attachment; filename="kabinet-full-${new Date().toISOString().slice(0, 10)}.zip"`, 'Cache-Control': 'no-store' });
    const write = b => new Promise((ok, no) => { if (res.destroyed) return no(new Error('closed')); res.write(b) ? ok() : res.once('drain', ok); });
    try { await zipTo(write, fullEntries(tmp)); } catch (e) {} finally { try { fs.unlinkSync(tmp); } catch (_) {} } return res.end(); }
  return fail(res, 404, 'not found'); }
/* кэш картинок Школково: файлы, которые не открывали 120 дней, удаляются */
function skPrune() { const dir = path.join(DATA, 'shkolkovo', 'cache'); let L = []; try { L = fs.readdirSync(dir); } catch (e) { return; } const old = Date.now() - 120 * DAY; let n = 0;
  for (const f of L) { try { const st = fs.statSync(path.join(dir, f)); if (Math.max(st.atimeMs, st.mtimeMs) < old) { fs.unlinkSync(path.join(dir, f)); n++; } } catch (e) {} } if (n) console.log('sk cache: удалено', n); }
function backupTick() {
  const fl = (Q.mGet.get('fbackup') || {}).v; if (!fl || Date.now() - Date.parse(fl) > 7 * DAY - 36e5) filesBackup();
  if (new Date().getHours() === 4) skPrune();
  const last = (Q.mGet.get('backup') || {}).v;
  if (!last || Date.now() - Date.parse(last) > 23 * 36e5) {
    try { console.log('backup:', backupNow()); } catch (e) { console.error('backup failed:', e); }
  }
  Q.sClean.run(Date.now());
}
setTimeout(backupTick, 60000).unref();
setInterval(backupTick, 36e5).unref();

/* ---------------- запуск ---------------- */
server.listen(PORT, HOST, () => console.log(`kabinet ${VERSION} on ${HOST}:${PORT}, site ${SITE}, data ${DATA}`));
const stop = () => { console.log('stopping'); server.close(); for (const set of topics.values()) for (const c of set) c.close(1001); try { db.close(); } catch (e) {} process.exit(0); };
process.on('SIGTERM', stop);
process.on('SIGINT', stop);
