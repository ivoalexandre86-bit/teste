'use strict';
// Simulador CLIF — API de dados compartilhados (login, perfis, sincronização dos cadastros, tarifas e propostas).
// Sem framework: node:http + pg. Segredos só por variáveis de ambiente (DATABASE_URL, SETUP_CODE, ALLOWED_ORIGINS).
const http = require('node:http');
const crypto = require('node:crypto');
const { Pool } = require('pg');

const PORT = +process.env.PORT || 10000;
const SCHEMA = (process.env.DB_SCHEMA || 'clif').replace(/[^a-z0-9_]/g, '') || 'clif';
const ORIGINS = (process.env.ALLOWED_ORIGINS || 'https://simulador-clif.onrender.com').split(',').map(s => s.trim()).filter(Boolean);
const SETUP_CODE = process.env.SETUP_CODE || '';
const SESSION_DAYS = +process.env.SESSION_DAYS || 30;
const MAX_BODY = 12 * 1024 * 1024;   // logos em base64 podem ser grandes
const MAX_RECORD = 4 * 1024 * 1024;
const PULL_LIMIT = 3000;

if (!process.env.DATABASE_URL) { console.error('DATABASE_URL não definida'); process.exit(1); }
const pool = new Pool({
  connectionString: process.env.DATABASE_URL, max: 5,
  ssl: process.env.DB_SSL === 'true' ? { rejectUnauthorized: false } : undefined,
});
const S = SCHEMA;

// ---------- perfis e permissões (o servidor é quem decide; a tela só esconde botões) ----------
const ROLES = ['admin', 'comercial', 'aprovador', 'leitura'];
const COLLS = ['meta', 'settings', 'categories', 'entities', 'containerTypes', 'services', 'tables', 'entry',
  'conditional', 'groups', 'links', 'scenarios', 'history', 'imports', 'audit'];
const COMMERCIAL = ['scenarios', 'history', 'audit'];
function canWrite(role, coll) {
  if (role === 'admin') return true;
  if (role === 'comercial' || role === 'aprovador') return COMMERCIAL.includes(coll);
  return false;
}

// ---------- migrações versionadas (só acrescentam; nunca apagam dados) ----------
const MIGRATIONS = [
  [1, `
    CREATE TABLE IF NOT EXISTS ${S}.users (
      id serial PRIMARY KEY, email text NOT NULL UNIQUE, name text NOT NULL, role text NOT NULL,
      pw_hash text NOT NULL, active boolean NOT NULL DEFAULT true, must_change boolean NOT NULL DEFAULT false,
      failed int NOT NULL DEFAULT 0, locked_until timestamptz, created_at timestamptz NOT NULL DEFAULT now(),
      last_login timestamptz);
    CREATE TABLE IF NOT EXISTS ${S}.sessions (
      token_hash text PRIMARY KEY, user_id int NOT NULL REFERENCES ${S}.users(id),
      created_at timestamptz NOT NULL DEFAULT now(), expires_at timestamptz NOT NULL, last_seen timestamptz NOT NULL DEFAULT now(),
      agent text);
    CREATE SEQUENCE IF NOT EXISTS ${S}.rec_seq;
    CREATE TABLE IF NOT EXISTS ${S}.records (
      coll text NOT NULL, id text NOT NULL, data jsonb, ver int NOT NULL DEFAULT 1, seq bigint NOT NULL,
      deleted boolean NOT NULL DEFAULT false, created_seq bigint NOT NULL, updated_at timestamptz NOT NULL DEFAULT now(),
      updated_by text, PRIMARY KEY (coll, id));
    CREATE INDEX IF NOT EXISTS records_seq ON ${S}.records (seq);
    CREATE TABLE IF NOT EXISTS ${S}.change_log (
      id bigserial PRIMARY KEY, at timestamptz NOT NULL DEFAULT now(), user_id int, user_name text,
      op text NOT NULL, coll text, rec_id text, old jsonb, new jsonb);
  `],
];
async function migrate() {
  const c = await pool.connect();
  try {
    await c.query('SELECT pg_advisory_lock(727001)');
    await c.query(`CREATE SCHEMA IF NOT EXISTS ${S}`);
    await c.query(`CREATE TABLE IF NOT EXISTS ${S}.schema_migrations (version int PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())`);
    const done = new Set((await c.query(`SELECT version FROM ${S}.schema_migrations`)).rows.map(r => r.version));
    for (const [v, sql] of MIGRATIONS) {
      if (done.has(v)) continue;
      await c.query('BEGIN');
      try { await c.query(sql); await c.query(`INSERT INTO ${S}.schema_migrations(version) VALUES ($1)`, [v]); await c.query('COMMIT'); console.log('migração aplicada', v); }
      catch (e) { await c.query('ROLLBACK'); throw e; }
    }
  } finally { await c.query('SELECT pg_advisory_unlock(727001)').catch(() => {}); c.release(); }
}

// ---------- senhas (scrypt com sal) e sessões ----------
const SCRYPT = { N: 32768, r: 8, p: 1, maxmem: 96 * 1024 * 1024 };
function hashPassword(pw) {
  return new Promise((res, rej) => {
    const salt = crypto.randomBytes(16);
    crypto.scrypt(pw, salt, 64, SCRYPT, (e, k) => e ? rej(e) : res(`scrypt$${SCRYPT.N}$${SCRYPT.r}$${SCRYPT.p}$${salt.toString('base64')}$${k.toString('base64')}`));
  });
}
function verifyPassword(pw, stored) {
  return new Promise(res => {
    const p = String(stored || '').split('$');
    if (p.length !== 6 || p[0] !== 'scrypt') return res(false);
    const want = Buffer.from(p[5], 'base64');
    crypto.scrypt(pw, Buffer.from(p[4], 'base64'), want.length, { N: +p[1], r: +p[2], p: +p[3], maxmem: SCRYPT.maxmem },
      (e, k) => res(!e && crypto.timingSafeEqual(k, want)));
  });
}
const DUMMY_HASH = 'scrypt$32768$8$1$AAAAAAAAAAAAAAAAAAAAAA==$' + Buffer.alloc(64).toString('base64');
const sha = s => crypto.createHash('sha256').update(s).digest('hex');
function tempPassword() { // 12 caracteres sem ambíguos
  const A = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789'; const b = crypto.randomBytes(12);
  return Array.from(b, x => A[x % A.length]).join('');
}
async function newSession(userId, agent) {
  const token = crypto.randomBytes(32).toString('base64url');
  await pool.query(`INSERT INTO ${S}.sessions(token_hash,user_id,expires_at,agent) VALUES ($1,$2,now()+($3||' days')::interval,$4)`,
    [sha(token), userId, String(SESSION_DAYS), String(agent || '').slice(0, 200)]);
  return token;
}
const pubUser = u => ({ id: u.id, email: u.email, name: u.name, role: u.role, active: u.active, mustChange: u.must_change, lastLogin: u.last_login, createdAt: u.created_at });

// ---------- limites de tentativas (por IP, em memória) ----------
const hits = new Map();
function tooMany(key, max, windowMs) {
  const now = Date.now(); const h = (hits.get(key) || []).filter(t => now - t < windowMs);
  h.push(now); hits.set(key, h); return h.length > max;
}
setInterval(() => { const now = Date.now(); for (const [k, v] of hits) if (!v.some(t => now - t < 3600e3)) hits.delete(k); }, 600e3).unref();

// ---------- validação ----------
class HttpError extends Error { constructor(status, msg) { super(msg); this.status = status; } }
const bad = m => new HttpError(400, m);
const str = (v, max, name) => { if (typeof v !== 'string') throw bad(`Campo ${name} inválido.`); v = v.trim(); if (!v || v.length > max) throw bad(`Campo ${name} inválido.`); return v; };
const email = v => { v = str(v, 200, 'e-mail').toLowerCase(); if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(v)) throw bad('E-mail inválido.'); return v; };
const password = v => { if (typeof v !== 'string' || v.length < 8 || v.length > 200) throw bad('A senha precisa ter de 8 a 200 caracteres.'); return v; };
const role = v => { if (!ROLES.includes(v)) throw bad('Perfil inválido.'); return v; };
const recId = v => { if (typeof v !== 'string' || !v.length || v.length > 300 || /[\u0000-\u001f]/.test(v)) throw bad('Identificador de registro inválido.'); return v; };

// ---------- HTTP ----------
function clientIp(req) { return String(req.headers['x-forwarded-for'] || req.socket.remoteAddress || '').split(',')[0].trim(); }
function send(req, res, status, body) {
  const o = req.headers.origin;
  const h = { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'no-referrer', 'Strict-Transport-Security': 'max-age=31536000', Vary: 'Origin' };
  if (o && ORIGINS.includes(o)) Object.assign(h, { 'Access-Control-Allow-Origin': o, 'Access-Control-Allow-Methods': 'GET,POST,PATCH,OPTIONS',
    'Access-Control-Allow-Headers': 'Authorization,Content-Type', 'Access-Control-Max-Age': '600' });
  res.writeHead(status, h); res.end(body === undefined ? '' : JSON.stringify(body));
}
function readBody(req) {
  return new Promise((resolve, reject) => {
    let n = 0; const chunks = [];
    req.on('data', c => { n += c.length; if (n > MAX_BODY) { reject(new HttpError(413, 'Dados grandes demais.')); req.destroy(); } else chunks.push(c); });
    req.on('end', () => { if (!n) return resolve({}); try { resolve(JSON.parse(Buffer.concat(chunks).toString('utf8'))); } catch (e) { reject(bad('JSON inválido.')); } });
    req.on('error', reject);
  });
}
async function auth(req) {
  const m = /^Bearer\s+([A-Za-z0-9_-]{20,100})$/.exec(req.headers.authorization || '');
  if (!m) throw new HttpError(401, 'Faça login para continuar.');
  const r = await pool.query(`SELECT u.*, s.token_hash, s.last_seen FROM ${S}.sessions s JOIN ${S}.users u ON u.id=s.user_id
    WHERE s.token_hash=$1 AND s.expires_at>now()`, [sha(m[1])]);
  const u = r.rows[0];
  if (!u || !u.active) throw new HttpError(401, 'Sessão expirada. Faça login de novo.');
  if (Date.now() - new Date(u.last_seen).getTime() > 3600e3) // renova a validade de quem está usando
    pool.query(`UPDATE ${S}.sessions SET last_seen=now(), expires_at=now()+($2||' days')::interval WHERE token_hash=$1`, [u.token_hash, String(SESSION_DAYS)]).catch(() => {});
  return u;
}
const admin = u => { if (u.role !== 'admin') throw new HttpError(403, 'Só o administrador pode fazer isso.'); return u; };
async function log(c, u, op, coll, id, oldV, newV) {
  const cut = v => v == null ? null : (JSON.stringify(v).length > 100000 ? { resumido: true, bytes: JSON.stringify(v).length } : v);
  await (c || pool).query(`INSERT INTO ${S}.change_log(user_id,user_name,op,coll,rec_id,old,new) VALUES ($1,$2,$3,$4,$5,$6,$7)`,
    [u ? u.id : null, u ? u.name : 'Sistema', op, coll, id, JSON.stringify(cut(oldV)), JSON.stringify(cut(newV))]);
}

const routes = {
  'GET /api/health': async () => { await pool.query('SELECT 1'); return { ok: true }; },

  'GET /api/setup': async () => ({ needed: (await pool.query(`SELECT count(*)::int n FROM ${S}.users`)).rows[0].n === 0 }),
  // Primeiro acesso: cria o administrador uma única vez, com o código de instalação (variável SETUP_CODE no Render).
  'POST /api/setup': async (req, b) => {
    if (tooMany('setup:' + clientIp(req), 10, 15 * 60e3)) throw new HttpError(429, 'Muitas tentativas. Aguarde 15 minutos.');
    if (!SETUP_CODE || SETUP_CODE.length < 12) throw new HttpError(403, 'Primeiro acesso desativado no servidor.');
    const code = String(b.code || '');
    if (code.length !== SETUP_CODE.length || !crypto.timingSafeEqual(Buffer.from(code), Buffer.from(SETUP_CODE))) throw new HttpError(403, 'Código de instalação incorreto.');
    const e = email(b.email), n = str(b.name, 120, 'nome'), h = await hashPassword(password(b.password));
    const c = await pool.connect();
    try {
      await c.query('BEGIN'); await c.query(`LOCK TABLE ${S}.users IN EXCLUSIVE MODE`);
      if ((await c.query(`SELECT count(*)::int n FROM ${S}.users`)).rows[0].n) throw new HttpError(409, 'O administrador já foi criado. Use o login.');
      const u = (await c.query(`INSERT INTO ${S}.users(email,name,role,pw_hash,last_login) VALUES ($1,$2,'admin',$3,now()) RETURNING *`, [e, n, h])).rows[0];
      await log(c, u, 'primeiro administrador criado', 'users', String(u.id), null, { email: e, role: 'admin' });
      await c.query('COMMIT');
      return { token: await newSession(u.id, req.headers['user-agent']), user: pubUser(u) };
    } catch (err) { await c.query('ROLLBACK').catch(() => {}); throw err; } finally { c.release(); }
  },

  'POST /api/login': async (req, b) => {
    if (tooMany('login:' + clientIp(req), 20, 15 * 60e3)) throw new HttpError(429, 'Muitas tentativas. Aguarde 15 minutos.');
    const e = String(b.email || '').trim().toLowerCase(), pw = String(b.password || '');
    const u = (await pool.query(`SELECT * FROM ${S}.users WHERE email=$1`, [e])).rows[0];
    if (u && u.locked_until && new Date(u.locked_until) > new Date()) { await verifyPassword(pw, DUMMY_HASH); throw new HttpError(429, 'Conta bloqueada por 15 minutos após várias senhas erradas.'); }
    const ok = await verifyPassword(pw, u ? u.pw_hash : DUMMY_HASH);
    if (!u || !ok || !u.active) {
      if (u) await pool.query(`UPDATE ${S}.users SET failed=failed+1, locked_until=CASE WHEN failed+1>=5 THEN now()+interval '15 minutes' END WHERE id=$1`, [u.id]);
      throw new HttpError(401, 'E-mail ou senha incorretos.');
    }
    await pool.query(`UPDATE ${S}.users SET failed=0, locked_until=NULL, last_login=now() WHERE id=$1`, [u.id]);
    return { token: await newSession(u.id, req.headers['user-agent']), user: pubUser(u) };
  },
  'POST /api/logout': async (req, b, u) => { await pool.query(`DELETE FROM ${S}.sessions WHERE token_hash=$1`, [u.token_hash]); return { ok: true }; },
  'GET /api/me': async (req, b, u) => ({ user: pubUser(u) }),
  'POST /api/me/password': async (req, b, u) => {
    if (!(await verifyPassword(String(b.current || ''), u.pw_hash))) throw bad('Senha atual incorreta.');
    const h = await hashPassword(password(b.next));
    await pool.query(`UPDATE ${S}.users SET pw_hash=$2, must_change=false WHERE id=$1`, [u.id, h]);
    await pool.query(`DELETE FROM ${S}.sessions WHERE user_id=$1 AND token_hash<>$2`, [u.id, u.token_hash]);
    await log(null, u, 'senha alterada', 'users', String(u.id), null, null);
    return { ok: true };
  },

  // ---------- usuários (só administrador) ----------
  'GET /api/users': async (req, b, u) => { admin(u); return { users: (await pool.query(`SELECT * FROM ${S}.users ORDER BY name`)).rows.map(pubUser) }; },
  'POST /api/users': async (req, b, u) => {
    admin(u);
    const e = email(b.email), n = str(b.name, 120, 'nome'), r = role(b.role), temp = tempPassword();
    if ((await pool.query(`SELECT 1 FROM ${S}.users WHERE email=$1`, [e])).rowCount) throw new HttpError(409, 'Já existe um usuário com esse e-mail.');
    const nu = (await pool.query(`INSERT INTO ${S}.users(email,name,role,pw_hash,must_change) VALUES ($1,$2,$3,$4,true) RETURNING *`, [e, n, r, await hashPassword(temp)])).rows[0];
    await log(null, u, 'usuário criado', 'users', String(nu.id), null, { email: e, name: n, role: r });
    return { user: pubUser(nu), tempPassword: temp };
  },
  'PATCH /api/users/:id': async (req, b, u, id) => {
    admin(u);
    const t = (await pool.query(`SELECT * FROM ${S}.users WHERE id=$1`, [+id || 0])).rows[0];
    if (!t) throw new HttpError(404, 'Usuário não encontrado.');
    const ch = {}; let temp = null;
    if (b.name !== undefined) ch.name = str(b.name, 120, 'nome');
    if (b.role !== undefined) ch.role = role(b.role);
    if (b.active !== undefined) ch.active = !!b.active;
    if ((ch.role && ch.role !== 'admin' || ch.active === false) && t.role === 'admin') {
      const n = (await pool.query(`SELECT count(*)::int n FROM ${S}.users WHERE role='admin' AND active AND id<>$1`, [t.id])).rows[0].n;
      if (!n) throw bad('É preciso manter pelo menos um administrador ativo.');
    }
    const sets = [], vals = [t.id];
    for (const [k, v] of Object.entries(ch)) { vals.push(v); sets.push(`${k}=$${vals.length}`); }
    if (b.resetPassword) { temp = tempPassword(); vals.push(await hashPassword(temp)); sets.push(`pw_hash=$${vals.length}`, 'must_change=true', 'failed=0', 'locked_until=NULL'); }
    if (!sets.length) throw bad('Nada para alterar.');
    const nu = (await pool.query(`UPDATE ${S}.users SET ${sets.join(',')} WHERE id=$1 RETURNING *`, vals)).rows[0];
    if (ch.active === false || b.resetPassword || ch.role) await pool.query(`DELETE FROM ${S}.sessions WHERE user_id=$1`, [t.id]);
    await log(null, u, b.resetPassword ? 'senha redefinida pelo administrador' : 'usuário alterado', 'users', String(t.id), pubUser(t), ch);
    return { user: pubUser(nu), tempPassword: temp };
  },

  // ---------- sincronização ----------
  // Recebe as alterações do aparelho (cada uma com a versão em que se baseou) e devolve tudo o que mudou desde "since".
  // Se outra pessoa alterou o mesmo registro antes, a alteração é recusada como conflito e volta a versão do servidor.
  'POST /api/sync': async (req, b, u) => {
    const ops = Array.isArray(b.ops) ? b.ops : [];
    if (ops.length > 5000) throw bad('Alterações demais de uma vez.');
    const results = [];
    if (ops.length) {
      const c = await pool.connect();
      try {
        await c.query('BEGIN');
        for (const op of ops) {
          const coll = String(op.coll || ''), id = recId(op.id), base = Math.max(0, +op.base || 0), del = op.data === null || op.delete === true;
          if (!COLLS.includes(coll)) throw bad('Tipo de registro desconhecido: ' + coll.slice(0, 40));
          if (coll === 'settings' && id === 'role') { results.push({ coll, id, ok: false, error: 'local' }); continue; }
          if (!canWrite(u.role, coll)) { // devolve a versão do servidor para o aparelho desfazer a alteração
            const cur0 = (await c.query(`SELECT * FROM ${S}.records WHERE coll=$1 AND id=$2`, [coll, id])).rows[0];
            results.push({ coll, id, ok: false, error: 'perm', server: cur0 ? rec(cur0) : null }); continue; }
          let data = op.data;
          if (!del) { const len = JSON.stringify(data === undefined ? null : data).length; if (data === undefined || len > MAX_RECORD) throw bad('Registro inválido ou grande demais: ' + id.slice(0, 60)); }
          const cur = (await c.query(`SELECT * FROM ${S}.records WHERE coll=$1 AND id=$2 FOR UPDATE`, [coll, id])).rows[0];
          if (coll === 'audit') { // auditoria só recebe inclusões; o autor é quem está logado
            if (del || (cur && !cur.deleted)) { results.push({ coll, id, ok: false, error: cur ? 'exists' : 'audit', ...(cur ? { server: rec(cur) } : {}) }); continue; }
            if (data && typeof data === 'object') data = { ...data, user: u.name };
          }
          const curVer = cur ? cur.ver : 0;
          if (curVer !== base) { results.push({ coll, id, ok: false, error: 'conflict', server: cur ? rec(cur) : null }); continue; }
          if (del && (!cur || cur.deleted)) { results.push({ coll, id, ok: true, ver: curVer }); continue; }
          const seq = (await c.query(`SELECT nextval('${S}.rec_seq') s`)).rows[0].s;
          let row;
          if (cur) row = (await c.query(`UPDATE ${S}.records SET data=$3, ver=ver+1, seq=$4, deleted=$5, updated_at=now(), updated_by=$6 WHERE coll=$1 AND id=$2 RETURNING *`,
            [coll, id, del ? null : JSON.stringify(data), seq, del, u.name])).rows[0];
          else row = (await c.query(`INSERT INTO ${S}.records(coll,id,data,ver,seq,created_seq,updated_by) VALUES ($1,$2,$3,1,$4,$4,$5) RETURNING *`,
            [coll, id, JSON.stringify(data), seq, u.name])).rows[0];
          if (coll !== 'audit') await log(c, u, del ? 'excluiu' : cur && !cur.deleted ? 'alterou' : 'incluiu', coll, id, cur && !cur.deleted ? cur.data : null, del ? null : data);
          results.push({ coll, id, ok: true, ver: row.ver, ...(coll === 'audit' ? { server: rec(row) } : {}) });
        }
        await c.query('COMMIT');
      } catch (e) { await c.query('ROLLBACK').catch(() => {}); throw e; } finally { c.release(); }
    }
    const since = Math.max(0, +b.since || 0);
    const rows = (await pool.query(`SELECT * FROM ${S}.records WHERE seq>$1 ORDER BY seq LIMIT $2`, [since, PULL_LIMIT + 1])).rows;
    const more = rows.length > PULL_LIMIT; if (more) rows.length = PULL_LIMIT;
    const cursor = rows.length ? +rows[rows.length - 1].seq : since;
    const empty = since === 0 && !rows.length;
    return { results, records: rows.map(rec), cursor, more, empty, user: pubUser(u) };
  },
  'GET /api/changes': async (req, b, u, id, q) => { // histórico de alterações no servidor (auditoria)
    admin(u);
    const lim = Math.min(500, Math.max(1, +q.get('limit') || 200));
    return { changes: (await pool.query(`SELECT id,at,user_name,op,coll,rec_id,old,new FROM ${S}.change_log ORDER BY id DESC LIMIT $1`, [lim])).rows };
  },
};
const rec = r => ({ coll: r.coll, id: r.id, data: r.data, ver: r.ver, deleted: r.deleted, cs: +r.created_seq, at: r.updated_at, by: r.updated_by });
const PUBLIC = new Set(['GET /api/health', 'GET /api/setup', 'POST /api/setup', 'POST /api/login']);

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://x');
  if (req.method === 'OPTIONS') return send(req, res, 204);
  if (req.method === 'GET' && url.pathname === '/') return send(req, res, 200, { servico: 'Simulador CLIF API' });
  let key = req.method + ' ' + url.pathname, param = null;
  const m = /^(\/api\/users)\/(\d+)$/.exec(url.pathname);
  if (m) { key = req.method + ' ' + m[1] + '/:id'; param = m[2]; }
  const fn = routes[key];
  if (!fn) return send(req, res, 404, { error: 'Endereço não encontrado.' });
  try {
    const o = req.headers.origin;
    if (o && !ORIGINS.includes(o)) throw new HttpError(403, 'Origem não autorizada.');
    const body = req.method === 'GET' ? {} : await readBody(req);
    const user = PUBLIC.has(key) ? null : await auth(req);
    send(req, res, 200, await fn(req, body, user, param, url.searchParams));
  } catch (e) {
    if (e instanceof HttpError) return send(req, res, e.status, { error: e.message });
    console.error('erro', key, e.code || '', e.message); // sem corpo da requisição nem dados de usuário
    send(req, res, 500, { error: 'Erro interno. Tente de novo em instantes.' });
  }
});
server.requestTimeout = 60e3;

migrate().then(() => server.listen(PORT, () => console.log('API do Simulador CLIF na porta', PORT, '· origens', ORIGINS.join(' ')))).catch(e => { console.error('falha ao migrar', e.message); process.exit(1); });
module.exports = { canWrite, hashPassword, verifyPassword };
