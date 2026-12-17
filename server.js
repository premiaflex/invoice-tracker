'use strict';
// Invoice Payment Tracker - multi-user server. No external dependencies: needs Node.js 22.13+ (or 24 LTS).
// Start:  node server.js        Then open http://<this-pc-ip>:8080 in a browser.
const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
process.removeAllListeners('warning');
const { DatabaseSync } = require('node:sqlite');

const PORT = +process.env.PORT || 8080;
const TRUST_PROXY = process.env.TRUST_PROXY !== '0'; // behind the cloud host's HTTPS proxy
const clientIp = req => (TRUST_PROXY && String(req.headers['x-forwarded-for'] || '').split(',')[0].trim()) || req.socket.remoteAddress || '';
const isHttps = req => !!req.socket.encrypted || (TRUST_PROXY && req.headers['x-forwarded-proto'] === 'https');
const fails = new Map(); // login lockout
function lockedOut(key) { const f = fails.get(key); return !!f && f.until > Date.now(); }
function noteFail(key, limit = 5) { const f = fails.get(key) || { n: 0, until: 0 }; f.n++; if (f.n >= limit) { f.until = Date.now() + 15 * 60e3; f.n = 0; } fails.set(key, f); }
const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, 'data');
fs.mkdirSync(DATA_DIR, { recursive: true });
fs.mkdirSync(path.join(DATA_DIR, 'backups'), { recursive: true });
const db = new DatabaseSync(path.join(DATA_DIR, 'tracker.db'));
db.exec(`PRAGMA journal_mode=WAL;
CREATE TABLE IF NOT EXISTS invoices(no TEXT PRIMARY KEY, cust_id TEXT, level1 TEXT, level2 TEXT, data TEXT NOT NULL, imported_at TEXT);
CREATE TABLE IF NOT EXISTS receipts(no TEXT PRIMARY KEY, cust_id TEXT, level1 TEXT, level2 TEXT, data TEXT NOT NULL, imported_at TEXT);
CREATE TABLE IF NOT EXISTS ded(no TEXT PRIMARY KEY, data TEXT NOT NULL, updated_by TEXT, updated_at TEXT);
CREATE TABLE IF NOT EXISTS allocs(rno TEXT PRIMARY KEY, data TEXT NOT NULL, updated_by TEXT, updated_at TEXT);
CREATE TABLE IF NOT EXISTS cust(id TEXT PRIMARY KEY, data TEXT NOT NULL, updated_by TEXT, updated_at TEXT);
CREATE TABLE IF NOT EXISTS settings(k TEXT PRIMARY KEY, v TEXT);
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE NOT NULL, name TEXT, role TEXT NOT NULL, level TEXT, pass TEXT NOT NULL, active INTEGER DEFAULT 1, must_change INTEGER DEFAULT 1);
CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY, user_id INTEGER, expires INTEGER);
CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY AUTOINCREMENT, at TEXT, username TEXT, action TEXT, ref TEXT, detail TEXT);
CREATE TABLE IF NOT EXISTS imports(id INTEGER PRIMARY KEY AUTOINCREMENT, at TEXT, username TEXT, file TEXT, type TEXT, rows INTEGER, added INTEGER, updated INTEGER, same INTEGER);
CREATE INDEX IF NOT EXISTS inv_l1 ON invoices(level1); CREATE INDEX IF NOT EXISTS inv_l2 ON invoices(level2);
CREATE INDEX IF NOT EXISTS rec_l1 ON receipts(level1); CREATE INDEX IF NOT EXISTS rec_l2 ON receipts(level2);`);

const now = () => new Date().toISOString();
function hash(pw, salt = crypto.randomBytes(16).toString('hex')) { return salt + ':' + crypto.scryptSync(String(pw), salt, 32).toString('hex'); }
function verify(pw, stored) { const [salt, h] = String(stored).split(':'); const x = crypto.scryptSync(String(pw), salt, 32); return crypto.timingSafeEqual(x, Buffer.from(h, 'hex')); }
function audit(user, action, ref, detail) { db.prepare('INSERT INTO audit(at,username,action,ref,detail) VALUES(?,?,?,?,?)').run(now(), user ? user.username : '-', action, ref || '', typeof detail === 'string' ? detail : JSON.stringify(detail || '')); }

// first run: create admin
if (!db.prepare('SELECT COUNT(*) n FROM users').get().n) {
  const pw = process.env.ADMIN_PASSWORD || crypto.randomBytes(6).toString('hex');
  db.prepare('INSERT INTO users(username,name,role,level,pass,must_change) VALUES(?,?,?,?,?,1)').run('admin', 'Administrator', 'admin', '', hash(pw));
  const msg = `First run: created user "admin" with temporary password: ${pw}\n(You must change it after first login.)`;
  fs.writeFileSync(path.join(DATA_DIR, 'FIRST-ADMIN-PASSWORD.txt'), msg + '\nDelete this file after logging in.\n');
  console.log('\n' + msg + '\n');
}

/* ---------- helpers ---------- */
function send(res, code, obj, headers = {}) { const b = JSON.stringify(obj); res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', ...headers }); res.end(b); }
function readBody(req, limit = 60e6) { return new Promise((ok, bad) => { let n = 0; const ch = []; req.on('data', c => { n += c.length; if (n > limit) { bad(new Error('Body too large')); req.destroy(); } else ch.push(c); }); req.on('end', () => { try { ok(ch.length ? JSON.parse(Buffer.concat(ch).toString('utf8')) : {}); } catch (e) { bad(new Error('Bad JSON')); } }); req.on('error', bad); }); }
function cookies(req) { const o = {}; (req.headers.cookie || '').split(';').forEach(p => { const i = p.indexOf('='); if (i > 0) o[p.slice(0, i).trim()] = decodeURIComponent(p.slice(i + 1).trim()); }); return o; }
function currentUser(req) {
  const t = cookies(req).sid; if (!t) return null;
  const s = db.prepare('SELECT * FROM sessions WHERE token=?').get(t); if (!s || s.expires < Date.now()) return null;
  const u = db.prepare('SELECT id,username,name,role,level,active,must_change FROM users WHERE id=?').get(s.user_id);
  return u && u.active ? u : null;
}
const pub = u => ({ id: u.id, username: u.username, name: u.name, role: u.role, level: u.level, mustChange: !!u.must_change });
const isAdmin = u => u.role === 'admin';
const canSeeRow = (u, r) => isAdmin(u) || u.role === 'viewer' || (u.role === 'level1' && r.level1 === u.level) || (u.role === 'level2' && r.level2 === u.level);
const canEditRow = (u, r) => isAdmin(u) || (u.role === 'level1' && r.level1 === u.level) || (u.role === 'level2' && r.level2 === u.level);
function scopeWhere(u) { if (isAdmin(u) || u.role === 'viewer') return ['1=1', []]; if (u.role === 'level1') return ['level1=?', [u.level]]; if (u.role === 'level2') return ['level2=?', [u.level]]; return ['1=0', []]; }
function getSettings() { const o = {}; for (const r of db.prepare('SELECT k,v FROM settings').all()) o[r.k] = JSON.parse(r.v); return o; }
const rowsToMap = (rows, key = 'no') => { const o = {}; for (const r of rows) o[r[key]] = JSON.parse(r.data); return o; };

function dailyBackup() {
  const f = path.join(DATA_DIR, 'backups', 'tracker-' + now().slice(0, 10) + '.db');
  if (fs.existsSync(f)) return;
  try { db.exec(`VACUUM INTO '${f.replace(/'/g, "''")}'`); const all = fs.readdirSync(path.join(DATA_DIR, 'backups')).filter(x => x.endsWith('.db')).sort(); while (all.length > 30) fs.unlinkSync(path.join(DATA_DIR, 'backups', all.shift())); } catch (e) { console.error('Backup failed', e.message); }
}
dailyBackup(); setInterval(dailyBackup, 3600e3);

/* ---------- API ---------- */
const routes = {
  'POST /api/login': async (req, res) => {
    const b = await readBody(req, 1e4); const uname = String(b.username || '').trim().toLowerCase(); const ip = clientIp(req);
    if (lockedOut('u:' + uname) || lockedOut('ip:' + ip)) return send(res, 429, { error: 'Too many failed attempts. Try again in 15 minutes.' });
    const u = db.prepare('SELECT * FROM users WHERE username=? COLLATE NOCASE').get(uname);
    if (!u || !u.active || !verify(b.password || '', u.pass)) { noteFail('u:' + uname); noteFail('ip:' + ip, 30); audit(null, 'login-failed', uname, ip); await new Promise(r => setTimeout(r, 600)); return send(res, 401, { error: 'Wrong user name or password' }); }
    fails.delete('u:' + uname);
    const t = crypto.randomBytes(24).toString('hex'); db.prepare('INSERT INTO sessions VALUES(?,?,?)').run(t, u.id, Date.now() + 12 * 3600e3);
    db.prepare('DELETE FROM sessions WHERE expires<?').run(Date.now()); audit(u, 'login');
    send(res, 200, { user: pub(u) }, { 'Set-Cookie': `sid=${t}; HttpOnly; SameSite=Strict; Path=/; Max-Age=43200${isHttps(req) ? '; Secure' : ''}` });
  },
  'POST /api/logout': async (req, res) => { db.prepare('DELETE FROM sessions WHERE token=?').run(cookies(req).sid || ''); send(res, 200, { ok: 1 }, { 'Set-Cookie': 'sid=; Path=/; Max-Age=0' }); },
  'GET /api/me': async (req, res, u) => send(res, 200, { user: pub(u) }),
  'POST /api/password': async (req, res, u) => {
    const b = await readBody(req); const full = db.prepare('SELECT pass FROM users WHERE id=?').get(u.id);
    if (!verify(b.old || '', full.pass)) return send(res, 400, { error: 'Current password is wrong' });
    if (String(b.new || '').length < 6) return send(res, 400, { error: 'New password must be at least 6 characters' });
    db.prepare('UPDATE users SET pass=?, must_change=0 WHERE id=?').run(hash(b.new), u.id); db.prepare('DELETE FROM sessions WHERE user_id=? AND token<>?').run(u.id, cookies(req).sid || ''); audit(u, 'password-change'); send(res, 200, { ok: 1 });
  },
  'GET /api/data': async (req, res, u) => {
    const [w, p] = scopeWhere(u);
    const invoices = rowsToMap(db.prepare(`SELECT no,data FROM invoices WHERE ${w}`).all(...p));
    const receipts = rowsToMap(db.prepare(`SELECT no,data FROM receipts WHERE ${w}`).all(...p));
    const custIds = new Set([...Object.values(invoices), ...Object.values(receipts)].map(x => x.custId));
    const ded = {}; for (const r of db.prepare('SELECT no,data,updated_by,updated_at FROM ded').all()) if (invoices[r.no]) ded[r.no] = { ...JSON.parse(r.data), _by: r.updated_by, _at: r.updated_at };
    const allocs = {}; for (const r of db.prepare('SELECT rno,data,updated_by,updated_at FROM allocs').all()) if (receipts[r.rno]) allocs[r.rno] = JSON.parse(r.data);
    const cust = {}; for (const r of db.prepare('SELECT id,data FROM cust').all()) if (custIds.has(r.id)) cust[r.id] = JSON.parse(r.data);
    const imports = db.prepare('SELECT * FROM imports ORDER BY id DESC LIMIT 60').all();
    send(res, 200, { invoices, receipts, ded, allocs, cust, settings: getSettings(), imports, user: pub(u) });
  },
  'POST /api/import': async (req, res, u) => {
    const b = await readBody(req); const kind = b.kind === 'sales' ? 'invoices' : b.kind === 'collection' ? 'receipts' : null;
    if (!kind || !Array.isArray(b.rows)) return send(res, 400, { error: 'Bad import' });
    const keyF = kind === 'invoices' ? ['date', 'src', 'custId', 'custName', 'tp', 'vat', 'net'] : ['date', 'custId', 'amount', 'mode'];
    const get = db.prepare(`SELECT data FROM ${kind} WHERE no=?`);
    const put = db.prepare(`INSERT INTO ${kind}(no,cust_id,level1,level2,data,imported_at) VALUES(?,?,?,?,?,?) ON CONFLICT(no) DO UPDATE SET cust_id=excluded.cust_id,level1=excluded.level1,level2=excluded.level2,data=excluded.data,imported_at=excluded.imported_at`);
    let added = 0, updated = 0, same = 0; const t = now();
    db.exec('BEGIN');
    try {
      for (const x of b.rows) {
        if (!x || !x.no) continue; const old = get.get(String(x.no));
        if (!old) added++; else { const o = JSON.parse(old.data); keyF.some(f => String(o[f]) !== String(x[f])) ? updated++ : same++; }
        put.run(String(x.no), String(x.custId || ''), String(x.level1 || ''), String(x.level2 || ''), JSON.stringify(x), t);
      }
      db.prepare('INSERT INTO imports(at,username,file,type,rows,added,updated,same) VALUES(?,?,?,?,?,?,?,?)').run(t, u.username, String(b.file || ''), b.kind, b.rows.length, added, updated, same);
      db.exec('COMMIT');
    } catch (e) { db.exec('ROLLBACK'); throw e; }
    audit(u, 'import', b.file, { kind: b.kind, added, updated, same });
    send(res, 200, { added, updated, same, rows: b.rows.length });
  },
  'POST /api/ded': async (req, res, u) => { // {items:[{no, data}]} data = full ded record or patch (merge)
    const b = await readBody(req); const items = Array.isArray(b.items) ? b.items : []; let n = 0; const denied = [];
    const up = db.prepare('INSERT INTO ded(no,data,updated_by,updated_at) VALUES(?,?,?,?) ON CONFLICT(no) DO UPDATE SET data=excluded.data,updated_by=excluded.updated_by,updated_at=excluded.updated_at');
    db.exec('BEGIN');
    for (const it of items) {
      const inv = db.prepare('SELECT level1,level2 FROM invoices WHERE no=?').get(String(it.no));
      if (!inv || !canEditRow(u, inv)) { denied.push(it.no); continue; }
      const old = db.prepare('SELECT data FROM ded WHERE no=?').get(String(it.no)); const prev = old ? JSON.parse(old.data) : {};
      const clean = {}; for (const k of ['aitAmt', 'vdsAmt', 'aitRecv', 'vdsRecv', 'aitCert', 'aitDate', 'vdsCert', 'vdsDate', 'writeOff', 'note']) if (k in (it.data || {})) clean[k] = it.data[k];
      const next = b.merge ? { ...prev, ...clean } : clean;
      up.run(String(it.no), JSON.stringify(next), u.username, now()); audit(u, 'deduction', it.no, next); n++;
    }
    db.exec('COMMIT'); send(res, denied.length && !n ? 403 : 200, { updated: n, denied });
  },
  'POST /api/allocs': async (req, res, u) => { // {rno, list:[{inv,amt}]}
    const b = await readBody(req); const r = db.prepare('SELECT data,level1,level2 FROM receipts WHERE no=?').get(String(b.rno));
    if (!r || !canEditRow(u, r)) return send(res, 403, { error: 'You can only match receipts of your own customers' });
    const rec = JSON.parse(r.data); const list = Array.isArray(b.list) ? b.list : []; let tot = 0;
    for (const a of list) { const i = db.prepare('SELECT data,level1 FROM invoices WHERE no=?').get(String(a.inv)); if (!i || JSON.parse(i.data).custId !== rec.custId || !canEditRow(u, i)) return send(res, 400, { error: 'Invoice ' + a.inv + ' does not belong to this customer' }); tot += +a.amt || 0; }
    if (tot > rec.amount + 0.005) return send(res, 400, { error: 'Total is more than the receipt amount' });
    if (list.length) db.prepare('INSERT INTO allocs(rno,data,updated_by,updated_at) VALUES(?,?,?,?) ON CONFLICT(rno) DO UPDATE SET data=excluded.data,updated_by=excluded.updated_by,updated_at=excluded.updated_at').run(b.rno, JSON.stringify(list.map(a => ({ inv: String(a.inv), amt: +a.amt }))), u.username, now());
    else db.prepare('DELETE FROM allocs WHERE rno=?').run(b.rno);
    audit(u, 'match', b.rno, list); send(res, 200, { ok: 1 });
  },
  'POST /api/cust': async (req, res, u) => {
    if (!isAdmin(u)) return send(res, 403, { error: 'Only Admin can change customer rules' });
    const b = await readBody(req); db.prepare('INSERT INTO cust(id,data,updated_by,updated_at) VALUES(?,?,?,?) ON CONFLICT(id) DO UPDATE SET data=excluded.data,updated_by=excluded.updated_by,updated_at=excluded.updated_at').run(String(b.id), JSON.stringify(b.data || {}), u.username, now());
    audit(u, 'customer-rules', b.id, b.data); send(res, 200, { ok: 1 });
  },
  'POST /api/settings': async (req, res, u) => {
    if (!isAdmin(u)) return send(res, 403, { error: 'Only Admin can change settings' });
    const b = await readBody(req); const up = db.prepare('INSERT INTO settings(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v');
    for (const [k, v] of Object.entries(b || {})) up.run(k, JSON.stringify(v)); audit(u, 'settings', '', b); send(res, 200, { ok: 1 });
  },
  'GET /api/users': async (req, res, u) => { if (!isAdmin(u)) return send(res, 403, { error: 'Admin only' }); send(res, 200, { users: db.prepare('SELECT id,username,name,role,level,active,must_change FROM users ORDER BY role,username').all(), levels: { level1: db.prepare("SELECT DISTINCT level1 l FROM invoices WHERE level1<>'' UNION SELECT DISTINCT level1 FROM receipts WHERE level1<>'' ORDER BY 1").all().map(r => r.l), level2: db.prepare("SELECT DISTINCT level2 l FROM invoices WHERE level2<>'' UNION SELECT DISTINCT level2 FROM receipts WHERE level2<>'' ORDER BY 1").all().map(r => r.l) } }); },
  'POST /api/users': async (req, res, u) => {
    if (!isAdmin(u)) return send(res, 403, { error: 'Admin only' });
    const b = await readBody(req); const role = ['admin', 'level1', 'level2', 'viewer'].includes(b.role) ? b.role : null;
    if (!role || !b.username) return send(res, 400, { error: 'User name and role are required' });
    if ((role === 'level1' || role === 'level2') && !b.level) return send(res, 400, { error: 'Choose the Level 1 / Level 2 code for this user' });
    try {
      if (b.id) {
        if (+b.id === u.id && (role !== 'admin' || !b.active)) return send(res, 400, { error: 'You cannot remove your own admin access' });
        db.prepare('UPDATE users SET username=?,name=?,role=?,level=?,active=? WHERE id=?').run(b.username, b.name || '', role, b.level || '', b.active ? 1 : 0, b.id);
        if (b.password) { db.prepare('UPDATE users SET pass=?, must_change=1 WHERE id=?').run(hash(b.password), b.id); db.prepare('DELETE FROM sessions WHERE user_id=?').run(b.id); }
        if (!b.active) db.prepare('DELETE FROM sessions WHERE user_id=?').run(b.id);
      } else {
        if (String(b.password || '').length < 6) return send(res, 400, { error: 'Password must be at least 6 characters' });
        db.prepare('INSERT INTO users(username,name,role,level,pass,active,must_change) VALUES(?,?,?,?,?,1,1)').run(b.username, b.name || '', role, b.level || '', hash(b.password));
      }
    } catch (e) { return send(res, 400, { error: /UNIQUE/.test(e.message) ? 'That user name already exists' : e.message }); }
    audit(u, b.id ? 'user-update' : 'user-create', b.username, { role, level: b.level, active: b.active }); send(res, 200, { ok: 1 });
  },
  'GET /api/audit': async (req, res, u) => {
    const q = new URL(req.url, 'http://x').searchParams; const ref = q.get('ref');
    if (ref) { // history of one invoice/receipt, if the user can see it
      const row = db.prepare('SELECT level1,level2 FROM invoices WHERE no=? UNION ALL SELECT level1,level2 FROM receipts WHERE no=?').get(ref, ref);
      if (!row || !canSeeRow(u, row)) return send(res, 403, { error: 'Not allowed' });
      return send(res, 200, { rows: db.prepare('SELECT at,username,action,ref,detail FROM audit WHERE ref=? ORDER BY id DESC LIMIT 100').all(ref) });
    }
    if (!isAdmin(u)) return send(res, 403, { error: 'Admin only' });
    send(res, 200, { rows: db.prepare('SELECT at,username,action,ref,detail FROM audit ORDER BY id DESC LIMIT 500').all() });
  },
};

const MIME = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css', '.png': 'image/png', '.ico': 'image/x-icon' };
const PUBLIC = path.join(__dirname, 'public');
const server = http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url, 'http://x'); const key = req.method + ' ' + url.pathname;
    if (url.pathname === '/healthz') { res.writeHead(200); return res.end('ok'); }
    if (process.env.FORCE_HTTPS === '1' && !isHttps(req)) { res.writeHead(301, { Location: 'https://' + req.headers.host + req.url }); return res.end(); }
    if (isHttps(req)) res.setHeader('Strict-Transport-Security', 'max-age=31536000');
    res.setHeader('Referrer-Policy', 'same-origin');
    if (url.pathname.startsWith('/api/')) {
      const h = routes[key]; if (!h) return send(res, 404, { error: 'Not found' });
      if (req.method === 'POST' && key !== 'POST /api/login') { const o = req.headers.origin; if (o && new URL(o).host !== req.headers.host) return send(res, 403, { error: 'Bad origin' }); }
      if (key === 'POST /api/login') return await h(req, res);
      const u = currentUser(req); if (!u) return send(res, 401, { error: 'Please log in' });
      if (u.must_change && !['GET /api/me', 'POST /api/password', 'POST /api/logout'].includes(key)) return send(res, 403, { error: 'Please change your password first', mustChange: true });
      return await h(req, res, u);
    }
    let f = path.normalize(path.join(PUBLIC, url.pathname === '/' ? 'index.html' : url.pathname));
    if (!f.startsWith(PUBLIC) || !fs.existsSync(f) || fs.statSync(f).isDirectory()) f = path.join(PUBLIC, 'index.html');
    res.writeHead(200, { 'Content-Type': MIME[path.extname(f)] || 'application/octet-stream', 'X-Content-Type-Options': 'nosniff', 'X-Frame-Options': 'DENY', 'Content-Security-Policy': "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'", 'Cache-Control': 'no-cache' });
    fs.createReadStream(f).pipe(res);
  } catch (e) { console.error(e); if (!res.headersSent) send(res, 500, { error: e.message }); else res.end(); }
});
server.listen(PORT, () => {
  const ips = Object.values(require('node:os').networkInterfaces()).flat().filter(i => i && i.family === 'IPv4' && !i.internal).map(i => i.address);
  console.log(`Invoice Payment Tracker running.\n  On this PC:      http://localhost:${PORT}\n` + ips.map(ip => `  Other office PCs: http://${ip}:${PORT}`).join('\n'));
});
