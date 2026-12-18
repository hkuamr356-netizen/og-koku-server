// OG KOKU server — zero-dependency Node.js (Railway: `node server.js`)
// Env: PORT, ADMIN_USER, ADMIN_PASS, INVITE_CODE, JWT_SECRET, DATA_FILE
const http = require('http');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const PORT = process.env.PORT || 3000;
const DATA_FILE = process.env.DATA_FILE || path.join(__dirname, 'data.json');
let db = { users: {}, invites: {}, messages: [], revoked: [], secret: null };
try { db = Object.assign(db, JSON.parse(fs.readFileSync(DATA_FILE, 'utf8'))); } catch (e) {}
if (!db.secret) db.secret = crypto.randomBytes(32).toString('hex');
const SECRET = process.env.JWT_SECRET || db.secret;

let saveTimer = null;
function save() {
  clearTimeout(saveTimer);
  saveTimer = setTimeout(() => {
    const tmp = DATA_FILE + '.tmp';
    fs.writeFileSync(tmp, JSON.stringify(db));
    fs.renameSync(tmp, DATA_FILE); // atomic-ish write
  }, 200);
}

// ---- admin seed from env (never hardcode credentials) ----
if (process.env.ADMIN_USER && process.env.ADMIN_PASS) {
  const u = process.env.ADMIN_USER.toLowerCase();
  if (!db.users[u]) {
    db.users[u] = { ...hashPw(process.env.ADMIN_PASS), role: 'owner', banned: false, created: Date.now() };
    console.log('Admin (owner) account created:', u);
  }
}
save();

function hashPw(pw) {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(pw, salt, 64).toString('hex');
  return { salt, hash };
}
function checkPw(pw, u) {
  try {
    const h = crypto.scryptSync(pw, u.salt, 64);
    return crypto.timingSafeEqual(h, Buffer.from(u.hash, 'hex'));
  } catch (e) { return false; }
}
function sign(payload) {
  const body = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const sig = crypto.createHmac('sha256', SECRET).update(body).digest('base64url');
  return body + '.' + sig;
}
function verify(token, type) {
  if (!token || typeof token !== 'string') return null;
  const [body, sig] = token.split('.');
  if (!body || !sig) return null;
  const expect = crypto.createHmac('sha256', SECRET).update(body).digest('base64url');
  if (sig.length !== expect.length || !crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expect))) return null;
  let p; try { p = JSON.parse(Buffer.from(body, 'base64url').toString()); } catch (e) { return null; }
  if (p.type !== type || p.exp < Date.now()) return null;
  return p;
}
function tokens(username) {
  return {
    access: sign({ sub: username, type: 'access', exp: Date.now() + 15 * 60 * 1000 }),
    refresh: sign({ sub: username, type: 'refresh', jti: crypto.randomBytes(8).toString('hex'), exp: Date.now() + 7 * 24 * 3600 * 1000 }),
  };
}

// ---- realtime (SSE) + presence ----
const clients = new Set(); // {res, user}
function onlineUsers() { return [...new Set([...clients].map(c => c.user))]; }
function broadcast(event, data, onlyUsers) {
  const line = `event: ${event}\ndata: ${JSON.stringify(data)}\n\n`;
  for (const c of clients) if (!onlyUsers || onlyUsers.includes(c.user)) { try { c.res.write(line); } catch (e) {} }
}
function presence() { broadcast('presence', { online: onlineUsers() }); }

// ---- rate limit (basic, in-memory) ----
const hits = new Map();
function rateLimited(key, max, windowMs) {
  const now = Date.now();
  const arr = (hits.get(key) || []).filter(t => now - t < windowMs);
  arr.push(now); hits.set(key, arr);
  return arr.length > max;
}

// ---- disappearing messages cleanup ----
setInterval(() => {
  const now = Date.now();
  const gone = db.messages.filter(m => m.expireAt && m.expireAt < now);
  if (gone.length) {
    db.messages = db.messages.filter(m => !(m.expireAt && m.expireAt < now));
    gone.forEach(m => broadcast('delete', { id: m.id, chat: m.chat }));
    save();
  }
}, 5000);

function json(res, code, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(code, { 'Content-Type': 'application/json', 'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Headers': 'Content-Type, Authorization', 'Access-Control-Allow-Methods': 'GET,POST,DELETE,OPTIONS' });
  res.end(body);
}
function readBody(req) {
  return new Promise(resolve => {
    let d = ''; req.on('data', c => { d += c; if (d.length > 1e6) req.destroy(); });
    req.on('end', () => { try { resolve(JSON.parse(d || '{}')); } catch (e) { resolve({}); } });
  });
}
function authUser(req, url) {
  const h = req.headers.authorization || '';
  const token = h.startsWith('Bearer ') ? h.slice(7) : (url && url.searchParams.get('token'));
  const p = verify(token, 'access');
  if (!p) return null;
  const u = db.users[p.sub];
  if (!u || u.banned) return null;
  return { username: p.sub, role: u.role };
}
function publicUser(name) {
  const u = db.users[name];
  return { username: name, role: u.role, banned: !!u.banned, online: onlineUsers().includes(name) };
}
function dmChat(a, b) { return 'dm:' + [a, b].sort().join(':'); }
function canSeeChat(user, chat) {
  if (chat === 'lobby') return true;
  if (chat.startsWith('dm:')) return chat.slice(3).split(':').includes(user);
  return false;
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://x');
  const p = url.pathname;
  const ip = req.socket.remoteAddress || '?';
  if (req.method === 'OPTIONS') return json(res, 200, {});

  if (p === '/' || p === '/api/health') return json(res, 200, { ok: true, app: 'OG KOKU', users: Object.keys(db.users).length, online: onlineUsers().length });

  if (p === '/api/register' && req.method === 'POST') {
    if (rateLimited('reg:' + ip, 10, 3600e3)) return json(res, 429, { error: 'Bahut zyada try. Baad mein aao.' });
    const { username, password, invite } = await readBody(req);
    const name = String(username || '').trim().toLowerCase();
    if (!/^[a-z0-9_]{3,20}$/.test(name)) return json(res, 400, { error: 'Username 3-20 characters, sirf a-z 0-9 _' });
    if (!password || String(password).length < 6) return json(res, 400, { error: 'Password kam se kam 6 characters' });
    if (db.users[name]) return json(res, 409, { error: 'Ye username pehle se hai' });
    // invite gate
    let ok = false;
    if (process.env.INVITE_CODE && invite === process.env.INVITE_CODE) ok = true;
    const inv = invite && db.invites[invite];
    if (!ok && inv && inv.uses < inv.maxUses && (!inv.expires || inv.expires > Date.now())) { inv.uses++; ok = true; }
    if (!ok) return json(res, 403, { error: 'Invite code galat ya khatam. OG KOKU invite-only hai.' });
    db.users[name] = { ...hashPw(String(password)), role: 'member', banned: false, created: Date.now() };
    save();
    return json(res, 201, { ...tokens(name), user: publicUser(name) });
  }

  if (p === '/api/login' && req.method === 'POST') {
    if (rateLimited('login:' + ip, 20, 600e3)) return json(res, 429, { error: 'Bahut zyada try. 10 minute ruk jao.' });
    const { username, password } = await readBody(req);
    const name = String(username || '').trim().toLowerCase();
    const u = db.users[name];
    if (!u || !checkPw(String(password || ''), u)) return json(res, 401, { error: 'Username ya password galat' });
    if (u.banned) return json(res, 403, { error: 'Ye account band hai. Admin se baat karo.' });
    return json(res, 200, { ...tokens(name), user: publicUser(name) });
  }

  if (p === '/api/refresh' && req.method === 'POST') {
    const { refresh } = await readBody(req);
    const payload = verify(refresh, 'refresh');
    if (!payload || db.revoked.includes(payload.jti)) return json(res, 401, { error: 'Session khatam, dobara login karo' });
    const u = db.users[payload.sub];
    if (!u || u.banned) return json(res, 401, { error: 'Session khatam, dobara login karo' });
    return json(res, 200, { access: tokens(payload.sub).access, user: publicUser(payload.sub) });
  }

  if (p === '/api/logout' && req.method === 'POST') {
    const { refresh } = await readBody(req);
    const payload = verify(refresh, 'refresh');
    if (payload) { db.revoked.push(payload.jti); if (db.revoked.length > 5000) db.revoked = db.revoked.slice(-5000); save(); }
    return json(res, 200, { ok: true });
  }

  // everything below needs login
  const me = authUser(req, url);
  if (!me) return json(res, 401, { error: 'Login zaroori hai' });

  if (p === '/api/me') return json(res, 200, { user: publicUser(me.username) });
  if (p === '/api/users') return json(res, 200, { users: Object.keys(db.users).map(publicUser) });

  if (p === '/api/events') {
    res.writeHead(200, { 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-cache',
      Connection: 'keep-alive', 'Access-Control-Allow-Origin': '*' });
    const client = { res, user: me.username };
    clients.add(client);
    res.write(`event: hello\ndata: ${JSON.stringify({ online: onlineUsers() })}\n\n`);
    presence();
    const ping = setInterval(() => { try { res.write(': ping\n\n'); } catch (e) {} }, 25000);
    req.on('close', () => { clearInterval(ping); clients.delete(client); presence(); });
    return;
  }

  if (p === '/api/messages' && req.method === 'GET') {
    const chat = url.searchParams.get('chat') || 'lobby';
    if (!canSeeChat(me.username, chat)) return json(res, 403, { error: 'Ye chat tumhari nahi hai' });
    const limit = Math.min(parseInt(url.searchParams.get('limit') || '100'), 300);
    const msgs = db.messages.filter(m => m.chat === chat).slice(-limit);
    return json(res, 200, { messages: msgs });
  }

  if (p === '/api/messages' && req.method === 'POST') {
    if (rateLimited('msg:' + me.username, 60, 60e3)) return json(res, 429, { error: 'Slow karo bro, bahut message bhej diye' });
    const { chat, text, ttlSec } = await readBody(req);
    const target = chat || 'lobby';
    if (!canSeeChat(me.username, target)) return json(res, 403, { error: 'Ye chat tumhari nahi hai' });
    const clean = String(text || '').trim().slice(0, 2000);
    if (!clean) return json(res, 400, { error: 'Khali message nahi jayega' });
    const msg = { id: crypto.randomBytes(8).toString('hex'), chat: target, from: me.username,
      role: me.role, text: clean, ts: Date.now(),
      expireAt: ttlSec ? Date.now() + Math.min(ttlSec, 7 * 24 * 3600) * 1000 : null };
    db.messages.push(msg);
    if (db.messages.length > 20000) db.messages = db.messages.slice(-20000);
    save();
    const audience = target === 'lobby' ? null : target.slice(3).split(':');
    broadcast('message', msg, audience);
    return json(res, 201, { message: msg });
  }

  const delMatch = p.match(/^\/api\/messages\/([a-f0-9]+)$/);
  if (delMatch && req.method === 'DELETE') {
    const msg = db.messages.find(m => m.id === delMatch[1]);
    if (!msg) return json(res, 404, { error: 'Message nahi mila' });
    if (msg.from !== me.username && me.role === 'member') return json(res, 403, { error: 'Sirf apna message delete kar sakte ho' });
    db.messages = db.messages.filter(m => m.id !== msg.id);
    save(); broadcast('delete', { id: msg.id, chat: msg.chat });
    return json(res, 200, { ok: true });
  }

  if (p === '/api/typing' && req.method === 'POST') {
    const { chat } = await readBody(req);
    const target = chat || 'lobby';
    if (canSeeChat(me.username, target)) {
      const audience = target === 'lobby' ? null : target.slice(3).split(':').filter(u => u !== me.username);
      broadcast('typing', { chat: target, user: me.username }, audience);
    }
    return json(res, 200, { ok: true });
  }

  // for background notification polling from the APK service
  if (p === '/api/updates') {
    const since = parseInt(url.searchParams.get('since') || '0');
    const msgs = db.messages.filter(m => m.ts > since && m.from !== me.username && canSeeChat(me.username, m.chat)).slice(-20);
    return json(res, 200, { messages: msgs, now: Date.now() });
  }

  // ---- admin ----
  const isAdmin = me.role === 'admin' || me.role === 'owner';
  if (p === '/api/admin/invites' && req.method === 'POST') {
    if (!isAdmin) return json(res, 403, { error: 'Sirf admin invite bana sakta hai' });
    const { maxUses, expiresHours } = await readBody(req);
    const code = 'KOKU-' + crypto.randomBytes(4).toString('hex').toUpperCase();
    db.invites[code] = { uses: 0, maxUses: Math.max(1, Math.min(maxUses || 1, 100)),
      expires: expiresHours ? Date.now() + expiresHours * 3600e3 : null, createdBy: me.username };
    save();
    return json(res, 201, { code, ...db.invites[code] });
  }
  if (p === '/api/admin/role' && req.method === 'POST') {
    if (me.role !== 'owner') return json(res, 403, { error: 'Sirf owner role badal sakta hai' });
    const { username, role } = await readBody(req);
    const target = db.users[String(username || '').toLowerCase()];
    if (!target || !['admin', 'member', 'vip'].includes(role)) return json(res, 400, { error: 'User ya role galat' });
    target.role = role; save(); presence();
    return json(res, 200, { ok: true });
  }
  if (p === '/api/admin/ban' && req.method === 'POST') {
    if (!isAdmin) return json(res, 403, { error: 'Sirf admin ban kar sakta hai' });
    const { username, banned } = await readBody(req);
    const name = String(username || '').toLowerCase();
    const target = db.users[name];
    if (!target) return json(res, 404, { error: 'User nahi mila' });
    if (target.role === 'owner') return json(res, 403, { error: 'Owner ko ban nahi kar sakte' });
    target.banned = !!banned; save();
    if (banned) for (const c of [...clients]) if (c.user === name) { try { c.res.end(); } catch (e) {} clients.delete(c); }
    presence();
    return json(res, 200, { ok: true });
  }

  return json(res, 404, { error: 'Nahi mila' });
});

server.listen(PORT, () => console.log('OG KOKU server chal raha hai, port', PORT));
