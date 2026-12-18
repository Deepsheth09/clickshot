// Dropline: accounts, friends and friends-only chat. Built by @DeepSheth
const express = require('express');
const http = require('http');
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');
const { Server } = require('socket.io');

const app = express();
app.set('trust proxy', 1);
const server = http.createServer(app);
const io = new Server(server, { maxHttpBufferSize: 1e6 });
app.use(express.json({ limit: '10kb' }));
app.use(express.static(path.join(__dirname, 'public'), {
  setHeaders: (res, p) => {
    if (p.endsWith('.webmanifest')) res.type('application/manifest+json');
    if (p.endsWith('sw.js')) res.setHeader('Cache-Control', 'no-cache');
  }
}));
app.get('/health', (_req, res) => res.send('ok'));

/* ---------- storage: MongoDB if MONGODB_URI is set, otherwise a local file ---------- */
const FILE = process.env.DATA_FILE || path.join(__dirname, 'data.json');
let db = { users: {}, friends: {}, reqs: {}, msgs: {}, secret: crypto.randomBytes(32).toString('hex') };
let col = null, dirty = false, timer = null;
async function load() {
  if (process.env.MONGODB_URI) {
    const { MongoClient } = require('mongodb');
    const client = new MongoClient(process.env.MONGODB_URI);
    await client.connect();
    col = client.db(process.env.MONGODB_DB || 'dropline').collection('state');
    const d = await col.findOne({ _id: 'state' });
    if (d) Object.assign(db, d.data);
  } else if (fs.existsSync(FILE)) Object.assign(db, JSON.parse(fs.readFileSync(FILE, 'utf8')));
  console.log(col ? 'Storage: MongoDB' : 'Storage: local file (wiped on Render restarts, set MONGODB_URI)');
}
async function flush() {
  if (!dirty) return; dirty = false;
  try {
    if (col) await col.replaceOne({ _id: 'state' }, { _id: 'state', data: db }, { upsert: true });
    else fs.writeFileSync(FILE, JSON.stringify(db));
  } catch (e) { console.error('save failed:', e.message); dirty = true; }
}
const save = () => { dirty = true; clearTimeout(timer); timer = setTimeout(flush, 800); };
process.on('SIGTERM', async () => { await flush(); process.exit(0); });

/* ---------- auth ---------- */
const hash = (p, salt = crypto.randomBytes(16).toString('hex')) => salt + ':' + crypto.scryptSync(p, salt, 32).toString('hex');
const same = (a, b) => a.length === b.length && crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b));
const checkPw = (p, h) => same(hash(p, h.split(':')[0]), h);
const mac = b => crypto.createHmac('sha256', db.secret).update(b).digest('hex');
const sign = id => { const b = id + '.' + (Date.now() + 30 * 864e5); return b + '.' + mac(b); };
const verify = t => { const p = String(t || '').split('.'); return p.length === 3 && same(mac(p[0] + '.' + p[1]), p[2]) && +p[1] > Date.now() ? p[0] : null; };

const WINDOW = 10 * 60 * 1000, MAX_FAILS = 10, fails = new Map();
const blocked = ip => { const f = fails.get(ip); return !!f && Date.now() - f.t < WINDOW && f.n >= MAX_FAILS; };
const miss = ip => { const f = fails.get(ip); if (!f || Date.now() - f.t > WINDOW) fails.set(ip, { n: 1, t: Date.now() }); else f.n++; };
setInterval(() => { const n = Date.now(); for (const [k, v] of fails) if (n - v.t > WINDOW) fails.delete(k); }, WINDOW).unref();

app.post('/api/register', (req, res) => {
  const id = String(req.body.id || '').trim().toLowerCase().replace(/^@/, '');
  const name = String(req.body.name || '').trim().slice(0, 30), pw = String(req.body.password || '');
  if (!/^[a-z0-9_]{3,20}$/.test(id)) return res.status(400).json({ error: 'ID must be 3 to 20 letters, numbers or underscores.' });
  if (!name) return res.status(400).json({ error: 'Please enter a display name.' });
  if (pw.length < 6 || pw.length > 100) return res.status(400).json({ error: 'Password must be at least 6 characters.' });
  if (db.users[id]) return res.status(409).json({ error: 'That ID is already taken.' });
  db.users[id] = { id, name, pass: hash(pw), created: Date.now() };
  db.friends[id] = []; db.reqs[id] = []; save();
  res.json({ token: sign(id) });
});
app.post('/api/login', (req, res) => {
  if (blocked(req.ip)) return res.status(429).json({ error: 'Too many failed attempts. Try again in a few minutes.' });
  const id = String(req.body.id || '').trim().toLowerCase().replace(/^@/, ''), u = db.users[id];
  if (!u || !checkPw(String(req.body.password || ''), u.pass)) { miss(req.ip); return res.status(401).json({ error: 'Wrong ID or password.' }); }
  res.json({ token: sign(id) });
});

/* ---------- helpers ---------- */
const pub = id => ({ id, name: db.users[id].name });
const online = id => (io.sockets.adapter.rooms.get('u:' + id) || { size: 0 }).size > 0;
const key = (a, b) => [a, b].sort().join('|');
const friends = (a, b) => !!db.friends[a] && db.friends[a].includes(b);
const state = id => ({
  friends: db.friends[id].map(f => ({ ...pub(f), online: online(f) })),
  incoming: db.reqs[id].map(pub),
  outgoing: Object.keys(db.reqs).filter(t => db.reqs[t].includes(id)).map(pub)
});
const push = id => io.to('u:' + id).emit('state', state(id));
const link = (a, b) => {
  for (const [x, y] of [[a, b], [b, a]]) {
    db.reqs[x] = db.reqs[x].filter(i => i !== y);
    if (!db.friends[x].includes(y)) db.friends[x].push(y);
  }
};

/* ---------- realtime ---------- */
io.use((s, next) => {
  const id = verify(s.handshake.auth && s.handshake.auth.token);
  if (!id || !db.users[id]) return next(new Error('auth'));
  s.data.id = id; next();
});
io.on('connection', s => {
  const me = s.data.id;
  s.join('u:' + me);
  s.emit('me', pub(me)); s.emit('state', state(me));
  db.friends[me].forEach(f => io.to('u:' + f).emit('presence', { id: me, online: true }));

  s.on('search', (q, ack) => {
    if (typeof ack !== 'function') return;
    q = String(q || '').toLowerCase().replace(/^@/, '').trim().slice(0, 20);
    if (!q) return ack([]);
    const hits = Object.keys(db.users).filter(id => id !== me && id.includes(q))
      .sort((a, b) => (b.startsWith(q) - a.startsWith(q)) || a.length - b.length).slice(0, 10);
    ack(hits.map(id => ({ ...pub(id), rel: friends(me, id) ? 'friend' : db.reqs[id].includes(me) ? 'sent' : db.reqs[me].includes(id) ? 'received' : 'none' })));
  });
  s.on('req', to => {
    if (!db.users[to] || to === me || friends(me, to)) return;
    if (db.reqs[me].includes(to)) link(me, to);            // they already asked me: become friends
    else if (!db.reqs[to].includes(me)) db.reqs[to].push(me);
    save(); push(me); push(to);
  });
  s.on('accept', from => { if (!db.reqs[me].includes(from)) return; link(me, from); save(); push(me); push(from); });
  s.on('decline', from => { db.reqs[me] = db.reqs[me].filter(i => i !== from); save(); push(me); push(from); });
  s.on('cancel', to => { if (!db.reqs[to]) return; db.reqs[to] = db.reqs[to].filter(i => i !== me); save(); push(me); push(to); });
  s.on('unfriend', id => {
    if (!friends(me, id)) return;
    db.friends[me] = db.friends[me].filter(i => i !== id); db.friends[id] = db.friends[id].filter(i => i !== me);
    delete db.msgs[key(me, id)]; save(); push(me); push(id);
  });
  s.on('rename', name => {
    name = String(name || '').trim().slice(0, 30); if (!name) return;
    db.users[me].name = name; save();
    io.to('u:' + me).emit('me', pub(me)); push(me); db.friends[me].forEach(push);
  });
  s.on('history', (id, ack) => {
    if (typeof ack !== 'function') return;
    ack(friends(me, id) ? { msgs: db.msgs[key(me, id)] || [] } : { error: 'You can only chat with friends.' });
  });
  s.on('msg', d => {
    if (!d || typeof d.text !== 'string' || !friends(me, d.to)) return;       // friends only
    const text = d.text.trim().slice(0, 5000); if (!text) return;
    const m = { from: me, to: d.to, text, ts: Date.now() }, k = key(me, d.to);
    (db.msgs[k] = db.msgs[k] || []).push(m);
    if (db.msgs[k].length > 200) db.msgs[k].shift();
    save(); io.to('u:' + me).to('u:' + d.to).emit('msg', m);
  });
  s.on('typing', d => { if (d && friends(me, d.to)) io.to('u:' + d.to).emit('typing', { from: me, on: !!d.on }); });
  s.on('disconnect', () => { if (!online(me)) db.friends[me].forEach(f => io.to('u:' + f).emit('presence', { id: me, online: false })); });
});

const PORT = process.env.PORT || 3000;
load().then(() => server.listen(PORT, () => console.log('Dropline running on port ' + PORT)))
  .catch(e => { console.error('Startup failed:', e.message); process.exit(1); });
