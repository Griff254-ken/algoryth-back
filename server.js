'use strict';
/**
 * Algoryth live chat backend: customer chat (/) and support console (/admin).
 * Express + MongoDB Atlas (Mongoose, GridFS) + WebSocket.
 * Presence, typing and socket fan-out live in memory: run ONE instance.
 */
require('dotenv').config();
const http = require('http');
const path = require('path');
const crypto = require('crypto');
const express = require('express');
const mongoose = require('mongoose');
const cors = require('cors');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const multer = require('multer');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const { WebSocketServer } = require('ws');

/* ----------------------------- Configuration ----------------------------- */
const env = process.env;
for (const k of ['MONGODB_URI', 'JWT_SECRET']) {
  if (!env[k]) { console.error(`Missing ${k} in .env`); process.exit(1); }
}
if (env.JWT_SECRET.length < 32) { console.error('JWT_SECRET must be at least 32 characters'); process.exit(1); }
const PORT = Number(env.PORT) || 3000;
const PUBLIC_URL = (env.PUBLIC_URL || env.RENDER_EXTERNAL_URL || `http://localhost:${PORT}`).replace(/\/$/, '');
const ORIGINS = (env.ALLOWED_ORIGINS || '').split(',').map(s => s.trim().replace(/\/$/, '')).filter(Boolean);
const HOURS = env.BUSINESS_HOURS || '';
const AVG_REPLY = Number(env.AVG_REPLY_MINUTES) || 5;
const MAX_FILE = 10 * 1048576;
const FILE_TYPES = new Set(['image/jpeg', 'image/png', 'image/webp', 'image/gif', 'application/pdf', 'application/msword',
  'application/vnd.openxmlformats-officedocument.wordprocessingml.document', 'application/vnd.ms-excel',
  'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet', 'text/plain']);

/* --------------------------------- Models -------------------------------- */
const { Schema } = mongoose;
const Admin = mongoose.model('Admin', new Schema({
  email: { type: String, required: true, unique: true }, name: String, passwordHash: String,
  available: { type: Boolean, default: true }
}, { timestamps: true }));

const Login = mongoose.model('Login', new Schema({
  jti: { type: String, unique: true }, adminId: String,
  expiresAt: { type: Date, index: { expires: 0 } }
}));

const Session = mongoose.model('Session', new Schema({
  _id: String, tokenHash: String,
  user: { name: String, email: String, phone: String },
  topic: String,
  status: { type: String, enum: ['open', 'closed'], default: 'open' },
  priority: { type: String, enum: ['normal', 'high'], default: 'normal' },
  tags: [String],
  assignedTo: { type: Schema.Types.Mixed, default: null },
  meta: { page: String, referrer: String, userAgent: String, language: String, timezone: String },
  seq: { type: Number, default: 0 },
  unread: { type: Number, default: 0 },
  lastMessage: { type: Schema.Types.Mixed, default: null },
  updatedAt: { type: Date, default: Date.now }
}, { timestamps: { createdAt: true, updatedAt: false }, minimize: false })
  .index({ updatedAt: -1, _id: -1 }).index({ status: 1, updatedAt: -1 }));

const Message = mongoose.model('Message', new Schema({
  sessionId: { type: String, required: true }, id: { type: Number, required: true },
  clientId: String, sender: { type: String, enum: ['user', 'admin', 'system'] },
  text: { type: String, default: '' }, attachments: { type: [Schema.Types.Mixed], default: [] },
  internal: { type: Boolean, default: false },
  status: { type: String, enum: ['sent', 'delivered', 'read'], default: 'sent' }
}, { timestamps: { createdAt: true, updatedAt: false } })
  .index({ sessionId: 1, id: 1 }, { unique: true })
  .index({ sessionId: 1, sender: 1, clientId: 1 }, { unique: true, partialFilterExpression: { clientId: { $type: 'string' } } }));

const Attachment = mongoose.model('Attachment', new Schema({
  _id: String, sessionId: { type: String, index: true }, by: String,
  fileId: Schema.Types.ObjectId, name: String, size: Number, type: String
}, { timestamps: true }));

const Canned = mongoose.model('Canned', new Schema({ title: String, text: String, order: Number }));

const CANNED = [
  ['Greeting', 'Hi {{name}}, thanks for contacting Algoryth. This is {{agent}}. How can I help today?'],
  ['Request project details', 'Could you tell me a bit more about the project: what it needs to do, who it is for, and roughly when you would like to launch?'],
  ['Website / app scope', 'To scope this properly I need a few more details: which platforms (web, Android, iOS), and what are the main features you need?'],
  ['AI / data project', 'Happy to help with AI. What problem do you want to solve, what data or inputs do you have, and what does success look like for you?'],
  ['Please hold', 'Thanks {{name}}, give me a moment while I look into that for you.'],
  ['Follow up by email', "I'll send the details to {{email}} shortly. Is there anything else I can help with?"],
  ['Closing', 'Thanks for chatting with Algoryth, {{name}}. If you need anything else, just start a new chat any time.']
];

/* -------------------------------- Helpers -------------------------------- */
class HttpError extends Error { constructor(status, message) { super(message); this.status = status; } }
const fail = (status, message) => { throw new HttpError(status, message); };
const wrap = fn => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);
const str = (v, max) => (typeof v === 'string' ? v.replace(/\0/g, '').trim().slice(0, max) : '');
const sha = v => crypto.createHash('sha256').update(v).digest('hex');
const rid = (p, n = 12) => p + crypto.randomBytes(n).toString('hex');
const escapeRe = s => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
const safeEqual = (a, b) => { const x = Buffer.from(a), y = Buffer.from(b); return x.length === y.length && crypto.timingSafeEqual(x, y); };
const bearer = req => (/^Bearer (.+)$/.exec(req.headers.authorization || '') || [])[1] || '';
const originAllowed = o => !o || o === PUBLIC_URL || ORIGINS.includes('*') || ORIGINS.includes(o);

// File links work in <img> and <a> without headers: each carries an unguessable HMAC.
const fileSig = id => crypto.createHmac('sha256', env.JWT_SECRET).update('file:' + id).digest('base64url');
const attView = a => ({ id: a.id, name: a.name, size: a.size, type: a.type, url: `${PUBLIC_URL}/files/${a.id}/${fileSig(a.id)}` });

const msgView = (m, forAdmin) => ({
  id: m.id, clientId: m.clientId || undefined, sender: m.sender, text: m.text,
  attachments: (m.attachments || []).map(attView), createdAt: new Date(m.createdAt).toISOString(), status: m.status,
  ...(forAdmin ? { internal: !!m.internal } : {})
});

// Serialises writes per conversation so message ids become visible in order.
const locks = new Map();
function withLock(key, fn) {
  const run = (locks.get(key) || Promise.resolve()).then(fn);
  const tail = run.catch(() => {}).then(() => { if (locks.get(key) === tail) locks.delete(key); });
  locks.set(key, tail);
  return run;
}

/* ---------------------------- Realtime registry --------------------------- */
const visitorSockets = new Map();   // sessionId -> Set<ws>
const adminSockets = new Set();
const visitorSeen = new Map();      // sessionId -> ms (polling fallback)
const adminState = new Map();       // adminId -> { available, seen }
const typing = new Map();           // "user:<sid>" | "admin:<sid>" -> timeout

const send = (ws, data) => { if (ws.readyState === 1) ws.send(JSON.stringify(data)); };
const toVisitor = (sid, data) => (visitorSockets.get(sid) || []).forEach(ws => send(ws, data));
const toAdmins = data => adminSockets.forEach(ws => send(ws, data));
const visitorOnline = sid => visitorSockets.has(sid) || Date.now() - (visitorSeen.get(sid) || 0) < 20000;
const teamOnline = () => [...adminState].some(([id, a]) =>
  a.available && (Date.now() - a.seen < 30000 || [...adminSockets].some(ws => ws.adminId === id)));

let lastTeam = false;
const lastVisitor = new Map();
function publishPresence() {
  const team = teamOnline();
  if (team !== lastTeam) { lastTeam = team; visitorSockets.forEach((_, sid) => toVisitor(sid, { type: 'presence', online: team })); }
  for (const sid of new Set([...visitorSeen.keys(), ...visitorSockets.keys(), ...lastVisitor.keys()])) {
    const on = visitorOnline(sid);
    if (on !== !!lastVisitor.get(sid)) toAdmins({ type: 'presence', sessionId: sid, online: on });
    if (on) lastVisitor.set(sid, true); else { lastVisitor.delete(sid); visitorSeen.delete(sid); }
  }
}
function touchAdmin(id) { const a = adminState.get(id); if (a) a.seen = Date.now(); }
function touchVisitor(sid) { visitorSeen.set(sid, Date.now()); publishPresence(); }

function setTyping(who, sid, on) {
  const key = `${who}:${sid}`;
  const was = typing.has(key);
  clearTimeout(typing.get(key)); typing.delete(key);
  if (on) typing.set(key, setTimeout(() => setTyping(who, sid, false), 6000));
  if (was === on) return;
  if (who === 'user') toAdmins({ type: 'typing', sessionId: sid, typing: on });
  else toVisitor(sid, { type: 'typing', typing: on });
}

const sessionView = s => ({
  id: s._id, user: s.user, topic: s.topic, status: s.status,
  createdAt: s.createdAt, updatedAt: s.updatedAt, lastMessage: s.lastMessage, unread: s.unread,
  online: visitorOnline(s._id), typing: typing.has('user:' + s._id),
  assignedTo: s.assignedTo, priority: s.priority, tags: s.tags, meta: s.meta
});
const publishSession = s => toAdmins({ type: 'session', session: sessionView(s) });

/* ------------------------------ Chat services ----------------------------- */
// Moves messages from one side forward: sent -> delivered -> read.
async function advance(sid, sender, status, upTo) {
  const filter = { sessionId: sid, sender, internal: false, status: { $in: status === 'read' ? ['sent', 'delivered'] : ['sent'] } };
  if (upTo != null) filter.id = { $lte: upTo };
  const rows = await Message.find(filter).select('id clientId').lean();
  if (!rows.length) return;
  await Message.updateMany({ ...filter, id: { $in: rows.map(r => r.id) } }, { $set: { status } });
  for (const r of rows) {
    const ev = { type: 'status', id: r.id, clientId: r.clientId, status };
    if (sender === 'user') toVisitor(sid, ev); else toAdmins({ ...ev, sessionId: sid });
  }
}

function postMessage(sid, { sender, text, clientId, attachmentIds = [], internal = false }, { announce = true } = {}) {
  return withLock(sid, async () => {
    if (clientId) {
      const dup = await Message.findOne({ sessionId: sid, sender, clientId }).lean();
      if (dup) return dup;
    }
    let attachments = [];
    if (attachmentIds.length) {
      // Only files uploaded to this conversation by the same side; client URLs are ignored.
      const found = await Attachment.find({ _id: { $in: attachmentIds }, sessionId: sid, by: sender }).lean();
      if (found.length !== new Set(attachmentIds).size) fail(400, 'Unknown attachment');
      attachments = found.map(a => ({ id: a._id, name: a.name, size: a.size, type: a.type }));
    }
    if (!text && !attachments.length) fail(400, 'Message is empty');
    const s = await Session.findOneAndUpdate({ _id: sid, status: 'open' }, { $inc: { seq: 1 } }, { new: true }).lean();
    if (!s) fail(sender === 'admin' ? 409 : 410, 'Conversation is closed');
    const m = (await Message.create({ sessionId: sid, id: s.seq, clientId: clientId || undefined, sender, text, attachments, internal })).toObject();
    const update = { $set: { updatedAt: m.createdAt, lastMessage: { text: text.slice(0, 200), sender, internal, hasAttachment: attachments.length > 0, createdAt: m.createdAt } } };
    if (sender === 'user') update.$inc = { unread: 1 };
    await Session.updateOne({ _id: sid }, update);
    if (announce) {
      toAdmins({ type: 'message', sessionId: sid, message: msgView(m, true) });
      if (!internal) toVisitor(sid, { type: 'message', message: msgView(m, false) });
    }
    if (sender !== 'system') setTyping(sender, sid, false);
    return m;
  });
}

async function listMessages(sid, after, forAdmin) {
  const base = { sessionId: sid, ...(forAdmin ? {} : { internal: false }) };
  const rows = after > 0
    ? await Message.find({ ...base, id: { $gt: after } }).sort({ id: 1 }).limit(500).lean()
    : (await Message.find(base).sort({ id: -1 }).limit(500).lean()).reverse();
  const own = after > 0
    ? await Message.find({ ...base, sender: forAdmin ? 'admin' : 'user', id: { $lte: after } }).sort({ id: -1 }).limit(100).select('id status').lean()
    : [];
  return { messages: rows.map(m => msgView(m, forAdmin)), updates: own.map(m => ({ id: m.id, status: m.status })) };
}

async function closeSession(sid) {
  const s = await Session.findByIdAndUpdate(sid, { $set: { status: 'closed', updatedAt: new Date() } }, { new: true }).lean();
  setTyping('user', sid, false); setTyping('admin', sid, false);
  toVisitor(sid, { type: 'closed' });
  toAdmins({ type: 'closed', sessionId: sid });
  publishSession(s);
  return s;
}

/* --------------------------------- Uploads -------------------------------- */
const upload = multer({ storage: multer.memoryStorage(), limits: { fileSize: MAX_FILE, files: 1, fields: 0 } }).single('file');

// The declared type must agree with the file's first bytes.
function contentMatches(buf, type) {
  const hex = buf.subarray(0, 12).toString('hex');
  if (type === 'image/jpeg') return hex.startsWith('ffd8ff');
  if (type === 'image/png') return hex.startsWith('89504e470d0a1a0a');
  if (type === 'image/gif') return hex.startsWith('47494638');
  if (type === 'image/webp') return hex.startsWith('52494646') && hex.slice(16) === '57454250';
  if (type === 'application/pdf') return hex.startsWith('25504446');
  if (type === 'application/msword' || type === 'application/vnd.ms-excel') return hex.startsWith('d0cf11e0');
  if (type.startsWith('application/vnd.openxmlformats')) return hex.startsWith('504b0304');
  return type === 'text/plain' && !buf.includes(0);
}
const bucket = () => new mongoose.mongo.GridFSBucket(mongoose.connection.db, { bucketName: 'uploads' });

async function saveUpload(req, by) {
  const f = req.file;
  if (!f) fail(400, 'No file received');
  if (!FILE_TYPES.has(f.mimetype) || !contentMatches(f.buffer, f.mimetype)) fail(415, 'Unsupported file type');
  const name = str(Buffer.from(f.originalname, 'latin1').toString('utf8').replace(/[\\/\r\n"]/g, '_'), 180) || 'file';
  const stream = bucket().openUploadStream(name);
  await new Promise((ok, no) => stream.once('finish', ok).once('error', no).end(f.buffer));
  const a = await Attachment.create({ _id: rid('att_'), sessionId: req.chat._id, by, fileId: stream.id, name, size: f.size, type: f.mimetype });
  return attView({ id: a._id, name, size: f.size, type: f.mimetype });
}

/* ------------------------------ Authentication ---------------------------- */
async function checkVisitor(sid, token) {
  const s = await Session.findById(String(sid)).lean();
  if (!s) fail(404, 'Session not found');
  if (!token || !safeEqual(sha(token), s.tokenHash)) fail(401, 'Unauthorized');
  return s;
}
async function checkAdmin(token) {
  let p;
  try { p = jwt.verify(token, env.JWT_SECRET, { algorithms: ['HS256'] }); } catch { fail(401, 'Session expired'); }
  if (!(await Login.exists({ jti: p.jti }))) fail(401, 'Session expired');
  const a = await Admin.findById(p.sub).lean();
  if (!a) fail(401, 'Session expired');
  const id = String(a._id);
  if (!adminState.has(id)) adminState.set(id, { available: a.available, seen: Date.now() });
  return { admin: { id, name: a.name, email: a.email }, jti: p.jti };
}
const visitorAuth = wrap(async (req, _res, next) => { req.chat = await checkVisitor(req.params.id, bearer(req)); touchVisitor(req.chat._id); next(); });
const adminAuth = wrap(async (req, _res, next) => { Object.assign(req, await checkAdmin(bearer(req))); touchAdmin(req.admin.id); next(); });
const loadChat = wrap(async (req, _res, next) => { req.chat = await Session.findById(String(req.params.id)).lean(); if (!req.chat) fail(404, 'Conversation not found'); next(); });
const mustBeOpen = (req, _res, next) => next(req.chat.status === 'open' ? undefined : new HttpError(410, 'Session closed'));

const limit = (max, windowMs = 60000, extra = {}) => rateLimit({ windowMs, max, standardHeaders: true, legacyHeaders: false, message: { error: 'Too many requests' }, ...extra });

const readBody = (req, maxText) => ({
  text: str(req.body.text, maxText),
  clientId: str(req.body.clientId, 80),
  attachmentIds: (Array.isArray(req.body.attachments) ? req.body.attachments.slice(0, 5) : []).map(a => str(a && a.id, 60)).filter(Boolean)
});

/* ----------------------------------- App ---------------------------------- */
const app = express();
app.set('trust proxy', 1);
app.disable('x-powered-by');
// CSP is off because both frontends rely on inline scripts and styles.
app.use(helmet({ contentSecurityPolicy: false, crossOriginResourcePolicy: { policy: 'cross-origin' } }));
app.use(['/api', '/files'], cors({ origin: (o, cb) => cb(null, originAllowed(o)), credentials: true, maxAge: 86400 }));
app.use(express.json({ limit: '64kb' }));
app.use('/api', (req, res, next) => { res.set('Cache-Control', 'no-store'); req.body = req.body || {}; next(); });
app.use('/api', limit(600));

app.get('/healthz', (_req, res) => { const ok = mongoose.connection.readyState === 1; res.status(ok ? 200 : 503).json({ ok }); });

/* ------------------------------ Customer API ------------------------------ */
const chat = express.Router();
chat.get('/status', (_req, res) => res.json({ online: teamOnline(), avgReplyMinutes: AVG_REPLY, hours: HOURS }));

chat.post('/sessions', limit(10, 10 * 60000), wrap(async (req, res) => {
  const b = req.body, meta = b.meta || {};
  const user = { name: str(b.name, 80), email: str(b.email, 160).toLowerCase(), phone: str(b.phone, 30) };
  const topic = str(b.topic, 80);
  if (user.name.length < 2 || !/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(user.email) || !topic) fail(400, 'Name, valid email and topic are required');
  const token = crypto.randomBytes(32).toString('base64url');
  const sid = rid('sess_');
  await Session.create({
    _id: sid, tokenHash: sha(token), user, topic,
    meta: { page: str(meta.page, 500), referrer: str(meta.referrer, 500), userAgent: str(meta.userAgent, 400), language: str(meta.language, 20), timezone: str(meta.timezone, 60) }
  });
  const first = str(b.message, 2000);
  if (first) await postMessage(sid, { sender: 'user', text: first }, { announce: false });
  await postMessage(sid, { sender: 'system', text: `Thanks ${user.name.split(/\s+/)[0]}, we received your request. A member of the team will reply here.` }, { announce: false });
  visitorSeen.set(sid, Date.now()); lastVisitor.set(sid, true);
  publishSession(await Session.findById(sid).lean());
  const { messages } = await listMessages(sid, 0, false);
  res.status(201).json({ sessionId: sid, token, admin: { name: 'Algoryth Team', online: teamOnline() }, messages });
}));

chat.get('/sessions/:id/messages', visitorAuth, wrap(async (req, res) => {
  const sid = req.chat._id;
  await advance(sid, 'admin', 'delivered');
  const r = await listMessages(sid, Number(req.query.after) || 0, false);
  res.json({ ...r, admin: { online: teamOnline(), typing: typing.has('admin:' + sid) }, closed: req.chat.status === 'closed' });
}));

chat.post('/sessions/:id/messages', visitorAuth, mustBeOpen, limit(30, 60000, { keyGenerator: req => req.chat._id }), wrap(async (req, res) => {
  const m = await postMessage(req.chat._id, { sender: 'user', ...readBody(req, 2000) });
  if (adminSockets.size && m.status === 'sent') { await advance(req.chat._id, 'user', 'delivered'); m.status = 'delivered'; }
  res.json({ message: msgView(m, false) });
}));

chat.post('/sessions/:id/attachments', visitorAuth, mustBeOpen, limit(20, 10 * 60000), upload,
  wrap(async (req, res) => res.json({ attachment: await saveUpload(req, 'user') })));

chat.post('/sessions/:id/typing', visitorAuth, mustBeOpen, (req, res) => { setTyping('user', req.chat._id, req.body.typing === true); res.json({ ok: true }); });

chat.post('/sessions/:id/read', visitorAuth, wrap(async (req, res) => {
  await advance(req.chat._id, 'admin', 'read', Number(req.body.upToId) || 0);
  res.json({ ok: true });
}));

chat.post('/sessions/:id/close', visitorAuth, wrap(async (req, res) => {
  if (req.chat.status === 'open') await closeSession(req.chat._id);
  res.json({ ok: true });
}));
app.use('/api/chat', chat);

/* -------------------------------- Admin API ------------------------------- */
const admin = express.Router();
const DUMMY_HASH = bcrypt.hashSync('timing-equaliser', 12);

admin.post('/login', limit(10, 15 * 60000, { skipSuccessfulRequests: true }), wrap(async (req, res) => {
  const email = str(req.body.email, 160).toLowerCase();
  const password = typeof req.body.password === 'string' ? req.body.password.slice(0, 200) : '';
  const a = await Admin.findOne({ email }).lean();
  const ok = await bcrypt.compare(password, a ? a.passwordHash : DUMMY_HASH);
  if (!a || !ok) fail(401, 'Invalid email or password.');
  const jti = rid('', 16), ttl = req.body.remember ? 30 * 86400 : 12 * 3600, id = String(a._id);
  await Login.create({ jti, adminId: id, expiresAt: new Date(Date.now() + ttl * 1000) });
  res.json({ token: jwt.sign({ sub: id, jti }, env.JWT_SECRET, { algorithm: 'HS256', expiresIn: ttl }), admin: { id, name: a.name, email: a.email } });
}));

admin.use(adminAuth);

admin.post('/logout', wrap(async (req, res) => {
  await Login.deleteOne({ jti: req.jti });
  adminSockets.forEach(ws => { if (ws.jti === req.jti) ws.close(4401, 'Logged out'); });
  res.json({ ok: true });
}));
admin.get('/me', (req, res) => res.json({ admin: req.admin }));
admin.post('/presence', wrap(async (req, res) => {
  const available = req.body.online === true;
  adminState.set(req.admin.id, { available, seen: Date.now() });
  await Admin.updateOne({ _id: req.admin.id }, { $set: { available } });
  publishPresence();
  res.json({ ok: true });
}));
admin.get('/canned-replies', wrap(async (_req, res) => {
  const rows = await Canned.find().sort({ order: 1 }).lean();
  res.json({ replies: rows.map(r => ({ id: String(r._id), title: r.title, text: r.text })) });
}));

admin.get('/sessions', wrap(async (req, res) => {
  const size = Math.min(Math.max(parseInt(req.query.limit, 10) || 50, 1), 100);
  const and = [];
  if (['open', 'closed'].includes(req.query.status)) and.push({ status: req.query.status });
  const q = str(req.query.q, 80);
  if (q) {
    const re = new RegExp(escapeRe(q), 'i');
    and.push({ $or: ['user.name', 'user.email', 'user.phone', 'topic', 'tags', 'lastMessage.text'].map(f => ({ [f]: re })) });
  }
  if (req.query.cursor) {
    const [t, id] = Buffer.from(str(req.query.cursor, 200), 'base64url').toString().split('|');
    const at = new Date(t);
    if (!id || Number.isNaN(at.getTime())) fail(400, 'Bad cursor');
    and.push({ $or: [{ updatedAt: { $lt: at } }, { updatedAt: at, _id: { $lt: id } }] });
  }
  const rows = await Session.find(and.length ? { $and: and } : {}).sort({ updatedAt: -1, _id: -1 }).limit(size + 1).lean();
  const page = rows.slice(0, size), last = page[page.length - 1];
  res.json({ sessions: page.map(sessionView), nextCursor: rows.length > size ? Buffer.from(`${new Date(last.updatedAt).toISOString()}|${last._id}`).toString('base64url') : null });
}));

admin.get('/sessions/:id', loadChat, (req, res) => res.json({ session: sessionView(req.chat) }));

async function patchSession(id, set) {
  const s = await Session.findByIdAndUpdate(id, { $set: set }, { new: true }).lean();
  publishSession(s);
  return { session: sessionView(s) };
}
admin.patch('/sessions/:id', loadChat, wrap(async (req, res) => {
  const set = {}, { priority, tags } = req.body;
  if (priority !== undefined) { if (!['normal', 'high'].includes(priority)) fail(400, 'Bad priority'); set.priority = priority; }
  if (tags !== undefined) { if (!Array.isArray(tags)) fail(400, 'Bad tags'); set.tags = [...new Set(tags.map(t => str(t, 24).toLowerCase()).filter(Boolean))].slice(0, 12); }
  res.json(await patchSession(req.chat._id, set));
}));
admin.post('/sessions/:id/assign', loadChat, wrap(async (req, res) => {
  let assignedTo = null;
  if (req.body.adminId) {
    const a = mongoose.isValidObjectId(req.body.adminId) && await Admin.findById(String(req.body.adminId)).lean();
    if (!a) fail(400, 'Unknown admin');
    assignedTo = { id: String(a._id), name: a.name };
  }
  res.json(await patchSession(req.chat._id, { assignedTo }));
}));
admin.post('/sessions/:id/close', loadChat, wrap(async (req, res) => res.json({ session: sessionView(await closeSession(req.chat._id)) })));
admin.post('/sessions/:id/reopen', loadChat, wrap(async (req, res) => res.json(await patchSession(req.chat._id, { status: 'open', updatedAt: new Date() }))));

admin.get('/sessions/:id/messages', loadChat, wrap(async (req, res) => {
  const sid = req.chat._id;
  await advance(sid, 'user', 'delivered');
  const r = await listMessages(sid, Number(req.query.after) || 0, true);
  res.json({ ...r, customer: { online: visitorOnline(sid), typing: typing.has('user:' + sid) }, closed: req.chat.status === 'closed' });
}));
admin.post('/sessions/:id/messages', loadChat, wrap(async (req, res) => {
  const internal = req.body.internal === true;
  let m = await postMessage(req.chat._id, { sender: 'admin', internal, ...readBody(req, 4000) });
  if (!internal && m.status === 'sent' && visitorSockets.has(req.chat._id)) { await advance(req.chat._id, 'admin', 'delivered'); m = { ...m, status: 'delivered' }; }
  res.json({ message: msgView(m, true) });
}));
admin.post('/sessions/:id/attachments', loadChat, mustBeOpen, upload, wrap(async (req, res) => res.json({ attachment: await saveUpload(req, 'admin') })));
admin.post('/sessions/:id/typing', loadChat, (req, res) => { setTyping('admin', req.chat._id, req.body.typing === true && req.chat.status === 'open'); res.json({ ok: true }); });
admin.post('/sessions/:id/read', loadChat, wrap(async (req, res) => {
  const upTo = Number(req.body.upToId) || 0, sid = req.chat._id;
  await advance(sid, 'user', 'read', upTo);
  await withLock(sid, async () => {
    const unread = await Message.countDocuments({ sessionId: sid, sender: 'user', id: { $gt: upTo } });
    const before = await Session.findById(sid).lean();
    if (before.unread !== unread) await patchSession(sid, { unread });
  });
  res.json({ ok: true });
}));
app.use('/api/admin', admin);

/* ------------------------------ Files and pages --------------------------- */
app.get('/files/:id/:sig', wrap(async (req, res, next) => {
  if (!safeEqual(req.params.sig, fileSig(req.params.id))) fail(404, 'Not found');
  const a = await Attachment.findById(req.params.id).lean();
  if (!a) fail(404, 'Not found');
  const disposition = a.type.startsWith('image/') ? 'inline' : 'attachment';
  res.set({ 'Content-Type': a.type, 'Content-Length': a.size, 'Cache-Control': 'private, max-age=86400', 'Content-Disposition': `${disposition}; filename*=UTF-8''${encodeURIComponent(a.name)}` });
  bucket().openDownloadStream(a.fileId).once('error', next).pipe(res);
}));
const page = file => (_req, res) => res.sendFile(path.join(__dirname, 'public', file));
app.get('/', page('index.html'));
app.get(['/admin', '/admin.html'], page('admin.html'));

app.use((_req, res) => res.status(404).json({ error: 'Not found' }));
app.use((err, _req, res, next) => {
  if (res.headersSent) return next(err);
  let status = err.status || err.statusCode || 500;
  if (err instanceof multer.MulterError) status = err.code === 'LIMIT_FILE_SIZE' ? 413 : 400;
  if (status >= 500) console.error(err);
  res.status(status).json({ error: status >= 500 ? 'Something went wrong' : err.message });
});

/* -------------------------------- WebSocket ------------------------------- */
const server = http.createServer(app);
const wss = new WebSocketServer({ noServer: true, maxPayload: 4096 });

server.on('upgrade', async (req, socket, head) => {
  socket.on('error', () => {});
  try {
    const url = new URL(req.url, 'http://x');
    if (!originAllowed(req.headers.origin)) fail(403, 'Forbidden');
    const token = url.searchParams.get('token') || '';
    let ctx;
    if (url.pathname === '/ws/chat') {
      const s = await checkVisitor(url.searchParams.get('sessionId'), token);
      if (s.status !== 'open') fail(410, 'Closed');
      ctx = { sid: s._id };
    } else if (url.pathname === '/ws/admin') {
      const a = await checkAdmin(token);
      ctx = { adminId: a.admin.id, jti: a.jti };
    } else fail(404, 'Not found');
    wss.handleUpgrade(req, socket, head, ws => onSocket(Object.assign(ws, ctx)));
  } catch (e) {
    socket.end(`HTTP/1.1 ${e.status || 500} Error\r\nConnection: close\r\n\r\n`);
  }
});

function onSocket(ws) {
  ws.alive = true;
  if (ws.sid) {
    if (!visitorSockets.has(ws.sid)) visitorSockets.set(ws.sid, new Set());
    visitorSockets.get(ws.sid).add(ws);
    send(ws, { type: 'presence', online: teamOnline() });
    advance(ws.sid, 'admin', 'delivered').catch(console.error);
  } else { adminSockets.add(ws); touchAdmin(ws.adminId); }
  publishPresence();
  const alive = () => { ws.alive = true; if (ws.sid) visitorSeen.set(ws.sid, Date.now()); else touchAdmin(ws.adminId); };
  ws.on('pong', alive);
  ws.on('message', alive);
  ws.on('error', () => {});
  ws.on('close', () => {
    if (ws.sid) {
      const set = visitorSockets.get(ws.sid);
      if (set) { set.delete(ws); if (!set.size) visitorSockets.delete(ws.sid); }
    } else { adminSockets.delete(ws); touchAdmin(ws.adminId); }
  });
}

/* ------------------------------ Start and stop ---------------------------- */
async function seed() {
  const email = str(env.ADMIN_EMAIL, 160).toLowerCase(), password = env.ADMIN_PASSWORD || '';
  if (email && !(await Admin.exists({ email }))) {
    if (password.length < 10) throw new Error('ADMIN_PASSWORD must be at least 10 characters');
    await Admin.create({ email, name: env.ADMIN_NAME || 'Support', passwordHash: await bcrypt.hash(password, 12) });
    console.log('Created admin', email);
  }
  if (!(await Admin.exists({}))) throw new Error('No admin account: set ADMIN_EMAIL and ADMIN_PASSWORD');
  if (!(await Canned.countDocuments())) await Canned.insertMany(CANNED.map(([title, text], order) => ({ title, text, order })));
}

async function main() {
  await mongoose.connect(env.MONGODB_URI, { serverSelectionTimeoutMS: 10000 });
  await Promise.all([Admin, Login, Session, Message, Attachment, Canned].map(m => m.init()));
  await seed();
  setInterval(publishPresence, 5000).unref();
  setInterval(() => wss.clients.forEach(ws => { if (!ws.alive) return ws.terminate(); ws.alive = false; ws.ping(); }), 30000).unref();
  server.listen(PORT, () => console.log(`Algoryth chat on ${PUBLIC_URL} (admin: ${PUBLIC_URL}/admin)`));
}

function shutdown() {
  wss.clients.forEach(ws => ws.close(1001, 'Server restarting'));
  server.close(() => mongoose.disconnect().finally(() => process.exit(0)));
  setTimeout(() => process.exit(0), 8000).unref();
}
process.on('SIGTERM', shutdown);
process.on('SIGINT', shutdown);
main().catch(e => { console.error('Startup failed:', e.message); process.exit(1); });
