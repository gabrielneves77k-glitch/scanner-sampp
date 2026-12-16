const http = require('http'), fs = require('fs'), path = require('path'), crypto = require('crypto');
const PORT = process.env.PORT || 3000;
const DIR = process.env.DATA_DIR || path.join(__dirname, 'data'), FILE = path.join(DIR, 'db.json');
const PERMS = ['reports.view', 'reports.manage', 'players.view', 'players.edit', 'staff.manage'];
const id = () => crypto.randomBytes(6).toString('hex');
const hash = (p, s = crypto.randomBytes(16).toString('hex')) => s + ':' + crypto.scryptSync(p, s, 32).toString('hex');
const check = (p, h) => { const a = Buffer.from(hash(p, h.split(':')[0])), b = Buffer.from(h); return a.length === b.length && crypto.timingSafeEqual(a, b); };
const DEFAULT_SIGS = [
  { name: 's0beit / sobeit (nome)', kind: 'file', pattern: 's0beit|sobeit', severity: 'alto' },
  { name: 'RakSAMP / RakBot (nome)', kind: 'file', pattern: 'raksamp|rakbot', severity: 'alto' },
  { name: 'Aimbot / wallhack (nome)', kind: 'file', pattern: 'aimbot|wallhack|silent.?aim|triggerbot', severity: 'alto' },
  { name: 'Cheat no nome do arquivo', kind: 'file', pattern: 'cheat|hack', severity: 'aviso' },
  { name: 'Injetor / trainer (nome)', kind: 'file', pattern: 'injector|trainer|dllinject', severity: 'aviso' },
  { name: 'Script CLEO (.cs)', kind: 'file', pattern: '\\.cs$', severity: 'aviso' },
  { name: 's0beit / sobeit (dentro do arquivo)', kind: 'content', pattern: 's0beit|sobeit', severity: 'alto' },
  { name: 'RakSAMP / RakBot (dentro do arquivo)', kind: 'content', pattern: 'raksamp|rakbot', severity: 'alto' },
  { name: 'Metadados de cheat (pega renomeado)', kind: 'meta', pattern: 's0beit|sobeit|raksamp|rakbot|cheat engine|artmoney', severity: 'alto' },
  { name: 'Obrigatório: samp.dll', kind: 'required', pattern: '^samp\\.dll$', severity: 'aviso' },
  { name: 'Obrigatório: gta_sa.exe', kind: 'required', pattern: '^gta_sa\\.exe$', severity: 'aviso' },
  { name: 'Cheat Engine', kind: 'process', pattern: 'cheatengine', severity: 'alto' },
  { name: 'ArtMoney', kind: 'process', pattern: 'artmoney', severity: 'alto' },
  { name: 'RakSAMP / RakBot (programa)', kind: 'process', pattern: 'raksamp|rakbot', severity: 'alto' }
];
let db;
function save() { fs.writeFileSync(FILE + '.tmp', JSON.stringify(db, null, 2)); fs.renameSync(FILE + '.tmp', FILE); }
function load() {
  fs.mkdirSync(DIR, { recursive: true });
  db = fs.existsSync(FILE) ? JSON.parse(fs.readFileSync(FILE, 'utf8')) : { users: [], reports: [], history: [] };
  db.scans ??= []; db.requests ??= []; db.sigs ??= DEFAULT_SIGS;
  if ((db.sigsVer || 0) < 3) { for (const d of DEFAULT_SIGS) if (!db.sigs.some(g => g.name === d.name)) db.sigs.push(d); db.sigsVer = 3; }
  save();
  if (!db.users.length) {
    db.users.push({ id: id(), user: 'admin', name: 'Administrador', role: 'admin', perms: PERMS, pass: hash('admin123') });
    save(); console.log('Primeiro acesso -> usuário: admin | senha: admin123 (troque no painel!)');
  }
}
const sessions = new Map(), fails = new Map();
const can = (u, p) => u.role === 'admin' || u.perms.includes(p);
const pub = u => ({ id: u.id, user: u.user, name: u.name, role: u.role, perms: u.perms });
const clean = (s, n = 500) => String(s ?? '').trim().slice(0, n);
const send = (res, c, d, h = {}) => { if (res.headersSent) return; res.writeHead(c, { 'Content-Type': 'application/json', ...h }); res.end(JSON.stringify(d)); };
const STATUS = ['aberta', 'em análise', 'resolvida', 'arquivada'], TYPES = ['nota', 'advertência', 'suspensão', 'banimento'];

function route(req, res, p, body) {
  const m = req.method, tok = (req.headers.cookie || '').match(/sid=(\w+)/)?.[1];
  const me = db.users.find(u => u.id === sessions.get(tok));
  const need = perm => {
    if (!me) { send(res, 401, { error: 'Faça login' }); return false; }
    if (perm && !can(me, perm)) { send(res, 403, { error: 'Sem permissão' }); return false; }
    return true;
  };
  const ip = req.socket.remoteAddress;
  let x;

  if (p === '/api/login' && m === 'POST') {
    const f = fails.get(ip) || { n: 0, t: Date.now() };
    if (Date.now() - f.t > 9e5) { f.n = 0; f.t = Date.now(); }
    if (f.n >= 10) return send(res, 429, { error: 'Muitas tentativas. Aguarde 15 minutos.' });
    const u = db.users.find(x => x.user === clean(body.user, 40).toLowerCase());
    if (!u || !check(String(body.pass || ''), u.pass)) { f.n++; fails.set(ip, f); return send(res, 401, { error: 'Usuário ou senha inválidos' }); }
    const t = crypto.randomBytes(24).toString('hex'); sessions.set(t, u.id);
    return send(res, 200, pub(u), { 'Set-Cookie': `sid=${t}; HttpOnly; SameSite=Strict; Path=/${req.headers['x-forwarded-proto'] === 'https' ? '; Secure' : ''}` });
  }
  if (p === '/api/logout') { sessions.delete(tok); return send(res, 200, {}, { 'Set-Cookie': 'sid=; Max-Age=0; Path=/' }); }
  if (p === '/api/me') return me ? send(res, 200, pub(me)) : send(res, 401, {});


  if (p === '/api/signatures' && m === 'GET') return send(res, 200, db.sigs.map(({ name, kind, pattern, severity }) => ({ name, kind, pattern, severity })));
  if (p === '/api/scan' && m === 'POST') {
    const f = fails.get('scan' + ip) || { n: 0, t: Date.now() };
    if (Date.now() - f.t > 36e5) { f.n = 0; f.t = Date.now(); }
    if (++f.n > 20) return send(res, 429, { error: 'Limite de envios atingido' }); fails.set('scan' + ip, f);
    const rq = body.code ? db.requests.find(v => v.code === String(body.code).toUpperCase() && !v.used && v.expires > Date.now()) : null;
    if (body.code && !rq) return send(res, 400, { error: 'Código inválido ou expirado' });
    const nick = rq ? rq.nick : clean(body.nick, 30); if (!nick) return send(res, 400, { error: 'Nick obrigatório' });
    const ex = body.extra || {}, arr = v => Array.isArray(v) ? v : [];
    const extra = { admin: !!ex.admin, gameRunning: !!ex.gameRunning, prefetch: Number.isFinite(Number(ex.prefetch)) ? Number(ex.prefetch) : -1,
      modules: arr(ex.modules).slice(0, 120).map(v => ({ n: clean(v.n, 60), s: clean(v.s, 20), h: clean(v.h, 16), z: Number(v.z) || 0 })),
      usb: arr(ex.usb).slice(0, 20).map(v => clean(v, 80)), drivers: arr(ex.drivers).slice(0, 20).map(v => clean(v, 60)) };
    const findings = (Array.isArray(body.findings) ? body.findings : []).slice(0, 200).map(x => ({ type: clean(x.type, 20), sig: clean(x.sig, 60), severity: x.severity === 'alto' ? 'alto' : 'aviso', item: clean(x.item, 200), added: clean(x.added, 25), modified: clean(x.modified, 25) }));
    const inv = (Array.isArray(body.inventory) ? body.inventory : []).slice(0, 400).map(v => ({ p: clean(v.p, 200), h: clean(v.h, 64) }));
    const prev = [...db.scans].reverse().find(v => v.nick.toLowerCase() === nick.toLowerCase() && v.inventory && v.inventory.length);
    if (prev && inv.length) {
      const KEEP = ['arquivo', 'hash', 'conteúdo', 'metadados'], here = new Set([...inv.map(v => v.p), ...findings.filter(v => KEEP.includes(v.type)).map(v => v.item)]), was = new Map();
      prev.inventory.forEach(v => was.set(v.p, 'aviso'));
      prev.findings.filter(v => KEEP.includes(v.type)).forEach(v => was.set(v.item, v.severity === 'alto' ? 'alto' : (was.get(v.item) || 'aviso')));
      const when = new Date(prev.date).toLocaleDateString('pt-BR');
      for (const [item, sev] of was) if (!here.has(item) && findings.length < 300) findings.push({ type: 'removido', sig: 'Sumiu desde a verificação de ' + when, severity: sev, item, added: '', modified: '' });
    }
    const sid = id();
    db.scans.push({ id: sid, nick, os: clean(body.os, 60), filesChecked: Number(body.filesChecked) || 0, findings, inventory: inv, extra, code: rq ? rq.code : '', requestedBy: rq ? rq.by : '', date: Date.now() });
    if (rq) { rq.used = true; rq.scanId = sid; }
    save(); return send(res, 200, { ok: true });
  }
  if (p === '/api/scans' && m === 'GET') { if (!need('reports.view')) return; return send(res, 200, [...db.scans].reverse().map(({ inventory, ...r }) => r)); }
  x = p.match(/^\/api\/scans\/(\w+)$/);
  if (x && m === 'DELETE') { if (!need('reports.manage')) return; db.scans = db.scans.filter(v => v.id !== x[1]); save(); return send(res, 200, { ok: true }); }
  if (p === '/api/sigs' && m === 'GET') { if (!need('reports.view')) return; return send(res, 200, db.sigs); }
  if (p === '/api/sigs' && m === 'POST') {
    if (!need('reports.manage')) return;
    let pattern = clean(body.pattern, 80); const name = clean(body.name, 60);
    if (!name || !pattern || !['file', 'process', 'content', 'hash', 'meta', 'required'].includes(body.kind)) return send(res, 400, { error: 'Preencha nome, tipo e padrão' });
    if (body.kind === 'hash') { pattern = pattern.toLowerCase(); if (!/^[a-f0-9]{64}$/.test(pattern)) return send(res, 400, { error: 'Hash SHA-256 inválido (64 caracteres)' }); }
    else { try { new RegExp(pattern); } catch { return send(res, 400, { error: 'Padrão inválido' }); } }
    db.sigs.push({ name, kind: body.kind, pattern, severity: body.severity === 'alto' ? 'alto' : 'aviso' }); save(); return send(res, 200, { ok: true });
  }
  x = p.match(/^\/api\/sigs\/(\d+)$/);
  if (x && m === 'DELETE') { if (!need('reports.manage')) return; db.sigs.splice(+x[1], 1); save(); return send(res, 200, { ok: true }); }

  if (p === '/api/requests' && m === 'POST') {
    if (!need('reports.manage')) return;
    const nick = clean(body.nick, 30); if (!nick) return send(res, 400, { error: 'Informe o nick do jogador' });
    const A = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789', part = () => Array.from(crypto.randomBytes(4), b => A[b % A.length]).join('');
    const code = `${part()}-${part()}-${part()}`;
    db.requests.push({ id: id(), code, nick, by: me.name, created: Date.now(), expires: Date.now() + 30 * 60000, used: false });
    save(); return send(res, 200, { code });
  }
  if (p === '/api/requests' && m === 'GET') { if (!need('reports.view')) return; return send(res, 200, [...db.requests].reverse().slice(0, 30)); }
  x = p.match(/^\/api\/request\/([A-Za-z0-9-]{14})$/);
  if (x && m === 'GET') {
    const f = fails.get('rq' + ip) || { n: 0, t: Date.now() };
    if (Date.now() - f.t > 36e5) { f.n = 0; f.t = Date.now(); }
    if (++f.n > 40) return send(res, 429, { error: 'Muitas tentativas' }); fails.set('rq' + ip, f);
    const r = db.requests.find(v => v.code === x[1].toUpperCase());
    if (!r || r.used || r.expires < Date.now()) return send(res, 404, { error: 'Código inválido ou expirado' });
    return send(res, 200, { nick: r.nick, by: r.by, expires: r.expires });
  }
  if (p === '/api/stats') {
    if (!need()) return;
    const r = db.reports;
    return send(res, 200, { open: r.filter(x => x.status === 'aberta').length, review: r.filter(x => x.status === 'em análise').length, total: r.length, players: new Set(db.history.map(h => h.nick.toLowerCase())).size, staff: db.users.length });
  }
  if (p === '/api/reports' && m === 'GET') { if (!need('reports.view')) return; return send(res, 200, [...db.reports].reverse()); }
  if (p === '/api/reports' && m === 'POST') {
    if (!need('reports.manage')) return;
    const nick = clean(body.nick, 30), reason = clean(body.reason, 1000);
    if (!nick || !reason) return send(res, 400, { error: 'Informe o nick e o motivo' });
    db.reports.push({ id: id(), nick, reporter: clean(body.reporter, 30) || me.name, reason, evidence: clean(body.evidence, 300), status: 'aberta', by: me.name, date: Date.now() });
    save(); return send(res, 200, { ok: true });
  }
  x = p.match(/^\/api\/reports\/(\w+)$/);
  if (x) {
    if (!need('reports.manage')) return;
    const i = db.reports.findIndex(r => r.id === x[1]); if (i < 0) return send(res, 404, { error: 'Não encontrada' });
    if (m === 'PATCH' && STATUS.includes(body.status)) { db.reports[i].status = body.status; db.reports[i].by = me.name; }
    else if (m === 'DELETE') db.reports.splice(i, 1);
    save(); return send(res, 200, { ok: true });
  }

  if (p === '/api/players' && m === 'GET') {
    if (!need('players.view')) return;
    const q = clean(new URL(req.url, 'http://x').searchParams.get('q'), 30).toLowerCase(), map = {};
    db.history.forEach(h => { const k = h.nick.toLowerCase(); (map[k] ??= { nick: h.nick, entries: 0, reports: 0 }).entries++; });
    db.reports.forEach(r => { const k = r.nick.toLowerCase(); (map[k] ??= { nick: r.nick, entries: 0, reports: 0 }).reports++; });
    return send(res, 200, Object.values(map).filter(v => v.nick.toLowerCase().includes(q)).sort((a, b) => b.entries + b.reports - a.entries - a.reports));
  }
  x = p.match(/^\/api\/players\/([^/]+)(\/history)?$/);
  if (x) {
    const nick = decodeURIComponent(x[1]).slice(0, 30), k = nick.toLowerCase();
    if (!x[2] && m === 'GET') {
      if (!need('players.view')) return;
      return send(res, 200, { nick, history: db.history.filter(h => h.nick.toLowerCase() === k).reverse(), reports: db.reports.filter(r => r.nick.toLowerCase() === k).reverse() });
    }
    if (x[2] && m === 'POST') {
      if (!need('players.edit')) return;
      const text = clean(body.text, 600); if (!text || !TYPES.includes(body.type)) return send(res, 400, { error: 'Preencha o tipo e o texto' });
      db.history.push({ id: id(), nick, type: body.type, text, by: me.name, date: Date.now() }); save(); return send(res, 200, { ok: true });
    }
  }
  x = p.match(/^\/api\/history\/(\w+)$/);
  if (x && m === 'DELETE') { if (!need('players.edit')) return; db.history = db.history.filter(h => h.id !== x[1]); save(); return send(res, 200, { ok: true }); }

  if (p === '/api/staff' && m === 'GET') { if (!need('staff.manage')) return; return send(res, 200, db.users.map(pub)); }
  if (p === '/api/staff' && m === 'POST') {
    if (!need('staff.manage')) return;
    const user = clean(body.user, 30).toLowerCase(), pass = String(body.pass || '');
    if (!/^[a-z0-9_.-]{3,30}$/.test(user) || pass.length < 6) return send(res, 400, { error: 'Usuário (3+ letras/números) e senha (6+ caracteres) obrigatórios' });
    if (db.users.some(u => u.user === user)) return send(res, 400, { error: 'Usuário já existe' });
    const role = body.role === 'admin' ? 'admin' : 'staff';
    db.users.push({ id: id(), user, name: clean(body.name, 40) || user, role, perms: (body.perms || []).filter(q => PERMS.includes(q)), pass: hash(pass) });
    save(); return send(res, 200, { ok: true });
  }
  x = p.match(/^\/api\/staff\/(\w+)$/);
  if (x) {
    if (!need('staff.manage')) return;
    const u = db.users.find(v => v.id === x[1]); if (!u) return send(res, 404, { error: 'Não encontrado' });
    if (m === 'DELETE') {
      if (u.id === me.id) return send(res, 400, { error: 'Você não pode excluir a si mesmo' });
      db.users = db.users.filter(v => v.id !== u.id);
      for (const [t, uid] of sessions) if (uid === u.id) sessions.delete(t);
    } else if (m === 'PATCH') {
      if (body.perms) u.perms = body.perms.filter(q => PERMS.includes(q));
      if (body.role && u.id !== me.id) u.role = body.role === 'admin' ? 'admin' : 'staff';
      if (body.pass) { if (String(body.pass).length < 6) return send(res, 400, { error: 'Senha com 6+ caracteres' }); u.pass = hash(String(body.pass)); }
    }
    save(); return send(res, 200, { ok: true });
  }
  send(res, 404, { error: 'Rota não encontrada' });
}

load();
const page = fs.readFileSync(path.join(__dirname, 'public', 'index.html'));
const home = fs.readFileSync(path.join(__dirname, 'public', 'download.html'));
const ADMIN_PATH = '/' + (process.env.ADMIN_PATH || 'painel').replace(/^\/+|\/+$/g, '');
http.createServer((req, res) => {
  const p = new URL(req.url, 'http://x').pathname;
  const base = (process.env.PUBLIC_URL || (req.headers['x-forwarded-proto'] || 'http') + '://' + req.headers.host).replace(/\/$/, '');
  if (p === '/agent.ps1') { res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8' }); return res.end(fs.readFileSync(path.join(__dirname, 'agent.ps1'), 'utf8').replace('__SERVER__', base)); }
  if (p === '/verificar.bat') {
    res.writeHead(200, { 'Content-Type': 'application/octet-stream', 'Content-Disposition': 'attachment; filename="verificar-enclave.bat"' });
    return res.end(`@echo off\r\nchcp 65001 >nul\r\npowershell -NoProfile -ExecutionPolicy Bypass -Command "irm '${base}/agent.ps1' | iex"\r\npause\r\n`);
  }
  if (!p.startsWith('/api/')) {
    const adm = p.replace(/\/$/, '') === ADMIN_PATH, ok = adm || p === '/';
    res.writeHead(ok ? 200 : 404, { 'Content-Type': 'text/html; charset=utf-8', 'X-Robots-Tag': 'noindex' });
    return res.end(adm ? page : ok ? home : '<h1>404</h1>');
  }
  let b = ''; req.on('data', c => { b += c; if (b.length > 1e6) req.destroy(); });
  req.on('end', () => {
    let body = {}; try { body = JSON.parse(b || '{}'); } catch { }
    try { route(req, res, p, body); } catch (e) { console.error(e); send(res, 500, { error: 'Erro interno' }); }
  });
}).listen(PORT, process.env.IP || undefined, () => console.log(`Enclave Scanner disponível em http://localhost:${PORT}  |  Painel da equipe: http://localhost:${PORT}${ADMIN_PATH}`));
