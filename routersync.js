// Router-initiated sync: PPPoE / Hotspot / User Manager / DHCP lists pushed by the router, and an
// allowlisted command queue the router pulls. The platform never connects to the router.
const crypto = require('node:crypto');
const { esc, page, csrfField } = require('./views');
const makeKeys = require('./routerkeys');
const makeLog = require('./routerlog');
const { KINDS, XKINDS, fullScript, extraScript, extraLine, guardScript, guardLine, installLine, altScript, altLine } = require('./installer');
const RS_REASON = {
  noaddon: 'Reason: the router did not run the profile command. The mikrocloud-x add-on is not installed or not running on this router. Paste the install line again and read the terminal output.',
  hsp: 'Reason: the add-on ran the profile command but the router refused it, or the speed did not match after the change. Check the name and the speed (like 2M/2M). A profile made by hand is never changed.',
  err: 'Reason: the router reported an error for this command. Look at the router log in WinBox (System, Logging) at the same time.',
  unver: 'The command ran on the router but it was not confirmed by a read-back. The add-on is not installed or did not report. Check the user in WinBox, and paste the install line again if the add-on is missing.',
  guard: 'Some hotspot users that are active on the router are not registered in MikroCloud. The guard is in log mode, so nobody is disconnected.',
  guardkick: 'Some hotspot users that are active on the router are not registered in MikroCloud. The guard is on, so they are disconnected.',
};

const NAME = /^[A-Za-z0-9._@-]{1,64}$/;
const RATE = /^\d{1,6}[kM]\/\d{1,6}[kM]$/;
const HSPASS = /^[A-Za-z0-9._@#!%+=~*-]{4,40}$/;
const MACRE = /^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$/;
// kind -> [label, RouterOS menu, id-property, [[column, routeros property]...]]  (comment is always last)
const ACTIONS = { ppp_disable: 'ppp_secret', ppp_enable: 'ppp_secret', ppp_kick: 'ppp_active', ppp_profile: 'ppp_secret', hs_disable: 'hs_user', hs_enable: 'hs_user', hs_kick: 'hs_active', hs_add: 'hs_user', hsp_set: 'hs_profile', hsp_del: 'hs_profile', prof_set: 'ppp_profile', ppp_add: 'ppp_secret', ppp_del: 'ppp_secret', hs_del: 'hs_user', hs_batch: 'hs_user' };
const PWACT = ['hs_add', 'ppp_add'], BATCH = 'hs_batch', CHUNK = 20, DESTRUCTIVE = ['ppp_del', 'hs_del'];
const ACTION_LABEL = { ppp_disable: 'Disable PPPoE user', ppp_enable: 'Enable PPPoE user', ppp_kick: 'Disconnect PPPoE session', ppp_profile: 'Change PPPoE profile', hs_disable: 'Disable hotspot user', hsp_set: 'Create or change hotspot speed profile', hsp_del: 'Remove hotspot speed profile', hs_enable: 'Enable hotspot user', hs_kick: 'Disconnect hotspot session', hs_add: 'Create or update hotspot user', prof_set: 'Create or update speed profile', ppp_add: 'Create PPPoE user', ppp_del: 'Delete PPPoE user', hs_del: 'Delete hotspot user', hs_batch: 'Push voucher cards to router' };
const clean = (v, m) => String(v ?? '').replace(/[\u0000-\u001f<>]/g, '').trim().slice(0, m);
const publicBase = (req) => (process.env.PUBLIC_URL || process.env.RENDER_EXTERNAL_URL || 'https://' + req.get('host')).replace(/\/+$/, '').replace(/^http:\/\//, 'https://');
const sha = (s) => crypto.createHash('sha256').update(s).digest('hex');

const rtStatus = (lastOk) => {
  if (!lastOk) return { st: 'none', ago: null };
  const m = Math.max(0, (Date.now() - new Date(String(lastOk).replace(' ', 'T') + 'Z').getTime()) / 60000);
  return { st: m <= 3 ? 'online' : m <= 10 ? 'unstable' : 'offline', ago: Math.floor(m) };
};

function init(h, P, shared) {
  const { app, q, q1, run, audit, ctx, go, needAdmin, nav, deny } = h;
  const enc = h.S.enc, dec = h.S.dec;
  const RK = makeKeys(q, q1, run, enc, dec);
  const RL = makeLog(q, q1, run);
  // voucher chunk: arg is "profile|quotaMb|enc(user:pass/user:pass...)"; users and passwords use only letters, digits . _ @ -
  const batchWire = (arg) => {
    try {
      const f = String(arg || '').split('|'); if (f.length < 3) return null;
      const pf = f[0], qm = f[1], list = dec(f.slice(2).join('|')), ents = list.split('/');
      if (!(pf === '' || NAME.test(pf)) || !/^\d{1,7}$/.test(qm) || !ents.length || ents.length > CHUNK) return null;
      for (const e of ents) { const [u, pw, extra] = e.split(':'); if (extra !== undefined || !NAME.test(u || '') || !NAME.test(pw || '')) return null; }
      return `${pf}|${qm}|${list}`;
    } catch { return null; }
  };
  const HSARG = (pf, pw) => (pf === '' || NAME.test(pf)) && HSPASS.test(pw);
  const hits = new Map();
  const tooMany = (k, max) => { const n = Date.now(), a = (hits.get(k) || []).filter((x) => n - x < 60000); a.push(n); hits.set(k, a); if (hits.size > 5000) { for (const [k2, v2] of hits) if (!v2.length || n - v2[v2.length - 1] > 60000) hits.delete(k2); if (hits.size > 5000) hits.clear(); } return a.length > max; };
  const parseKV = (body) => { const kv = {}, rs = []; for (const line of String(body || '').split(/\r?\n/).slice(0, 80)) { const k = line.indexOf('='); if (k < 1) continue; const key = line.slice(0, k).trim(), v = line.slice(k + 1); if (key === 'r' || key === 'a') rs.push(v); else if (!(key in kv)) kv[key] = v; } return { kv, rs }; };
  // token -> company, then router -> device (by MAC, else identity name). Never a tenant id from the client.
  function auth(req, res) {
    res.set('Cache-Control', 'no-store');
    if (tooMany('ip:' + req.ip, 120)) { res.status(429).type('text').send('slow down'); return null; }
    const { kv, rs } = parseKV(typeof req.body === 'string' ? req.body : '');
    const tk = String(kv.token || '');
    if (!/^mc_[0-9a-f]{48}$/.test(tk) || (hits.get('bad:' + req.ip) || []).length > 20) { tooMany('bad:' + req.ip, 1e9); res.status(403).type('text').send('invalid key'); return null; }
    const own = RK.owner(tk), co = own && own.co;
    if (!co) { tooMany('bad:' + req.ip, 20); res.status(403).type('text').send('invalid key'); return null; }
    if (['suspended', 'expired', 'cancelled'].includes(co.status) || !P.hasModule(co, 'network')) { res.status(403).type('text').send('not allowed'); return null; }
    if (tooMany('co:' + co.id, 90)) { res.status(429).type('text').send('slow down'); return null; }
    const mac = clean(kv.mac, 17).toUpperCase(), name = clean(kv.name, 80);
    if (own.rk && own.rk.mac && mac && mac !== own.rk.mac) { RL.add(co.id, null, 'warn', 'key_other_router', 'A router with a different MAC tried to use a key that is already linked to another router. It was refused.'); res.status(403).type('text').send('this key belongs to another router'); return null; }
    let d = MACRE.test(mac) ? q1('SELECT * FROM devices WHERE company_id=? AND mac=?', co.id, mac) : null;
    if (!d && name) d = q1("SELECT * FROM devices WHERE company_id=? AND name=? AND manufacturer='MikroTik' ORDER BY id LIMIT 1", co.id, name);
    if (!d) { res.status(404).type('text').send('router not enrolled yet'); return null; }
    return { co, d, kv, rs };
  }
  app.get('/api/router/ping', (req, res) => { res.set('Cache-Control', 'no-store'); res.type('text').send('ok'); });
  // the install line reports a failed step by fixed code; the key is in the path, the text is fixed on the server
  app.get('/api/router/report/:k/:code', (req, res) => {
    res.set('Cache-Control', 'no-store');
    if (tooMany('ip:' + req.ip, 60)) return res.status(429).type('text').send('slow down');
    const k = String(req.params.k || ''), code = String(req.params.code || ''), own = /^mc_[0-9a-f]{48}$/.test(k) ? RK.owner(k) : null;
    if (!own || !own.co || !Object.prototype.hasOwnProperty.call(RL.CODES, code)) { tooMany('bad:' + req.ip, 20); return res.status(404).type('text').send('not found'); }
    const [lv, msg] = RL.CODES[code]; RL.add(own.co.id, null, lv, 'install_' + code, msg);
    res.type('text').send('ok');
  });
  // installer: the router downloads this file with its private key in the path; nothing is created or changed here
  app.get('/r/:f', (req, res) => {
    res.set('Cache-Control', 'no-store');
    if (tooMany('ip:' + req.ip, 60)) return res.status(429).type('text').send('slow down');
    const m = /^(mc_[0-9a-f]{48})\.(fw\.|x\.|alt\.)?rsc$/.exec(String(req.params.f || ''));
    if (!m) { tooMany('bad:' + req.ip, 20); return res.status(404).type('text').send('not found'); }
    const own = RK.owner(m[1]), co = own && own.co;
    if (!co || ['suspended', 'expired', 'cancelled'].includes(co.status) || !P.hasModule(co, 'network')) { tooMany('bad:' + req.ip, 20); return res.status(200).type('text').send(':put "MikroCloud: this install key is not valid (wrong key, client suspended, or the plan has no router module). Nothing was changed. Copy a new line from the Connect page."\n'); }
    if (!m[2]) { const v = String(req.query.v || '').replace(/[^0-9a-zA-Z.\-]/g, '').slice(0, 20), sr = String(req.query.s || '').replace(/[^0-9A-Za-z]/g, '').slice(0, 24); try { run("INSERT INTO audit_log(company_id,user_id,action,detail,ip) VALUES(?,?,?,?,?)", co.id, null, 'router_install_fetched', `RouterOS ${v || '?'} serial ${sr || '?'}`, req.ip); RL.add(co.id, null, 'info', 'install_downloaded', `The router downloaded the install file (RouterOS ${v || '?'}, serial ${sr || '?'}). Waiting for it to register.`); } catch (e) {} }
    res.type('text').send(m[2] === 'fw.' ? guardScript(publicBase(req), m[1]) : m[2] === 'alt.' ? altScript(publicBase(req), m[1]) : m[2] === 'x.' ? extraScript(publicBase(req), m[1]) : fullScript(publicBase(req), m[1]));
  });
  // ---- router pushes a list (chunked). final=1 on the last chunk removes rows not seen in this batch.
  app.post('/api/router/sync', (req, res) => {
    const a = auth(req, res); if (!a) return;
    const kind = String(a.kv.kind || ''), spec = KINDS[kind] || XKINDS[kind];
    if (!spec) return res.status(400).type('text').send('bad kind');
    const batch = clean(a.kv.batch, 12).replace(/\D/g, '') || '0', cols = spec[2].map((c) => c[0]);
    const cid = a.co.id, did = a.d.id;
    let n = 0;
    for (const raw of a.rs.slice(0, 40)) {
      const f = raw.split('|'); const row = {};
      cols.forEach((c, i) => { row[c] = i === cols.length - 1 ? f.slice(i).join('|') : f[i]; });
      for (const c of Object.keys(row)) row[c] = clean(row[c], c === 'comment' ? 200 : 80);
      if (row.mac && !MACRE.test(row.mac)) row.mac = row.mac.slice(0, 20);
      const key = kind === 'dhcp' ? (row.mac || row.address) : row.name;
      if (!key) continue;
      const cnt = q1('SELECT COUNT(*) AS n FROM router_items WHERE company_id=? AND device_id=? AND kind=?', cid, did, kind).n;
      const ex = q1('SELECT id FROM router_items WHERE company_id=? AND device_id=? AND kind=? AND item_key=?', cid, did, kind, key);
      const vals = [row.name || '', row.profile || '', row.service || '', row.address || '', row.mac || '', row.uptime || '', /^(true|yes)$/i.test(row.disabled || '') ? 1 : 0, row.comment || '', batch];
      if (ex) run("UPDATE router_items SET name=?, profile=?, service=?, address=?, mac=?, uptime=?, disabled=?, comment=?, batch=?, seen_at=datetime('now') WHERE id=?", ...vals, ex.id);
      else if (cnt < 5000) run('INSERT INTO router_items(company_id,device_id,kind,item_key,name,profile,service,address,mac,uptime,disabled,comment,batch) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)', cid, did, kind, key, ...vals);
      n++;
    }
    if (String(a.kv.final) === '1') run('DELETE FROM router_items WHERE company_id=? AND device_id=? AND kind=? AND batch<>?', cid, did, kind, batch);
    run("UPDATE devices SET last_ok=datetime('now'), last_check=datetime('now'), fails=0 WHERE id=?", did);
    res.type('text').send('ok ' + n);
  });
  // ---- router pulls queued commands (allowlisted actions only), one line per command, ';' separated
  app.post('/api/router/cmds', (req, res) => {
    const a = auth(req, res); if (!a) return;
    if (a.kv.alt === '1') { run("UPDATE devices SET last_ok=datetime('now'), last_check=datetime('now'), fails=0 WHERE id=?", a.d.id); return res.type('text').send(''); } // Script 2 heartbeat: queue untouched, nothing marked sent
    if (autoOn(a.co.id)) { try { queuePlan(a.co.id, a.d.id, 'auto-sync'); } catch { } }
    const rows = q("SELECT * FROM router_cmds WHERE company_id=? AND device_id=? AND status='queued' ORDER BY id LIMIT 10", a.co.id, a.d.id);
    const out = [];
    for (const c of rows) {
      let wire = c.arg;
      if (c.action === BATCH) { wire = batchWire(c.arg); if (wire === null || !NAME.test(c.target)) { run("UPDATE router_cmds SET status='failed', result='rejected', arg=?, done_at=datetime('now') WHERE id=?", String(c.arg || '').split('|').slice(0, 2).join('|'), c.id); continue; } }
      else if (PWACT.includes(c.action)) { try { const i = String(c.arg || '').indexOf('|'), pw = i > 0 || i === 0 ? dec(String(c.arg).slice(i + 1)) : ''; wire = HSARG(String(c.arg).slice(0, i), pw) ? String(c.arg).slice(0, i) + '|' + pw : null; } catch { wire = null; } }
      if (c.action !== BATCH && PWACT.includes(c.action) && !HSARG(String(c.arg || '').split('|')[0], wire ? String(wire).slice(String(wire).indexOf('|') + 1) : '')) run('UPDATE router_cmds SET arg=? WHERE id=?', String(c.arg || '').split('|')[0], c.id);
      if (!ACTIONS[c.action] || !NAME.test(c.target) || wire === null || (c.action !== BATCH && !PWACT.includes(c.action) && c.arg && !(c.action === 'prof_set' || c.action === 'hsp_set' ? RATE : NAME).test(c.arg))) { run("UPDATE router_cmds SET status='failed', result='rejected', done_at=datetime('now') WHERE id=?", c.id); continue; }
      run("UPDATE router_cmds SET status='sent', sent_at=datetime('now') WHERE id=?", c.id);
      out.push(`${c.id}|${c.action}|${c.target}|${wire || ''}`);
    }
    run("UPDATE devices SET last_ok=datetime('now'), last_check=datetime('now'), fails=0 WHERE id=?", a.d.id);
    res.type('text').send(out.join(','));
  });

  // ---- internet guard: the router posts its active sessions, the server answers which ones are not registered
  const guardMode = (cid) => { const r = q1('SELECT v FROM app_settings WHERE k=?', 'guard:' + cid); return r && r.v === 'kick' ? 'kick' : 'log'; };
  const registered = (cid) => {
    const ok = new Set(), today = new Date().toISOString().slice(0, 10);
    for (const r of q("SELECT username FROM customers WHERE company_id=? AND status='active' AND username<>'' AND (sub_end IS NULL OR sub_end='' OR substr(sub_end,1,10)>=?)", cid, today)) ok.add(r.username);
    for (const r of q("SELECT v.username, v.status, b.expires_on FROM vouchers v JOIN voucher_batches b ON b.id=v.batch_id WHERE v.company_id=? AND v.status<>'disabled'", cid)) if (!r.expires_on || String(r.expires_on).slice(0, 10) >= today) ok.add(r.username);
    return ok;
  };
  app.post('/api/router/guard', (req, res) => {
    const a = auth(req, res); if (!a) return;
    const ok = registered(a.co.id), mode = guardMode(a.co.id), out = [mode];
    for (const line of String(typeof req.body === 'string' ? req.body : '').split(/\r?\n/).slice(0, 3000)) {
      if (!line.startsWith('r=')) continue;
      const [kind, user, ip] = line.slice(2).split('|');
      if ((kind !== 'hs' && kind !== 'ppp') || !NAME.test(user || '') || ok.has(user)) continue;
      if (out.length < 400) out.push(`${kind}|${user}|${/^\d{1,3}(\.\d{1,3}){3}$/.test(ip || '') ? ip : ''}`);
    }
    if (out.length > 1) RL.add(a.co.id, a.d.id, 'warn', 'guard', mode === 'kick' ? RS_REASON.guardkick : RS_REASON.guard, 360);
    run("UPDATE devices SET last_ok=datetime('now'), last_check=datetime('now'), fails=0 WHERE id=?", a.d.id);
    res.type('text').send(out.join(','));
  });
  app.post('/api/router/ack', (req, res) => {
    const a = auth(req, res); if (!a) return;
    for (const l of a.rs.slice(0, 20)) {
      let [id, ok] = l.split('|'); if (!/^\d{1,9}$/.test(id || '')) continue;
      const hc = q1("SELECT arg FROM router_cmds WHERE id=? AND action IN ('hs_add','ppp_add','hs_batch') AND company_id=?", Number(id), a.co.id);
      if (hc) run('UPDATE router_cmds SET arg=? WHERE id=?', String(hc.arg).split('|').slice(0, hc.arg.split('|').length >= 3 ? 2 : 1).join('|'), Number(id)); // the password is wiped as soon as the router answered
      const okRaw = ok;
      const pa = q1('SELECT action FROM router_cmds WHERE id=? AND company_id=?', Number(id), a.co.id); if (pa && pa.action.startsWith('hsp_') && ok === '1') ok = '0'; // profile commands run only in the add-on: without it nothing happened
      run("UPDATE router_cmds SET status=?, result=?, done_at=datetime('now') WHERE id=? AND company_id=? AND device_id=? AND status='sent'", ok === '1' || ok === '2' ? 'done' : 'failed', ok === '2' ? 'verified on router' : ok === '1' ? 'executed, not verified' : ok === '3' ? 'partial: some users were not created (already on the router, or an error)' : 'router error', Number(id), a.co.id, a.d.id);
      const cr = q1('SELECT action, target, status, result FROM router_cmds WHERE id=? AND company_id=?', Number(id), a.co.id);
      if (cr && (cr.status === 'done' || cr.status === 'failed')) RL.add(a.co.id, a.d.id, cr.status === 'failed' ? 'error' : 'info', 'command', `${cr.action} ${cr.target}: ${cr.status === 'failed' ? 'FAILED on the router' : 'done'} (${cr.result})`);
      if (cr && cr.status === 'failed') RL.add(a.co.id, a.d.id, 'error', 'reason', cr.action.startsWith('hsp_') && okRaw === '1' ? RS_REASON.noaddon : cr.action.startsWith('hsp_') ? RS_REASON.hsp : RS_REASON.err, 1);
      if (cr && cr.status === 'done' && cr.result === 'executed, not verified') RL.add(a.co.id, a.d.id, 'warn', 'reason', RS_REASON.unver, 1);
    }
    res.type('text').send('ok');
  });

  // ---------- cloud -> router plan (no passwords involved). Preview = dry run; apply queues commands. Nothing is ever deleted. ----------
  const rateOf = (p) => { const f = (m) => (Number.isInteger(+m) ? `${+m}M` : `${Math.round(+m * 1000)}k`); return `${f(p.rate_up)}/${f(p.rate_down)}`; };
  const autoOn = (cid) => { const r = q1('SELECT v FROM app_settings WHERE k=?', 'autosync:' + cid); return !!r && r.v === '1'; };
  function plan(cid, did) {
    const items = [], info = [], pending = new Set(q("SELECT action||'|'||target||'|'||arg AS k FROM router_cmds WHERE company_id=? AND device_id=? AND status IN ('queued','sent')", cid, did).map((r) => r.k));
    const profs = new Map(q("SELECT name, service FROM router_items WHERE company_id=? AND device_id=? AND kind='ppp_profile'", cid, did).map((r) => [r.name, String(r.service || '').split(' ')[0]]));
    const secs = new Map(q("SELECT name, profile, disabled FROM router_items WHERE company_id=? AND device_id=? AND kind='ppp_secret'", cid, did).map((r) => [r.name, r]));
    const have = new Set(profs.keys()), pk = q("SELECT * FROM packages WHERE company_id=? AND active=1 AND service_type='pppoe'", cid), byId = new Map(pk.map((p) => [p.id, p])), byName = new Map(pk.map((p) => [p.name, p]));
    const add = (action, target, arg, why) => { if (!pending.has(`${action}|${target}|${arg}`)) items.push({ action, target, arg, why }); };
    for (const p of pk) {
      const pn = p.profile_name || p.name;
      if (!(p.rate_down > 0 && p.rate_up > 0)) { info.push(['pkg', p.name, 'No speed set on the package, skipped']); continue; }
      if (!NAME.test(pn)) { info.push(['pkg', p.name, 'Router profile name must use only letters, digits and . _ @ - : set the profile name on the package']); continue; }
      const want = rateOf(p);
      if (!profs.has(pn)) { add('prof_set', pn, want, 'Speed profile does not exist on the router'); have.add(pn); }
      else if (profs.get(pn) !== want) add('prof_set', pn, want, `Speed differs (router ${profs.get(pn) || 'none'}, system ${want})`);
    }
    for (const c of q("SELECT * FROM customers WHERE company_id=? AND service_type='pppoe' AND username<>''", cid)) {
      const sec = secs.get(c.username);
      if (!NAME.test(c.username)) { info.push(['cust', c.username, 'Username has characters the router link does not allow, skipped']); continue; }
      if (!sec) { info.push(['cust', c.username, 'Not on the router. Creating a PPPoE user needs its password, which is not stored yet']); continue; }
      const p = (c.package_id && byId.get(c.package_id)) || byName.get(c.package), pn = p ? (p.profile_name || p.name) : '';
      if (pn && NAME.test(pn) && p.rate_down > 0 && p.rate_up > 0 && have.has(pn) && sec.profile !== pn) add('ppp_profile', c.username, pn, `Package ${p.name}: profile ${sec.profile || '-'} to ${pn}`);
      const wantOff = c.status !== 'active';
      if (wantOff && !sec.disabled) add('ppp_disable', c.username, '', 'Subscriber is suspended in the system');
      else if (!wantOff && sec.disabled) {
        const last = q1("SELECT action FROM router_cmds WHERE company_id=? AND device_id=? AND target=? AND action IN ('ppp_disable','ppp_enable') AND status='done' ORDER BY id DESC LIMIT 1", cid, did, c.username);
        if (last && last.action === 'ppp_disable') add('ppp_enable', c.username, '', 'Subscriber is active again in the system');
        else info.push(['cust', c.username, 'Disabled on the router by hand, left alone']);
      }
    }
    for (const [n] of secs) if (!q1("SELECT 1 AS x FROM customers WHERE company_id=? AND username=?", cid, n)) info.push(['router', n, 'On the router only, not touched']);
    return { items, info };
  }
  function queuePlan(cid, did, by) {
    const { items } = plan(cid, did); let n = 0;
    const open = () => q1("SELECT COUNT(*) AS n FROM router_cmds WHERE company_id=? AND status IN ('queued','sent')", cid).n;
    for (const it of items) { if (open() >= 100) break; run('INSERT INTO router_cmds(company_id,device_id,action,target,arg,created_by) VALUES(?,?,?,?,?,?)', cid, did, it.action, it.target, it.arg, by); n++; }
    return n;
  }
  // ---------------- UI ----------------
  const gate = (req, res, next) => { const co = q1('SELECT * FROM companies WHERE id=?', req.user.company_id); return P.hasModule(co, 'network') ? next() : deny(req, res, 'module'); };
  const linkBar = (req) => { const t = req.i.t; return `<div class="card" style="display:flex;gap:8px;flex-wrap:wrap"><a class="btn sec" href="/app/network/router-users">${t('Hotspot users')}</a><a class="btn sec" href="/app/network/commands">${t('Router Commands')}</a><a class="btn sec" href="/app/network/router-log">${t('Router Log')}</a></div>`; };
  const wrap = (req, title, body) => page(ctx(req), title, (['Add hotspot user', 'Speed profiles'].includes(title) ? linkBar(req) : '') + body, nav(req));
  const TABS_ALL = [['ppp_secret', 'PPPoE users'], ['hs_user', 'Hotspot users'], ['um_user', 'User Manager users'], ['dhcp', 'DHCP leases']];
  const routers = (cid) => q("SELECT id,name FROM devices WHERE company_id=? AND category IN ('main_router','secondary_router','core_router','edge_router') ORDER BY id", cid);
  app.get('/app/network/router-users', needAdmin, gate, (req, res) => {
    const legacy = !!req.app.locals.legacyRoutes, TABS = legacy ? TABS_ALL : TABS_ALL.filter((x) => x[0] === 'hs_user');
    const t = req.i.t, cid = req.user.company_id, kind = KINDS[req.query.kind] && TABS.some((x) => x[0] === req.query.kind) ? req.query.kind : (legacy ? 'ppp_secret' : 'hs_user');
    const rs = routers(cid), did = /^\d{1,9}$/.test(String(req.query.device || '')) ? Number(req.query.device) : 0;
    const rows = q(`SELECT i.*, d.name AS router FROM router_items i JOIN devices d ON d.id=i.device_id WHERE i.company_id=? AND i.kind=? ${did ? 'AND i.device_id=?' : ''} ORDER BY i.name LIMIT 1000`, ...(did ? [cid, kind, did] : [cid, kind]));
    const act = { ppp_secret: new Set(q("SELECT device_id||':'||name AS k FROM router_items WHERE company_id=? AND kind='ppp_active'", cid).map((r) => r.k)), hs_user: new Set(q("SELECT device_id||':'||name AS k FROM router_items WHERE company_id=? AND kind='hs_active'", cid).map((r) => r.k)), um_user: new Set(q("SELECT device_id||':'||name AS k FROM router_items WHERE company_id=? AND kind='um_session'", cid).map((r) => r.k)) };
    const subs = Object.fromEntries(q("SELECT id, username, full_name FROM customers WHERE company_id=? AND username<>''", cid).map((r) => [r.username.toLowerCase(), r]));
    const btn = (r, action, label, arg) => `<form method="post" action="/app/network/command" style="display:inline">${csrfField(ctx(req))}<input type="hidden" name="item" value="${r.id}"><input type="hidden" name="action" value="${action}">${arg ? `<input type="hidden" name="arg" value="${esc(arg)}">` : ''}<button class="btn sec" style="padding:2px 8px">${t(label)}</button></form> `;
    const tabs = TABS.map(([k, l]) => `<a class="btn ${k === kind ? '' : 'sec'}" style="${k === kind ? 'color:#fff' : ''}" href="/app/network/router-users?kind=${k}${did ? '&device=' + did : ''}">${t(l)}</a>`).join(' ');
    const rsel = `<form method="get" style="display:inline"><input type="hidden" name="kind" value="${kind}"><select name="device" onchange="this.form.submit()"><option value="">${t('All routers')}</option>${rs.map((r) => `<option value="${r.id}" ${r.id === did ? 'selected' : ''}>${esc(r.name)}</option>`).join('')}</select></form>`;
    const canAct = ['ppp_secret', 'hs_user'].includes(kind);
    const del = (r, action) => `<form method="post" action="/app/network/command" style="display:inline" onsubmit="return confirm('${esc(t('Delete this user from the router? This cannot be undone.'))}')">${csrfField(ctx(req))}<input type="hidden" name="item" value="${r.id}"><input type="hidden" name="action" value="${action}"><input type="hidden" name="confirm" value="1"><button class="btn sec" style="padding:2px 8px;color:#b91c1c">${t('Delete')}</button></form> `;
    const body = `<span data-live="1" hidden></span><div class="card">${tabs} ${rsel} <a class="btn" style="color:#fff" href="/app/network/commands">${t('Router Commands')}</a> <a class="btn sec" href="/app/network/router-log">${t('Router Log')}</a> <a class="btn" style="color:#fff" href="/app/network/hotspot-new">${t('Add hotspot user')}</a><p class="mut">${t('Read from the router every 5 minutes. Passwords are never read or stored. Actions are queued and the router runs them within a minute.')}</p></div>
<div class="card tbl"><table><tr><th>${t('Router')}</th><th>${t('Name')}</th><th>${t('Profile')}</th><th>${t('Address')}</th><th>${t('MAC address')}</th><th>${t('Status')}</th><th>${t('Subscriber')}</th><th>${t('Comment')}</th>${canAct ? `<th>${t('Actions')}</th>` : ''}</tr>
${rows.map((r) => { const on = act[kind] && act[kind].has(`${r.device_id}:${r.name}`), s = subs[(r.name || '').toLowerCase()]; return `<tr><td>${esc(r.router)}</td><td>${esc(r.name)}</td><td>${esc(r.profile)}</td><td>${esc(r.address)}</td><td>${esc(r.mac)}</td><td>${r.disabled ? t('Disabled') : kind === 'dhcp' ? esc(r.service) : on ? '<b style="color:#16a34a">' + t('Online') + '</b>' : t('Offline')}</td><td>${s ? esc(s.full_name) : '-'}</td><td>${esc(r.comment)}</td>${canAct ? `<td>${kind === 'ppp_secret' ? (r.disabled ? btn(r, 'ppp_enable', 'Enable') : btn(r, 'ppp_disable', 'Disable')) + (on ? btn(r, 'ppp_kick', 'Disconnect') : '') : (r.disabled ? btn(r, 'hs_enable', 'Enable') : btn(r, 'hs_disable', 'Disable')) + (on ? btn(r, 'hs_kick', 'Disconnect') : '')}${del(r, kind === 'ppp_secret' ? 'ppp_del' : 'hs_del')}</td>` : ''}</tr>`; }).join('') || `<tr><td colspan="9" class="mut">${t('No data yet. Paste the connection script from Device Discovery into your MikroTik.')}</td></tr>`}</table></div>`;
    res.set('Cache-Control', 'no-store'); res.send(wrap(req, 'Router Users', body));
  });
  app.get('/app/network/sessions', needAdmin, gate, (req, res) => {
    const t = req.i.t, cid = req.user.company_id;
    const rows = q("SELECT i.*, d.name AS router FROM router_items i JOIN devices d ON d.id=i.device_id WHERE i.company_id=? AND i.kind IN ('ppp_active','hs_active','um_session') ORDER BY i.kind, i.name LIMIT 1000", cid);
    const sub = { ppp_active: 'PPPoE', hs_active: 'Hotspot', um_session: 'User Manager' };
    res.set('Cache-Control', 'no-store');
    res.send(wrap(req, 'Live Sessions', `<div class="card" data-autorefresh="1"><h3>${t('Live Sessions')} (${rows.length})</h3></div><div class="card tbl"><table><tr><th>${t('Type')}</th><th>${t('Router')}</th><th>${t('Name')}</th><th>${t('Address')}</th><th>${t('MAC address')}</th><th>${t('Uptime')}</th></tr>${rows.map((r) => `<tr><td>${sub[r.kind]}</td><td>${esc(r.router)}</td><td>${esc(r.name)}</td><td>${esc(r.address)}</td><td>${esc(r.mac)}</td><td>${esc(r.uptime)}</td></tr>`).join('') || `<tr><td colspan="6" class="mut">${t('No active sessions reported')}</td></tr>`}</table></div>`));
  });
  app.post('/app/network/command', needAdmin, gate, (req, res) => {
    const t = req.i.t, cid = req.user.company_id, b = req.body || {}, action = String(b.action || '');
    const it = /^\d{1,9}$/.test(String(b.item || '')) ? q1('SELECT * FROM router_items WHERE id=? AND company_id=?', Number(b.item), cid) : null;
    if (PWACT.includes(action) || action === 'prof_set' || action === BATCH) return go(res, '/app/network/commands', 'err', t('Invalid'));
    if (DESTRUCTIVE.includes(action) && String(b.confirm || '') !== '1') return go(res, '/app/network/router-users', 'err', t('Confirm the delete first'));
    if (!it || !ACTIONS[action] || ACTIONS[action] !== it.kind && !(action === 'ppp_kick' && it.kind === 'ppp_secret') && !(action === 'hs_kick' && it.kind === 'hs_user')) return go(res, '/app/network/commands', 'err', t('Invalid'));
    const arg = clean(b.arg, 64);
    if (!NAME.test(it.name) || (arg && !NAME.test(arg))) return go(res, '/app/network/commands', 'err', t('Invalid'));
    if (q1("SELECT COUNT(*) AS n FROM router_cmds WHERE company_id=? AND status IN ('queued','sent')", cid).n >= 50) return go(res, '/app/network/commands', 'err', t('Too many pending commands'));
    run('INSERT INTO router_cmds(company_id,device_id,action,target,arg,created_by) VALUES(?,?,?,?,?,?)', cid, it.device_id, action, it.name, arg, req.user.username);
    audit(req, 'router_command', `${action} ${it.name}`);
    go(res, '/app/network/commands', 'ok', t('Command queued'));
  });

  app.get('/app/network/pppoe-new', needAdmin, gate, (req, res) => {
    const t = req.i.t, c = ctx(req), cid = req.user.company_id, rs = syncRouters(cid);
    const profs = [...new Set(q("SELECT name FROM router_items WHERE company_id=? AND kind='ppp_profile' ORDER BY name", cid).map((r) => r.name))];
    res.set('Cache-Control', 'no-store');
    res.send(wrap(req, 'Add PPPoE user', `<div class="card"><h3>${t('Add PPPoE user')}</h3><p class="mut">${t('Creates a new PPPoE user on the selected router. If the name already exists on the router, nothing is changed and the command fails. The result is read back from the router before it shows as verified.')}</p>${rs.length ? `<form method="post" action="/app/network/pppoe-add" autocomplete="off">${csrfField(c)}<div class="row"><div class="f"><label>${t('Username')}</label><input name="username" required maxlength="64" pattern="[A-Za-z0-9._@-]{1,64}"></div><div class="f"><label>${t('Password')}</label><input name="password" required minlength="4" maxlength="40" autocomplete="new-password"></div><div class="f"><label>${t('Profile')}</label><input name="profile" list="pfl" maxlength="64" placeholder="default"><datalist id="pfl">${profs.map((p) => `<option value="${esc(p)}">`).join('')}</datalist></div><div class="f"><label>${t('Router')}</label><select name="device">${rs.map((r) => `<option value="${r.id}">${esc(r.name)}</option>`).join('')}</select></div></div><p><button class="btn">${t('Create on router')}</button></p></form>` : `<p class="mut">${t('No router is linked yet.')}</p>`}</div>`));
  });
  app.post('/app/network/pppoe-add', needAdmin, gate, (req, res) => {
    const t = req.i.t, cid = req.user.company_id, b = req.body || {}, d = syncRouters(cid).find((r) => String(r.id) === String(b.device));
    const user = clean(b.username, 64), pw = String(b.password || ''), pf = clean(b.profile, 64);
    if (!d || !NAME.test(user) || !HSARG(pf, pw)) return go(res, '/app/network/pppoe-new', 'err', t('Invalid username, password or plan. Allowed in the password: letters, digits and . _ @ # ! % + = ~ * -'));
    if (q1("SELECT COUNT(*) AS n FROM router_cmds WHERE company_id=? AND status IN ('queued','sent')", cid).n >= 50) return go(res, '/app/network/commands', 'err', t('Too many pending commands'));
    run('INSERT INTO router_cmds(company_id,device_id,action,target,arg,created_by) VALUES(?,?,?,?,?,?)', cid, d.id, 'ppp_add', user, pf + '|' + enc(pw), req.user.username);
    audit(req, 'router_command', `ppp_add ${user}`);
    go(res, '/app/network/commands', 'ok', t('Command queued'));
  });
  // ---- what each router reported about itself (read-only; nothing here changes a router)
  app.get('/app/network/capabilities', needAdmin, gate, (req, res) => {
    const t = req.i.t, cid = req.user.company_id, rs = syncRouters(cid);
    const items = (did, kind) => q("SELECT * FROM router_items WHERE company_id=? AND device_id=? AND kind=? ORDER BY name LIMIT 200", cid, did, kind);
    const cnt = (did, kind) => q1("SELECT COUNT(*) AS n FROM router_items WHERE company_id=? AND device_id=? AND kind=?", cid, did, kind).n;
    const list = (rows, f) => rows.length ? rows.map(f).join('<br>') : '<span class="mut">-</span>';
    const cards = rs.map((r) => {
      const si = items(r.id, 'sys_info')[0], pk = items(r.id, 'sys_pkg'), um = pk.find((p) => /^user-manager$/i.test(p.name));
      const hs = items(r.id, 'hs_server'), pp = items(r.id, 'ppp_server'), pools = items(r.id, 'ip_pool'), dh = items(r.id, 'dhcp_srv');
      const umTxt = !pk.length ? t('Not reported yet. Paste the connect line again to update the agent on the router.') : um && !um.disabled ? `${t('User Manager package is installed')} (${esc(um.profile)}). ${t('Its users are listed in the User Manager tab, separate from users stored directly in RouterOS.')}` : t('User Manager package is NOT installed on this router. Use direct hotspot or PPPoE management, or an external RADIUS server.');
      const hw = si ? `${esc(si.profile)} / ${esc(si.name)} / ${esc(si.service)}` : t('Not reported yet. Paste the connect line again to update the agent on the router.');
      return `<div class="card"><h3>${esc(r.name)}</h3><p class="mut">${t('Last contact')}: ${esc(r.last_ok || '-')}</p>
<table><tr><th>${t('RouterOS / architecture / board')}</th><td>${hw}</td></tr>
<tr><th>${t('User Manager')}</th><td>${umTxt}</td></tr>
<tr><th>${t('Installed packages')}</th><td>${list(pk, (p) => `${esc(p.name)} ${esc(p.profile)}${p.disabled ? ' (' + t('Disabled') + ')' : ''}`)}</td></tr>
<tr><th>${t('Hotspot servers')}</th><td>${list(hs, (x) => `${esc(x.name)} (${esc(x.service)}, ${esc(x.profile)}${x.disabled ? ', ' + t('Disabled') : ''})`)}</td></tr>
<tr><th>${t('PPPoE servers')}</th><td>${list(pp, (x) => `${esc(x.name)} (${esc(x.service)}, ${esc(x.profile)}${x.disabled ? ', ' + t('Disabled') : ''})`)}</td></tr>
<tr><th>${t('DHCP servers')}</th><td>${list(dh, (x) => `${esc(x.name)} (${esc(x.service)}, ${esc(x.address)})`)}</td></tr>
<tr><th>${t('IP pools')}</th><td>${list(pools, (x) => `${esc(x.name)}: ${esc(x.address)}`)}</td></tr>
<tr><th>${t('Users stored directly in RouterOS')}</th><td>${t('Hotspot')}: ${cnt(r.id, 'hs_user')} / PPPoE: ${cnt(r.id, 'ppp_secret')} / User Manager: ${cnt(r.id, 'um_user')}</td></tr></table></div>`;
    }).join('');
    res.set('Cache-Control', 'no-store');
    res.send(wrap(req, 'Router Capabilities', `<div class="card"><h3>${t('Router Capabilities')}</h3><p class="mut">${t('Read-only. This is what the router itself reported. Nothing on this page changes the router.')}</p></div>${cards || `<div class="card"><p class="mut">${t('No router is linked yet.')}</p></div>`}`));
  });

  // ---- push a voucher batch to a router: preview first, then confirm. Only adds users that are not on the router yet. Never edits or deletes existing users.
  const pushPlan = (cid, b, did) => {
    const have = new Set(q("SELECT name FROM router_items WHERE company_id=? AND device_id=? AND kind='hs_user'", cid, did).map((r) => String(r.name).toLowerCase()));
    const profs = new Set(q("SELECT name FROM router_items WHERE company_id=? AND device_id=? AND kind='hs_profile'", cid, did).map((r) => r.name));
    const cards = q("SELECT username, password FROM vouchers WHERE batch_id=? AND company_id=? AND status<>'disabled' ORDER BY id", b.id, cid);
    const pf = b.profile_name || '', want = pf || 'default';
    const bad = cards.filter((v) => !NAME.test(v.username) || !NAME.test(v.password)).length;
    const onRouter = cards.filter((v) => have.has(String(v.username).toLowerCase())).length;
    const todo = cards.filter((v) => NAME.test(v.username) && NAME.test(v.password) && !have.has(String(v.username).toLowerCase())).slice(0, CHUNK * 20);
    const pending = q1("SELECT COUNT(*) AS n FROM router_cmds WHERE company_id=? AND device_id=? AND action='hs_batch' AND target=? AND status IN ('queued','sent')", cid, did, 'mcb' + b.number).n;
    const expired = b.expires_on && String(b.expires_on).slice(0, 10) < new Date().toISOString().slice(0, 10);
    return { cards: cards.length, bad, onRouter, todo, pf, want, profOk: profs.has(want), profKnown: profs.size > 0, pending, blocked: b.status !== 'active' || !!expired };
  };
  const batchOf = (req) => /^\d{1,9}$/.test(String(req.query.batch || (req.body || {}).batch || '')) ? q1('SELECT * FROM voucher_batches WHERE id=? AND company_id=?', Number(req.query.batch || req.body.batch), req.user.company_id) : null;
  const needVouchers = (req, res, next) => (P.hasModule(q1('SELECT * FROM companies WHERE id=?', req.user.company_id), 'vouchers') ? next() : deny(req, res, 'module'));
  app.get('/app/network/vouchers-push', needAdmin, gate, needVouchers, (req, res) => {
    const t = req.i.t, c = ctx(req), cid = req.user.company_id, b = batchOf(req), rs = syncRouters(cid);
    if (!b) return go(res, '/app/vouchers', 'err', t('Not found'));
    const did = rs.find((r) => String(r.id) === String(req.query.device))?.id || (rs[0] && rs[0].id), p = did ? pushPlan(cid, b, did) : null;
    const msg = !p ? t('No router is linked yet.') : p.blocked ? t('This batch is disabled or expired.') : p.pending ? t('A push for this batch is already running. Wait until it finishes.') : !p.profKnown ? t('The router has not reported its hotspot profiles yet. Wait a few minutes after linking, then reload.') : !p.profOk ? `${t('Hotspot profile not found on the router')}: ${esc(p.want)}. ${t('Create it on the router first. Nothing was pushed.')}` : !p.todo.length ? t('Nothing to push. Every card is already on the router.') : '';
    res.set('Cache-Control', 'no-store');
    res.send(wrap(req, 'Push to router', `<div class="card"><h3>${t('Push voucher cards to router')} #${b.number}</h3><p class="mut">${t('Adds the cards of this batch as hotspot users on the router you choose. It only adds users that are not there yet. It never edits or deletes existing users and changes no profile, firewall, NAT or RADIUS setting. Each group of 20 is read back from the router and shows as verified only when the router confirms it. Not yet tested on a real router.')}</p>
<form method="get" class="row"><input type="hidden" name="batch" value="${b.id}"><div class="f"><label>${t('Router')}</label><select name="device" onchange="this.form.submit()">${rs.map((r) => `<option value="${r.id}" ${r.id === did ? 'selected' : ''}>${esc(r.name)}</option>`).join('')}</select></div></form>
${p ? `<table><tr><th>${t('Cards in batch (not disabled)')}</th><td>${p.cards}</td></tr><tr><th>${t('Already on the router')}</th><td>${p.onRouter}</td></tr><tr><th>${t('Skipped (name or password has unsupported characters)')}</th><td>${p.bad}</td></tr><tr><th>${t('Will be pushed now')}</th><td>${p.todo.length}${p.todo.length >= CHUNK * 20 ? ' (' + t('maximum per push, push again for the rest') + ')' : ''}</td></tr><tr><th>${t('Hotspot profile')}</th><td>${esc(p.want)} ${p.profOk ? '&#10003;' : ''}</td></tr><tr><th>${t('Data limit per card')}</th><td>${Number(b.quota_mb) > 0 ? esc(Math.round(Number(b.quota_mb))) + ' MB' : t('None')}</td></tr></table>
<p class="mut">${t('Validity (days) is enforced by MikroCloud, not by a router timer. Speed comes from the hotspot profile on the router.')}</p>` : ''}
${msg ? `<p><b>${msg}</b></p>` : `<form method="post" action="/app/network/vouchers-push" onsubmit="return confirm('${esc(t('Push these cards to the router now?'))}')">${csrfField(c)}<input type="hidden" name="batch" value="${b.id}"><input type="hidden" name="device" value="${did}"><button class="btn">${t('Push')} (${p.todo.length})</button></form>`}
<p><a class="btn sec" href="/app/vouchers/batch/${b.id}">${t('Back')}</a></p></div>`));
  });
  app.post('/app/network/vouchers-push', needAdmin, gate, needVouchers, (req, res) => {
    const t = req.i.t, cid = req.user.company_id, b = batchOf(req), d = b && syncRouters(cid).find((r) => String(r.id) === String((req.body || {}).device));
    if (!b || !d) return go(res, '/app/vouchers', 'err', t('Invalid'));
    const back = `/app/network/vouchers-push?batch=${b.id}&device=${d.id}`, p = pushPlan(cid, b, d.id);
    if (p.blocked || p.pending || !p.profOk || !p.todo.length) return go(res, back, 'err', t('Invalid'));
    const chunks = []; for (let i = 0; i < p.todo.length; i += CHUNK) chunks.push(p.todo.slice(i, i + CHUNK));
    if (q1("SELECT COUNT(*) AS n FROM router_cmds WHERE company_id=? AND status IN ('queued','sent')", cid).n + chunks.length > 100) return go(res, '/app/network/commands', 'err', t('Too many pending commands'));
    const qm = Math.min(9999999, Math.max(0, Math.round(Number(b.quota_mb) || 0)));
    for (const ch of chunks) run('INSERT INTO router_cmds(company_id,device_id,action,target,arg,created_by) VALUES(?,?,?,?,?,?)', cid, d.id, BATCH, 'mcb' + b.number, `${p.pf}|${qm}|${enc(ch.map((v) => v.username + ':' + v.password).join('/'))}`, req.user.username);
    audit(req, 'router_command', `hs_batch #${b.number} x${p.todo.length}`);
    go(res, '/app/network/commands', 'ok', t('Command queued'));
  });
  app.get('/app/network/hotspot-new', needAdmin, gate, (req, res) => {
    const t = req.i.t, c = ctx(req), cid = req.user.company_id, rs = routers(cid).filter((r) => q1("SELECT 1 AS x FROM devices WHERE id=? AND protocol='heartbeat'", r.id));
    const profs = [...new Set(q("SELECT name FROM router_items WHERE company_id=? AND kind='hs_profile' ORDER BY name", cid).map((r) => r.name))];
    res.set('Cache-Control', 'no-store');
    res.send(wrap(req, 'Add hotspot user', `<span data-live="1" hidden></span><div class="card"><h3>${t('Add hotspot user')}</h3><p class="mut">${t('Type the user, password and plan. The router creates it within a minute. The password is kept encrypted only until the router confirms, then it is erased here.')}</p>
${rs.length ? `<form method="post" action="/app/network/hotspot-add" autocomplete="off">${csrfField(c)}<div class="row"><div class="f"><label>${t('Customer name')}</label><input name="customer_name" maxlength="120"></div><div class="f"><label>${t('Username')}</label><input name="username" required maxlength="64" pattern="[A-Za-z0-9._@-]{1,64}"></div><div class="f"><label>${t('Password')}</label><input name="password" required minlength="4" maxlength="40" autocomplete="new-password"></div><div class="f"><label>${t('Plan')} (${t('router hotspot profile')})</label>${profs.length ? `<select name="profile"><option value="">default</option>${profs.filter((p) => p !== 'default').map((p) => `<option value="${esc(p)}">${esc(p)}</option>`).join('')}</select>` : `<input name="profile" maxlength="64" placeholder="default">`}</div>${rs.length > 1 ? `<div class="f"><label>${t('Router')}</label><select name="device">${rs.map((r) => `<option value="${r.id}">${esc(r.name)}</option>`).join('')}</select></div>` : `<input type="hidden" name="device" value="${rs[0].id}">`}</div><p><button class="btn">${t('Create on router')}</button> <a class="btn sec" href="/app/network/hotspot-profiles">${t('Speed profiles')}</a></p></form>` : `<p class="mut">${t('No router is linked yet.')}</p>`}</div>`));
  });
  app.post('/app/network/hotspot-add', needAdmin, gate, (req, res) => {
    const t = req.i.t, cid = req.user.company_id, b = req.body || {}, d = syncRouters(cid).find((r) => String(r.id) === String(b.device));
    const user = clean(b.username, 64), pw = String(b.password || ''), pf = clean(b.profile, 64);
    if (!d || !NAME.test(user) || !HSARG(pf, pw)) return go(res, '/app/network/hotspot-new', 'err', t('Invalid username, password or plan. Allowed in the password: letters, digits and . _ @ # ! % + = ~ * -'));
    if (q1("SELECT COUNT(*) AS n FROM router_cmds WHERE company_id=? AND status IN ('queued','sent')", cid).n >= 50) return go(res, '/app/network/commands', 'err', t('Too many pending commands'));
    const cname = clean(b.customer_name, 120);
    if (cname && !q1('SELECT 1 AS x FROM customers WHERE company_id=? AND username=?', cid, user)) {
      for (const k of ['max_subscribers', 'max_hotspot']) { const r = P.checkLimit(cid, k); if (r) return go(res, '/app/network/hotspot-new', 'err', P.limitMsg(t, r)); }
      const last = q1('SELECT max(id) AS m FROM customers WHERE company_id=?', cid).m || 0;
      let code = `C${String(last + 1).padStart(5, '0')}`; while (q1('SELECT 1 AS x FROM customers WHERE company_id=? AND code=?', cid, code)) code += 'x';
      const cu = run("INSERT INTO customers(company_id,code,full_name,account_type,service_type,package,username,payment_status,status) VALUES(?,?,?,'individual','hotspot',?,?,'unpaid','active')", cid, code, cname, pf, user).lastInsertRowid;
      if (!q1('SELECT 1 AS x FROM hs_subs WHERE company_id=? AND username=?', cid, user) && !q1("SELECT 1 AS x FROM router_items WHERE company_id=? AND device_id=? AND kind='hs_user' AND lower(name)=lower(?)", cid, d.id, user)) run('INSERT INTO hs_subs(company_id,customer_id,device_id,username,pw_enc,profile,state) VALUES(?,?,?,?,?,?,?)', cid, cu, d.id, user, enc(pw), pf, 'active');
      audit(req, 'customer_created', `${code} ${cname}`);
    }
    run('INSERT INTO router_cmds(company_id,device_id,action,target,arg,created_by) VALUES(?,?,?,?,?,?)', cid, d.id, 'hs_add', user, pf + '|' + enc(pw), req.user.username);
    audit(req, 'router_command', `hs_add ${user}`);
    go(res, '/app/network/commands', 'ok', t('Command queued'));
  });
  app.get('/app/network/hotspot-profiles', needAdmin, gate, (req, res) => {
    const t = req.i.t, c = ctx(req), cid = req.user.company_id, rs = syncRouters(cid), ed = { name: clean(req.query.name, 64), rate: clean(req.query.rate, 20) };
    const blocks = rs.map((r) => { const items = q("SELECT name, service AS rate, comment FROM router_items WHERE company_id=? AND device_id=? AND kind='hs_profile' ORDER BY name", cid, r.id);
      const pend = q("SELECT action, target, arg, status FROM router_cmds WHERE company_id=? AND device_id=? AND action IN ('hsp_set','hsp_del') AND status IN ('queued','sent') ORDER BY id", cid, r.id);
      return `<div class="card tbl"><h3>${esc(r.name)}</h3><table><tr><th>${t('Name')}</th><th>${t('Speed (upload/download)')}</th><th>${t('Created by')}</th><th></th></tr>${items.map((i) => { const ours = i.comment === 'mikrocloud'; return `<tr><td>${esc(i.name)}</td><td>${esc(i.rate) || '-'}</td><td>${ours ? 'MikroCloud' : t('Router (not changed)')}</td><td>${ours ? `<a class="btn sec" href="/app/network/hotspot-profiles?name=${encodeURIComponent(i.name)}&rate=${encodeURIComponent(i.rate)}">${t('Edit')}</a> <form method="post" action="/app/network/hotspot-profiles/delete" style="display:inline" onsubmit="return confirm('${t('Delete')}?')">${csrfField(c)}<input type="hidden" name="device" value="${r.id}"><input type="hidden" name="name" value="${esc(i.name)}"><button class="bad">${t('Delete')}</button></form>` : ''}</td></tr>`; }).join('') || `<tr><td colspan="4" class="mut">${t('No profiles reported by this router yet. They appear after its first sync.')}</td></tr>`}</table>${pend.length ? `<p class="mut">${t('Waiting for the router')}: ${pend.map((p) => esc(p.action + ' ' + p.target + ' ' + (p.arg || ''))).join(', ')}</p>` : ''}</div>`; }).join('');
    const form = rs.length ? `<div class="card"><h3>${t('Add or change a speed profile')}</h3><form method="post" action="/app/network/hotspot-profiles/save" autocomplete="off">${csrfField(c)}<div class="row"><div class="f"><label>${t('Name')}</label><input name="name" required maxlength="64" pattern="[A-Za-z0-9._@-]{1,64}" value="${esc(ed.name)}"></div><div class="f"><label>${t('Speed (upload/download)')}</label><input name="rate" required maxlength="20" placeholder="2M/2M" pattern="[0-9]{1,6}[kM]/[0-9]{1,6}[kM]" value="${esc(ed.rate)}"></div>${rs.length > 1 ? `<div class="f"><label>${t('Router')}</label><select name="device">${rs.map((r) => `<option value="${r.id}">${esc(r.name)}</option>`).join('')}</select></div>` : `<input type="hidden" name="device" value="${rs[0].id}">`}</div><p class="mut">${t('Examples: 2M/2M, 512k/1M. Only profiles created here can be changed or deleted. A profile that has users cannot be deleted.')}</p><p><button class="btn">${t('Save on router')}</button> <a class="btn sec" href="/app/network/hotspot-new">${t('Add Hotspot User')}</a></p></form></div>` : `<div class="card"><p class="mut">${t('No router is linked yet.')}</p></div>`;
    res.set('Cache-Control', 'no-store');
    res.send(wrap(req, 'Speed profiles', `<span data-live="1" hidden></span>${form}${blocks}`));
  });
  const hspQueue = (req, res, action, name, arg) => {
    const t = req.i.t, cid = req.user.company_id, b = req.body || {}, d = syncRouters(cid).find((r) => String(r.id) === String(b.device));
    if (!d || !NAME.test(name) || (action === 'hsp_set' && !RATE.test(arg))) return go(res, '/app/network/hotspot-profiles', 'err', t('Invalid'));
    if (q1("SELECT COUNT(*) AS n FROM router_cmds WHERE company_id=? AND status IN ('queued','sent')", cid).n >= 50) return go(res, '/app/network/commands', 'err', t('Too many pending commands'));
    if (action === 'hsp_del' && !q1("SELECT 1 AS x FROM router_items WHERE company_id=? AND device_id=? AND kind='hs_profile' AND name=? AND comment='mikrocloud'", cid, d.id, name)) return go(res, '/app/network/hotspot-profiles', 'err', t('Invalid'));
    run('INSERT INTO router_cmds(company_id,device_id,action,target,arg,created_by) VALUES(?,?,?,?,?,?)', cid, d.id, action, name, arg, req.user.username);
    audit(req, 'router_command', `${action} ${name}`);
    go(res, '/app/network/hotspot-profiles', 'ok', t('Command queued'));
  };
  app.post('/app/network/hotspot-profiles/save', needAdmin, gate, (req, res) => hspQueue(req, res, 'hsp_set', clean(req.body.name, 64), clean(req.body.rate, 20)));
  app.post('/app/network/hotspot-profiles/delete', needAdmin, gate, (req, res) => hspQueue(req, res, 'hsp_del', clean(req.body.name, 64), ''));
  const syncRouters = (cid) => q("SELECT id,name,last_ok FROM devices WHERE company_id=? AND protocol='heartbeat' ORDER BY id", cid);
  app.get('/app/network/sync', needAdmin, gate, (req, res) => {
    const t = req.i.t, cid = req.user.company_id, c = ctx(req), rs = syncRouters(cid), auto = autoOn(cid);
    const blocks = rs.map((r) => { const p = plan(cid, r.id); const seen = q1("SELECT COUNT(*) AS n FROM router_items WHERE company_id=? AND device_id=? AND kind='ppp_secret'", cid, r.id).n;
      return `<div class="card tbl"><h3>${esc(r.name)}</h3>${seen === 0 && !q1("SELECT 1 AS x FROM router_items WHERE company_id=? AND device_id=? AND kind='ppp_profile'", cid, r.id) ? `<p class="mut">${t('No data from this router yet. Wait for the first sync (up to 5 minutes after linking).')}</p>` : ''}
<table><tr><th>${t('Action')}</th><th>${t('Name')}</th><th>${t('Value')}</th><th>${t('Reason')}</th></tr>${p.items.map((i) => `<tr><td>${t(ACTION_LABEL[i.action])}</td><td>${esc(i.target)}</td><td>${esc(i.arg)}</td><td>${esc(i.why)}</td></tr>`).join('') || `<tr><td colspan="4" class="mut">${t('Nothing to change. The router matches the system.')}</td></tr>`}</table>
${p.info.length ? `<details><summary class="mut">${t('Not changed')} (${p.info.length})</summary><table>${p.info.slice(0, 200).map((i) => `<tr><td>${esc(i[1])}</td><td class="mut">${t(i[2])}</td></tr>`).join('')}</table></details>` : ''}
${p.items.length ? `<form method="post" action="/app/network/sync/apply">${csrfField(c)}<input type="hidden" name="device" value="${r.id}"><button class="btn">${t('Apply these changes')} (${p.items.length})</button></form>` : ''}</div>`; }).join('');
    res.set('Cache-Control', 'no-store');
    res.send(wrap(req, 'Cloud Sync', `<div class="card"><h3>${t('Cloud sync')}</h3><p class="mut">${t('Preview of what the system would change on the router. Nothing runs until you apply it. Applied changes are queued and the router runs them within a minute. Nothing is ever deleted from the router, and only speed profiles, subscriber profile and enable/disable are synced. Creating a new PPPoE user needs its password and is not done yet.')}</p>
<form method="post" action="/app/network/sync/auto">${csrfField(c)}<input type="hidden" name="on" value="${auto ? 0 : 1}"><p>${t('Automatic sync')}: <b>${auto ? t('On') : t('Off')}</b> <button class="btn sec">${auto ? t('Turn off') : t('Turn on')}</button></p></form></div><div class="card"><h3>${t('Internet guard (optional)')}</h3><p class="mut">${t('The guard is installed with the normal install line from the Connect MikroTik page. Every minute the router sends its active hotspot and PPPoE sessions. Users who are not in this system (a customer with an active subscription, or a valid card) are listed. In log mode nothing is cut. In cut mode they are disconnected and blocked by a MikroCloud firewall rule.')}</p><form method="post" action="/app/network/guard" onsubmit="${guardMode(cid) === 'kick' ? '' : `return confirm('${esc(t('Cut mode will disconnect every active user who is not registered in this system. Continue?'))}')`}">${csrfField(c)}<input type="hidden" name="mode" value="${guardMode(cid) === 'kick' ? 'log' : 'kick'}"><p>${t('Mode')}: <b>${guardMode(cid) === 'kick' ? t('CUT unregistered users') : t('LOG only')}</b> <button class="btn sec">${guardMode(cid) === 'kick' ? t('Switch to log only') : t('Switch to cut mode')}</button></p></form></div>${blocks || `<div class="card"><p class="mut">${t('No router is linked yet.')}</p></div>`}`));
  });
  app.post('/app/network/guard', needAdmin, gate, (req, res) => {
    const t = req.i.t, cid = req.user.company_id, on = req.body && req.body.mode === 'kick';
    run('DELETE FROM app_settings WHERE k=?', 'guard:' + cid); if (on) run('INSERT INTO app_settings(k,v) VALUES(?,?)', 'guard:' + cid, 'kick');
    audit(req, 'router_guard_mode', on ? 'kick' : 'log'); go(res, '/app/network/sync', 'ok', t('Saved'));
  });
  app.post('/app/network/sync/apply', needAdmin, gate, (req, res) => {
    const t = req.i.t, cid = req.user.company_id, d = syncRouters(cid).find((r) => String(r.id) === String(req.body && req.body.device));
    if (!d) return go(res, '/app/network/sync', 'err', t('Invalid'));
    const n = queuePlan(cid, d.id, req.user.username); audit(req, 'router_sync_applied', `${d.name}: ${n}`);
    go(res, '/app/network/commands', 'ok', `${t('Command queued')}: ${n}`);
  });
  app.post('/app/network/sync/auto', needAdmin, gate, (req, res) => {
    const on = req.body && String(req.body.on) === '1' ? '1' : '0', k = 'autosync:' + req.user.company_id;
    run('DELETE FROM app_settings WHERE k=?', k); run('INSERT INTO app_settings(k,v) VALUES(?,?)', k, on); audit(req, on === '1' ? 'router_autosync_on' : 'router_autosync_off', '');
    go(res, '/app/network/sync', 'ok', req.i.t('Saved'));
  });
  app.get('/app/network/commands', needAdmin, gate, (req, res) => {
    const t = req.i.t, cid = req.user.company_id;
    const rows = q('SELECT c.*, d.name AS router FROM router_cmds c JOIN devices d ON d.id=c.device_id WHERE c.company_id=? ORDER BY c.id DESC LIMIT 100', cid);
    res.set('Cache-Control', 'no-store');
    res.send(wrap(req, 'Router Commands', `<span data-live="1" hidden></span><div class="card"><h3>${t('Router Commands')}</h3><p class="mut">${t('Only these actions can ever run on a router, and only on names the router itself reported. The router pulls them every minute.')}</p></div><div class="card tbl"><table><tr><th>#</th><th>${t('Time')}</th><th>${t('Router')}</th><th>${t('Action')}</th><th>${t('Name')}</th><th>${t('Status')}</th><th>${t('By')}</th></tr>${rows.map((r) => `<tr><td>${r.id}</td><td>${esc(r.created_at)}</td><td>${esc(r.router)}</td><td>${t(ACTION_LABEL[r.action] || r.action)}${r.arg ? ' → ' + esc(String(r.arg).split('|')[0]) + (r.action === 'hs_add' ? ' / ********' : '') : ''}</td><td>${esc(r.target)}</td><td>${esc(r.status)} ${esc(r.result)}</td><td>${esc(r.created_by)}</td></tr>`).join('') || `<tr><td colspan="7" class="mut">-</td></tr>`}</table></div>`));
  });
}
module.exports = { init, RS_REASON, RATE, fullScript, extraScript, extraLine, XKINDS, guardScript, guardLine, installLine, altScript, altLine, rtStatus, publicBase, KINDS, ACTIONS, NAME };
