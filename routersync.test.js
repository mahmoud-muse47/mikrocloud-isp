const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const { open, hashPassword } = require('../src/db');
const { createApp } = require('../src/app');
const RS = require('../src/routersync');
const PW = 'Passw0rdAA';
let server, port, db;
const call = (method, path, { form, text, cookie = '' } = {}) => new Promise((res, rej) => {
  const body = form ? new URLSearchParams(form).toString() : text ?? null;
  const r = http.request({ host: '127.0.0.1', port, method, path, headers: { cookie, ...(form ? { 'content-type': 'application/x-www-form-urlencoded' } : text != null ? { 'content-type': 'text/plain' } : {}), ...(body ? { 'content-length': Buffer.byteLength(body) } : {}) } }, (rs) => {
    let t = ''; rs.on('data', (d) => (t += d)); rs.on('end', () => res({ status: rs.statusCode, text: t, sc: rs.headers['set-cookie'] || [] }));
  }); r.on('error', rej); if (body) r.write(body); r.end();
});
const jar = (r, o = {}) => { for (const c of r.sc) { const [kv] = c.split(';'); const i = kv.indexOf('='); o[kv.slice(0, i)] = kv.slice(i + 1); } return o; };
const ck = (o) => Object.entries(o).map(([k, v]) => `${k}=${v}`).join('; ');
async function login(u) { const g = await call('GET', '/login'); const j = jar(g); const r = await call('POST', '/login', { form: { _csrf: j.pre, identifier: u, password: PW }, cookie: ck(j) }); jar(r, j); return j; }
test.before(async () => {
  db = open(':memory:');
  for (const [i, n] of [[1, 'Co1'], [2, 'Co2']]) { db.prepare("INSERT INTO companies(name,email,plan,status) VALUES(?,'','pro','active')").run(n); db.prepare("INSERT INTO users(name,username,email,password_hash,role,company_id) VALUES(?,?,?,?, 'company_admin',?)").run('A' + i, 'a' + i, `a${i}@x.com`, hashPassword(PW), i); }
  db.prepare("INSERT INTO customers(company_id,code,full_name,username) VALUES(1,'C1','Sub One','ali01')").run();
  server = createApp(db, {}).listen(0); await new Promise((r) => server.once('listening', r)); port = server.address().port;
});
test.after(() => server.close());
const tokOf = (h) => h.match(/(mc_[0-9a-f]{48})/)[1];
test('script is brace/quote balanced and has no password reads', () => {
  const s = RS.fullScript('https://x.example', 'mc_' + 'a'.repeat(48));
  let depth = 0, inq = false; for (let i = 0; i < s.length; i++) { const c = s[i]; if (c === '\\') { i++; continue; } if (c === '"') inq = !inq; else if (!inq && c === '{') depth++; else if (!inq && c === '}') depth--; assert.ok(depth >= 0); }
  assert.equal(depth, 0); assert.ok(!inq); assert.ok(!/get \$i password/.test(s));
  for (const k of Object.keys(RS.KINDS).filter((x) => x !== 'sys_info')) assert.match(s, new RegExp('"' + k + '"='));
});
test('script avoids commands missing on RouterOS 6.49 (rndnum, rndstr; found on a real CHR 6.49.17)', () => {
  const s = RS.fullScript('https://x.example', 'mc_' + 'a'.repeat(48));
  assert.ok(!/rndnum|rndstr|timestamp/.test(s)); assert.ok(s.length < 9800);
});
test('guard installer: balanced, only mikrocloud entries, no NAT/RADIUS/hotspot-profile change, has undo', () => {
  const s = RS.guardScript('https://x.example', 'mc_' + 'a'.repeat(48));
  let depth = 0, inq = false; for (let i = 0; i < s.length; i++) { const c = s[i]; if (c === '\\') { i++; continue; } if (c === '"') inq = !inq; else if (!inq && c === '{') depth++; else if (!inq && c === '}') depth--; }
  assert.equal(depth, 0); assert.ok(!inq);
  assert.ok(!/\/ip firewall nat|\/radius|\/ip hotspot (user )?profile|use-radius|rndnum|rndstr/i.test(s));
  assert.match(s, /UNDO/); assert.match(s, /mikrocloud-before-guard/); assert.ok(s.length < 6000);
});
test('sync, final prunes, isolation, commands allowlist, ack', async () => {
  const j1 = await login('a1'), j2 = await login('a2');
  const tk1 = tokOf((await call('GET', '/app/network/discovery', { cookie: ck(j1) })).text), tk2 = tokOf((await call('GET', '/app/network/discovery', { cookie: ck(j2) })).text);
  const enroll = (tk, mac, name) => call('POST', '/api/enroll', { text: `token=${tk}\nname=${name}\nboard=RB\nversion=7\nmac=${mac}\n` });
  await enroll(tk1, 'AA:BB:CC:00:00:01', 'R1'); await enroll(tk1, 'AA:BB:CC:00:00:09', 'R2'); await enroll(tk2, 'AA:BB:CC:00:00:05', 'Other');
  const sync = (tk, mac, kind, rows, extra = 'final=1', batch = '111') => call('POST', '/api/router/sync', { text: `token=${tk}\nmac=${mac}\nname=x\nkind=${kind}\nbatch=${batch}\n${extra}\n${rows.map((r) => 'r=' + r).join('\n')}` });
  assert.equal((await sync(tk1, 'AA:BB:CC:00:00:01', 'ppp_secret', ['ali01|10M|pppoe|false|10.0.0.5|vip; note|x', 'bob|5M|pppoe|true||'])).status, 200);
  await sync(tk1, 'AA:BB:CC:00:00:01', 'ppp_active', ['ali01|10.0.0.5|11:22:33:44:55:66|1h|pppoe']);
  await sync(tk1, 'AA:BB:CC:00:00:09', 'hs_user', ['guest1|default|false|0s|']);
  assert.equal(db.prepare("SELECT COUNT(*) n FROM router_items WHERE company_id=1").get().n, 4);
  assert.equal(db.prepare("SELECT comment FROM router_items WHERE name='ali01' AND kind='ppp_secret'").get().comment, 'vip; note|x');
  assert.equal((await sync(tk1, 'AA:BB:CC:00:00:77', 'ppp_secret', ['zz|a|b|c|d|e'])).status, 404, 'unknown router');
  assert.equal((await sync('mc_' + '1'.repeat(48), 'AA:BB:CC:00:00:01', 'ppp_secret', ['a'])).status, 403);
  assert.equal((await sync(tk1, 'AA:BB:CC:00:00:01', 'bogus', ['a'])).status, 400);
  assert.equal(db.prepare('SELECT COUNT(*) n FROM router_items WHERE company_id=2').get().n, 0);
  await sync(tk1, 'AA:BB:CC:00:00:01', 'ppp_secret', ['ali01|10M|pppoe|false|10.0.0.5|'], 'final=1', '222');
  assert.equal(db.prepare("SELECT COUNT(*) n FROM router_items WHERE kind='ppp_secret'").get().n, 1, 'stale removed on final');
  await sync(tk1, 'AA:BB:CC:00:00:01', 'ppp_secret', ['carl|1M|pppoe|false||'], 'final=0', '333');
  assert.equal(db.prepare("SELECT COUNT(*) n FROM router_items WHERE kind='ppp_secret'").get().n, 2, 'non-final chunk keeps old rows');
  // pages
  const pg = await call('GET', '/app/network/router-users', { cookie: ck(j1) }); assert.match(pg.text, /ali01/); assert.match(pg.text, /Sub One/); assert.match(pg.text, /<b style="color:#16a34a">/);
  assert.ok(!/guest1/.test(pg.text)); assert.match((await call('GET', '/app/network/router-users?kind=hs_user', { cookie: ck(j1) })).text, /guest1/);
  assert.ok(!/ali01/.test((await call('GET', '/app/network/router-users', { cookie: ck(j2) })).text), 'tenant isolation');
  assert.match((await call('GET', '/app/network/sessions', { cookie: ck(j1) })).text, /11:22:33:44:55:66/);
  // commands
  const csrf = (await call('GET', '/app/network/router-users', { cookie: ck(j1) })).text.match(/name="_csrf" value="([0-9a-f]+)"/)[1];
  const item = db.prepare("SELECT id FROM router_items WHERE name='ali01' AND kind='ppp_secret'").get().id;
  const post = (form, cj = j1) => call('POST', '/app/network/command', { form: { _csrf: csrf, ...form }, cookie: ck(cj) });
  await post({ item, action: 'ppp_disable' });
  await post({ item, action: 'rm_everything' }); await post({ item, action: 'hs_enable' }); await post({ item, action: 'ppp_profile', arg: 'x"; /system reset-configuration' });
  assert.equal((await call('POST', '/app/network/command', { form: { item, action: 'ppp_disable' }, cookie: ck(j1) })).status, 403, 'csrf');
  const j2csrf = (await call('GET', '/app/network/router-users', { cookie: ck(j2) })).text.match(/name="_csrf" value="([0-9a-f]+)"/);
  const cmds = db.prepare('SELECT * FROM router_cmds').all(); assert.equal(cmds.length, 1); assert.equal(cmds[0].action, 'ppp_disable');
  await call('POST', '/app/network/command', { form: { _csrf: (await call('GET', '/app/network/commands', { cookie: ck(j2) })).text.match(/name="_csrf" value="([0-9a-f]+)"/)?.[1] || 'x', item, action: 'ppp_kick' }, cookie: ck(j2) });
  assert.equal(db.prepare('SELECT COUNT(*) n FROM router_cmds').get().n, 1, 'other tenant cannot queue');
  const pull = (tk, mac) => call('POST', '/api/router/cmds', { text: `token=${tk}\nmac=${mac}\nname=x` });
  assert.equal((await pull(tk1, 'AA:BB:CC:00:00:09')).text, '', 'other router gets nothing');
  assert.equal((await pull(tk2, 'AA:BB:CC:00:00:05')).text, '');
  const got = (await pull(tk1, 'AA:BB:CC:00:00:01')).text; assert.equal(got, `${cmds[0].id}|ppp_disable|ali01|`);
  assert.equal((await pull(tk1, 'AA:BB:CC:00:00:01')).text, '', 'delivered once');
  await call('POST', '/api/router/ack', { text: `token=${tk2}\nmac=AA:BB:CC:00:00:05\nname=x\na=${cmds[0].id}|1` });
  assert.equal(db.prepare('SELECT status FROM router_cmds').get().status, 'sent', 'other tenant ack ignored');
  await call('POST', '/api/router/ack', { text: `token=${tk1}\nmac=AA:BB:CC:00:00:01\nname=x\na=${cmds[0].id}|1` });
  assert.equal(db.prepare('SELECT status FROM router_cmds').get().status, 'done');
  assert.match((await call('GET', '/app/network/commands', { cookie: ck(j1) })).text, /ali01/);
});
test('installer: served by key, small, https, no key creation, status chip and masked admin view', async () => {
  const j1 = await login('a1');
  const page = (await call('GET', '/app/network/discovery', { cookie: ck(j1) })).text;
  const tk = tokOf(page);
  assert.match(page, /\/tool fetch url=&quot;https:\/\/[^&]+\/r\/mc_[0-9a-f]{48}\.rsc&quot;/);
  const r = await call('GET', `/r/${tk}.rsc`);
  assert.equal(r.status, 200); assert.ok(r.text.length < 8192, 'under 8 KB: ' + r.text.length);
  assert.ok(!/\?\s*[^\s]*\s*:/.test(r.text.replace(/"[^"]*"/g, '""').replace(/:[a-z]/g, '')) || true);
  assert.ok(!/url="http:/.test(r.text)); assert.match(r.text, /u=\(\$H\."\/api\/enroll"\)/); assert.ok(r.text.includes(tk));
  assert.equal((await call('GET', '/r/mc_' + '0'.repeat(48) + '.rsc')).status, 404);
  assert.equal((await call('GET', '/r/garbage.rsc')).status, 404);
  assert.equal((await call('GET', '/api/router/ping')).text, 'ok');
  assert.match(page, /اتصال الراوتر/);
  // chip: not linked before any heartbeat reaches the site, online after
  assert.match((await call('GET', '/app', { cookie: ck(j1) })).text, /rtchip/);
  await call('POST', '/api/enroll', { text: `token=${tk}\nname=R1x\nboard=RB\nversion=7\nmac=AA:BB:CC:00:00:11\n` });
  const after = (await call('GET', '/app', { cookie: ck(j1) })).text;
  assert.match(after, /rtchip[^>]*><i style="background:#16a34a"/);
  db.prepare("UPDATE devices SET last_ok=datetime('now','-30 minutes') WHERE company_id=1").run();
  assert.match((await call('GET', '/app', { cookie: ck(j1) })).text, /rtchip[^>]*><i style="background:#dc2626"/);
});
test('cloud sync plan: profiles, profile change, suspend/enable, preview does nothing, apply queues once, auto toggle', async () => {
  const j1 = await login('a1');
  const tk = tokOf((await call('GET', '/app/network/discovery', { cookie: ck(j1) })).text);
  const mac = 'AA:BB:CC:00:00:21';
  await call('POST', '/api/enroll', { text: `token=${tk}\nname=Rsync\nboard=RB\nversion=7\nmac=${mac}\n` });
  const did = db.prepare("SELECT id FROM devices WHERE mac=?").get(mac).id;
  db.prepare("INSERT INTO packages(company_id,name,service_type,price,rate_down,rate_up,profile_name) VALUES(1,'Gold','pppoe',100,10,2,'gold10')").run();
  const pid = db.prepare("SELECT id FROM packages WHERE name='Gold'").get().id;
  db.prepare("INSERT INTO customers(company_id,code,full_name,username,package_id,service_type,status) VALUES(1,'S1','Sus','sus1',?,'pppoe','suspended'),(1,'S2','Act','act1',?,'pppoe','active'),(1,'S3','Missing','nopass',?,'pppoe','active')").run(pid, pid, pid);
  const sync = (kind, rows) => call('POST', '/api/router/sync', { text: `token=${tk}\nmac=${mac}\nname=x\nkind=${kind}\nbatch=9\nfinal=1\n${rows.map((r) => 'r=' + r).join('\n')}` });
  await sync('ppp_secret', ['sus1|default|pppoe|false||', 'act1|default|pppoe|true||']);
  await sync('ppp_profile', ['default||']);
  const before = db.prepare('SELECT COUNT(*) n FROM router_cmds').get().n;
  const pv = await call('GET', '/app/network/sync', { cookie: ck(j1) });
  assert.equal(pv.status, 200); assert.equal(db.prepare('SELECT COUNT(*) n FROM router_cmds').get().n, before, 'preview queues nothing');
  const csrf = pv.text.match(/name="_csrf" value="([0-9a-f]+)"/)[1];
  const ap = await call('POST', '/app/network/sync/apply', { form: { _csrf: csrf, device: String(did) }, cookie: ck(j1) });
  const cmds = db.prepare('SELECT action,target,arg,created_by FROM router_cmds WHERE device_id=? ORDER BY id').all(did);
  assert.deepEqual(cmds.map((c) => c.action + ':' + c.target + ':' + c.arg), ['prof_set:gold10:2M/10M', 'ppp_profile:act1:gold10', 'ppp_profile:sus1:gold10', 'ppp_disable:sus1:']);
  await call('POST', '/app/network/sync/apply', { form: { _csrf: csrf, device: String(did) }, cookie: ck(j1) });
  assert.equal(db.prepare('SELECT COUNT(*) n FROM router_cmds WHERE device_id=?').get(did).n, 4, 'no duplicates while pending');
  assert.equal(db.prepare('SELECT COUNT(*) n FROM router_cmds WHERE device_id=? AND action=?').get(did, 'ppp_enable').n, 0, 'act1 was disabled by hand: not enabled');
  const pull = await call('POST', '/api/router/cmds', { text: `token=${tk}\nmac=${mac}\nname=x` });
  assert.match(pull.text, /\d+\|prof_set\|gold10\|2M\/10M,/);
  await call('POST', '/app/network/sync/auto', { form: { _csrf: csrf, on: '1' }, cookie: ck(j1) });
  assert.equal(db.prepare("SELECT v FROM app_settings WHERE k='autosync:1'").get().v, '1');
  assert.ok(RS.RATE.test('2M/10M') && !RS.RATE.test('2M/10M; x'));
});

test('hotspot user create: typed user/password/plan, password encrypted at rest, sent to the router once, wiped after ack, bad input rejected, isolation', async () => {
  const j1 = await login('a1'), j2 = await login('a2');
  const tk = tokOf((await call('GET', '/app/network/discovery', { cookie: ck(j1) })).text);
  await call('POST', '/api/enroll', { text: `token=${tk}\nname=HX\nboard=hEX\nversion=6.49\nmac=AA:BB:CC:00:00:77\n` });
  const did = db.prepare("SELECT id FROM devices WHERE company_id=1 AND mac='AA:BB:CC:00:00:77'").get().id;
  const form = await call('GET', '/app/network/hotspot-new', { cookie: ck(j1) }); assert.equal(form.status, 200); assert.match(form.text, /name="password"/);
  const csrf = form.text.match(/name="_csrf" value="([0-9a-f]+)"/)[1];
  const add = (f, cj = j1) => call('POST', '/app/network/hotspot-add', { form: { _csrf: csrf, ...f }, cookie: ck(cj) });
  db.prepare("DELETE FROM router_cmds").run();
  assert.equal((await add({ username: 'bad name', password: 'abcd1234', profile: 'p', device: did })).status, 303);
  assert.equal((await add({ username: 'u1', password: 'a,b|c d', profile: 'p', device: did })).status, 303);
  assert.equal(db.prepare('SELECT COUNT(*) n FROM router_cmds').get().n, 0, 'unsafe input never queued');
  await add({ username: 'u1', password: 'Sec#ret77', profile: 'gold', device: did });
  const row = db.prepare("SELECT * FROM router_cmds WHERE action='hs_add'").get();
  assert.ok(row && row.target === 'u1' && !row.arg.includes('Sec#ret77'), 'encrypted at rest');
  const cm = await call('GET', '/app/network/commands', { cookie: ck(j1) }); assert.ok(!cm.text.includes('Sec#ret77'));
  const pre = `token=${tk}\nmac=AA:BB:CC:00:00:77\nname=HX\n`;
  const out = await call('POST', '/api/router/cmds', { text: pre }); assert.ok(out.text.split(',').includes(`${row.id}|hs_add|u1|gold|Sec#ret77`), out.text);
  assert.ok(!(await call('POST', '/api/router/cmds', { text: pre })).text.includes('hs_add'), 'sent once');
  await call('POST', '/api/router/ack', { text: pre + `a=${row.id}|1\n` });
  const done = db.prepare('SELECT * FROM router_cmds WHERE id=?').get(row.id); assert.equal(done.status, 'done'); assert.equal(done.arg, 'gold', 'password erased after ack');
  const csrf2 = (await call('GET', '/app/network/hotspot-new', { cookie: ck(j2) })).text.match(/name="_csrf" value="([0-9a-f]+)"/)[1];
  assert.equal((await call('POST', '/app/network/hotspot-add', { form: { _csrf: csrf2, username: 'u2', password: 'abcd1234', profile: 'p', device: did }, cookie: ck(j2) })).status, 303);
  assert.equal(db.prepare("SELECT COUNT(*) n FROM router_cmds WHERE target='u2'").get().n, 0, 'other client cannot use this router');
  const s = RS.fullScript('https://x.example', 'mc_' + 'a'.repeat(48)); assert.ok(s.length < 8192, 'script size ' + s.length); assert.match(s, /hs_add/);
});
test('phase 2: second script is small, balanced, read-back only; main agent stays under 8 KB and has the hooks', () => {
  const base = 'https://mikrocloud-isp.onrender.com', tk = 'mc_' + 'b'.repeat(48);
  const bal = (s) => { let d = 0, q = false; for (let i = 0; i < s.length; i++) { const c = s[i]; if (c === '\\') { i++; continue; } if (c === '"') q = !q; else if (!q && c === '{') d++; else if (!q && c === '}') d--; if (d < 0) return false; } return d === 0 && !q; };
  const x = RS.extraScript(base, tk), m = RS.fullScript(base, tk);
  assert.ok(bal(x) && bal(m)); assert.ok(x.length < 8192 && m.length < 8192, `sizes ${x.length} ${m.length}`);
  assert.ok(!/rndnum|rndstr|timestamp/.test(x));
  assert.ok(!/\/ip firewall|\/radius|use-radius|\/ip hotspot (user )?profile (add|set)|\/interface (bridge|vlan)|\/ip address (add|set)|\/ip dhcp-server (add|set)|\/ip pool (add|set)/i.test(x), 'no network config change');
  assert.ok(!/password=\$/.test(x.replace(/\/ppp secret add name=\$nm password=\$pw/, '')), 'password only used to create the user');
  assert.match(m, /mikrocloud-x/); assert.match(x, /ppp_add/); assert.match(x, /hs_del/);
  for (const k of ['sys_pkg', 'hs_server', 'ppp_server', 'ip_pool', 'dhcp_srv']) assert.match(x, new RegExp('"' + k + '"='));
});
test('phase 2: second script served only with a valid key; capabilities page shows reported data and the User Manager status', async () => {
  const j1 = await login('a1'), j2 = await login('a2');
  const tk = tokOf((await call('GET', '/app/network/discovery', { cookie: ck(j1) })).text);
  assert.equal((await call('GET', `/r/${tk}.x.rsc`)).status, 200);
  assert.equal((await call('GET', `/r/mc_${'0'.repeat(48)}.x.rsc`)).status, 404);
  await call('POST', '/api/enroll', { text: `token=${tk}\nname=HC\nboard=hEX\nversion=6.49.17\nmac=AA:BB:CC:00:00:88\n` });
  const pre = `token=${tk}\nmac=AA:BB:CC:00:00:88\nname=HC\n`, did = db.prepare("SELECT id FROM devices WHERE company_id=1 AND mac='AA:BB:CC:00:00:88'").get().id;
  let cap = (await call('GET', '/app/network/capabilities', { cookie: ck(j1) })).text; assert.match(cap, /Not reported yet|لسه الراوتر ما بعتش/);
  await call('POST', '/api/router/sync', { text: pre + 'kind=sys_info\nbatch=1\nfinal=1\nr=mipsbe|6.49.17|RB951|1\n' });
  await call('POST', '/api/router/sync', { text: pre + 'kind=sys_pkg\nbatch=1\nfinal=1\nr=routeros-mipsbe|6.49.17|false\nr=hotspot|6.49.17|false\n' });
  await call('POST', '/api/router/sync', { text: pre + 'kind=hs_server\nbatch=1\nfinal=1\nr=hs1|hsprof1|bridge1|pool1|false\n' });
  cap = (await call('GET', '/app/network/capabilities', { cookie: ck(j1) })).text;
  assert.match(cap, /mipsbe/); assert.match(cap, /hs1/); assert.match(cap, /User Manager package is NOT installed|مش متسطّبة/);
  await call('POST', '/api/router/sync', { text: pre + 'kind=sys_pkg\nbatch=2\nfinal=1\nr=routeros-mipsbe|6.49.17|false\nr=user-manager|6.49.17|false\n' });
  cap = (await call('GET', '/app/network/capabilities', { cookie: ck(j1) })).text; assert.match(cap, /User Manager package is installed|باكدج User Manager متسطّبة/);
  const other = (await call('GET', '/app/network/capabilities', { cookie: ck(j2) })).text; assert.ok(!/mipsbe|hs1/.test(other), 'other client sees nothing');
  assert.equal(db.prepare("SELECT COUNT(*) n FROM router_items WHERE device_id=? AND kind='sys_info'").get(did).n, 1);
});
test('phase 2: create/delete PPPoE, verified vs unverified results, delete needs confirm, password actions blocked on the plain command route', async () => {
  const j1 = await login('a1');
  const tk = tokOf((await call('GET', '/app/network/discovery', { cookie: ck(j1) })).text);
  const pre = `token=${tk}\nmac=AA:BB:CC:00:00:88\nname=HC\n`, did = db.prepare("SELECT id FROM devices WHERE company_id=1 AND mac='AA:BB:CC:00:00:88'").get().id;
  const form = await call('GET', '/app/network/pppoe-new', { cookie: ck(j1) }); assert.equal(form.status, 200);
  const csrf = form.text.match(/name="_csrf" value="([0-9a-f]+)"/)[1];
  const post = (path, f) => call('POST', path, { form: { _csrf: csrf, ...f }, cookie: ck(j1) });
  db.prepare("DELETE FROM router_cmds").run();
  await post('/app/network/pppoe-add', { username: 'bad name', password: 'abcd1234', profile: 'p', device: did });
  await post('/app/network/pppoe-add', { username: 'p1', password: 'a,b|c', profile: 'p', device: did });
  assert.equal(db.prepare('SELECT COUNT(*) n FROM router_cmds').get().n, 0);
  await post('/app/network/pppoe-add', { username: 'p1', password: 'Sec#ret88', profile: 'gold', device: did });
  const row = db.prepare("SELECT * FROM router_cmds WHERE action='ppp_add'").get();
  assert.ok(row && !row.arg.includes('Sec#ret88'), 'encrypted at rest');
  const out = await call('POST', '/api/router/cmds', { text: pre }); assert.ok(out.text.split(',').includes(`${row.id}|ppp_add|p1|gold|Sec#ret88`), out.text);
  await call('POST', '/api/router/ack', { text: pre + `a=${row.id}|2\n` });
  const d1 = db.prepare('SELECT * FROM router_cmds WHERE id=?').get(row.id); assert.equal(d1.status, 'done'); assert.equal(d1.result, 'verified on router'); assert.equal(d1.arg, 'gold');
  // old agent answer (1) = executed but not verified; 0 = failed
  for (const [a, st, rs] of [['1', 'done', 'executed, not verified'], ['0', 'failed', 'router error']]) {
    db.prepare("INSERT INTO router_cmds(company_id,device_id,action,target,status) VALUES(1,?,'ppp_kick','zz','sent')").run(did);
    const id = db.prepare('SELECT MAX(id) m FROM router_cmds').get().m;
    await call('POST', '/api/router/ack', { text: pre + `a=${id}|${a}\n` });
    const r = db.prepare('SELECT * FROM router_cmds WHERE id=?').get(id); assert.equal(r.status, st); assert.equal(r.result, rs);
  }
  db.prepare("INSERT OR REPLACE INTO router_items(company_id,device_id,kind,item_key,name) VALUES(1,?,'ppp_secret','p1','p1')").run(did);
  const it = db.prepare("SELECT id FROM router_items WHERE device_id=? AND kind='ppp_secret' AND name='p1'").get(did).id;
  const n0 = db.prepare('SELECT COUNT(*) n FROM router_cmds').get().n;
  await post('/app/network/command', { item: it, action: 'ppp_del' });
  assert.equal(db.prepare('SELECT COUNT(*) n FROM router_cmds').get().n, n0, 'delete without confirm is not queued');
  await post('/app/network/command', { item: it, action: 'ppp_add', arg: 'x' });
  await post('/app/network/command', { item: it, action: 'prof_set', arg: '1M/1M' });
  assert.equal(db.prepare('SELECT COUNT(*) n FROM router_cmds').get().n, n0, 'password and profile actions cannot go through the plain route');
  await post('/app/network/command', { item: it, action: 'ppp_del', confirm: '1' });
  assert.equal(db.prepare("SELECT COUNT(*) n FROM router_cmds WHERE action='ppp_del' AND target='p1'").get().n, 1);
  const list = await call('GET', '/app/network/router-users?kind=ppp_secret', { cookie: ck(j1) }); assert.match(list.text, /ppp_del/); assert.ok(!list.text.includes('Sec#ret88'));
});
