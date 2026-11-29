const crypto = require('node:crypto');
const { esc, page, csrfField, field, select } = require('./views');
const { ROUTER_CATS, AP_CATS } = require('./plans');
const RS = require('./routersync');
const INST = require('./installer');
const makeKeys = require('./routerkeys');
const makeLog = require('./routerlog');

const CATS = [
  ['main_router', 'Main MikroTik Router'], ['secondary_router', 'Secondary MikroTik Router'], ['core_router', 'Core Router'], ['edge_router', 'Edge Router'],
  ['ap', 'Wireless Access Point (AP)'], ['outdoor_ap', 'Outdoor Access Point'], ['indoor_ap', 'Indoor Access Point'], ['cpe', 'Wireless CPE'],
  ['switch', 'Network Switch'], ['managed_switch', 'Managed Switch'], ['poe_switch', 'PoE Switch'], ['controller', 'Wireless Controller'],
  ['repeater', 'Repeater'], ['bridge', 'Bridge Device'], ['ont', 'Fiber ONT/ONU'], ['other', 'Other network devices'],
];
const KINDS = {
  all: null, routers_main: ['main_router', 'core_router', 'edge_router'], routers_secondary: ['secondary_router'], aps: ['ap', 'outdoor_ap', 'indoor_ap', 'controller'],
  wireless: ['cpe', 'repeater', 'bridge', 'ap', 'outdoor_ap', 'indoor_ap'], switches: ['switch', 'managed_switch', 'poe_switch'], fiber: ['ont'],
};
const PAGES = [['all', 'All Devices', '/app/network'], ['routers_main', 'Main Routers', '/app/network/main-routers'], ['routers_secondary', 'Secondary Routers', '/app/network/secondary-routers'],
  ['aps', 'Access Points', '/app/network/access-points'], ['wireless', 'Wireless Devices', '/app/network/wireless'], ['switches', 'Switches', '/app/network/switches'], ['fiber', 'Fiber Devices', '/app/network/fiber'],
  ['topology', 'Network Topology', '/app/network/topology'], ['discovery', 'Device Discovery', '/app/network/discovery'], ['rlog', 'Router Log', '/app/network/router-log'], ['groups', 'Device Groups', '/app/network/groups'],
  ['alerts', 'Device Alerts', '/app/network/alerts'], ['logs', 'Device Activity Logs', '/app/network/logs'],
  ['rusers', 'Router Users', '/app/network/router-users'], ['sessions', 'Live Sessions', '/app/network/sessions'], ['cmds', 'Router Commands', '/app/network/commands'], ['rsync', 'Cloud Sync', '/app/network/sync'], ['caps', 'Router Capabilities', '/app/network/capabilities']];
const MAC = /^([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}$/;
const IPV4 = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/;
const clean = (v, max = 200) => String(v ?? '').trim().slice(0, max);
const nowSql = () => new Date().toISOString().slice(0, 19).replace('T', ' ');

function init(h, P) {
  const { app, db, q, q1, run, audit, ctx, go, deny, needAdmin, nav } = h;

  const encrypt = h.S.enc, decrypt = h.S.dec;
  const RK = makeKeys(q, q1, run, encrypt, decrypt);
  const RL = makeLog(q, q1, run);

  const catLabel = (d, t) => { const c = CATS.find((x) => x[0] === d.category); return c ? t(c[1]) : String(d.category).replace(/^custom:/, ''); };
  // status is derived ONLY from heartbeat results: never "online" just because a record exists
  function liveStatus(d) {
    if (!d.last_ok) return 'unknown';
    if (d.protocol === 'heartbeat') return RS.rtStatus(d.last_ok).st;
    const iv = Math.max(1, d.hb_interval || 5), age = (Date.now() - new Date(d.last_ok.replace(' ', 'T') + 'Z').getTime()) / 60000;
    return age <= iv * 2 ? 'online' : age <= iv * 5 ? 'unstable' : 'offline';
  }
  const dot = (st, t) => `<span title="${t(st[0].toUpperCase() + st.slice(1))}" style="display:inline-block;width:12px;height:12px;border-radius:50%;background:${{ online: '#16a34a', unknown: '#9ca3af', offline: '#dc2626', unstable: '#eab308' }[st]}"></span>`;
  function evaluate(cid) {
    for (const d of q('SELECT * FROM devices WHERE company_id=?', cid)) {
      const st = liveStatus(d);
      if (st === d.status) continue;
      const sev = st === 'offline' ? 'critical' : st === 'unstable' ? 'warning' : 'info';
      const kind = st === 'online' ? 'device_restored' : st === 'offline' ? 'device_offline' : st === 'unstable' ? 'device_unstable' : 'device_unknown';
      run('UPDATE devices SET status=?, fails=? WHERE id=?', st, st === 'online' ? 0 : d.fails + 1, d.id);
      run('INSERT INTO device_alerts(company_id,device_id,severity,kind,msg) VALUES(?,?,?,?,?)', cid, d.id, sev, kind, d.name);
    }
  }
  const timer = setInterval(() => { try { for (const c of q('SELECT id FROM companies')) evaluate(c.id); } catch { } }, 60000);
  timer.unref();

  const gate = (req, res, next) => {
    const co = q1('SELECT * FROM companies WHERE id=?', req.user.company_id);
    if (!P.hasModule(co, 'network')) return deny(req, res, 'module');
    evaluate(co.id); next();
  };
  const own = (req, res) => { const d = q1('SELECT * FROM devices WHERE id=? AND company_id=?', Number(req.params.id), req.user.company_id); if (!d) { deny(req, res, 404); return null; } return d; };
  const sub = (req, active, body) => {
    const t = req.i.t;
    return body;
  };
  const gName = (d) => d.grp || '-';

  function table(req, rows) {
    const t = req.i.t, byId = Object.fromEntries(q('SELECT id,name FROM devices WHERE company_id=?', req.user.company_id).map((r) => [r.id, r.name]));
    return `<div class="card tbl" data-autorefresh="1"><table><tr><th></th><th>${t('Device name')}</th><th>${t('Device type')}</th><th>${t('Manufacturer')}</th><th>${t('Device model')}</th><th>${t('IP address')}</th><th>${t('MAC address')}</th><th>${t('Location')}</th><th>${t('Parent device')}</th><th>${t('Connection status')}</th><th>${t('Last connection')}</th><th>${t('Uptime')}</th><th></th></tr>
${rows.map((d) => { const st = liveStatus(d); return `<tr><td>${dot(st, t)}</td><td><a href="/app/network/devices/${d.id}">${esc(d.name)}</a>${mkBadge(d)}</td><td>${esc(catLabel(d, t))}</td><td>${esc(d.manufacturer)}</td><td>${esc(d.model)}</td><td>${esc(d.ip)}</td><td>${esc(d.mac)}</td><td>${esc([d.location, d.building, d.area].filter(Boolean).join(' / '))}</td><td>${esc(byId[d.parent_id] || '-')}</td><td>${t(st[0].toUpperCase() + st.slice(1))}</td><td>${esc(d.last_ok || '-')}</td><td>${t('Not reported')}</td><td><a href="/app/network/devices/${d.id}">${t('View')}</a></td></tr>`; }).join('') || `<tr><td colspan="13">${t('No results')}</td></tr>`}</table></div>`;
  }
  const listPage = (key, title) => (req, res) => {
    const t = req.i.t, c = ctx(req), cats = KINDS[key];
    const all = q('SELECT * FROM devices WHERE company_id=? ORDER BY id DESC', req.user.company_id);
    const rows = mkFirst(cats ? all.filter((d) => cats.includes(d.category)) : all);
    const sm = { online: 0, unknown: 0, offline: 0, unstable: 0 }; rows.forEach((d) => { sm[liveStatus(d)]++; });
    res.send(page(c, title, sub(req, key, `<div class="card"><a class="btn" style="color:#fff" href="/app/network/discovery">${t('Connect MikroTik (automatic)')}</a> <span class="mut">${Object.entries(sm).map(([k, v]) => `${dot(k, t)} ${v}`).join(' &nbsp; ')}</span></div>${table(req, rows)}`), nav(req)));
  };
  app.get('/app/network', needAdmin, gate, listPage('all', 'All Devices'));
  app.get('/app/network/main-routers', needAdmin, gate, listPage('routers_main', 'Main Routers'));
  app.get('/app/network/secondary-routers', needAdmin, gate, listPage('routers_secondary', 'Secondary Routers'));
  app.get('/app/network/access-points', needAdmin, gate, listPage('aps', 'Access Points'));
  app.get('/app/network/wireless', needAdmin, gate, listPage('wireless', 'Wireless Devices'));
  app.get('/app/network/switches', needAdmin, gate, listPage('switches', 'Switches'));
  app.get('/app/network/fiber', needAdmin, gate, listPage('fiber', 'Fiber Devices'));

  const devForm = (req, c, d = {}, isNew = true) => {
    const t = req.i.t, groups = q('SELECT name FROM device_groups WHERE company_id=? ORDER BY name', req.user.company_id), others = q('SELECT id,name FROM devices WHERE company_id=? AND id<>? ORDER BY name', req.user.company_id, d.id || 0);
    const isCustom = String(d.category || '').startsWith('custom:');
    return `<form method="post" action="${isNew ? '/app/network/devices' : `/app/network/devices/${d.id}`}">${csrfField(c)}<div class="card"><div class="row2">
${field(t('Device name'), 'name', d.name, { req: true })}${select(t('Device category'), 'category', isCustom ? 'other' : d.category || 'ap', CATS.map(([k, l]) => [k, t(l)]))}
${field(t('Custom category (optional)'), 'custom_category', isCustom ? d.category.slice(7) : '')}${field(t('Manufacturer'), 'manufacturer', d.manufacturer)}${field(t('Device model'), 'model', d.model)}
${field(t('MAC address'), 'mac', d.mac)}${field(t('IP address'), 'ip', d.ip)}${field(t('Management IP'), 'mgmt_ip', d.mgmt_ip)}${field(t('Serial number'), 'serial', d.serial)}${field(t('Firmware version'), 'firmware', d.firmware)}
${field(t('Device location'), 'location', d.location)}${field(t('Building'), 'building', d.building)}${field(t('Floor'), 'floor', d.floor)}${field(t('Area'), 'area', d.area)}
${select(t('Parent device'), 'parent_id', d.parent_id || '', [['', '-'], ...others.map((o) => [o.id, o.name])])}${select(t('Device group'), 'grp', d.grp || '', [['', '-'], ...groups.map((g) => [g.name, g.name])])}
${select(t('Management protocol'), 'protocol', d.protocol || 'manual', [['manual', t('Manual registration')], ['heartbeat', t('Heartbeat')], ['routeros_api', 'RouterOS API'], ['snmp', 'SNMP']])}
${field(t('Heartbeat interval (minutes)'), 'hb_interval', d.hb_interval || 5, { type: 'number' })}
${isNew ? `${field(t('Username'), 'cred_user', '')}${field(t('Password'), 'cred_pass', '', { type: 'password' })}` : ''}
<div style="grid-column:1/-1">${field(t('Notes'), 'notes', d.notes, { ta: true })}</div></div></div><p><button>${t('Save')}</button></p></form>`;
  };
  app.get('/app/network/devices/new', needAdmin, gate, (req, res) => { const c = ctx(req); res.send(page(c, 'Add Network Device', sub(req, 'all', devForm(req, c)), nav(req))); });
  function parseDev(req, existing) {
    const b = req.body, cid = req.user.company_id, t = req.i.t;
    const name = clean(b.name, 120); if (!name) return { err: t('required') };
    let cat = CATS.some((x) => x[0] === b.category) ? b.category : 'other';
    if (clean(b.custom_category, 40)) cat = 'custom:' + clean(b.custom_category, 40);
    const mac = clean(b.mac, 20).toUpperCase().replace(/-/g, ':'), ip = clean(b.ip, 45), mip = clean(b.mgmt_ip, 45);
    if (mac && !MAC.test(mac)) return { err: t('Invalid MAC address') };
    for (const v of [ip, mip]) if (v && !IPV4.test(v)) return { err: t('Invalid IP address') };
    const dupId = existing ? existing.id : 0;
    if (mac && q1('SELECT 1 x FROM devices WHERE company_id=? AND mac=? AND id<>?', cid, mac, dupId)) return { err: t('Duplicate device (same MAC address)') };
    if (ip && q1('SELECT 1 x FROM devices WHERE company_id=? AND ip=? AND id<>?', cid, ip, dupId)) return { err: t('Duplicate device (same IP address)') };
    let parent = b.parent_id ? Number(b.parent_id) : null;
    if (parent && (!q1('SELECT 1 x FROM devices WHERE id=? AND company_id=?', parent, cid) || parent === dupId)) return { err: t('Invalid parent device') };
    if (parent && existing) { let p = parent, n = 0; while (p && n++ < 50) { if (p === existing.id) return { err: t('Invalid parent device') }; p = (q1('SELECT parent_id FROM devices WHERE id=?', p) || {}).parent_id; } }
    const grp = clean(b.grp, 60);
    if (grp && !q1('SELECT 1 x FROM device_groups WHERE company_id=? AND name=?', cid, grp)) return { err: t('Invalid parent device') };
    return { v: [name, cat, clean(b.manufacturer, 80), clean(b.model, 80), mac, ip, mip, clean(b.serial, 80), clean(b.firmware, 60), clean(b.location, 120), clean(b.building, 80), clean(b.floor, 40), clean(b.area, 80), parent, grp,
      ['manual', 'heartbeat', 'routeros_api', 'snmp'].includes(b.protocol) ? b.protocol : 'manual', clean(b.notes, 1000), Math.round(Math.min(1440, Math.max(1, Number(b.hb_interval) || 5)))], cat };
  }
  app.post('/app/network/devices', needAdmin, gate, (req, res) => {
    const t = req.i.t, cid = req.user.company_id, r = parseDev(req, null);
    if (r.err) return go(res, '/app/network/devices/new', 'err', r.err);
    const lm = P.checkLimit(cid, 'max_devices') || (ROUTER_CATS.includes(r.cat) && P.checkLimit(cid, 'max_routers')) || (AP_CATS.includes(r.cat) && P.checkLimit(cid, 'max_aps'));
    if (lm) { audit(req, 'limit_blocked', lm.key); return go(res, '/app/network/devices/new', 'err', P.limitMsg(t, lm)); }
    const token = crypto.randomBytes(20).toString('hex');
    const id = run(`INSERT INTO devices(company_id,name,category,manufacturer,model,mac,ip,mgmt_ip,serial,firmware,location,building,floor,area,parent_id,grp,protocol,notes,hb_interval,hb_token) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, cid, ...r.v, token).lastInsertRowid;
    if (req.body.cred_pass) run('UPDATE devices SET cred_user=?, cred_enc=? WHERE id=?', clean(req.body.cred_user, 80), encrypt(String(req.body.cred_pass).slice(0, 200)), id);
    audit(req, 'device_registered', `${r.v[0]} (${r.cat})`);
    go(res, `/app/network/devices/${id}`, 'ok', t('Created'));
  });
  app.get('/app/network/devices/:id', needAdmin, gate, (req, res) => {
    const d = own(req, res); if (!d) return;
    const t = req.i.t, c = ctx(req), st = liveStatus(d);
    const base = `${req.protocol}://${req.get('host')}`, hb = `${base}/api/heartbeat/${d.hb_token}`;
    const alerts = q('SELECT * FROM device_alerts WHERE device_id=? AND company_id=? ORDER BY id DESC LIMIT 15', d.id, d.company_id);
    const logs = q("SELECT * FROM audit_log WHERE company_id=? AND action LIKE 'device_%' AND detail LIKE ? ORDER BY id DESC LIMIT 15", d.company_id, `%${d.name}%`);
    const kv = (k, v) => `<tr><td class="mut">${t(k)}</td><td>${esc(v || '-')}</td></tr>`;
    res.send(page(c, d.name, sub(req, 'all', `<div class="card"><h3>${dot(st, t)} ${esc(d.name)} <span class="mut">${t(st[0].toUpperCase() + st.slice(1))}</span></h3><div class="tbl"><table>
${kv('Device type', catLabel(d, t))}${kv('Manufacturer', d.manufacturer)}${kv('Device model', d.model)}${kv('MAC address', d.mac)}${kv('IP address', d.ip)}${kv('Management IP', d.mgmt_ip)}${kv('Serial number', d.serial)}${kv('Firmware version', d.firmware)}
${kv('Device location', [d.location, d.building, d.floor, d.area].filter(Boolean).join(' / '))}${kv('Device group', gName(d))}${kv('Management protocol', d.protocol)}${kv('Last successful connection', d.last_ok)}${kv('Last failed check', d.last_fail)}${kv('Consecutive failures', String(d.fails))}
${kv('Credentials', d.cred_enc ? `${d.cred_user} / ******** (${t('encrypted')})` : t('None'))}</table></div>
<p class="mut">${t('CPU, memory, temperature, signal, clients and traffic are not shown: this device has no connected management adapter, and only metrics the device actually reports are displayed.')}</p></div>
<div class="card"><h3>${t('Heartbeat monitoring')}</h3><p class="mut">${t('Status comes only from heartbeats sent by the device or a script on the client network. Run this on the MikroTik scheduler (interval equal to the heartbeat interval):')}</p>
<input readonly onfocus="this.select()" value="${esc(`/tool fetch url="${hb}" keep-result=no`)}"></div>
<div class="card"><h3>${t('Available management actions')}</h3><p class="mut">${t('None. Reboot, Wi-Fi changes, backup and similar actions need a device adapter (RouterOS API, SNMP or vendor API), which is not connected in this version. Nothing is shown as done unless a device confirms it.')}</p></div>
<div class="card"><h3>${t('Edit')}</h3>${devForm(req, c, d, false)}
<form method="post" action="/app/network/devices/${d.id}/credentials" class="row">${csrfField(c)}${field(t('Username'), 'cred_user', d.cred_user)}${field(t('New password'), 'cred_pass', '', { type: 'password', req: true })}<div style="padding-top:22px"><button class="sec">${t('Rotate credentials')}</button></div></form>
<form method="post" action="/app/network/devices/${d.id}/delete" onsubmit="return confirm('?')">${csrfField(c)}<button class="bad">${t('Delete')}</button></form></div>
<div class="card tbl"><h3>${t('Device Alerts')}</h3><table>${alerts.map((a) => `<tr><td>${esc(a.created_at)}</td><td>${esc(a.severity)}</td><td>${t(a.kind)}</td></tr>`).join('') || `<tr><td>${t('No results')}</td></tr>`}</table></div>
<div class="card tbl"><h3>${t('Device Activity Logs')}</h3><table>${logs.map((a) => `<tr><td>${esc(a.ts)}</td><td>${esc(a.action)}</td><td>${esc(a.detail)}</td></tr>`).join('') || `<tr><td>${t('No results')}</td></tr>`}</table></div>`), nav(req)));
  });
  app.post('/app/network/devices/:id', needAdmin, gate, (req, res) => {
    const d = own(req, res); if (!d) return;
    const t = req.i.t, r = parseDev(req, d);
    if (r.err) return go(res, `/app/network/devices/${d.id}`, 'err', r.err);
    if (!(ROUTER_CATS.includes(d.category) || AP_CATS.includes(d.category)) && (ROUTER_CATS.includes(r.cat) || AP_CATS.includes(r.cat))) {
      const lm = ROUTER_CATS.includes(r.cat) ? P.checkLimit(d.company_id, 'max_routers') : P.checkLimit(d.company_id, 'max_aps');
      if (lm) return go(res, `/app/network/devices/${d.id}`, 'err', P.limitMsg(t, lm));
    }
    run(`UPDATE devices SET name=?,category=?,manufacturer=?,model=?,mac=?,ip=?,mgmt_ip=?,serial=?,firmware=?,location=?,building=?,floor=?,area=?,parent_id=?,grp=?,protocol=?,notes=?,hb_interval=? WHERE id=? AND company_id=?`, ...r.v, d.id, d.company_id);
    const changed = []; if (d.ip !== r.v[5]) changed.push('ip'); if (d.mac !== r.v[4]) changed.push('mac');
    audit(req, 'device_edited', `${r.v[0]}${changed.length ? ' changed: ' + changed.join(',') : ''}`);
    go(res, `/app/network/devices/${d.id}`, 'ok', t('Saved'));
  });
  app.post('/app/network/devices/:id/credentials', needAdmin, gate, (req, res) => {
    const d = own(req, res); if (!d) return;
    const pw = String(req.body.cred_pass || ''); if (!pw) return go(res, `/app/network/devices/${d.id}`, 'err', req.i.t('required'));
    run('UPDATE devices SET cred_user=?, cred_enc=? WHERE id=?', clean(req.body.cred_user, 80), encrypt(pw.slice(0, 200)), d.id);
    audit(req, 'device_credentials_changed', d.name);
    go(res, `/app/network/devices/${d.id}`, 'ok', req.i.t('Saved'));
  });
  app.post('/app/network/devices/:id/delete', needAdmin, gate, (req, res) => {
    const d = own(req, res); if (!d) return;
    run('UPDATE devices SET parent_id=NULL WHERE parent_id=? AND company_id=?', d.id, d.company_id);
    run('DELETE FROM devices WHERE id=? AND company_id=?', d.id, d.company_id);
    audit(req, 'device_deleted', d.name);
    go(res, '/app/network', 'ok', req.i.t('Deleted'));
  });
  // heartbeat from a device / script (GET so a MikroTik fetch can call it). The token identifies the device.
  app.get('/api/heartbeat/:token', (req, res) => {
    const tok = String(req.params.token || '');
    if (!/^[0-9a-f]{40}$/.test(tok)) return res.status(404).json({ ok: false });
    const d = q1('SELECT * FROM devices WHERE hb_token=?', tok);
    if (!d) return res.status(404).json({ ok: false });
    run('UPDATE devices SET last_ok=?, last_check=?, fails=0 WHERE id=?', nowSql(), nowSql(), d.id);
    evaluate(d.company_id);
    res.json({ ok: true });
  });

  app.get('/app/network/topology', needAdmin, gate, (req, res) => {
    const t = req.i.t, c = ctx(req), rows = q('SELECT * FROM devices WHERE company_id=? ORDER BY name', req.user.company_id);
    const kids = (id) => rows.filter((r) => (r.parent_id || null) === id);
    const node = (d, depth) => `<li>${dot(liveStatus(d), t)} <a href="/app/network/devices/${d.id}">${esc(d.name)}</a> <span class="mut">${esc(catLabel(d, t))}</span> <span class="badge">${t('Manual link')}</span>${depth < 20 && kids(d.id).length ? `<ul>${kids(d.id).map((k) => node(k, depth + 1)).join('')}</ul>` : ''}</li>`;
    res.send(page(c, 'Network Topology', sub(req, 'topology', `<div class="card"><p class="mut">${t('Every link here is a manually configured parent relationship. No link is verified automatically, and none is guessed from IP addresses. Set the parent on each device page.')}</p>
<div id="topo" style="transform-origin:top left"><ul style="list-style:none;padding-inline-start:20px"><li><b>${t('Internet')}</b><ul style="list-style:none;padding-inline-start:20px">${kids(null).map((d) => node(d, 0)).join('') || `<li>${t('No results')}</li>`}</ul></li></ul></div>
<p><button class="sec" type="button" onclick="z(0.1)">+</button> <button class="sec" type="button" onclick="z(-0.1)">-</button></p><script>var zz=1;function z(d){zz=Math.max(.4,Math.min(2,zz+d));document.getElementById('topo').style.transform='scale('+zz+')'}</script></div>`), nav(req)));
  });
  // ---- automatic link: per-client enrollment token + generated RouterOS script
  const tokHash = (tk) => crypto.createHash('sha256').update(tk).digest('hex');
  function companyToken(cid, rotate) {
    const co = q1('SELECT enroll_hash, enroll_enc FROM companies WHERE id=?', cid);
    if (!rotate && co && co.enroll_enc) { try { return decrypt(co.enroll_enc); } catch { } }
    const tk = 'mc_' + crypto.randomBytes(24).toString('hex');
    run('UPDATE companies SET enroll_hash=?, enroll_enc=?, enroll_at=? WHERE id=?', tokHash(tk), encrypt(tk), nowSql(), cid);
    return tk;
  }
  const routerScript = (base, tk) => `# MikroCloud link - paste the whole block into the MikroTik terminal (RouterOS 7)
:global mcSend do={
  :local nb ""
  :foreach i in=[/ip neighbor find] do={
    :local m ""; :local n ""; :local p ""; :local a ""
    :do {:set m [/ip neighbor get $i mac-address]} on-error={}
    :do {:set n [/ip neighbor get $i identity]} on-error={}
    :do {:set p [/ip neighbor get $i platform]} on-error={}
    :do {:set a [/ip neighbor get $i address]} on-error={}
    :set nb ($nb . $m . "|" . $n . "|" . $p . "|" . $a . ";")
  }
  :local bd ""; :local sn ""; :local mac ""
  :do {:set bd [/system resource get board-name]} on-error={}
  :do {:set sn [/system routerboard get serial-number]} on-error={}
  :do {:set mac [/interface ethernet get [find where !slave] mac-address]} on-error={}
  :local body ("token=${tk}\\nname=" . [/system identity get name] . "\\nboard=" . $bd . "\\nversion=" . [/system resource get version] . "\\nserial=" . $sn . "\\nmac=" . $mac . "\\nnb=" . $nb)
  :do {/tool fetch url="${base}/api/enroll" http-method=post http-header-field="Content-Type: text/plain" http-data=$body keep-result=no} on-error={:log warning "MikroCloud: send failed"}
}
/system script remove [find name=mikrocloud]
/system script add name=mikrocloud policy=read,test,policy source=":global mcSend; \\$mcSend"
/system scheduler remove [find name=mikrocloud]
/system scheduler add name=mikrocloud interval=5m on-event="/system script run mikrocloud" start-time=startup policy=read,test,policy
/system script run mikrocloud
`;
  const DOT = { online: '#16a34a', unstable: '#eab308', offline: '#dc2626', none: '#9ca3af' };
  const STL = { online: 'Online', unstable: 'Unstable', offline: 'Offline', none: 'Not linked' };
  const ago = (m, t) => m === null || m === undefined ? '-' : m < 1 ? t('just now') : m < 60 ? `${m} ${t('min ago')}` : m < 1440 ? `${Math.floor(m / 60)} ${t('h ago')}` : `${Math.floor(m / 1440)} ${t('d ago')}`;
  function linkInfo(cid) {
    const d = q1("SELECT MAX(last_ok) AS m, COUNT(*) AS n FROM devices WHERE company_id=? AND protocol='heartbeat'", cid);
    const r = RS.rtStatus(d && d.m), sy = q1('SELECT MAX(seen_at) AS m FROM router_items WHERE company_id=?', cid), ak = q1("SELECT MAX(done_at) AS m FROM router_cmds WHERE company_id=? AND status IN ('done','failed')", cid);
    const mins = (v) => v ? RS.rtStatus(v).ago : null;
    return { st: r.st, ago: r.ago, sync: mins(sy && sy.m), ack: mins(ak && ak.m), n: d ? d.n : 0 };
  }
  const dotHtml = (st, t, big) => `<span title="${esc(t(STL[st]))}" style="display:inline-block;width:${big ? 16 : 12}px;height:${big ? 16 : 12}px;border-radius:50%;background:${DOT[st]};box-shadow:0 0 0 3px ${DOT[st]}33;vertical-align:middle"></span>`;
  // status card shown on the client connect page and the super admin client page
  const linkCard = (cid, t) => { const L = linkInfo(cid); return `<div class="card"><h3>${dotHtml(L.st, t, true)} ${t('Router connection')}: <b>${t(STL[L.st])}</b></h3>
<p class="mut">${L.st === 'none' ? t('No router has linked yet. Paste the install line below into the MikroTik terminal.') : `${t('Last seen')}: ${ago(L.ago, t)} &middot; ${t('Last data sync')}: ${ago(L.sync, t)} &middot; ${t('Last command result')}: ${ago(L.ack, t)}`}</p>${L.st === 'none' ? '' : q("SELECT id, name FROM devices WHERE company_id=? AND protocol='heartbeat' ORDER BY id", cid).map((d) => `<p class="mut">${esc(d.name)}: ${t('Add-on (mikrocloud-x)')}: <b>${q1("SELECT 1 AS x FROM router_items WHERE company_id=? AND device_id=? AND kind IN ('sys_info','sys_pkg','hs_server','ppp_server','ip_pool','dhcp_srv') LIMIT 1", cid, d.id) ? t('installed') : t('not detected yet')}</b></p>`).join('')}</div>`; };
  function connectPage(req, shown) {
    const t = req.i.t, c = ctx(req), base = RS.publicBase(req), cid = req.user.company_id;
    const keys = RK.list(cid), STK = { unused: 'Waiting for the router', linked: 'Linked', expired: 'Expired (not used in time)', revoked: 'Revoked' };
    const n = q1('SELECT COUNT(*) AS n FROM devices WHERE company_id=?', cid).n;
    const cards = keys.map((k) => { const live = k.state === 'unused' || k.state === 'linked', open = String(shown) === String(k.id);
      const line = live ? INST.installLine(base, RK.plain(cid, k.id)) : '';
      return `<div class="card"><h3>${esc(k.name)} <span class="mut">&middot; ${t(STK[k.state])}${k.ident ? ' &middot; ' + esc(k.ident) : ''}</span></h3>
${live ? `<details${open ? ' open' : ''}><summary>${t('Show the install line')}</summary><h4>${t('Script 1 (full install)')}</h4><p class="mut">${t('Copy this line, paste it into the MikroTik terminal and press Enter once. It works for this router only.')}</p><textarea id="mc${k.id}" readonly rows="3" style="width:100%;font-family:monospace;direction:ltr;text-align:left" onfocus="this.select()">${esc(line)}</textarea>
<p><button class="btn" type="button" onclick="var e=document.getElementById('mc${k.id}');e.select();navigator.clipboard&&navigator.clipboard.writeText(e.value);this.textContent='${esc(t('Copied'))}'">${t('Copy install line')}</button></p></details>
<h4>${t('Script 2 (alternative, short)')}</h4><p class="mut">${t('Separate from Script 1. Copy it, paste it into the MikroTik terminal and press Enter once. It replaces the agent named mikrocloud, so use Script 1 or Script 2 on a router, not both.')}</p><textarea id="mb${k.id}" readonly rows="3" style="width:100%;font-family:monospace;direction:ltr;text-align:left" onfocus="this.select()">${esc(INST.altLine(base, RK.plain(cid, k.id)))}</textarea>
<p><button class="btn" type="button" onclick="var e=document.getElementById('mb${k.id}');e.select();navigator.clipboard&&navigator.clipboard.writeText(e.value);this.textContent='${esc(t('Copied'))}'">${t('Copy Script 2')}</button></p>
<details><summary>${t('Show the full script (about')} ${(INST.fullScript(base, RK.plain(cid, k.id)).length / 1024).toFixed(1)} KB)</summary><textarea readonly rows="14" style="width:100%;font-family:monospace;direction:ltr;text-align:left" onfocus="this.select()">${esc(INST.fullScript(base, RK.plain(cid, k.id)))}</textarea></details>` : `<p class="mut">${t('This key no longer works. Create a new install line below.')}</p>`}
${k.state === 'revoked' ? '' : `<form method="post" action="/app/network/connect/revoke" onsubmit="return confirm('${esc(t('This install line will stop working immediately. Continue?'))}')">${csrfField(c)}<input type="hidden" name="id" value="${k.id}"><button class="btn sec">${t('Revoke this key')}</button></form>`}</div>`; }).join('');
    return page(c, 'Connect MikroTik', sub(req, 'discovery', `<span data-live="1" hidden></span>${linkCard(cid, t)}${(() => { const pr = RL.list(cid, 20).filter((r) => r.level !== 'info').slice(0, 3); return pr.length || RL.stalled(cid) ? `<div class="flash warn"><b>${t('Router problems')}</b>${RL.stalled(cid) ? `<br>${t('The router downloaded the install file but has not registered yet. Look at the terminal output on the router (DNS, internet, device-mode, key), then paste the install line again.')}` : ''}${pr.map((r) => `<br>${esc(r.created_at)}: ${esc(t(r.msg))}`).join('')}<br><a href="/app/network/router-log">${t('Open the router log')}</a></div>` : ''; })()}<div class="card"><h3>${t('Connect your MikroTik (automatic)')}</h3>
<ol><li>${t('Type a name for the router and press Create install line.')}</li><li>${t('Open WinBox or SSH, open New Terminal, paste the line and press Enter once.')}</li><li>${t('The terminal prints the checks. LINKED OK means the router is registered; if it prints FAILED, it also prints the reason and the fix. The status above turns green within a minute.')}</li></ol>
<form method="post" action="/app/network/connect/new">${csrfField(c)}<input name="name" maxlength="60" required placeholder="${esc(t('Router name'))}" style="min-width:220px"> <button class="btn">${t('Create install line')}</button></form>
<p class="mut">${t('Each router gets its own random key. A key links to the first router that uses it and is refused on any other router. An unused key expires after a few days.')} ${t('Devices registered so far')}: ${n}. ${t('Works on RouterOS 6 and 7. The router needs internet access. The platform cannot reach private networks, so the router calls the platform, never the other way round.')}</p></div>${cards}
${req.app.locals.legacyRoutes ? `<details class="card"><summary>${t('Advanced: add a device manually')}</summary><p class="mut">${t('Only for devices that cannot run the script (for example a switch with no neighbor data).')}</p><a class="btn" style="color:#fff" href="/app/network/devices/new">${t('Add Network Device')}</a></details>` : ''}`), nav(req));
  }
  app.post('/app/network/connect/new', needAdmin, gate, (req, res) => {
    const id = RK.create(req.user.company_id, req.body.name);
    if (!id) return go(res, '/app/network/discovery', 'err', req.i.t('Too many keys. Revoke one first.'));
    audit(req, 'router_key_created', clean(req.body.name, 60)); go(res, '/app/network/discovery?k=' + id);
  });
  app.post('/app/network/connect/revoke', needAdmin, gate, (req, res) => {
    RK.revoke(req.user.company_id, parseInt(req.body.id, 10) || 0); audit(req, 'router_key_revoked', String(parseInt(req.body.id, 10) || '')); go(res, '/app/network/discovery', 'ok', req.i.t('Saved'));
  });
  app.get('/app/network/discovery', needAdmin, gate, (req, res) => { res.set('Cache-Control', 'no-store'); res.send(connectPage(req, req.query.k)); });
  app.get('/app/network/connect', needAdmin, gate, (req, res) => go(res, '/app/network/discovery'));
  app.post('/app/network/connect/rotate', needAdmin, gate, (req, res) => { companyToken(req.user.company_id, true); audit(req, 'device_link_key_rotated', ''); go(res, '/app/network/discovery', 'ok', req.i.t('Saved')); });

  RS.init(h, P);
  const hits = new Map();
  const tooMany = (k, max) => { const n = Date.now(), a = (hits.get(k) || []).filter((x) => n - x < 60000); a.push(n); hits.set(k, a); if (hits.size > 5000) { for (const [k2, v2] of hits) if (!v2.length || n - v2[v2.length - 1] > 60000) hits.delete(k2); if (hits.size > 5000) hits.clear(); } return a.length > max; };
  const MACRE = /^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$/;
  const txt = (v, m) => String(v || '').replace(/[\u0000-\u001f<>]/g, '').trim().slice(0, m);
  const UBNT_OUI = ['68:D7:9A', 'F4:E2:C6']; // Ubiquiti, per the IEEE registry
  // Best-effort class from what a neighbor reports (platform text, identity, MAC vendor). Heuristic, shown as auto-discovered and editable.
  function classify(plat, name, mac) {
    const s = `${plat || ''} ${name || ''}`;
    const ubnt = /ubnt|ubiquiti|airmax|powerbeam|nanobeam|nanostation|litebeam|rocket|airgrid|loco|unifi|edgeswitch|edgerouter/i.test(s) || UBNT_OUI.includes(String(mac || '').slice(0, 8).toUpperCase());
    const mt = /mikrotik|routeros|routerboard/i.test(s) || /^(rb|ccr|crs|css|hex|hap|cap|wap|map|ltap|sxt|netbox|netmetal|basebox|lhg|dynadish|disc|qrt|metal|cube|knot|ldf)/i.test(String(name || '').trim());
    let cat = 'other';
    if (/switch|\bcss|\bcrs|edgeswitch|poe/i.test(s)) cat = 'switch';
    else if (/powerbeam|nanobeam|nanostation|litebeam|sxt|lhg|dynadish|airgrid|cpe|loco|\bpbe\b|\bnbe\b|\bnsm\b|\blbe\b/i.test(s)) cat = 'cpe';
    else if (/unifi|\buap|\bcap\b|wap|\bap\b|access ?point|rocket|\bmap\b|hap ?ac|ltap/i.test(s)) cat = 'ap';
    else if (/edgerouter|router|\bhex\b|\brb\d|ccr|routerboard/i.test(s) || (mt && !ubnt)) cat = 'secondary_router';
    else if (ubnt) cat = 'cpe';
    return { cat, maker: ubnt && !mt ? 'Ubiquiti' : mt ? 'MikroTik' : '' };
  }
  function upsert(cid, o, live) {
    const mac = o.mac && MACRE.test(o.mac) ? o.mac.toUpperCase() : '';
    let d = mac ? q1('SELECT * FROM devices WHERE company_id=? AND mac=?', cid, mac) : q1("SELECT * FROM devices WHERE company_id=? AND name=? AND mac=''", cid, o.name);
    const ts = nowSql();
    if (d) {
      if (!live && d.protocol === 'discovered' && d.category === 'other' && o.cat && o.cat !== 'other') run('UPDATE devices SET category=?, manufacturer=? WHERE id=?', o.cat, o.maker || d.manufacturer, d.id);
      run(`UPDATE devices SET model=?, firmware=?, serial=?, ip=?${live ? ', last_ok=?, last_check=?, fails=0' : ''} WHERE id=?`, ...[o.model || d.model, o.firmware || d.firmware, o.serial || d.serial, o.ip || d.ip, ...(live ? [ts, ts] : []), d.id]);
      return d.id;
    }
    const cat = o.cat;
    if (P.checkLimit(cid, 'max_devices') || (ROUTER_CATS.includes(cat) && P.checkLimit(cid, 'max_routers')) || (AP_CATS.includes(cat) && P.checkLimit(cid, 'max_aps'))) return null;
    const hbt = crypto.randomBytes(20).toString('hex');
    const id = run(`INSERT INTO devices(company_id,name,category,manufacturer,model,mac,ip,serial,firmware,protocol,notes,hb_interval,hb_token,last_ok,last_check) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
      cid, o.name || mac || 'MikroTik', cat, o.maker !== undefined ? (o.maker || '') : 'MikroTik', o.model || '', mac, o.ip || '', o.serial || '', o.firmware || '', live ? 'heartbeat' : 'discovered', live ? 'auto-registered' : 'auto-discovered as neighbor', 5, hbt, live ? ts : null, live ? ts : null).lastInsertRowid;
    return id;
  }
  // The router calls this (POST, text/plain key=value lines). The token resolves the client server-side.
  app.post('/api/enroll', (req, res) => {
    res.set('Cache-Control', 'no-store');
    if (tooMany('ip:' + req.ip, 60)) return res.status(429).type('text').send('slow down');
    const body = typeof req.body === 'string' ? req.body : '';
    const kv = {}; for (const line of body.split(/\r?\n/).slice(0, 20)) { const k = line.indexOf('='); if (k > 0) kv[line.slice(0, k).trim()] = line.slice(k + 1); }
    const tk = String(kv.token || '');
    if (!/^mc_[0-9a-f]{48}$/.test(tk)) { tooMany('bad:' + req.ip, 1e9); return res.status(403).type('text').send('invalid key'); }
    if ((hits.get('bad:' + req.ip) || []).length > 20) return res.status(429).type('text').send('slow down');
    const own = RK.owner(tk), co = own && own.co;
    if (!co) { tooMany('bad:' + req.ip, 20); return res.status(403).type('text').send('invalid key'); }
    if (['suspended', 'expired', 'cancelled'].includes(co.status) || !P.hasModule(co, 'network')) return res.status(403).type('text').send('not allowed');
    if (tooMany('co:' + co.id, 30)) return res.status(429).type('text').send('slow down');
    const cid = co.id, mac = txt(kv.mac, 17);
    if (!RK.bind(own.rk, txt(kv.serial, 60), mac)) { RL.add(cid, null, 'warn', 'key_other_router', 'A different router tried to use a key that is already linked to another router. It was refused. Create a new install line for the new router.'); return res.status(403).type('text').send('this key belongs to another router'); }
    const hadRouter = q1("SELECT COUNT(*) AS n FROM devices WHERE company_id=? AND category IN ('main_router','core_router','edge_router')", cid).n;
    const self = { name: txt(kv.name, 80) || 'MikroTik', model: txt(kv.board, 80), firmware: txt(kv.version, 60), serial: txt(kv.serial, 60), mac, ip: String(req.ip || '').replace(/^::ffff:/, '').slice(0, 45), cat: hadRouter ? 'secondary_router' : 'main_router' };
    const existing = mac && MACRE.test(mac) ? q1('SELECT category FROM devices WHERE company_id=? AND mac=?', cid, mac.toUpperCase()) : null;
    if (existing) self.cat = existing.category;
    const id = upsert(cid, self, true);
    if (id === null) { RL.add(cid, null, 'error', 'plan_limit', 'The router could not register: the plan device limit is reached.'); return res.status(403).type('text').send('plan limit reached'); }
    const waiting = RL.stalled(cid);
    RL.add(cid, id, 'info', 'registered', `Router registered or refreshed: ${self.name}${self.firmware ? ' (RouterOS ' + self.firmware + ')' : ''}.`, waiting ? 1 : 360);
    let added = 0; const nbSeen = [];
    for (const rec of txt(kv.nb, 4000).split(';').slice(0, 50)) {
      const [nm, nid, plat, addr] = rec.split('|');
      if (!nm || !MACRE.test(nm.trim())) continue;
      const m = nm.trim().toUpperCase(); if (m === (mac || '').toUpperCase()) continue;
      const pl = txt(plat, 40), cl = classify(pl, txt(nid, 80), m), cat = cl.cat;
      const ip = IPV4.test((addr || '').trim()) ? addr.trim() : '';
      if (upsert(cid, { name: txt(nid, 80) || m, mac: m, ip, model: pl, cat, maker: cl.maker }, false) !== null) { added++; nbSeen.push([m, txt(nid, 80), pl, ip].join('|')); }
    }
    // Polls are not logged. The static device and neighbour info is logged once, and again only when it changes.
    const sig = crypto.createHash('sha256').update(JSON.stringify([self.name, self.model, self.firmware, self.serial, self.mac, self.ip, nbSeen.sort()])).digest('hex');
    const sk = `enrollsig:${cid}:${self.mac || self.name}`, prevSig = q1('SELECT v FROM app_settings WHERE k=?', sk);
    if (!prevSig || prevSig.v !== sig) {
      run('DELETE FROM app_settings WHERE k=?', sk); run('INSERT INTO app_settings(k,v) VALUES(?,?)', sk, sig);
      run("INSERT INTO audit_log(company_id,user_id,action,detail,ip) VALUES(?,?,?,?,?)", cid, null, 'device_auto_sync', `${self.name} (+${added} neighbors)${prevSig ? ' - info changed' : ' - first sync'}`, req.ip);
    }
    res.type('text').send('ok');
  });

  app.get('/app/network/groups', needAdmin, gate, (req, res) => {
    const t = req.i.t, c = ctx(req), cid = req.user.company_id;
    const groups = q('SELECT * FROM device_groups WHERE company_id=? ORDER BY name', cid);
    const devs = q('SELECT * FROM devices WHERE company_id=?', cid);
    res.send(page(c, 'Device Groups', sub(req, 'groups', `<div class="card"><form method="post" action="/app/network/groups" class="row">${csrfField(c)}${field(t('Name'), 'name', '', { req: true })}<div style="padding-top:22px"><button>${t('Add')}</button></div></form></div>
<div class="card tbl"><table><tr><th>${t('Name')}</th><th>${t('Devices')}</th><th>${t('Status')}</th></tr>${groups.map((g) => { const m = devs.filter((d) => d.grp === g.name), sm = { online: 0, unknown: 0, offline: 0, unstable: 0 }; m.forEach((d) => { sm[liveStatus(d)]++; });
      return `<tr><td>${esc(g.name)}</td><td>${m.map((d) => `<a href="/app/network/devices/${d.id}">${esc(d.name)}</a>`).join(', ') || '-'}</td><td>${Object.entries(sm).map(([k, v]) => `${dot(k, t)} ${v}`).join(' ')}</td></tr>`; }).join('') || `<tr><td colspan="3">${t('No results')}</td></tr>`}</table></div>`), nav(req)));
  });
  app.post('/app/network/groups', needAdmin, gate, (req, res) => {
    const n = clean(req.body.name, 60); if (!n) return go(res, '/app/network/groups', 'err', req.i.t('required'));
    try { run('INSERT INTO device_groups(company_id,name) VALUES(?,?)', req.user.company_id, n); } catch { return go(res, '/app/network/groups', 'err', req.i.t('duplicate')); }
    audit(req, 'device_group_created', n); go(res, '/app/network/groups', 'ok', req.i.t('Created'));
  });
  app.get('/app/network/alerts', needAdmin, gate, (req, res) => {
    const t = req.i.t, c = ctx(req), rows = q('SELECT a.*, d.name dname FROM device_alerts a LEFT JOIN devices d ON d.id=a.device_id WHERE a.company_id=? ORDER BY a.id DESC LIMIT 200', req.user.company_id);
    res.send(page(c, 'Device Alerts', sub(req, 'alerts', `<div class="card"><p class="mut">${t('Alerts are shown in the app only. Email and Telegram notifications are not available in this version.')}</p></div><div class="card tbl" data-autorefresh="1"><table><tr><th>${t('Time')}</th><th>${t('Severity')}</th><th>${t('Alert')}</th><th>${t('Device name')}</th><th></th></tr>${rows.map((a) => `<tr><td>${esc(a.created_at)}</td><td>${esc(a.severity)}</td><td>${t(a.kind)}</td><td>${esc(a.dname || a.msg)}</td><td>${a.ack ? t('Acknowledged') : `<form class="inline" method="post" action="/app/network/alerts/${a.id}/ack">${csrfField(c)}<button class="sec">${t('Acknowledge')}</button></form>`}</td></tr>`).join('') || `<tr><td colspan="5">${t('No results')}</td></tr>`}</table></div>`), nav(req)));
  });
  app.post('/app/network/alerts/:id/ack', needAdmin, gate, (req, res) => {
    run('UPDATE device_alerts SET ack=1 WHERE id=? AND company_id=?', Number(req.params.id), req.user.company_id);
    go(res, '/app/network/alerts', 'ok', req.i.t('Updated'));
  });
  app.get('/app/network/router-log', needAdmin, gate, (req, res) => {
    const t = req.i.t, c = ctx(req), cid = req.user.company_id, rows = RL.list(cid, 100), LV = { info: 'ok', warn: 'warn', error: 'err' };
    res.send(page(c, 'Router Log', sub(req, 'rlog', `<span data-live="1" hidden></span><div class="card"><p class="mut">${t('What your router reported to MikroCloud: install steps, registration and command results. Errors are shown in red. The router can only report what it manages to send, so an empty log does not prove the router is fine.')}</p>${RL.stalled(cid) ? `<div class="flash warn">${t('The router downloaded the install file but has not registered yet. Look at the terminal output on the router (DNS, internet, device-mode, key), then paste the install line again.')}</div>` : ''}</div>
<div class="card tbl" data-autorefresh="1"><table><tr><th>${t('Time')}</th><th>${t('Level')}</th><th>${t('Router')}</th><th>${t('Detail')}</th></tr>${rows.map((r) => `<tr><td>${esc(r.created_at)}</td><td><span class="badge" style="${r.level === 'error' ? 'background:#fee2e2;color:#991b1b' : r.level === 'warn' ? 'background:#fef3c7;color:#92400e' : ''}">${esc(t(r.level))}</span></td><td>${esc(r.device || '-')}</td><td>${esc(t(r.msg))}</td></tr>`).join('') || `<tr><td colspan="4" class="mut">-</td></tr>`}</table></div>`), nav(req)));
  });
  app.get('/app/network/logs', needAdmin, gate, (req, res) => {
    const t = req.i.t, c = ctx(req), s = clean(req.query.q, 60);
    const rows = q("SELECT * FROM audit_log WHERE company_id=? AND action LIKE 'device_%' AND (action LIKE ? OR detail LIKE ?) ORDER BY id DESC LIMIT 200", req.user.company_id, `%${s}%`, `%${s}%`);
    res.send(page(c, 'Device Activity Logs', sub(req, 'logs', `<div class="card"><form method="get" class="row"><div><input name="q" value="${esc(s)}" placeholder="${t('Search')}"></div><div><button>${t('Search')}</button></div></form></div><div class="card tbl" data-autorefresh="1"><table><tr><th>${t('Time')}</th><th>${t('Action')}</th><th>${t('Detail')}</th></tr>${rows.map((a) => `<tr><td>${esc(a.ts)}</td><td>${esc(a.action)}</td><td>${esc(a.detail)}</td></tr>`).join('') || `<tr><td colspan="3">${t('No results')}</td></tr>`}</table></div>`), nav(req)));
  });
  return { liveStatus, evaluate, decrypt, linkInfo, linkCard, dotHtml, ago, STL };
}

// MikroTik detection (display only): manufacturer text, model family, or a MikroTik MAC prefix (OUI)
const MK_OUI = ['00:0C:42', '08:55:31', '18:FD:74', '2C:C8:1B', '48:8F:5A', '4C:5E:0C', '64:D1:54', '6C:3B:6B', '74:4D:28', '78:9A:18', 'B8:69:F4', 'C4:AD:34', 'CC:2D:E0', 'D4:01:C3', 'D4:CA:6D', 'DC:2C:6E', 'E4:8D:8C', 'F4:1E:57'];
const MK_MODEL = /^(RB|CCR|CRS|CSS|hAP|hEX|cAP|wAP|CHR|SXT|LHG|NetBox|NetMetal|mAP|PowerBox|KNOT|LDF|DISC|BaseBox|QRT|RBM)/i;
const isMikrotik = (d) => /mikrotik|routerboard/i.test(d.manufacturer || '') || MK_MODEL.test(String(d.model || '').trim()) || MK_OUI.includes(String(d.mac || '').toUpperCase().replace(/-/g, ':').slice(0, 8));
const mkBadge = (d) => (isMikrotik(d) ? ' <span class="mkbadge" style="display:inline-block;background:#e0f2fe;color:#075985;border:1px solid #7dd3fc;border-radius:999px;padding:1px 8px;font-size:12px;font-weight:600;margin-inline-start:6px">MikroTik</span>' : '');
const mkFirst = (rows) => [...rows.filter(isMikrotik), ...rows.filter((d) => !isMikrotik(d))];
module.exports = { init, CATS, PAGES, isMikrotik, mkBadge, mkFirst };
