// Hotspot subscribers -> router. Queues hs_* commands for subscribers (service type Hotspot) on the client's linked router.
// Only users this platform created (rows in hs_subs) are ever disabled or deleted. A user that already exists on the router and was not created here is never touched.
// Requires nothing local. Router results come back through the normal command ack and land in the router log.
const NAME = /^[A-Za-z0-9._@-]{1,64}$/;
const HSPASS = /^[A-Za-z0-9._@#!%+=~*-]{4,40}$/;
module.exports = function makeHs(q, q1, run, S, RL) {
  const today = () => new Date().toISOString().slice(0, 10);
  const dev = (cid) => q1("SELECT id FROM devices WHERE company_id=? AND protocol='heartbeat' ORDER BY id LIMIT 1", cid);
  const wanted = (c) => c.status === 'active' && !(c.sub_end && c.sub_end < today());
  const profileOf = (cid, c) => {
    const p = (c.package_id && q1('SELECT * FROM packages WHERE id=? AND company_id=?', c.package_id, cid)) || (c.package && q1('SELECT * FROM packages WHERE company_id=? AND name=?', cid, c.package));
    return p ? (p.profile_name || p.name || '') : '';
  };
  const queue = (cid, did, action, target, arg, who) => {
    if (q1("SELECT COUNT(*) AS n FROM router_cmds WHERE company_id=? AND status IN ('queued','sent')", cid).n >= 50) { RL.add(cid, did, 'warn', 'hotspot_sync', `Too many pending router commands. ${action} ${target} was not queued. Save the subscriber again later.`); return false; }
    run('INSERT INTO router_cmds(company_id,device_id,action,target,arg,created_by) VALUES(?,?,?,?,?,?)', cid, did, action, target, arg, who || 'system');
    return true;
  };
  const rec = (cid, user) => q1('SELECT * FROM hs_subs WHERE company_id=? AND username=?', cid, user);
  const off = (cid, did, user, who, why) => {
    if (queue(cid, did, 'hs_disable', user, '', who)) queue(cid, did, 'hs_kick', user, '', who);
    run("UPDATE hs_subs SET state='disabled' WHERE company_id=? AND username=?", cid, user);
    RL.add(cid, did, 'info', 'hotspot_sync', `Hotspot user ${user}: disable requested (${why}).`, 1);
  };
  // c = customer row after the save, old = row before (or null), pw = new password typed in the form ('' = keep)
  function sync(cid, c, old, pw, who) {
    try {
      if (old && old.service_type === 'hotspot' && old.username && old.username !== c.username) remove(cid, old, who);
      if (c.service_type !== 'hotspot') { if (old && old.service_type === 'hotspot') remove(cid, old, who); return; }
      const user = c.username || '';
      if (!NAME.test(user)) return;
      const d = dev(cid); if (!d) return;
      if (pw && !HSPASS.test(pw)) { RL.add(cid, d.id, 'warn', 'hotspot_sync', `Hotspot user ${user}: password not saved (4-40 characters, letters, digits and . _ @ # ! % + = ~ *).`); pw = ''; }
      let r = rec(cid, user);
      if (pw) { if (r) run('UPDATE hs_subs SET pw_enc=? WHERE id=?', S.enc(pw), r.id); }
      if (!wanted(c)) { if (r && r.state !== 'disabled') off(cid, d.id, user, who, c.status !== 'active' ? 'subscriber suspended' : 'subscription ended'); return; }
      const pf = profileOf(cid, c);
      if (pf && !NAME.test(pf)) { RL.add(cid, d.id, 'warn', 'hotspot_sync', `Hotspot user ${user}: package profile name has characters the router command does not accept. Nothing sent.`); return; }
      const known = q("SELECT name FROM router_items WHERE company_id=? AND device_id=? AND kind='hs_profile'", cid, d.id).map((x) => x.name);
      if (pf && known.length && !known.includes(pf)) { RL.add(cid, d.id, 'warn', 'hotspot_sync', `Hotspot user ${user}: the hotspot profile "${pf}" is not on the router. Nothing sent. Create that profile on the router or change the package profile name.`); return; }
      if (r) {
        if (pw || r.profile !== pf) { if (!queue(cid, d.id, 'hs_add', user, pf + '|' + S.enc(pw || S.dec(r.pw_enc)), who)) return; run("UPDATE hs_subs SET profile=?, pw_enc=?, state='active' WHERE id=?", pf, pw ? S.enc(pw) : r.pw_enc, r.id); RL.add(cid, d.id, 'info', 'hotspot_sync', `Hotspot user ${user}: update sent to the router.`, 1); }
        else if (r.state === 'disabled') { if (queue(cid, d.id, 'hs_enable', user, '', who)) { run("UPDATE hs_subs SET state='active' WHERE id=?", r.id); RL.add(cid, d.id, 'info', 'hotspot_sync', `Hotspot user ${user}: enable requested.`, 1); } }
        return;
      }
      if (!pw) { RL.add(cid, d.id, 'warn', 'hotspot_sync', `Hotspot user ${user}: not created on the router because no hotspot password is saved. Edit the subscriber and enter a password.`); return; }
      if (q1("SELECT 1 AS x FROM router_items WHERE company_id=? AND device_id=? AND kind='hs_user' AND lower(name)=lower(?)", cid, d.id, user)) { RL.add(cid, d.id, 'warn', 'hotspot_sync', `Hotspot user ${user} already exists on the router and was not created by MikroCloud. It was left untouched.`); return; }
      if (!queue(cid, d.id, 'hs_add', user, pf + '|' + S.enc(pw), who)) return;
      run('INSERT INTO hs_subs(company_id,customer_id,device_id,username,pw_enc,profile,state) VALUES(?,?,?,?,?,?,?)', cid, c.id, d.id, user, S.enc(pw), pf, 'active');
      RL.add(cid, d.id, 'info', 'hotspot_sync', `Hotspot user ${user}: create sent to the router (profile ${pf || 'default'}).`, 1);
    } catch (e) { try { RL.add(cid, null, 'error', 'hotspot_sync', 'Hotspot sync failed inside the platform. The subscriber was saved.'); } catch { /* ignore */ } }
  }
  function remove(cid, c, who) {
    try {
      const r = c && c.username && rec(cid, c.username); if (!r) return;
      const d = dev(cid);
      if (d) { if (queue(cid, d.id, 'hs_del', r.username, '', who)) { queue(cid, d.id, 'hs_kick', r.username, '', who); RL.add(cid, d.id, 'info', 'hotspot_sync', `Hotspot user ${r.username}: delete requested.`, 1); } }
      run('DELETE FROM hs_subs WHERE id=?', r.id);
    } catch (e) { /* ignore */ }
  }
  // ended subscriptions are disabled on the router without waiting for someone to save the subscriber
  function sweep() {
    for (const r of q("SELECT s.*, c.sub_end, c.status FROM hs_subs s JOIN customers c ON c.id=s.customer_id WHERE s.state='active' AND c.sub_end IS NOT NULL AND c.sub_end < ?", today())) {
      const d = dev(r.company_id); if (d) off(r.company_id, d.id, r.username, 'system', 'subscription ended');
    }
  }
  return { sync, remove, sweep, has: (cid, user) => !!rec(cid, user) };
};
