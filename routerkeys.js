// Per-router install keys. One random key per router: stored as a hash (lookup) and encrypted (so the client can see
// the install line again). A key binds to the first router that uses it (serial, else MAC); a second router is refused.
// An unused key expires (ROUTER_KEY_TTL_DAYS, default 7). The older shared client key (companies.enroll_hash) stays valid.
// Rule: this file must not require any other project module.
const crypto = require('node:crypto');
const sha = (s) => crypto.createHash('sha256').update(s).digest('hex');
const nowSql = (d = new Date()) => d.toISOString().slice(0, 19).replace('T', ' ');
const KEYRE = /^mc_[0-9a-f]{48}$/;
const MAX_KEYS = 25;

module.exports = function routerKeys(q, q1, run, enc, dec) {
  const ttlDays = () => Math.min(90, Math.max(1, parseInt(process.env.ROUTER_KEY_TTL_DAYS, 10) || 7));
  const create = (cid, name) => {
    const n = q1('SELECT COUNT(*) AS n FROM router_keys WHERE company_id=? AND revoked=0', cid).n;
    if (n >= MAX_KEYS) return null;
    const tk = 'mc_' + crypto.randomBytes(24).toString('hex');
    const exp = nowSql(new Date(Date.now() + ttlDays() * 86400000));
    run('INSERT INTO router_keys(company_id,name,key_hash,key_enc,expires_at) VALUES(?,?,?,?,?)', cid, String(name || '').replace(/[\u0000-\u001f<>]/g, '').trim().slice(0, 60) || 'MikroTik', sha(tk), enc(tk), exp);
    return q1('SELECT id FROM router_keys WHERE key_hash=?', sha(tk)).id;
  };
  const state = (k) => k.revoked ? 'revoked' : k.ident ? 'linked' : (k.expires_at && k.expires_at < nowSql() ? 'expired' : 'unused');
  const list = (cid) => q('SELECT * FROM router_keys WHERE company_id=? ORDER BY id DESC LIMIT 100', cid).map((k) => ({ ...k, state: state(k) }));
  const plain = (cid, id) => { const k = q1('SELECT key_enc FROM router_keys WHERE id=? AND company_id=?', id, cid); if (!k) return ''; try { return dec(k.key_enc); } catch { return ''; } };
  const revoke = (cid, id) => run('UPDATE router_keys SET revoked=1 WHERE id=? AND company_id=?', id, cid);
  // key -> { co, rk } (rk is null for the older shared client key). null when unknown, revoked or expired.
  const owner = (tk) => {
    if (!KEYRE.test(String(tk || ''))) return null;
    const rk = q1('SELECT * FROM router_keys WHERE key_hash=?', sha(tk));
    if (rk) {
      if (state(rk) === 'revoked' || state(rk) === 'expired') return null;
      const co = q1('SELECT * FROM companies WHERE id=?', rk.company_id);
      return co ? { co, rk } : null;
    }
    const co = q1('SELECT * FROM companies WHERE enroll_hash=?', sha(tk));
    return co ? { co, rk: null } : null;
  };
  // bind on the first enrollment; later calls must come from the same router. Returns false when another router uses the key.
  const bind = (rk, serial, mac) => {
    if (!rk) return true;
    const ident = String(serial || mac || '').toUpperCase();
    if (!ident) return !!rk.ident ? false : true;
    if (!rk.ident) { run("UPDATE router_keys SET ident=?, mac=?, bound_at=?, last_used_at=? WHERE id=?", ident, String(mac || '').toUpperCase(), nowSql(), nowSql(), rk.id); return true; }
    run('UPDATE router_keys SET last_used_at=? WHERE id=?', nowSql(), rk.id);
    return rk.ident === ident;
  };
  return { create, list, plain, revoke, owner, bind, KEYRE };
};
