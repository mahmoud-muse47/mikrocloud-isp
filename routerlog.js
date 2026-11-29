// Router event log: what the router (or the install line) reported to the platform, stored per client and per router.
// Messages come only from fixed server-side texts (never free text from the router). Requires nothing local.
module.exports = function makeLog(q, q1, run) {
  // timestamps are computed here (UTC, same text format as datetime('now')) so the SQL stays portable between SQLite and Postgres
  const ago = (mins) => new Date(Date.now() - mins * 60000).toISOString().slice(0, 19).replace('T', ' ');
  const CODES = {
    import: ['error', 'The install file was downloaded but could not run on the router. Paste the install line again and read the terminal output.'],
    fetch: ['error', 'The router could not download the install file. Check internet, DNS (/ip dns), the router clock and /system device-mode.'],
    dns: ['error', 'The router cannot resolve the MikroCloud address. Fix: /ip dns set servers=8.8.8.8 allow-remote-requests=yes'],
    devmode: ['error', 'The router blocks fetch or scheduler (device-mode). Fix: /system device-mode update fetch=yes scheduler=yes, then confirm on the device.'],
    done: ['info', 'The install line finished on the router.'],
  };
  // same step + same message within the window (default 10 minutes) is stored once (a router polls every minute)
  function add(cid, did, level, step, msg, mins = 10) {
    if (!cid) return;
    const m = String(msg || '').slice(0, 300), s = String(step || '').slice(0, 40);
    const dup = q1("SELECT id FROM router_logs WHERE company_id=? AND step=? AND msg=? AND created_at > ? LIMIT 1", cid, s, m, ago(Math.max(1, Math.min(1440, mins | 0))));
    if (dup) return;
    run('INSERT INTO router_logs(company_id,device_id,level,step,msg) VALUES(?,?,?,?,?)', cid, did || null, ['info', 'warn', 'error'].includes(level) ? level : 'info', s, m);
    run('DELETE FROM router_logs WHERE company_id=? AND id NOT IN (SELECT id FROM router_logs WHERE company_id=? ORDER BY id DESC LIMIT 500)', cid, cid);
  }
  const list = (cid, limit = 100) => q('SELECT l.*, d.name AS device FROM router_logs l LEFT JOIN devices d ON d.id=l.device_id WHERE l.company_id=? ORDER BY l.id DESC LIMIT ?', cid, limit);
  // an install file was fetched recently but no router has registered since: the install most likely stopped on the router
  function stalled(cid) {
    const f = q1("SELECT MAX(created_at) AS t FROM router_logs WHERE company_id=? AND step='install_downloaded' AND created_at < ? AND created_at > ?", cid, ago(3), ago(60));
    if (!f || !f.t) return false;
    return !q1("SELECT id FROM router_logs WHERE company_id=? AND step='registered' AND created_at >= ?", cid, f.t);
  }
  return { add, list, stalled, CODES };
};
