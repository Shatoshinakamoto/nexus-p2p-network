/**
 * File: site/assets/lab/specs/p2p-cors-origin-lock.js
 * Purpose: Visual Lab spec for the checks that keep other web pages from changing a node through its local
 *          dashboard. It follows `_Handler.do_POST` in P2P-AI-Nodes/Python/p2pmanager/server.py: six checks in a
 *          fixed order, and the first one that fails gives the answer.
 * Inputs:  slider values (how far the port of the page is above the port of the dashboard, idle hours of the
 *          sign-in, size of the request) cleaned by ../studio-model.js, and which kind of page sends the request.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure comparisons on bounded numbers (CWE-20 handled by the caller); text only (CWE-79); six checks
 *           at most for one run (CWE-400).
 * Source of every constant: `Manager.__init__` listens on 127.0.0.1:8095 by default and accepts only
 *          127.0.0.1:<port> and localhost:<port> (`allowed_hosts`, `allowed_origins`); `SESSION_IDLE_S` = 12 hours;
 *          `MAX_BODY_BYTES` = 64 KiB in config_edit.py. Status codes 421, 401, 403, 415 and 413 are the ones
 *          `do_POST` and `_read_json` send. The sign-in cookie is SameSite=Strict (`_login`).
 */

/** Default port of the dashboard (`listen="127.0.0.1:8095"`). */
const PORT = 8095;
/** SESSION_IDLE_S is 12 * 3600 seconds. A sign-in idle for longer than this is dropped. */
const IDLE_LIMIT_H = 12;
/** MAX_BODY_BYTES is 64 * 1024. A larger request is refused before it is read. */
const BODY_LIMIT_KIB = 64;

/**
 * Runs the checks of `do_POST` in the order of the code.
 * @param {{up:number, idle:number, body:number}} p Clean slider values.
 * @param {string} mode 'local', 'remote' or 'renamed'.
 * @returns {{name:string, ok:boolean, status:number}[]} All six checks; the caller stops at the first failure.
 */
function checksOf(p, mode) {
  // A page can only write its own origin: the browser fills in the Origin header, not the page.
  const own = mode === 'local' && p.up === 0;
  return [
    // _host_ok: the Host header must be in allowed_hosts. A renamed address carries the attacker's name.
    { name: 'Address name (Host)', ok: mode !== 'renamed', status: 421 },
    // Auth.check: the cookie is SameSite=Strict, so a page of another site sends none. A port is not part of
    // the "site", so a page on another port of this computer still sends it.
    { name: 'Signed in', ok: mode !== 'remote' && p.idle <= IDLE_LIMIT_H, status: 401 },
    { name: 'Page origin', ok: own, status: 403 },
    // The dashboard's own page sends JSON and the secret token. A foreign page never gets this far.
    { name: 'JSON content', ok: true, status: 415 },
    { name: 'Secret page token', ok: true, status: 403 },
    // _read_json: refuse when the declared length is above MAX_BODY_BYTES.
    { name: 'Size of the request', ok: p.body <= BODY_LIMIT_KIB, status: 413 },
  ];
}

export default {
  id: 'p2p-cors-origin-lock',
  title: 'Which web pages may change your node settings',
  summary: 'The Node Manager shows a small website on your own computer. Other web pages in the same browser could try to send it orders. Each order must pass six checks. One of them compares the origin of the page, which is its address and port, with a short list of two.',
  status: 'opt-in',
  statusNote: 'Off until you start it with python -m p2pmanager --config node.json. The checks are then always on. The project marks this program as deprecated, because the desktop app replaces it.',
  sources: [
    { path: 'P2P-AI-Nodes/Python/p2pmanager/server.py', symbols: ['allowed_origins', 'allowed_hosts', 'do_POST', '_host_ok', 'check_csrf', 'SESSION_IDLE_S', '_read_json', 'do_OPTIONS'] },
    { path: 'P2P-AI-Nodes/Python/p2pmanager/config_edit.py', symbols: ['MAX_BODY_BYTES'] },
  ],
  formula: 'accept if Host is on the list, signed in (idle ≤ 12 h), Origin is http://127.0.0.1:port or http://localhost:port, content is JSON, page token matches, size ≤ 64 KiB. The first failure answers.',
  archetype: 'shield',
  nodes: ['Web page', 'Address checks', 'Sign-in checks', 'Node settings'],
  controls: [
    { id: 'up', label: 'Page port is higher by', min: 0, max: 10, step: 1, value: 0, unit: 'ports' },
    { id: 'idle', label: 'Sign-in unused for', min: 0, max: 24, step: 1, value: 1, unit: 'hours' },
    { id: 'body', label: 'Size of the request', min: 1, max: 128, step: 1, value: 2, unit: 'KiB' },
  ],
  modes: [
    { id: 'local', label: 'Page on this computer' },
    { id: 'remote', label: 'Page on another website' },
    { id: 'renamed', label: 'Web name pointed here' },
  ],

  /**
   * @param {{up:number, idle:number, body:number}} p Clean slider values (whole numbers).
   * @param {string} mode 'local' (a page served by 127.0.0.1), 'remote' (a page of another website) or 'renamed'
   *   (an attacker points a web name at 127.0.0.1, also called DNS rebinding).
   */
  model(p, mode) {
    const list = checksOf(p, mode);
    const failAt = list.findIndex((c) => !c.ok);
    const passed = failAt < 0 ? list.length : failAt;
    const status = failAt < 0 ? 200 : list[failAt].status;
    // One state per check: passed, refused here, or not reached because an earlier check refused.
    const stateOf = (i) => (i < passed ? 'ok' : (i === failAt ? 'bad' : 'warn'));
    const wordOf = (i) => (i < passed ? 'passed' : (i === failAt ? 'refused' : 'not reached'));
    const clsOf = (i) => (i < passed ? 'good' : (i === failAt ? 'bad' : 'warn'));
    const skipped = 'This check was not reached. An earlier check had already refused the request.';
    const origin = mode === 'local' ? `http://127.0.0.1:${PORT + p.up}` : (mode === 'remote' ? 'another website' : 'the attacker\'s web name');
    const foreign = !(mode === 'local' && p.up === 0);

    return {
      metric: { label: 'Checks passed', value: passed, unit: 'checks', limit: list.length },
      steps: [
        {
          title: 'A web page asks for a change',
          // A renamed address is "same origin" for the browser, so no permission question (CORS preflight) is sent.
          text: mode === 'renamed'
            ? 'The page of an attacker uses a web name that now points to this computer. The browser sees one and the same site, so it does not ask the dashboard for permission first. Only the checks below stop the request.'
            : (foreign
              ? 'This page is not the dashboard. When it wants to send JSON, the browser asks the dashboard first. The dashboard answers 405 and gives no permission. The checks below also stop a request that skips that question.'
              : 'This page is the dashboard itself. It asks to change a setting of the node. The request goes through six checks, one after the other.'),
          node: 0,
          state: foreign ? 'warn' : 'ok',
          kv: [['Page comes from', origin, foreign ? 'warn' : 'good'], ['Dashboard listens on', `127.0.0.1:${PORT}`], ['Size of the request', `${p.body} KiB`]],
        },
        {
          title: 'Is the address name on the list?',
          text: mode === 'renamed'
            ? 'An attacker pointed a web name at this computer. The browser sends that name along. It is not on the list, so the request ends here.'
            : `The request names 127.0.0.1:${PORT}. Only this and localhost:${PORT} are on the list, so it goes on.`,
          node: 1,
          state: stateOf(0),
          kv: [['Address name', wordOf(0), clsOf(0)]],
        },
        {
          title: 'Is the person signed in?',
          text: failAt >= 0 && failAt < 1 ? skipped : (mode === 'remote'
            ? 'The browser keeps the sign-in cookie back when another website sends the request. To the dashboard this looks like nobody is signed in.'
            : (p.idle > IDLE_LIMIT_H
              ? `The sign-in was not used for ${p.idle} hours. After ${IDLE_LIMIT_H} hours without use it ends, so the person has to open the dashboard again.`
              : `The browser sends the sign-in cookie. A sign-in ends when it is not used for more than ${IDLE_LIMIT_H} hours.`)),
          node: 2,
          state: stateOf(1),
          kv: [['Sign-in', wordOf(1), clsOf(1)], ['Ends after', `${IDLE_LIMIT_H} hours without use`]],
        },
        {
          title: 'Does the origin of the page match?',
          text: failAt >= 0 && failAt < 2 ? skipped : (p.up === 0
            ? `The browser writes the origin of the page into the request. http://127.0.0.1:${PORT} is on the list. So is http://localhost:${PORT}, and nothing else.`
            : `The page came from port ${PORT + p.up}. The cookie was sent, because a port does not make it another site. The origin is still a different one, so the request is refused.`),
          node: 1,
          state: stateOf(2),
          kv: [['Page origin', wordOf(2), clsOf(2)], ['On the list', `127.0.0.1:${PORT}, localhost:${PORT}`]],
        },
        {
          title: 'Is it JSON, with the secret page token?',
          text: failAt >= 0 && failAt < 3 ? skipped : 'The dashboard makes a secret token at sign-in. Its own page can read the token, other pages cannot. The request must be JSON and carry the same token.',
          node: 2,
          state: passed >= 5 ? 'ok' : 'warn',
          kv: [['JSON content', wordOf(3), clsOf(3)], ['Secret page token', wordOf(4), clsOf(4)]],
        },
        {
          title: 'Is it small enough?',
          text: failAt >= 0 && failAt < 5 ? skipped : (p.body > BODY_LIMIT_KIB
            ? `The request says it is ${p.body} KiB. The limit is ${BODY_LIMIT_KIB} KiB, so it is refused before it is read.`
            : `The request is ${p.body} KiB. The limit is ${BODY_LIMIT_KIB} KiB.`),
          node: 1,
          state: stateOf(5),
          kv: [['Size', wordOf(5), clsOf(5)]],
          meter: { title: 'Size of the request', total: 128, parts: [{ value: p.body, cls: p.body > BODY_LIMIT_KIB ? 'over' : 'ok' }], marks: [{ value: BODY_LIMIT_KIB }], left: `${p.body} KiB`, right: `Limit ${BODY_LIMIT_KIB} KiB` },
        },
        {
          title: failAt < 0 ? 'The change is accepted' : 'The request is refused',
          text: failAt < 0
            ? 'All six checks passed. The dashboard now looks at the change itself, which may only touch a fixed list of settings.'
            : `The check "${list[failAt].name}" refused the request with status ${status}. The node settings stay as they were.`,
          node: 3,
          state: failAt < 0 ? 'ok' : 'bad',
          kv: failAt < 0 ? [['Checks failed', 'none', 'good']] : [['Answer to the page', `status ${status}`, 'bad']],
          table: { title: 'The six checks', head: ['Check', 'Result', 'Status if it fails'], rows: list.map((c, i) => ({ cells: [c.name, wordOf(i), String(c.status)], cls: clsOf(i) })) },
        },
      ],
    };
  },

  // Worked by hand from do_POST, which checks Host, session, Origin, content type, token and size in that order.
  // 1. Page on port 8095, idle 1 h, 2 KiB: nothing fails. 6 checks pass.
  // 2. Page on port 8096: Host and session pass, the origin http://127.0.0.1:8096 is not on the list. 2 pass.
  // 3. Page on port 8095, idle 13 h: 13 > 12, so the session is gone. Only Host passed. 1 passes.
  // 4. Page on port 8095, idle 12 h: 12 is not more than 12, so the session lives. 65 KiB > 64 KiB: 5 pass.
  // 5. Another website: Host passes, no cookie arrives. 1 passes.
  // 6. Renamed address: the first check fails. 0 pass.
  checks: [
    { params: { up: 0, idle: 1, body: 2 }, mode: 'local', metric: 6, states: ['ok', 'ok', 'ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { up: 1, idle: 1, body: 2 }, mode: 'local', metric: 2, states: ['warn', 'ok', 'ok', 'bad', 'warn', 'warn', 'bad'] },
    { params: { up: 0, idle: 13, body: 2 }, mode: 'local', metric: 1, states: ['ok', 'ok', 'bad', 'warn', 'warn', 'warn', 'bad'] },
    { params: { up: 0, idle: 12, body: 65 }, mode: 'local', metric: 5, states: ['ok', 'ok', 'ok', 'ok', 'ok', 'bad', 'bad'] },
    { params: { up: 0, idle: 1, body: 2 }, mode: 'remote', metric: 1, states: ['warn', 'ok', 'bad', 'warn', 'warn', 'warn', 'bad'] },
    { params: { up: 0, idle: 1, body: 2 }, mode: 'renamed', metric: 0, states: ['warn', 'bad', 'warn', 'warn', 'warn', 'warn', 'bad'] },
  ],
};
