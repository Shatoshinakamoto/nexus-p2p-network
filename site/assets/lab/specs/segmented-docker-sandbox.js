/**
 * File: site/assets/lab/specs/segmented-docker-sandbox.js
 * Purpose: Visual Lab spec for the egress proxy of a volunteer computer. It follows `CheckHost` in
 *          P2P-AI-Nodes/Go/internal/egress/policy.go and `admit`, `spend` and `dial` in .../egress/proxy.go: the
 *          container with the web tools sits on a closed network, and this proxy is its only way out. Each request
 *          passes a site list, the volunteer's limits and a check of the real address.
 * Inputs:  slider values (requests, size of each answer, volume for a day) cleaned by ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded whole numbers (CWE-20 handled by the caller); text only (CWE-79);
 *           at most 200 loop turns for one run (CWE-400).
 * Source of every constant: `New` in proxy.go and `loadConfig` in P2P-AI-Nodes/Go/cmd/p2pegress/main.go set 60 new
 *          requests a minute and 500 MB a day. The networks `web_internal` and `web_out` are in
 *          deploy/volunteer/compose.yml. One page fetch reads at most `MaxBodyBytes`, 2 MB, in
 *          P2P-AI-Nodes/Go/internal/webrunner/fetch.go; the optional browser has no such cap for one connection. The
 *          number of requests is an example.
 * What the lab assumes: a new day and a new minute; all requests start one after another inside that minute, so the
 *          limit of 32 connections at once is never reached; every site answers and no transfer lasts longer than the
 *          120 seconds one connection may live; the bytes of the request itself are not counted. One MB is
 *          1024 x 1024 bytes, as in the code.
 */

/** egress/proxy.go, New: RatePerMinute = 60; p2pegress/main.go: P2P_EGRESS_RATE_PER_MIN default 60 */
const RATE_PER_MINUTE = 60;
/** egress/proxy.go, New: MaxBytesPerDay = 500 << 20; p2pegress/main.go: P2P_EGRESS_MAX_MB_PER_DAY default 500 */
const DEFAULT_MB_PER_DAY = 500;
/** webrunner/fetch.go: MaxBodyBytes = 2 << 20, the most one page fetch reads */
const PAGE_MB = 2;

/**
 * Sends the requests through the proxy one by one, in the order of the code: site list, day volume, minute limit,
 * address check, transfer.
 * @param {number} requests How many requests the web tools send.
 * @param {number} size MB in each answer.
 * @param {number} budget MB allowed for the day.
 * @param {string} mode 'listed', 'unlisted' or 'lan'.
 * @returns {{done:number, cut:number, unlisted:number, inside:number, rate:number, volume:number, used:number}}
 *          Counts of each outcome, and the MB that were transferred.
 */
function drive(requests, size, budget, mode) {
  const r = { done: 0, cut: 0, unlisted: 0, inside: 0, rate: 0, volume: 0, used: 0 };
  let started = 0;
  for (let i = 0; i < requests; i++) {
    if (mode === 'unlisted') { r.unlisted += 1; continue; } // CheckHost: host_not_listed, before any limit counts it
    if (r.used >= budget) { r.volume += 1; continue; } // admit: dayBytes >= MaxBytesPerDay, budget_exhausted
    if (started >= RATE_PER_MINUTE) { r.rate += 1; continue; } // admit: windowCount >= RatePerMinute, rate_limited
    started += 1;
    if (mode === 'lan') { r.inside += 1; continue; } // dial: one answer is not public, private_address
    if (r.used + size > budget) { r.cut += 1; r.used = budget; continue; } // spend: over the volume, transfer ends
    r.used += size;
    r.done += 1;
  }
  return r;
}

export default {
  id: 'segmented-docker-sandbox',
  title: 'The one way out for a volunteer\'s web tools',
  summary: 'A volunteer computer can fetch web pages for a model. The container that does this has no direct way to the internet or to the home network. It can only talk to a small proxy, which checks the site, the volunteer\'s limits and the real address before it lets a request out.',
  status: 'experimental',
  statusNote: 'Off by default. The volunteer turns web tools on with setup.sh --web docs (listed sites only) or --web open (any public site). P2P_EGRESS_RATE_PER_MIN and P2P_EGRESS_MAX_MB_PER_DAY change the two limits.',
  sources: [
    { path: 'P2P-AI-Nodes/Go/internal/egress/policy.go', symbols: ['Policy', 'CheckHost', 'ModeDocs', 'ModeOpen', 'DefaultDocsHosts', 'IsPublic', 'NormalizeHost'] },
    { path: 'P2P-AI-Nodes/Go/internal/egress/proxy.go', symbols: ['New', 'admit', 'spend', 'dial', 'pipe', 'RatePerMinute', 'MaxBytesPerDay', 'PublicControl'] },
    { path: 'P2P-AI-Nodes/Go/cmd/p2pegress/main.go', symbols: ['P2P_EGRESS_MODE', 'P2P_EGRESS_RATE_PER_MIN', 'P2P_EGRESS_MAX_MB_PER_DAY'] },
    { path: 'P2P-AI-Nodes/Go/internal/webrunner/fetch.go', symbols: ['MaxBodyBytes'] },
    { path: 'deploy/volunteer/compose.yml', symbols: ['web_internal', 'web_out', 'inhibit_ipv4', 'P2P_WEB_PROXY'] },
  ],
  formula: 'pass if: site allowed, and MB used today < MB per day, and new requests this minute < 60, and every address of the site is public;  a transfer ends when MB used today > MB per day',
  archetype: 'shield',
  nodes: ['Web tools', 'Site list', 'Volunteer limits', 'Address check'],
  controls: [
    { id: 'requests', label: 'Requests in one minute', min: 1, max: 200, step: 1, value: 80, unit: 'requests' },
    { id: 'size', label: 'Size of each answer', min: 1, max: 50, step: 1, value: PAGE_MB, unit: 'MB' },
    { id: 'budget', label: 'Volume for one day', min: 50, max: 2000, step: 50, value: DEFAULT_MB_PER_DAY, unit: 'MB' },
  ],
  modes: [
    { id: 'listed', label: 'A listed site' },
    { id: 'unlisted', label: 'A site not on the list' },
    { id: 'lan', label: 'Name leads to home network' },
  ],

  /**
   * @param {{requests:number, size:number, budget:number}} p Clean slider values (whole numbers).
   * @param {string} mode 'listed' and 'unlisted' use --web docs; 'lan' uses --web open with a harmless-looking name
   *                      that leads to an address of the home network.
   */
  model(p, mode) {
    const r = drive(p.requests, p.size, p.budget, mode);
    const limited = r.rate + r.volume;
    const lan = mode === 'lan';
    const unlisted = mode === 'unlisted';
    const passedList = p.requests - r.unlisted;

    return {
      metric: { label: 'Answers fetched completely', value: r.done, unit: 'requests', limit: RATE_PER_MINUTE },
      steps: [
        {
          title: 'The web tools have one door',
          text: `The web tools are only on a closed Docker network. It has no route to the internet, to the home network or to the volunteer\'s own computer. Every request has to go through the proxy. A page fetch reads at most ${PAGE_MB} MB, the optional browser can take more.`,
          node: 0,
          state: 'ok',
          kv: [['Network of the web tools', 'web_internal'], ['Networks of the proxy', 'web_internal and web_out'], ['Requests sent', `${p.requests}`]],
        },
        {
          title: unlisted ? 'The site is not on the list' : 'The site may be asked',
          text: unlisted
            ? 'With --web docs only listed documentation sites are allowed. This site is not one of them, so the proxy refuses each request at once. It does not even look up the address.'
            : (lan
              ? 'With --web open any public site is allowed unless the volunteer blocked it. This name looks harmless, so it passes the first check.'
              : 'With --web docs only listed documentation sites are allowed. This site is on the list.'),
          node: 1,
          state: unlisted ? 'bad' : 'ok',
          kv: [['Setting', lan ? '--web open' : '--web docs'], ['Passed', `${passedList}`, passedList > 0 ? 'good' : ''], ['Refused', `${r.unlisted}`, unlisted ? 'bad' : 'good']],
        },
        {
          title: unlisted ? 'The limits are not touched' : (limited + r.cut > 0 ? 'A limit of the volunteer is reached' : 'Inside the volunteer\'s limits'),
          text: unlisted
            ? 'Requests that the site list refused do not count against the limits.'
            : (r.volume + r.cut > 0
              ? `The volume for the day is used up. ${r.cut > 0 ? 'The transfer that went over it was cut off, and later' : 'Later'} requests are refused until the next day (UTC).`
              : (r.rate > 0
                ? `Only ${RATE_PER_MINUTE} new requests are allowed in one minute. The rest are refused and can be tried again later.`
                : 'No request was over the limit for one minute or the volume for one day.')),
          node: 2,
          state: limited + r.cut > 0 ? 'warn' : 'ok',
          kv: [
            ['New requests in a minute', `up to ${RATE_PER_MINUTE}`],
            ['Over the minute limit', `${r.rate}`, r.rate > 0 ? 'warn' : 'good'],
            ['Cut off by the day volume', `${r.cut}`, r.cut > 0 ? 'warn' : 'good'],
            ['Refused by the day volume', `${r.volume}`, r.volume > 0 ? 'warn' : 'good'],
          ],
          meter: {
            title: 'Volume used today',
            total: p.budget,
            parts: [
              { value: r.used, cls: r.used >= p.budget ? 'over' : 'used' },
              { value: p.budget - r.used, cls: 'dim' },
            ],
            left: `Used ${r.used} MB`,
            right: `Allowed ${p.budget} MB`,
          },
        },
        {
          title: lan ? 'The address is inside the home' : (unlisted ? 'Nothing reached this check' : 'The address is public'),
          text: lan
            ? 'The proxy looks the name up once and checks every address it gets. One of them belongs to a private network, so the whole name is refused. No page is fetched from the router or from another device in the home.'
            : (unlisted
              ? 'All requests were already refused by the site list.'
              : 'The proxy looks the name up once and checks every address it gets. Then it connects to exactly the address it checked, on port 443 or 80 only.'),
          node: 3,
          state: lan || unlisted ? 'bad' : (limited + r.cut > 0 ? 'warn' : 'ok'),
          kv: [
            ['Fetched completely', `${r.done}`, r.done > 0 ? 'good' : 'bad'],
            ['Refused by the address check', `${r.inside}`, r.inside > 0 ? 'bad' : 'good'],
          ],
          meter: {
            title: 'Outcome of the requests',
            total: p.requests,
            parts: [
              { value: r.done, cls: 'ok' },
              { value: r.cut, cls: 'orange' },
              { value: limited, cls: 'warn' },
              { value: r.unlisted + r.inside, cls: 'over' },
            ],
            left: `Complete ${r.done}`,
            right: `Refused or cut ${p.requests - r.done}`,
          },
        },
      ],
    };
  },

  // Worked by hand from CheckHost, admit, spend and dial.
  // 1. 80 requests of 5 MB: 300 MB would be the 60th, under 500 MB. The other 20 are over 60 a minute. 60 complete.
  // 2. 40 requests of 20 MB: 25 x 20 = 500 MB is exactly the volume and still complete. The other 15 are refused.
  // 3. 40 requests of 30 MB: 16 x 30 = 480 MB complete, number 17 goes over 500 MB and is cut, 23 are refused.
  // 4. 40 requests of 5 MB: 200 MB, under both limits. 40 complete.
  // 5. A site that is not listed: all refused by the site list, no limit is touched. 0 complete.
  // 6. 40 requests to a name that leads to the home network: all admitted, all refused by the address check. 0.
  checks: [
    { params: { requests: 80, size: 5, budget: 500 }, mode: 'listed', metric: 60, states: ['ok', 'ok', 'warn', 'warn'] },
    { params: { requests: 40, size: 20, budget: 500 }, mode: 'listed', metric: 25, states: ['ok', 'ok', 'warn', 'warn'] },
    { params: { requests: 40, size: 30, budget: 500 }, mode: 'listed', metric: 16, states: ['ok', 'ok', 'warn', 'warn'] },
    { params: { requests: 40, size: 5, budget: 500 }, mode: 'listed', metric: 40, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { requests: 80, size: 5, budget: 500 }, mode: 'unlisted', metric: 0, states: ['ok', 'bad', 'ok', 'bad'] },
    { params: { requests: 40, size: 5, budget: 500 }, mode: 'lan', metric: 0, states: ['ok', 'ok', 'ok', 'bad'] },
  ],
};
