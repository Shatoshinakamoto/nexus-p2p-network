/**
 * File: site/assets/lab/specs/p2p-syncfabric-lease-ttl.js
 * Purpose: Visual Lab spec for request leases that free themselves. It follows shared_leases.go of the Go
 *          gateway: every running request of an API key holds a lease in Redis, a gateway that crashes can no
 *          longer renew its leases, and the next request drops the leases that ran out before it counts.
 *          A request that ends in the normal way gives its lease back at once (`Release`), so the wait shown
 *          here exists only after a crash or when the gateway loses Redis.
 * Inputs:  slider values (seconds since the crash, requests that were running, limit of the key) cleaned by
 *          ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded whole numbers (CWE-20 handled by the caller); text only (CWE-79);
 *           no loops (CWE-400).
 * Source of every constant: `leaseTTL` = 30 seconds in P2P-AI-Gateways/Go/internal/gateway/shared_leases.go;
 *          a lease is renewed every leaseTTL/3 = 10 seconds (file header and `renew`). `leaseAcquireLua` drops
 *          every lease whose end time is not after now, then refuses when the count is at the limit.
 *          `MaxConcurrentPerKey` = 4 in config.go is the default limit (GATEWAY_MAX_CONCURRENT_PER_KEY).
 */

/** shared_leases.go `leaseTTL`: seconds a lease lives without a renewal. */
const LEASE_TTL_S = 30;
/** shared_leases.go: a request renews its lease every leaseTTL/3. */
const RENEW_EVERY_S = LEASE_TTL_S / 3;

/** @param {number} n A whole number. @param {string} one Singular word. @returns {string} "1 slot", "2 slots". */
const count = (n, one) => `${n} ${one}${n === 1 ? '' : 's'}`;

export default {
  id: 'p2p-syncfabric-lease-ttl',
  title: 'Slots that free themselves when a gateway crashes',
  summary: 'Each running request of an API key holds a lease. A lease is a note in Redis, a small shared database, with an end time. A working gateway keeps moving the end time forward. When a gateway crashes, its leases run out and the slots come back without anyone doing anything.',
  status: 'opt-in',
  statusNote: 'Shared leases start when GATEWAY_REDIS_URL is set. GATEWAY_MAX_CONCURRENT_PER_KEY sets the limit for one key. The default is 4. Without Redis each gateway counts only its own requests. Admin keys hold no lease.',
  sources: [
    { path: 'P2P-AI-Gateways/Go/internal/gateway/shared_leases.go', symbols: ['leaseTTL', 'leaseAcquireLua', 'leaseRenewLua', 'AcquireLease', 'renew', 'Release'] },
    { path: 'P2P-AI-Gateways/Go/internal/gateway/config.go', symbols: ['MaxConcurrentPerKey', 'RedisURL'] },
  ],
  formula: 'end = last renewal + 30 s;  a lease is dropped when end ≤ now;  a new request passes if leases held < limit',
  archetype: 'wave',
  nodes: ['Running requests', 'Lease end time', 'Time passes', 'Next request'],
  controls: [
    { id: 'wait', label: 'Time since the crash', min: 0, max: 60, step: 1, value: 10, unit: 's' },
    { id: 'lost', label: 'Requests it was running', min: 1, max: 16, step: 1, value: 4, unit: 'requests' },
    { id: 'limit', label: 'Limit for this key', min: 1, max: 16, step: 1, value: 4, unit: 'requests' },
  ],
  modes: [
    { id: 'just-renewed', label: 'Crash after a renewal' },
    { id: 'renewal-due', label: 'Crash before a renewal' },
    { id: 'keeps-running', label: 'Does not crash' },
  ],

  /**
   * @param {{wait:number, lost:number, limit:number}} p Clean slider values (whole numbers).
   * @param {string} mode 'just-renewed' (last renewal 0 s before the crash), 'renewal-due' (10 s before) or
   *                      'keeps-running' (the gateway goes on renewing).
   */
  model(p, mode) {
    const alive = mode === 'keeps-running';
    // The key can never hold more leases than its limit: leaseAcquireLua refused the others.
    const held = Math.min(p.lost, p.limit);
    const age = mode === 'renewal-due' ? RENEW_EVERY_S : 0; // seconds between the last renewal and the crash
    const freeAt = LEASE_TTL_S - age; // seconds after the crash
    // ZREMRANGEBYSCORE removes end times up to and including now, so the lease is gone at freeAt itself.
    const gone = !alive && p.wait >= freeAt;
    const live = gone ? 0 : held;
    const free = p.limit - live;
    const accepted = live < p.limit; // leaseAcquireLua: refuse when count >= limit
    const turnedAway = p.lost - held;

    return {
      metric: { label: 'Free slots for this key', value: free, unit: 'slots', limit: p.limit },
      steps: [
        {
          title: 'Each running request holds a lease',
          text: turnedAway === 0
            ? `One gateway runs ${count(held, 'request')} for this key. Each request holds one lease in Redis, where every gateway that uses the same Redis can see it.`
            : `The key sent ${count(p.lost, 'request')} but its limit is ${p.limit}. The gateway accepted ${held} and refused the rest, so ${count(held, 'lease')} exist${held === 1 ? 's' : ''} in Redis.`,
          node: 0,
          state: turnedAway === 0 ? 'ok' : 'warn',
          kv: [['Leases held', `${held} of ${p.limit}`], ['Refused at the limit', `${turnedAway}`, turnedAway === 0 ? 'good' : 'warn']],
        },
        {
          title: alive ? 'The gateway keeps renewing' : 'The gateway crashes',
          text: alive
            ? `Every ${RENEW_EVERY_S} seconds each request moves the end time of its lease to ${LEASE_TTL_S} seconds from now. A healthy request never loses its lease.`
            : `A lease ends ${LEASE_TTL_S} seconds after its last renewal. The last renewal was ${age} seconds before the crash, so these leases have ${freeAt} seconds left.`,
          node: 1,
          state: alive ? 'ok' : 'warn',
          kv: alive
            ? [['Lease length', `${LEASE_TTL_S} s`], ['Renewed every', `${RENEW_EVERY_S} s`, 'good']]
            : [['Lease length', `${LEASE_TTL_S} s`], ['Last renewal', `${age} s before the crash`], ['Time left', `${freeAt} s`, 'hot']],
        },
        {
          title: alive ? 'Time passes and the leases stay' : (gone ? 'The leases have run out' : 'The leases still count'),
          text: alive
            ? 'The slots stay in use for as long as the requests run. A request that ends gives its lease back at once.'
            : (gone
              ? `After ${count(p.wait, 'second')} the leases have reached their end time. The next request removes them before it counts. Nobody has to clean up.`
              : `After ${count(p.wait, 'second')} the old leases have not reached their end time yet. They keep their slots although the gateway is gone.`),
          node: 2,
          state: alive || gone ? 'ok' : 'warn',
          kv: alive
            ? [['Leases that count', `${live}`]]
            : [['Leases that count', `${live}`, gone ? 'good' : 'warn'], ['Freed after', `${freeAt} s`], ['Still to wait', `${Math.max(0, freeAt - p.wait)} s`]],
          meter: alive ? undefined : {
            title: 'Seconds since the crash',
            total: 60,
            parts: [{ value: p.wait, cls: gone ? 'ok' : 'warn' }],
            marks: [{ value: freeAt }],
            left: `${p.wait} s passed`,
            right: `Freed at ${freeAt} s`,
          },
        },
        {
          title: accepted ? 'A new request gets a slot' : 'A new request is refused',
          text: accepted
            ? `The key now holds ${count(live, 'lease')} and its limit is ${p.limit}. Another gateway accepts the next request.`
            : `The key still holds ${count(live, 'lease')}, which is its limit. The next request is refused with code 429 (too many concurrent requests) and can be sent again later.`,
          node: 3,
          state: accepted ? 'ok' : 'bad',
          kv: [['Leases held', `${live} of ${p.limit}`], ['Next request', accepted ? 'accepted' : 'refused (429)', accepted ? 'good' : 'bad']],
          meter: {
            title: 'Slots of this key',
            total: p.limit,
            parts: [{ value: live, cls: 'used' }, { value: free, cls: 'ok' }],
            left: `In use ${live}`,
            right: `Free ${free}`,
          },
        },
      ],
    };
  },

  // Worked by hand from leaseTTL = 30 s, a renewal every 10 s, "drop when end <= now" and "refuse when count >= limit".
  // 1. 4 requests, limit 4, crash right after a renewal, 10 s later: 10 < 30, so 4 leases count, 4 - 4 = 0 free, refused.
  // 2. The same after 30 s: the end time equals now, so all 4 are dropped. 4 - 0 = 4 free, accepted.
  // 3. Crash just before a renewal: 30 - 10 = 20 s left. After 20 s they are gone: 4 free. (After 19 s they are not.)
  // 4. Gateway keeps running for 60 s: 3 leases stay. 4 - 3 = 1 free, accepted.
  // 5. 6 requests with limit 4: only 4 got a lease and 2 were refused. After 19 s of the 20 s all 4 count: 0 free.
  checks: [
    { params: { wait: 10, lost: 4, limit: 4 }, mode: 'just-renewed', metric: 0, states: ['ok', 'warn', 'warn', 'bad'] },
    { params: { wait: 30, lost: 4, limit: 4 }, mode: 'just-renewed', metric: 4, states: ['ok', 'warn', 'ok', 'ok'] },
    { params: { wait: 20, lost: 4, limit: 4 }, mode: 'renewal-due', metric: 4, states: ['ok', 'warn', 'ok', 'ok'] },
    { params: { wait: 60, lost: 3, limit: 4 }, mode: 'keeps-running', metric: 1, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { wait: 19, lost: 6, limit: 4 }, mode: 'renewal-due', metric: 0, states: ['warn', 'warn', 'warn', 'bad'] },
  ],
};
