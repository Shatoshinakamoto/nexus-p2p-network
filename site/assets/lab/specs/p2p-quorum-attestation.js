/**
 * File: site/assets/lab/specs/p2p-quorum-attestation.js
 * Purpose: Visual Lab spec for how many separate signers must agree before a shared skill is shown as agreed. It
 *          follows `agreedList` and `commonsConsensus` in
 *          P2P-AI-Gateways/Go/internal/gateway/embodied_consensus.go: nothing is listed below k publishers, and an
 *          entry is "agreed" only when k publishers signed the same whole list of steps.
 * Inputs:  slider values (publishers with list A, other publishers, k) cleaned by ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure comparisons of fixed words (CWE-20 handled by the caller); text only (CWE-79); at most 40 lists
 *           of at most 4 steps for one run (CWE-400).
 * Source of every constant: `EmbodiedWarnK` in P2P-AI-Gateways/Go/internal/gateway/nexus_fabric_config.go has a
 *          default of 5 and must be 3 to 1000. The step lists below are made-up examples.
 */

/** The example skill as most people do it. */
const LIST_A = ['open', 'type', 'save'];

/** Lists compared step by step, like `slices.Compare` in Go: the smaller word first, a shorter list first. */
function compareLists(a, b) {
  for (let i = 0; i < Math.min(a.length, b.length); i++) {
    if (a[i] !== b[i]) return a[i] < b[i] ? -1 : 1;
  }
  return a.length - b.length;
}

/** True when both lists have the same steps in the same order. */
function same(a, b) {
  return compareLists(a, b) === 0;
}

/**
 * `agreedList`: the whole list most publishers signed when at least k did, else the most common step at each
 * place, where a list that already ended votes for ending. Ties go to the smaller list or step.
 * @param {string[][]} lists One list for each publisher.
 * @param {number} k Publishers needed.
 * @returns {string[]} The list to show.
 */
function agreedList(lists, k) {
  const sorted = lists.slice().sort(compareLists);
  let best = [];
  let bestN = 0;
  for (let i = 0; i < sorted.length;) {
    let j = i + 1;
    while (j < sorted.length && same(sorted[i], sorted[j])) j += 1;
    if (j - i > bestN) { best = sorted[i]; bestN = j - i; }
    i = j;
  }
  if (bestN >= k) return best;
  const out = [];
  for (let place = 0; place < 8; place++) { // the lists here never have more than 4 steps
    const votes = new Map();
    let ended = 0;
    for (const l of sorted) {
      if (place < l.length) votes.set(l[place], (votes.get(l[place]) || 0) + 1);
      else ended += 1;
    }
    let step = '';
    let n = 0;
    for (const [word, had] of votes) {
      if (had > n || (had === n && word < step)) { step = word; n = had; }
    }
    if (ended >= n) return out;
    out.push(step);
  }
  return out;
}

/** A number of publishers in words that read well for 1 too. */
function count(n) {
  return n === 1 ? '1 publisher' : `${n} publishers`;
}

/** The list of one of the other publishers, by case. */
function otherList(mode, i) {
  if (mode === 'one-other') return ['open', 'paste', 'save'];
  if (mode === 'longer') return [...LIST_A, 'close'];
  return ['open', `way ${String(i + 1).padStart(2, '0')}`, 'save']; // 'all-differ': no two are the same
}

export default {
  id: 'p2p-quorum-attestation',
  title: 'How many publishers must agree on a shared skill',
  summary: 'People can publish signed lists of steps for using an app, called skills. The gateway compares the lists for the same app and skill. It shows an entry only when enough different publishers signed one. It calls the entry agreed only when enough of them signed exactly the same steps.',
  status: 'opt-in',
  statusNote: 'Off by default. GATEWAY_EMBODIED_COMMONS=on switches it on. GATEWAY_EMBODIED_WARN_K sets how many publishers are needed (3 to 1000, default 5).',
  sources: [
    { path: 'P2P-AI-Gateways/Go/internal/gateway/embodied_consensus.go', symbols: ['agreedList', 'commonsConsensus', 'consensusItems', 'warnK'] },
    { path: 'P2P-AI-Gateways/Go/internal/gateway/nexus_fabric_config.go', symbols: ['EmbodiedCommons', 'EmbodiedWarnK'] },
  ],
  formula: 'listed if publishers ≥ k;  agreed if publishers with exactly the shown list ≥ k;  a step is disputed if fewer than k have it there',
  archetype: 'tree',
  nodes: ['Publishers', 'Enough publishers?', 'Same whole list?', 'Public entry'],
  controls: [
    { id: 'same', label: 'Publishers with list A', min: 0, max: 20, step: 1, value: 6 },
    { id: 'other', label: 'Other publishers', min: 0, max: 20, step: 1, value: 3 },
    { id: 'k', label: 'Publishers needed (k)', min: 3, max: 10, step: 1, value: 5 },
  ],
  modes: [
    { id: 'one-other', label: 'Others share one list' },
    { id: 'all-differ', label: 'Others all differ' },
    { id: 'longer', label: 'Others add a step' },
  ],

  /**
   * @param {{same:number, other:number, k:number}} p Clean slider values (whole numbers).
   * @param {string} mode 'one-other', 'all-differ' or 'longer': what the other publishers signed.
   */
  model(p, mode) {
    const lists = [];
    for (let i = 0; i < p.same; i++) lists.push(LIST_A);
    for (let i = 0; i < p.other; i++) lists.push(otherList(mode, i));
    const publishers = lists.length;
    const listed = publishers >= p.k; // commonsConsensus: an entry below k publishers is skipped
    const shown = listed ? agreedList(lists, p.k) : [];
    const agreeing = listed ? lists.filter((l) => same(l, shown)).length : 0;
    const agreed = listed && agreeing >= p.k;
    const rows = shown.map((step, i) => {
      const n = lists.filter((l) => l[i] === step).length;
      return { step, n, disputed: n < p.k };
    });
    const disputed = rows.filter((r) => r.disputed).length;
    const others = {
      'one-other': 'open, paste, save',
      'all-differ': 'each has a different step 2',
      longer: 'open, type, save, close',
    }[mode];

    return {
      // `agreeing` on the public entry. Below k there is no entry, so nobody is shown as agreeing.
      metric: { label: 'Publishers shown as agreeing', value: agreeing, unit: 'publishers' },
      steps: [
        {
          title: 'Publishers sign their lists',
          text: 'Each publisher signs a list of steps for the same skill. A publisher is one signing key, and only its newest list counts. One person can hold several keys, so agreement is a hint, not proof.',
          node: 0,
          state: 'ok',
          kv: [['List A', 'open, type, save'], ['Signed list A', `${p.same}`], ['Other lists', others], ['Signed another list', `${p.other}`]],
        },
        {
          title: 'Are there enough publishers?',
          text: listed
            ? `${publishers} publishers signed a list and ${p.k} are needed, so the gateway may show the entry.`
            : `Only ${count(publishers)} signed a list and ${p.k} are needed. The gateway shows nothing, so a small group does not stand out.`,
          node: 1,
          state: listed ? 'ok' : 'bad',
          kv: [['Publishers', `${publishers}`, listed ? 'good' : 'bad'], ['Needed', `${p.k}`]],
        },
        {
          title: 'Did enough sign the same whole list?',
          text: !listed
            ? 'The lists are not compared, because the entry is not shown.'
            : (agreed
              ? `${agreeing} publishers signed exactly the same steps. That whole list is shown.`
              : `No single list has ${p.k} signers. The gateway shows the most common step at each place instead. ${count(agreeing)} signed exactly that list.`),
          node: 2,
          state: !listed ? 'bad' : (agreed ? 'ok' : 'warn'),
          // Below k the code stops before it compares, so the lab must not claim that nobody agrees.
          kv: listed
            ? [['Signed exactly this list', `${agreeing}`, agreed ? 'good' : 'warn'], ['Needed', `${p.k}`]]
            : [['Signed exactly this list', 'not worked out', 'bad'], ['Needed', `${p.k}`]],
          meter: {
            title: 'Publishers of this skill',
            total: Math.max(publishers, p.k),
            parts: listed
              ? [{ value: agreeing, cls: agreed ? 'ok' : 'warn' }, { value: publishers - agreeing, cls: 'dim' }]
              : [{ value: publishers, cls: 'dim' }],
            marks: [{ value: p.k }],
            left: listed ? `Agree ${agreeing}` : `Publishers ${publishers}`,
            right: listed ? `Others ${publishers - agreeing}` : `Needed ${p.k}`,
          },
        },
        {
          title: !listed ? 'Nothing is shown' : (agreed ? 'The entry is shown as agreed' : 'The entry is shown, but not as agreed'),
          text: !listed
            ? 'Anyone who asks for this skill gets no entry.'
            : (disputed > 0
              ? `Each step shows how many publishers have it at that place. ${disputed} of ${shown.length} steps have fewer than ${p.k} and are marked "disputed".`
              : `Each step shows how many publishers have it at that place. Every shown step has at least ${p.k}.`),
          node: 3,
          state: !listed ? 'bad' : (agreed ? 'ok' : 'warn'),
          kv: [['Marked as agreed', agreed ? 'yes' : 'no', agreed ? 'good' : 'warn']],
          table: rows.length === 0 ? null : {
            title: 'The shown steps',
            head: ['Step', 'Have it here', 'Mark'],
            rows: rows.map((r, i) => ({ cells: [`${i + 1}. ${r.step}`, `${r.n} of ${publishers}`, r.disputed ? 'disputed' : 'enough'], cls: r.disputed ? 'warn' : 'good' })),
          },
        },
      ],
    };
  },

  // Worked by hand from agreedList and commonsConsensus. List A = open, type, save.
  // 1. k 5, 6 sign list A and 3 all differ: 9 publishers, and list A has 6 signers. 6 >= 5, so it is agreed.
  // 2. k 5, 3 sign list A and 1 differs: 4 publishers, below 5. Nothing is shown. 0.
  // 3. k 5, 4 sign list A and 3 sign open, paste, save: 7 publishers, but no list has 5. By place: open 7, type 4
  //    against paste 3, save 7. The shown list is list A with 4 signers, so it is not agreed.
  // 4. k 5, 5 sign list A and 8 sign the other list: both have 5, the larger group wins. 8.
  // 5. k 5, 3 sign list A and 3 add "close": no list has 5. Place 4 has 3 votes for close and 3 for ending, and a
  //    tie means ending. The shown list is list A with 3 signers. Every shown step has 6, yet it is not agreed.
  checks: [
    { params: { same: 6, other: 3, k: 5 }, mode: 'all-differ', metric: 6, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { same: 3, other: 1, k: 5 }, mode: 'all-differ', metric: 0, states: ['ok', 'bad', 'bad', 'bad'] },
    { params: { same: 4, other: 3, k: 5 }, mode: 'one-other', metric: 4, states: ['ok', 'ok', 'warn', 'warn'] },
    { params: { same: 5, other: 8, k: 5 }, mode: 'one-other', metric: 8, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { same: 3, other: 3, k: 5 }, mode: 'longer', metric: 3, states: ['ok', 'ok', 'warn', 'warn'] },
  ],
};
