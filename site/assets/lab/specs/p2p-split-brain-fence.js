/**
 * File: site/assets/lab/specs/p2p-split-brain-fence.js
 * Purpose: Visual Lab spec for merging two gateway lists after a network split. It follows `Reconcile` in
 *          P2P-AI-Gateways/Go/internal/gateway/split_brain_reconcile.go: what only one side knows is kept, the
 *          newer record wins, and a real contradiction is left out and reported.
 * Inputs:  slider values (gateways in both lists, how many differ, gateways in one list only) cleaned by
 *          ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded whole numbers (CWE-20 handled by the caller); fixed text only (CWE-79).
 * Source of every constant: `reconcileMaxView` = 100000 records for one list, in split_brain_reconcile.go. The
 *          two conflict names are the values of `ReasonKeyMismatch` and `ReasonSameSeqDifferentContent`. The
 *          slider start values are an example. The code has no default for them.
 * Honest limit: `Reconcile` is written and tested, but nothing in the repository calls it yet. The repository has
 *          no fencing token (a number that locks out an old leader), so this lab does not show one.
 */

/** split_brain_reconcile.go: reconcileMaxView = 100_000 records in one list. */
const MAX_VIEW = 100000;

export default {
  id: 'p2p-split-brain-fence',
  title: 'Merging two gateway lists after a network split',
  summary: 'When a network breaks in two, each half goes on with its own list of gateways. This is called a split brain. When the link is back, a function in the gateway code can merge both lists. The newer record wins. If the lists contradict each other, the function does not guess. It leaves the entry out and reports it.',
  status: 'experimental',
  statusNote: 'The merge function Reconcile exists and has tests, but no running program calls it yet. There is no switch to turn it on. The feature page names collecting both lists and acting on the result as later work.',
  sources: [
    { path: 'P2P-AI-Gateways/Go/internal/gateway/split_brain_reconcile.go', symbols: ['Reconcile', 'ReconcileRecord', 'ReconcileStats', 'dedupeLatestPerID', 'ReasonKeyMismatch', 'ReasonSameSeqDifferentContent', 'reconcileMaxView'] },
    { path: 'docs/features/split-brain-reconcile.md', symbols: ['Reconcile'] },
  ],
  formula: 'merged = one side only + both sides − conflicts;  conflict if the keys differ, or if the order number is equal and the content differs;  otherwise the higher order number wins',
  archetype: 'pipeline',
  nodes: ['Link is back', 'Two lists', 'Compare by id', 'Merged list'],
  controls: [
    { id: 'shared', label: 'Gateways in both lists', min: 0, max: 200, step: 1, value: 40, unit: 'gateways' },
    { id: 'changed', label: 'Of these, records differ', min: 0, max: 200, step: 1, value: 5, unit: 'gateways' },
    { id: 'one', label: 'In one list only', min: 0, max: 100, step: 1, value: 10, unit: 'gateways' },
  ],
  modes: [
    { id: 'newer', label: 'One side is newer' },
    { id: 'same-number', label: 'Same number, other content' },
    { id: 'other-key', label: 'Same id, other key' },
  ],

  /**
   * @param {{shared:number, changed:number, one:number}} p Clean slider values (whole numbers).
   * @param {string} mode How the differing records differ: 'newer', 'same-number' or 'other-key'.
   */
  model(p, mode) {
    const differ = Math.min(p.changed, p.shared); // no more records can differ than both lists hold
    const same = p.shared - differ;
    // Reconcile: only a higher Seq with the same key settles a difference. The other two cases are conflicts.
    const conflicts = mode === 'newer' ? 0 : differ;
    const settled = differ - conflicts;
    const all = p.one + p.shared;
    const merged = all - conflicts;

    let rule = 'Both records carry the same key, and one has a higher order number. The higher number wins, so an older record never replaces a newer one.';
    let diffState = 'ok';
    let result = 'newer one kept';
    if (differ === 0) {
      rule = 'No records differ, so there is nothing to decide here.';
      result = 'none';
    } else if (mode === 'same-number') {
      rule = 'Both records carry the same key and the same order number, but different content. Nothing says which one is right, so neither is used. A person has to look.';
      diffState = 'warn';
      result = 'left out: same_seq_different_content';
    } else if (mode === 'other-key') {
      rule = 'The same gateway id comes with two different keys. That is not an update. One of them may be a gateway that pretends to be the other, so neither is used.';
      diffState = 'bad';
      result = 'left out: public_key_mismatch';
    }

    return {
      metric: { label: 'Gateways in merged list', value: merged, unit: 'gateways', limit: all > 0 ? all : undefined },
      steps: [
        {
          title: 'The link comes back',
          text: 'During the split each half kept its own list. One list comes from the gateways themselves, the other from a central directory. Each record has an id, a key, an order number and a fingerprint of its content.',
          node: 0,
          state: 'ok',
          kv: [['Different gateways in all', `${all}`], ['Most records in one list', `${MAX_VIEW}`]],
        },
        {
          title: 'Known to one side only',
          text: p.one > 0
            ? 'These gateways joined or were seen on one side while the link was down. Nothing contradicts them, so they are all kept.'
            : 'Every gateway is in both lists, so there is nothing to add from one side.',
          node: 1,
          state: 'ok',
          kv: [['Kept', `${p.one}`, 'good']],
        },
        {
          title: 'The same record on both sides',
          text: 'Key, order number and content are equal. The record is kept once.',
          node: 2,
          state: 'ok',
          kv: [['Kept', `${same}`, 'good']],
        },
        {
          title: 'Records that differ',
          text: rule,
          node: 2,
          state: diffState,
          kv: [['Settled by order number', `${settled}`, 'good'], ['Conflicts', `${conflicts}`, conflicts > 0 ? diffState : 'good']],
        },
        {
          title: 'The merged list',
          text: conflicts > 0
            ? `Gateways in the merged list: ${merged}. Left out and reported as conflicts: ${conflicts}. Leaving an entry out is safer than picking the wrong one.`
            : `Gateways in the merged list: ${merged}. Nothing is left open. Swapping the two lists would give the same gateways.`,
          node: 3,
          state: conflicts > 0 ? 'warn' : 'ok',
          meter: {
            title: 'Where the entries come from',
            total: Math.max(1, all),
            parts: [
              { value: p.one, cls: 'cyan' },
              { value: same, cls: 'ok' },
              { value: settled, cls: 'accent' },
              { value: conflicts, cls: 'over' },
            ],
            left: `Merged ${merged}`,
            right: `Conflicts ${conflicts}`,
          },
          table: {
            title: 'How each group was handled',
            head: ['Group', 'Gateways', 'Result'],
            rows: [
              { cells: ['One list only', `${p.one}`, 'kept'], cls: 'good' },
              { cells: ['Same in both', `${same}`, 'kept once'], cls: 'good' },
              { cells: ['Different', `${differ}`, result], cls: differ === 0 ? 'dim' : (conflicts > 0 ? diffState : 'good') },
            ],
          },
        },
      ],
    };
  },

  // Worked by hand from Reconcile.
  // 1. Newer: 10 on one side + 35 equal + 5 settled by the higher number = 50.
  // 2. Same number, other content: 10 + 35 = 45, and 5 conflicts.
  // 3. Other key: 10 + 35 = 45, and 5 conflicts.
  // 4. Only 3 gateways in both lists, so at most 3 can differ. All 3 are conflicts: 0 + 3 - 3 = 0.
  checks: [
    { params: { shared: 40, changed: 5, one: 10 }, mode: 'newer', metric: 50, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { shared: 40, changed: 5, one: 10 }, mode: 'same-number', metric: 45, states: ['ok', 'ok', 'ok', 'warn', 'warn'] },
    { params: { shared: 40, changed: 5, one: 10 }, mode: 'other-key', metric: 45, states: ['ok', 'ok', 'ok', 'bad', 'warn'] },
    { params: { shared: 3, changed: 10, one: 0 }, mode: 'same-number', metric: 0, states: ['ok', 'ok', 'ok', 'warn', 'warn'] },
  ],
};
