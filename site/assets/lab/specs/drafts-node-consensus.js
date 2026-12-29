/**
 * File: site/assets/lab/specs/drafts-node-consensus.js
 * Purpose: Visual Lab spec for bringing file changes from a node's copy back into a project. It follows
 *          `mergeDelta` and `commitDelta` in P2P-AI-Gateways/Go/internal/gateway/node_workspace_delta.go: every
 *          changed file is compared with the state at the time of the copy, and one conflict stops all of them.
 *          After that `checkFlowChange` in flow_guard.go refuses a change of the files that give a model its
 *          instructions, unless the owner of the project confirms it.
 * Inputs:  slider values (files changed on the node, in the project, and on both sides) cleaned by
 *          ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded whole numbers (CWE-20 handled by the caller); text only (CWE-79); no
 *           loops (CWE-400).
 * Source of every constant: `maxDeltaChanges` = 2000 and `maxDeltaConflictPaths` = 20 are in
 *          node_workspace_delta.go. The gateway sends the first one to the node as `max_changes`, and
 *          `collectDelta` in P2P-AI-Nodes/Go/internal/node/workspace_delta.go refuses above it. The slider
 *          starting values are only an example; the code has no default for how many files change. The words
 *          committed, unchanged, version_conflict, resource_exhausted and flow_change_needs_confirmation are the
 *          ones `awaitDelta` records.
 */

/** Most changed and deleted files in one collection: `maxDeltaChanges` in node_workspace_delta.go. */
const MAX_CHANGES = 2000;

/** Most conflicting file names in one answer: `maxDeltaConflictPaths` in node_workspace_delta.go. */
const MAX_LISTED = 20;

/** Writes "1 file" or "3 files". */
const files = (n) => `${n} file${n === 1 ? '' : 's'}`;

export default {
  id: 'drafts-node-consensus',
  title: 'Bringing file changes from another computer back into a project',
  summary: 'A node is another computer that works on a copy of your project. When its changes come back, the gateway checks every changed file. One file that you changed in another way since the copy is a conflict and stops the whole return. So does a changed instruction file that the owner did not confirm.',
  status: 'opt-in',
  statusNote: 'Off by default. GATEWAY_WORKSPACE_SYNC=true turns on copies of a project on nodes. An editor of the project then starts each return with POST /v1/projects/{id}/workspace/sync/delta.',
  sources: [
    { path: 'P2P-AI-Gateways/Go/internal/gateway/node_workspace_delta.go', symbols: ['mergeDelta', 'commitDelta', 'awaitDelta', 'maxDeltaChanges', 'maxDeltaConflictPaths', 'errDeltaNoChange', 'version_conflict'] },
    { path: 'P2P-AI-Gateways/Go/internal/gateway/flow_guard.go', symbols: ['checkFlowChange', 'errFlowNeedsConfirm', 'flow_change_needs_confirmation', 'flow_change_needs_owner', 'confirm_flow_change'] },
    { path: 'P2P-AI-Nodes/Go/internal/node/workspace_delta.go', symbols: ['collectDelta', 'max_changes', 'resource_exhausted'] },
    { path: 'P2P-AI-Gateways/Go/internal/gateway/config.go', symbols: ['WorkspaceSync'] },
  ],
  formula: 'stop if node files > 2000;  file already the same in the project: skip;  changed in the project since the copy: conflict;  any conflict, or an instruction file that the owner did not confirm: bring back 0 files',
  archetype: 'pipeline',
  nodes: ['Copy on the node', 'Project version', 'File by file', 'Your project'],
  controls: [
    { id: 'node', label: 'Files changed on the node', min: 0, max: 2500, step: 1, value: 12, unit: 'files' },
    { id: 'project', label: 'Files you changed meanwhile', min: 0, max: 100, step: 1, value: 5, unit: 'files' },
    { id: 'both', label: 'Of these, the same files', min: 0, max: 100, step: 1, value: 0, unit: 'files' },
  ],
  modes: [
    { id: 'different', label: 'The two edits differ' },
    { id: 'same', label: 'Both made the same edit' },
    { id: 'instructions', label: 'One is an instruction file' },
  ],

  /**
   * @param {{node:number, project:number, both:number}} p Clean slider values (whole numbers).
   * @param {string} mode 'different' (a file changed on both sides has two contents), 'same' (one content) or
   *   'instructions' (like 'different', and one file that only the node changed steers later runs; not confirmed).
   */
  model(p, mode) {
    const same = mode === 'same';
    // A file can only be "on both sides" if both sides changed at least that many files.
    const both = Math.min(p.both, p.node, p.project);
    const onlyNode = p.node - both;
    const tooMany = p.node > MAX_CHANGES; // collectDelta: changes + deleted > max_changes
    const moved = p.project > 0; // commitDelta: p.Version != cp.Version
    // mergeDelta: the project already has the node's result, so skip; or it differs from the copy, so conflict.
    const conflicts = !tooMany && !same ? both : 0;
    const skipped = !tooMany && same ? both : 0;
    // commitDelta: mergeDelta first, so a conflict is reported before checkFlowChange is asked.
    const steers = mode === 'instructions' && !tooMany && conflicts === 0 && onlyNode > 0;
    const refused = tooMany || conflicts > 0 || steers;
    const back = refused ? 0 : onlyNode;
    const listed = Math.min(conflicts, MAX_LISTED);

    return {
      metric: { label: 'Files brought back', value: back, unit: 'files', limit: p.node },
      steps: [
        {
          title: 'The node lists what it changed',
          text: tooMany
            ? `The node compares its copy with the list of files it got. ${files(p.node)} changed, and one return may hold ${MAX_CHANGES}. The node refuses and sends nothing.`
            : `The node compares its copy with the list of files it got at the start. It sends only the changed files and the names of deleted ones.`,
          node: 0,
          state: tooMany ? 'bad' : 'ok',
          kv: [['Changed on the node', files(p.node), tooMany ? 'bad' : 'hot'], ['Most in one return', files(MAX_CHANGES)]],
        },
        {
          title: 'Did the project change since the copy?',
          text: tooMany
            ? 'Not reached. The node already refused.'
            : (moved
              ? 'Yes. The project has a newer version than the copy. So the gateway must compare each returned file with the state at the time of the copy.'
              : 'No. The project still has the version that was copied. No file can be in conflict.'),
          node: 1,
          state: tooMany ? 'bad' : (moved ? 'warn' : 'ok'),
          kv: [['Changed in the project', files(p.project), moved ? 'warn' : 'good'], ['Same files on both sides', files(both)]],
        },
        {
          title: 'Check each returned file',
          text: tooMany
            ? 'Not reached. The node already refused.'
            : (conflicts > 0
              ? `${files(conflicts)} changed on both sides, with different content. The gateway cannot know which one you want, so it does not choose.`
              : (steers
                ? 'No returned file was changed in the project too. But one of them, for example AGENTS.md, tells a model what to do. Such a file may change only when the owner of the project confirms it.'
                : (skipped > 0
                  ? `${files(skipped)} changed on both sides in the same way. The project already has that content, so there is nothing to do for them.`
                  : 'No returned file was changed in the project too.'))),
          node: 2,
          state: refused ? 'bad' : 'ok',
          table: {
            title: 'Changed files',
            head: ['Changed where', 'Files', 'What happens'],
            rows: [
              { cells: ['Only on the node', `${onlyNode}`, refused ? 'held back' : 'brought back'], cls: refused ? 'dim' : 'good' },
              { cells: ['On both sides', `${both}`, both === 0 ? 'none here' : (tooMany ? 'held back' : (same ? 'skipped, already the same' : 'conflict'))], cls: conflicts > 0 ? 'bad' : 'dim' },
              { cells: ['Only in the project', `${p.project - both}`, 'kept as it is'], cls: 'dim' },
            ],
          },
        },
        {
          title: refused ? 'Nothing is changed' : (back === 0 ? 'Nothing to bring back' : 'The project gets a new version'),
          text: tooMany
            ? 'The project stays as it was. The changes are still on the node.'
            : (conflicts > 0
              ? `One conflict stops all files, also the ones without a problem. ${listed < conflicts ? `The answer names the first ${listed} files in conflict.` : 'The answer names every file in conflict.'} The project stays as it was.`
              : (steers
                ? 'The whole return is refused, and the project stays as it was. The copy on the node keeps the work. The owner can ask again with confirm_flow_change set to true. An editor who is not the owner gets the answer flow_change_needs_owner.'
                : (back === 0
                  ? 'The project already has every change of the node, or the node changed nothing. No new version is made.'
                  : `${files(back)} go into the project in one step, and it gets one new version. Your own changes to other files stay.`))),
          node: 3,
          state: refused ? 'bad' : 'ok',
          kv: refused
            ? [['Result', tooMany ? 'resource_exhausted' : (steers ? 'flow_change_needs_confirmation' : 'version_conflict'), 'bad'], ['Brought back', files(0), 'bad']]
            : [['Result', back === 0 ? 'unchanged' : 'committed', 'good'], ['Brought back', files(back), 'good']],
          meter: {
            title: 'Files from the node',
            total: Math.max(1, p.node),
            parts: [
              { value: back, cls: 'ok' },
              { value: skipped, cls: 'dim' },
              { value: refused ? p.node : 0, cls: 'over' },
            ],
            left: `Brought back ${back}`,
            right: refused ? `Held back ${p.node}` : `Already there ${skipped}`,
          },
        },
      ],
    };
  },

  // Worked by hand from collectDelta, mergeDelta and commitDelta.
  // 1. 12 on the node, 5 in the project, none in common: no file differs from the copy, so all 12 come back.
  // 2. The same with 1 file on both sides and different edits: 1 conflict, so mergeDelta returns no files. 0.
  // 3. The same with 3 files on both sides and the same edits: 3 are skipped, 12 - 3 = 9 come back.
  // 4. 2001 on the node: 2001 > 2000, so the node refuses. 0.
  // 5. 3 on the node, 3 in the project, all the same files and the same edits: changed stays 0, so "unchanged". 0.
  // 6. 12 on the node, none in common, one is AGENTS.md: no conflict, but checkFlowChange refuses. 0.
  // 7. The same with 1 conflict: mergeDelta stops first, so the answer is version_conflict. 0.
  checks: [
    { params: { node: 12, project: 5, both: 0 }, mode: 'different', metric: 12, states: ['ok', 'warn', 'ok', 'ok'] },
    { params: { node: 12, project: 5, both: 1 }, mode: 'different', metric: 0, states: ['ok', 'warn', 'bad', 'bad'] },
    { params: { node: 12, project: 5, both: 3 }, mode: 'same', metric: 9, states: ['ok', 'warn', 'ok', 'ok'] },
    { params: { node: 2001, project: 0, both: 0 }, mode: 'different', metric: 0, states: ['bad', 'bad', 'bad', 'bad'] },
    { params: { node: 3, project: 3, both: 3 }, mode: 'same', metric: 0, states: ['ok', 'warn', 'ok', 'ok'] },
    { params: { node: 12, project: 0, both: 0 }, mode: 'instructions', metric: 0, states: ['ok', 'ok', 'bad', 'bad'] },
    { params: { node: 12, project: 5, both: 1 }, mode: 'instructions', metric: 0, states: ['ok', 'warn', 'bad', 'bad'] },
  ],
};
