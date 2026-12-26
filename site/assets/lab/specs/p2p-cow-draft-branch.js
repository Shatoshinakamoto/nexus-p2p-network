/**
 * File: site/assets/lab/specs/p2p-cow-draft-branch.js
 * Purpose: Visual Lab spec for project drafts: a second version of a project's files that can be changed without
 *          touching the main version. It follows `createDraft`, `commitDraft` and `promoteDraft` in
 *          P2P-AI-Gateways/Go/internal/gateway/drafts.go. The rule for files that steer agents is `checkFlowChange`
 *          in flow_guard.go; every way to change main uses it.
 * Inputs:  slider values (files added in one commit, files on main, commits on main since the draft began)
 *          cleaned by ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no other files.
 * Security: pure arithmetic on bounded whole numbers (CWE-20 handled by the caller); text only (CWE-79); no loops
 *           (CWE-400).
 * Source of every constant: P2P-AI-Gateways/Go/internal/gateway/projects.go sets `maxChangesPerCommit` = 1000 and
 *          `maxProjectFiles` = 10000 (the value `projectFileLimit` gives unless the large context pool preset is
 *          on). drafts.go sets `maxProjectDrafts` = 16.
 */

/** projects.go `maxChangesPerCommit`: the most changes in one commit. */
const MAX_CHANGES = 1000;
/** projects.go `maxProjectFiles`: the most files in one project with the standard settings. */
const MAX_FILES = 10000;
/** drafts.go `maxProjectDrafts`: the most drafts of one project. */
const MAX_DRAFTS = 16;

/** Whole numbers with a thousands comma, the same way the page writes them. */
const num = (v) => v.toLocaleString('en-US');

export default {
  id: 'p2p-cow-draft-branch',
  title: 'Project drafts: change files without touching main',
  summary: 'A draft is a second list of a project\'s files. Making one copies the list, not the files. Changes go into the draft. Promoting it makes the draft the new main version in one step, but only if nobody changed main in the meantime.',
  status: 'on',
  statusNote: 'On by default in the Go gateway: POST /v1/projects/{id}/drafts makes a draft, and /commit and /promote on that draft do the rest. The API key needs the editor role on the project.',
  sources: [
    { path: 'P2P-AI-Gateways/Go/internal/gateway/drafts.go', symbols: ['createDraft', 'commitDraft', 'promoteDraft', 'flowFilesDiffer', 'isFlowControlPath', 'maxProjectDrafts', 'BaseVersion', 'version_conflict'] },
    { path: 'P2P-AI-Gateways/Go/internal/gateway/flow_guard.go', symbols: ['checkFlowChange', 'flowInstructionsDiffer', 'confirm_flow_change', 'flow_change_needs_owner'] },
    { path: 'P2P-AI-Gateways/Go/internal/gateway/projects.go', symbols: ['maxChangesPerCommit', 'maxProjectFiles', 'projectFileLimit'] },
    { path: 'P2P-AI-Gateways/Go/internal/gateway/projects_api.go', symbols: ['parseCommitChanges', 'applyCommitChanges', 'projectFileLimit'] },
  ],
  formula: 'commit ok if changes ≤ 1000 and files after it ≤ 10,000;  promote ok if main version = the version the draft began at, and flow files changed only by the owner with confirm_flow_change',
  archetype: 'journal',
  nodes: ['Main version', 'Draft', 'Commit to the draft', 'Promote checks', 'New main version'],
  controls: [
    { id: 'added', label: 'New files in the commit', min: 1, max: 1200, step: 1, value: 12, unit: 'files' },
    { id: 'files', label: 'Files on main', min: 0, max: 10000, step: 50, value: 200, unit: 'files' },
    { id: 'moved', label: 'Later commits on main', min: 0, max: 5, step: 1, value: 0, unit: 'commits' },
  ],
  modes: [
    { id: 'ordinary', label: 'Ordinary files' },
    { id: 'flow-editor', label: 'Flow file, by an editor' },
    { id: 'flow-owner', label: 'Flow file, owner confirms' },
  ],

  /**
   * @param {{added:number, files:number, moved:number}} p Clean slider values (whole numbers).
   * @param {string} mode 'ordinary', 'flow-editor' (one new file steers the project's agents and an editor
   *        promotes) or 'flow-owner' (the same file, promoted by the owner with confirm_flow_change: true).
   */
  model(p, mode) {
    const after = p.files + p.added;
    const countOk = p.added <= MAX_CHANGES;
    const sizeOk = after <= MAX_FILES;
    const committed = countOk && sizeOk;
    const flow = mode !== 'ordinary' && committed;
    const conflict = p.moved > 0;
    const needsOwner = flow && mode === 'flow-editor';
    const promoted = committed && !conflict && !needsOwner;
    const total = promoted ? after : p.files;

    let commitText = `${p.added === 1 ? 'The new file goes' : `All ${num(p.added)} new files go`} into the draft in one step, or nothing does. The draft now lists ${num(after)} ${after === 1 ? 'file' : 'files'}. Main is not touched.`;
    if (!countOk) commitText = `A commit may hold up to ${num(MAX_CHANGES)} changes and this one has ${num(p.added)}. It is refused, and the draft stays as it was.`;
    else if (!sizeOk) commitText = `The draft would list ${num(after)} files and a project may hold ${num(MAX_FILES)}. The commit is refused, and the draft stays as it was.`;

    let checkTitle = 'All checks pass';
    let checkText = 'Main is still at the version the draft began at, and no file that steers the project was changed. The draft may replace main.';
    let checkState = 'ok';
    if (conflict) {
      checkTitle = 'Main has moved';
      checkText = `Main had ${p.moved} more ${p.moved === 1 ? 'commit' : 'commits'} after the draft began. Promoting would undo that work, so the answer is 409 version_conflict. A new draft has to be started from main.`;
      checkState = 'bad';
    } else if (needsOwner) {
      checkTitle = 'Only the owner may do this';
      checkText = 'The draft changes a flow file, such as AGENTS.md. These files steer what the AI agents of the project do. An editor gets the answer 403 flow_change_needs_owner, here and on every other way into main.';
      checkState = 'bad';
    } else if (flow) {
      checkTitle = 'The owner confirms a flow change';
      checkText = 'The draft changes a flow file, such as AGENTS.md. These files steer what the AI agents of the project do. The owner sent confirm_flow_change: true, so it is allowed and written to the log.';
      checkState = 'warn';
    } else if (!committed) {
      checkTitle = 'There is nothing new to promote';
      checkText = 'The commit was refused, so the draft still lists the same files as main. Promoting it is allowed but changes no file.';
      checkState = 'warn';
    }

    return {
      metric: { label: 'Files added to main', value: promoted ? p.added : 0, unit: 'files' },
      steps: [
        {
          title: 'The project has a main version',
          text: `Main lists ${num(p.files)} files. Every change of main gives it a new version number. The draft remembers the number it began at.`,
          node: 0,
          state: 'ok',
          kv: [['Files on main', p.files], ['Most files in a project', MAX_FILES]],
        },
        {
          title: 'A draft is made',
          text: 'The draft gets its own copy of the file list. The files themselves stay where they are and are shared with main, so a draft of a big project needs little extra space.',
          node: 1,
          state: 'ok',
          kv: [['Lines in the copied list', p.files], ['File contents copied', '0', 'good'], ['Most drafts in a project', MAX_DRAFTS]],
        },
        {
          title: committed ? 'New files go into the draft' : 'The commit is refused',
          text: commitText,
          node: 2,
          state: committed ? 'ok' : 'bad',
          kv: [['Changes in the commit', p.added, countOk ? 'good' : 'bad'], ['Most changes in a commit', MAX_CHANGES], ['Files after the commit', after, sizeOk ? 'good' : 'bad']],
        },
        {
          title: checkTitle,
          text: checkText,
          node: 3,
          state: checkState,
          kv: [['Commits on main since', p.moved, conflict ? 'bad' : 'good'], ['Flow file changed', flow ? 'yes' : 'no', flow ? 'warn' : 'good']],
        },
        {
          title: promoted ? 'The draft becomes main' : 'Main keeps its files',
          text: promoted
            ? `Main switches to the draft's list in one step and now holds ${num(after)} ${after === 1 ? 'file' : 'files'}. The draft is removed. No reader ever sees half of the change.`
            : 'Nothing was added to main. Everyone who reads the project sees the same files as before.',
          node: 4,
          state: promoted ? 'ok' : 'warn',
          kv: [['Files added to main', promoted ? p.added : 0, promoted ? 'good' : 'warn'], ['Files on main now', total]],
          meter: {
            title: 'Files on main',
            total: MAX_FILES,
            parts: [{ value: p.files, cls: 'used' }, { value: promoted ? p.added : 0, cls: 'ok' }],
            left: `Now ${num(total)}`,
            right: `Limit ${num(MAX_FILES)}`,
          },
        },
      ],
    };
  },

  // Worked by hand from parseCommitChanges, applyCommitChanges and promoteDraft.
  // 1. 12 files on top of 200: 12 is under 1000 and 212 is under 10,000. Main did not move. 12 files are added.
  // 2. 1000 files on top of 9000: exactly 1000 changes and exactly 10,000 files. Both are still allowed.
  // 3. 1001 changes: one too many. The commit is refused and nothing is added.
  // 4. 20 files on top of 10,000 = 10,020 files: over the limit, refused.
  // 5. One commit on main after the draft began: version_conflict, nothing is added.
  // 6. A flow file promoted by an editor: 403, nothing is added.
  // 7. The same file promoted by the owner with the confirmation: 12 files are added.
  checks: [
    { params: { added: 12, files: 200, moved: 0 }, mode: 'ordinary', metric: 12, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { added: 1000, files: 9000, moved: 0 }, mode: 'ordinary', metric: 1000, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { added: 1001, files: 0, moved: 0 }, mode: 'ordinary', metric: 0, states: ['ok', 'ok', 'bad', 'warn', 'warn'] },
    { params: { added: 20, files: 10000, moved: 0 }, mode: 'ordinary', metric: 0, states: ['ok', 'ok', 'bad', 'warn', 'warn'] },
    { params: { added: 12, files: 200, moved: 1 }, mode: 'ordinary', metric: 0, states: ['ok', 'ok', 'ok', 'bad', 'warn'] },
    { params: { added: 12, files: 200, moved: 0 }, mode: 'flow-editor', metric: 0, states: ['ok', 'ok', 'ok', 'bad', 'warn'] },
    { params: { added: 12, files: 200, moved: 0 }, mode: 'flow-owner', metric: 12, states: ['ok', 'ok', 'ok', 'warn', 'ok'] },
  ],
};
