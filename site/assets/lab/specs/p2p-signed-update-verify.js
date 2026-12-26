/**
 * File: site/assets/lab/specs/p2p-signed-update-verify.js
 * Purpose: Visual Lab spec for the check of a downloaded release. It follows `cmd_verify` and `parse_sums` in
 *          scripts/release.py: first the signature on the list of checksums, then the names on that list, then the
 *          SHA-256 of every file it names. Nothing on the list is trusted before the signature is good.
 * Inputs:  slider values (files on the list, files changed after signing, extra files) cleaned by
 *          ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded whole numbers (CWE-20 handled by the caller); text only (CWE-79).
 * Source of every constant: there is no number to quote. The list is the file `SHA256SUMS`, its signature is
 *          `SHA256SUMS.sigstore.json` (`SUMS`, `SUMS_BUNDLE`). `parse_sums` refuses the whole list when one line is
 *          malformed or its path leaves the folder, and `cmd_verify` fails when one or more files do not match.
 *          The signature is made and checked with the tool cosign (`tool_run`).
 */

export default {
  id: 'p2p-signed-update-verify',
  title: 'Checking a downloaded release before you run it',
  summary: 'A release comes with a list of checksums, and the list is signed. A checksum is a short fingerprint of a file. The check first makes sure that the list is genuine. Then it works out the fingerprint of every file and compares. One wrong file fails the whole release.',
  status: 'opt-in',
  statusNote: 'A separate command that you run yourself: python3 scripts/release.py verify --version v1.2.3 --public-key cosign.pub. It needs Docker or Podman to run the signature tool. It only checks. It installs nothing.',
  sources: [
    { path: 'scripts/release.py', symbols: ['cmd_verify', 'parse_sums', 'sha256_file', 'cmd_sign', 'SUMS', 'SUMS_BUNDLE', 'SUMS_NAME_RE', 'ReleaseError'] },
  ],
  formula: 'signature on the list must be good, every name must stay in the folder, then ok(file) = SHA-256 of the file equals its line;  release verified only if no file fails',
  archetype: 'pipeline',
  nodes: ['Signed list', 'Names on the list', 'Files', 'Result'],
  controls: [
    { id: 'files', label: 'Files on the list', min: 1, max: 60, step: 1, value: 12, unit: 'files' },
    { id: 'bad', label: 'Changed or missing', min: 0, max: 10, step: 1, value: 0, unit: 'files' },
    { id: 'extra', label: 'Extra, not on the list', min: 0, max: 10, step: 1, value: 0, unit: 'files' },
  ],
  modes: [
    { id: 'good', label: 'Signature is good' },
    { id: 'forged', label: 'List was changed' },
    { id: 'path', label: 'A name leaves the folder' },
  ],

  /**
   * @param {{files:number, bad:number, extra:number}} p Clean slider values (whole numbers).
   * @param {string} mode 'good' (the signature fits), 'forged' (the list was edited after signing, or another key
   *   signed it) or 'path' (the signature fits, but one line names a path such as ../file).
   */
  model(p, mode) {
    const signed = mode !== 'forged';
    const names = signed && mode !== 'path';
    const wrong = Math.min(p.bad, p.files); // no more files can fail than the list names
    const proven = names ? p.files - wrong : 0; // cmd_verify: ok = is_file() and sha256_file(path) == digest
    const verified = names && wrong === 0;
    const filesWord = (n) => (n === 1 ? '1 file' : `${n} files`);

    return {
      metric: { label: 'Files proven unchanged', value: proven, unit: 'files', limit: p.files },
      steps: [
        {
          title: signed ? 'The list is genuine' : 'The list is not genuine',
          text: signed
            ? 'The signature fits the list and the public key. The key must come from a safe place of its own. A key that lies next to the download proves nothing.'
            : 'The signature does not fit. Somebody changed the list after it was signed, or another key signed it. The check stops here and looks at no file.',
          node: 0,
          state: signed ? 'ok' : 'bad',
          kv: [['List', 'SHA256SUMS'], ['Signature', signed ? 'good' : 'does not fit', signed ? 'good' : 'bad']],
        },
        {
          title: 'The names on the list are safe',
          text: !signed
            ? 'Not reached. A name from a list that is not genuine is never used.'
            : (names
              ? `The list names ${filesWord(p.files)}. Every name stays inside the folder of the release.`
              : 'One name on the list points outside the folder of the release. The whole list is refused, so the check cannot be led to other files on your computer.'),
          node: 1,
          state: !signed ? 'warn' : (names ? 'ok' : 'bad'),
          kv: [['Files on the list', `${p.files}`], ['Names', !signed ? 'not reached' : (names ? 'all safe' : 'one is unsafe'), names ? 'good' : (signed ? 'bad' : 'warn')]],
        },
        {
          title: 'Every file gets its fingerprint',
          text: !names
            ? 'Not reached. No file was read.'
            : (wrong === 0
              ? 'The check reads each file and works out its SHA-256, a fingerprint that changes when a single byte changes. All of them match the list.'
              : `The check reads each file and works out its SHA-256, a fingerprint that changes when a single byte changes. ${wrong === 1 ? '1 file does' : `${wrong} files do`} not match or cannot be found.`),
          node: 2,
          state: !names ? 'warn' : (wrong === 0 ? 'ok' : 'bad'),
          kv: [['Match the list', `${proven} of ${p.files}`, verified ? 'good' : 'warn'], ['Do not match', names ? `${wrong}` : 'not looked at', names && wrong > 0 ? 'bad' : undefined]],
          meter: { title: 'Files on the list', total: p.files, parts: [{ value: proven, cls: 'ok' }, { value: names ? wrong : 0, cls: 'over' }, { value: names ? 0 : p.files, cls: 'dim' }], left: `Match ${proven}`, right: names ? `Do not match ${wrong}` : `Not looked at ${p.files}` },
        },
        {
          title: 'Files that nobody signed for',
          text: p.extra === 0
            ? 'Next to the files on the list there are only the list itself, its signature and a copy of the public key. Everything else you have is on the signed list.'
            : `${p.extra === 1 ? '1 more file lies' : `${p.extra} more files lie`} in the folder but not on the list. The check only goes through the list and does not mention other files. Do not run them.`,
          node: 2,
          state: p.extra === 0 ? 'ok' : 'warn',
          kv: [['Not on the list', filesWord(p.extra), p.extra === 0 ? 'good' : 'warn'], ['Looked at by the check', p.extra === 0 ? 'nothing to look at' : 'no', p.extra === 0 ? undefined : 'warn']],
        },
        {
          title: verified ? 'The release is verified' : 'The release is refused',
          text: verified
            ? 'The command says "release verified" and ends with code 0. The files on the list are the ones that were signed.'
            : 'The command ends with an error and code 1. Do not use the download. Get it again and repeat the check.',
          node: 3,
          state: verified ? 'ok' : 'bad',
          kv: [['Result', verified ? 'release verified' : 'error', verified ? 'good' : 'bad'], ['Exit code', verified ? '0' : '1']],
        },
      ],
    };
  },

  // Worked by hand from cmd_verify.
  // 1. 12 files, none changed, good signature: 12 - 0 = 12 match. Verified.
  // 2. 12 files, 1 changed: 12 - 1 = 11 match. One failure is enough, so the release is refused.
  // 3. 12 files, none changed, 3 extra files: all 12 match and the release is verified. The 3 are not looked at.
  // 4. The list was edited: the signature check fails first, so 0 files are looked at.
  // 5. A name leaves the folder: parse_sums raises before the loop over the files, so 0 files are looked at.
  // 6. 2 files on the list and the slider at 5 changed: only the 2 can fail. 2 - 2 = 0.
  checks: [
    { params: { files: 12, bad: 0, extra: 0 }, mode: 'good', metric: 12, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { files: 12, bad: 1, extra: 0 }, mode: 'good', metric: 11, states: ['ok', 'ok', 'bad', 'ok', 'bad'] },
    { params: { files: 12, bad: 0, extra: 3 }, mode: 'good', metric: 12, states: ['ok', 'ok', 'ok', 'warn', 'ok'] },
    { params: { files: 12, bad: 0, extra: 0 }, mode: 'forged', metric: 0, states: ['bad', 'warn', 'warn', 'ok', 'bad'] },
    { params: { files: 12, bad: 0, extra: 0 }, mode: 'path', metric: 0, states: ['ok', 'bad', 'warn', 'ok', 'bad'] },
    { params: { files: 2, bad: 5, extra: 0 }, mode: 'good', metric: 0, states: ['ok', 'ok', 'bad', 'ok', 'bad'] },
  ],
};
