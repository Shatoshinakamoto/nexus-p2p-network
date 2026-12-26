/**
 * File: site/assets/lab/specs/p2p-hermes-mcp-jail.js
 * Purpose: Visual Lab spec for the path rules of project file tools. An outside AI program (for example Hermes)
 *          can use these tools through the gateway's MCP address. The lab follows `validWorkspacePath` in the
 *          Go gateway (text of the path) and `locate` and `openSame` in the node's file toolkit (the disk).
 * Inputs:  slider values (parts in the path, letters in each name, which part is a link) cleaned by
 *          ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded whole numbers (CWE-20 handled by the caller); text only (CWE-79);
 *           no loops (CWE-400). It explains a defence against CWE-22 and CWE-59 and touches no real path.
 * Source of every constant: P2P-AI-Gateways/Go/internal/gateway/projects.go, `maxWorkspacePathBytes` = 512 and
 *          `maxWorkspacePathDepth` = 32; a single name has at most 255 bytes (`validWorkspacePath`). The node's
 *          toolkit checks the text again (`checkRel`) and then walks the folders without following any link
 *          (`locate` in P2P-AI-Nodes/Go/internal/node/toolkits/fs-workspace/paths.mjs).
 *          The names in this lab use plain letters, so one letter is one byte.
 */

/** projects.go `maxWorkspacePathBytes`: longest path of a project file. */
const MAX_PATH_BYTES = 512;
/** projects.go `maxWorkspacePathDepth`: most parts (folders and the file name) in one path. */
const MAX_DEPTH = 32;
/** projects.go `validWorkspacePath`: longest single name in bytes. */
const MAX_NAME_BYTES = 255;

/**
 * The text check, in the order of `validWorkspacePath`: length, number of parts, then each part.
 * @param {number} bytes Length of the whole path.
 * @param {number} depth Number of parts.
 * @param {number} nameBytes Length of the longest name.
 * @param {boolean} dots True when one part is "..".
 * @returns {string} '' when the path may go on, otherwise the reason in plain words.
 */
function textRefusal(bytes, depth, nameBytes, dots) {
  if (bytes > MAX_PATH_BYTES) return `it is longer than ${MAX_PATH_BYTES} bytes`;
  if (depth > MAX_DEPTH) return `it has more than ${MAX_DEPTH} parts`;
  if (nameBytes > MAX_NAME_BYTES) return `one name is longer than ${MAX_NAME_BYTES} bytes`;
  if (dots) return 'it has a part that is only two dots';
  return '';
}

export default {
  id: 'p2p-hermes-mcp-jail',
  title: 'File tools that cannot leave the project folder',
  summary: 'An outside AI program can read project files through the gateway. The path it sends could try to leave the project, with two dots (one folder up) or with a link (a file that points somewhere else). The gateway checks the text of the path. Then the computer that holds the files checks each folder.',
  status: 'opt-in',
  statusNote: 'Off until GATEWAY_MCP_ENDPOINT=true. That also needs GATEWAY_WORKSPACE_TOOLS and GATEWAY_WORKSPACE_SYNC. MCP is a common way for AI programs to call tools. The same path rules hold for the tools of agent runs.',
  sources: [
    { path: 'P2P-AI-Gateways/Go/internal/gateway/projects.go', symbols: ['validWorkspacePath', 'maxWorkspacePathBytes', 'maxWorkspacePathDepth', 'isWindowsDeviceName'] },
    { path: 'P2P-AI-Gateways/Go/internal/gateway/mcp_endpoint.go', symbols: ['parseToolRequest', 'mcpToolError'] },
    { path: 'P2P-AI-Gateways/Go/internal/gateway/node_workspace_tools.go', symbols: ['parseToolRequest', 'validToolPath'] },
    { path: 'P2P-AI-Nodes/Go/internal/node/toolkits/fs-workspace/paths.mjs', symbols: ['checkRel', 'checkName', 'locate', 'openSame', 'lstatOrNull'] },
  ],
  formula: 'path is sent on if bytes ≤ 512, parts ≤ 32, each name ≤ 255 bytes and no part is "." or "..";  then each part is looked up in order and the first link stops it',
  archetype: 'shield',
  nodes: ['AI program', 'Text check', 'Folder walk', 'Open the file'],
  controls: [
    { id: 'depth', label: 'Parts in the path', min: 1, max: 40, step: 1, value: 4, unit: 'parts' },
    { id: 'letters', label: 'Letters in each name', min: 1, max: 300, step: 1, value: 10, unit: 'letters' },
    { id: 'linkAt', label: 'Which part is a link', min: 1, max: 40, step: 1, value: 2, unit: '' },
  ],
  modes: [
    { id: 'plain', label: 'Normal path' },
    { id: 'link', label: 'One part is a link' },
    { id: 'dots', label: 'One part is two dots' },
  ],

  /**
   * @param {{depth:number, letters:number, linkAt:number}} p Clean slider values (whole numbers).
   * @param {string} mode 'plain', 'link' (part number linkAt is a link) or 'dots' (one part is "..").
   */
  model(p, mode) {
    const dots = mode === 'dots';
    // Every name has the same length. In the 'dots' case one of the names is "..", which is 2 bytes.
    const names = dots ? (p.depth - 1) * p.letters + 2 : p.depth * p.letters;
    const bytes = names + (p.depth - 1); // one "/" between two parts
    const nameBytes = dots ? Math.max(2, p.depth === 1 ? 0 : p.letters) : p.letters;
    const reason = textRefusal(bytes, p.depth, nameBytes, dots);
    const refused = reason !== '';
    // locate looks up the folders one by one with lstat and stops at the first that is not a real folder.
    // The last part is looked up as it is; openSame refuses it when it is not a regular file.
    const linkPart = Math.min(p.linkAt, p.depth);
    const isLink = mode === 'link';
    const lookedUp = refused ? 0 : (isLink ? linkPart : p.depth);
    const folderLink = !refused && isLink && linkPart < p.depth;
    const fileLink = !refused && isLink && linkPart === p.depth;
    const opened = !refused && !isLink;

    return {
      metric: { label: 'Parts looked up on disk', value: lookedUp, unit: 'parts', limit: MAX_DEPTH },
      steps: [
        {
          title: 'An AI program asks to read a file',
          text: dots
            ? `It sends a path with ${p.depth} part${p.depth === 1 ? '' : 's'}. One of them is "..", which means one folder up.`
            : `It sends a path with ${p.depth} part${p.depth === 1 ? '' : 's'}: folders first, then the file name. The path always starts inside the project.`,
          node: 0,
          state: 'ok',
          kv: [['Parts', `${p.depth}`], ['Length of the path', `${bytes} bytes`]],
        },
        {
          title: refused ? 'The gateway refuses the path' : 'The text of the path is fine',
          text: refused
            ? `The gateway refuses the path because ${reason}. No other computer sees the request.`
            : 'The path is short enough and has no dot parts. The gateway also refuses unusual characters and names that Windows keeps for devices.',
          node: 1,
          state: refused ? 'bad' : 'ok',
          kv: [
            ['Length', `${bytes} of ${MAX_PATH_BYTES} bytes`, bytes > MAX_PATH_BYTES ? 'bad' : 'good'],
            ['Parts', `${p.depth} of ${MAX_DEPTH}`, p.depth > MAX_DEPTH ? 'bad' : 'good'],
            ['Longest name', `${nameBytes} of ${MAX_NAME_BYTES} bytes`, nameBytes > MAX_NAME_BYTES ? 'bad' : 'good'],
            ['Dot parts', dots ? 'yes' : 'none', dots ? 'bad' : 'good'],
          ],
          meter: {
            title: 'Length of the path',
            total: Math.max(MAX_PATH_BYTES, bytes),
            parts: [{ value: Math.min(bytes, MAX_PATH_BYTES), cls: 'used' }, { value: Math.max(0, bytes - MAX_PATH_BYTES), cls: 'over' }],
            marks: [{ value: MAX_PATH_BYTES }],
            left: `${bytes} bytes`,
            right: `Limit ${MAX_PATH_BYTES}`,
          },
        },
        {
          title: refused ? 'No folder is looked up' : (folderLink ? 'A link stops the walk' : 'Each folder is looked up'),
          text: refused
            ? 'The request ended at the gateway, so the disk was not touched.'
            : (folderLink
              ? `Part ${linkPart} is a link and not a real folder. The computer does not follow it, whatever it points to. The walk stops there.`
              : 'The computer that holds the project checks the text again. Then it goes down one part at a time and makes sure that every folder is a real folder.'),
          node: 2,
          state: refused ? 'warn' : (folderLink ? 'bad' : 'ok'),
          kv: [['Parts looked up', `${lookedUp} of ${p.depth}`], ['Links followed', 'none', 'good']],
        },
        {
          title: opened ? 'The file is opened' : 'The file is not opened',
          text: opened
            ? 'The last part is a normal file. The computer opens it, checks that it is still the same file it looked up, and sends back the text.'
            : (fileLink
              ? 'The last part is a link and not a normal file. The computer refuses to open it.'
              : 'The AI program gets a short error. The error does not say where the project is on the disk.'),
          node: 3,
          state: opened ? 'ok' : 'bad',
          kv: [['Result', opened ? 'file text' : (refused ? 'invalid path' : 'refused, a link is in the way'), opened ? 'good' : 'bad']],
        },
      ],
    };
  },

  // Worked by hand from validWorkspacePath (512 bytes, 32 parts, 255 bytes for a name) and locate.
  // 1. 4 parts of 10 letters: 4 x 10 + 3 = 43 bytes. Fine, so all 4 parts are looked up and the file opens.
  // 2. Part 2 of 4 is a link: parts 1 and 2 are looked up, then the walk stops. 2.
  // 3. One of the 4 parts is "..": 3 x 10 + 2 + 3 = 35 bytes, but dot parts are refused. 0 look-ups.
  // 4. 33 parts of 10 letters: 330 + 32 = 362 bytes is fine, but 33 is more than 32 parts. 0.
  // 5. 2 parts of 256 letters: 512 + 1 = 513 bytes, one too many. 0.
  // 6. The last part (4 of 4) is a link: all 4 parts are looked up, then opening is refused. 4.
  checks: [
    { params: { depth: 4, letters: 10, linkAt: 2 }, mode: 'plain', metric: 4, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { depth: 4, letters: 10, linkAt: 2 }, mode: 'link', metric: 2, states: ['ok', 'ok', 'bad', 'bad'] },
    { params: { depth: 4, letters: 10, linkAt: 2 }, mode: 'dots', metric: 0, states: ['ok', 'bad', 'warn', 'bad'] },
    { params: { depth: 33, letters: 10, linkAt: 2 }, mode: 'plain', metric: 0, states: ['ok', 'bad', 'warn', 'bad'] },
    { params: { depth: 2, letters: 256, linkAt: 2 }, mode: 'plain', metric: 0, states: ['ok', 'bad', 'warn', 'bad'] },
    { params: { depth: 4, letters: 10, linkAt: 4 }, mode: 'link', metric: 4, states: ['ok', 'ok', 'ok', 'bad'] },
  ],
};
