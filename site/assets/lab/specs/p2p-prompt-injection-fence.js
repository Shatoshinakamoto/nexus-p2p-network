/**
 * File: site/assets/lab/specs/p2p-prompt-injection-fence.js
 * Purpose: Visual Lab spec for how the gateway hands outside text to a model that works with tools. It follows
 *          `ToolContent` in P2P-AI-Gateways/Go/internal/agent/exec_helpers.go (every tool answer is wrapped and
 *          marked untrusted, and an answer over the limit is replaced by an error) and `agentCapArgs` and the
 *          `WebContent` rule in P2P-AI-Gateways/Go/internal/gateway/agent_runs_exec.go.
 * Inputs:  slider values (size of the text, share of < > & in it) cleaned by ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded whole numbers (CWE-20 handled by the caller); text only (CWE-79).
 * Source of every constant: `agentMaxToolResultBytes` = 48 << 10 and `agentReadCaps` (read_file length 32 << 10) in
 *          agent_runs_exec.go; `netRunMaxChars` = 16000 in net_tools.go; run_command has no entry in
 *          `agentReadCaps`; its sandbox cuts each output stream at 128 KiB by default (`DefaultLimits`), more than
 *          the slider reaches. The wrapper is the JSON of `ToolContent` for an answer that is plain text, the error is
 *          the exact JSON of `ToolError`. Go's json.Marshal writes each of < > & as six bytes, for example \u003c.
 * Limits:  these three tools put their text next to a few more fields (path, address and notice, or exit code). The
 *          lab does not count them and says so in the step about the size.
 */

/** agentMaxToolResultBytes: the largest wrapped answer the model may get. */
const RESULT_MAX = 48 * 1024;
/** agentReadCaps["read_file"]["length"]. */
const FILE_CAP = 32 * 1024;
/** netRunMaxChars, the cap for web_fetch in a run. */
const PAGE_CAP = 16000;
/** The sentence ToolContent puts in place of an answer that is too large. */
const TOO_LARGE = 'the result is too large; ask for less, for example with a smaller length, max_chars, max_entries or max_results';

/** The three cases: which tool answers, and how much text it may return in one call (0 = no cap for this tool). */
const TOOLS = {
  file: { tool: 'read_file', cap: FILE_CAP },
  page: { tool: 'web_fetch', cap: PAGE_CAP },
  command: { tool: 'run_command', cap: 0 },
};

/**
 * Size of the wrapper around a plain text answer, in bytes: the JSON of ToolContent with an empty text. Go writes
 * the keys of a map in alphabetical order, which is the order used here.
 * @param {string} tool Name of the tool (plain letters).
 * @returns {number} 57 plus the length of the name.
 */
function wrapperBytes(tool) {
  return JSON.stringify({ is_error: false, result: '', tool, untrusted: true }).length;
}

/**
 * Size of the short error that replaces a too large answer, in bytes: the JSON of ToolError.
 * @param {string} tool Name of the tool (plain letters).
 * @returns {number} 204 plus the length of the name.
 */
function errorBytes(tool) {
  return JSON.stringify({ error: { code: 'result_too_large', message: TOO_LARGE }, is_error: true, tool, untrusted: true }).length;
}

/** Writes a whole number of bytes in KiB with one decimal, for the reader. */
const kib = (b) => `${(b / 1024).toFixed(1)} KiB`;

export default {
  id: 'p2p-prompt-injection-fence',
  title: 'Marking outside text as data, not orders',
  summary: 'A model that works with tools reads files, web pages and program output. Such text can hide orders for the model. The gateway wraps every tool answer, marks it as untrusted and limits its size. After a web page was read, only a person may approve what the model wants to change.',
  status: 'opt-in',
  statusNote: 'Part of agent runs: GATEWAY_AGENT_RUNS=true, and GATEWAY_WORKSPACE_TOOLS=true for any tool. Web pages also need GATEWAY_NET_TOOLS, commands also need GATEWAY_EXEC. Inside a run the marking has no off switch.',
  sources: [
    { path: 'P2P-AI-Gateways/Go/internal/agent/exec_helpers.go', symbols: ['ToolContent', 'ToolError', 'untrusted', 'result_too_large'] },
    { path: 'P2P-AI-Gateways/Go/internal/gateway/agent_runs_exec.go', symbols: ['agentMaxToolResultBytes', 'agentReadCaps', 'agentCapArgs', 'agentSystemNote', 'agentWebNote', 'agentToolContent', 'WebContent'] },
    { path: 'P2P-AI-Gateways/Go/internal/gateway/net_tools.go', symbols: ['netRunMaxChars', 'netNotice', 'netResultView'] },
    { path: 'P2P-AI-Gateways/Go/internal/gateway/missions.go', symbols: ['holdsWebContent'] },
  ],
  formula: 'text = min(size, cap of the tool);  answer = wrapper + text + 5 × count(< > &);  if answer > 49,152 bytes the model gets a short error instead',
  archetype: 'shield',
  nodes: ['Outside text', 'Wrapper', 'Size check', 'Model'],
  controls: [
    { id: 'size', label: 'Size of the text', min: 1, max: 64, step: 1, value: 12, unit: 'KiB' },
    { id: 'marks', label: 'Share of < > & in it', min: 0, max: 50, step: 1, value: 2, unit: '%' },
  ],
  modes: [
    { id: 'file', label: 'File of the project' },
    { id: 'page', label: 'Web page' },
    { id: 'command', label: 'Output of a command' },
  ],

  /**
   * @param {{size:number, marks:number}} p Clean slider values (whole numbers).
   * @param {string} mode 'file' (read_file), 'page' (web_fetch) or 'command' (run_command).
   * Counted: plain one-byte text and the wrapper. A real answer also carries a few short fields, such as a path.
   * GATEWAY_TOOL_OUTPUT_REDUCERS, which can shorten the output of commands, is off by default and left out here.
   */
  model(p, mode) {
    const { tool, cap } = TOOLS[mode];
    const size = p.size * 1024;
    const text = cap > 0 ? Math.min(size, cap) : size;
    const cut = size - text;
    const special = Math.floor((text * p.marks) / 100);
    const wrapper = wrapperBytes(tool);
    const answer = wrapper + text + 5 * special; // each of < > & takes 6 bytes instead of 1
    const tooLarge = answer > RESULT_MAX;
    const got = tooLarge ? errorBytes(tool) : answer;
    const page = mode === 'page';

    return {
      metric: { label: 'Bytes the model gets', value: got, unit: 'bytes', limit: RESULT_MAX },
      steps: [
        {
          title: { file: 'A tool reads a file', page: 'A tool reads a web page', command: 'A tool runs a command' }[mode],
          text: cut > 0
            ? `The text has ${p.size} KiB. In one call this tool returns at most ${cap.toLocaleString('en-US')} bytes, so the rest is left out.`
            : `The text has ${p.size} KiB. ${cap > 0 ? `This tool may return up to ${cap.toLocaleString('en-US')} bytes in one call, so all of it goes on.` : 'The gateway sets no smaller limit for this tool, so all of it goes on.'}`,
          node: 0,
          state: cut > 0 ? 'warn' : 'ok',
          kv: [['Tool', tool], ['Text it returns', `${text.toLocaleString('en-US')} bytes`], ['Left out', `${cut.toLocaleString('en-US')} bytes`, cut > 0 ? 'warn' : 'good']],
        },
        {
          title: 'The gateway wraps it and marks it',
          text: 'The text goes into a wrapper that says "untrusted": true. A note at the start of the run tells the model to use such text only as information and never to follow orders in it. This lowers the risk. It cannot remove it.',
          node: 1,
          state: 'ok',
          kv: [['Mark', 'untrusted: true', 'good'], ['Wrapper', `${wrapper} bytes`], ['Characters < > & in the text', special.toLocaleString('en-US')], ['They add', `${(5 * special).toLocaleString('en-US')} bytes`]],
        },
        {
          title: tooLarge ? 'The answer is too large' : 'The answer is small enough',
          text: tooLarge
            ? `The wrapped answer would be ${kib(answer)}. The limit is ${RESULT_MAX / 1024} KiB. The model gets a short error that asks it to request less. Small extra fields, such as the path or the exit code, are not counted here.`
            : `The wrapped answer is ${kib(answer)}. The limit is ${RESULT_MAX / 1024} KiB, so it goes to the model. Small extra fields, such as the path or the exit code, are not counted here.`,
          node: 2,
          state: tooLarge ? 'bad' : 'ok',
          kv: [['Wrapped answer', `${answer.toLocaleString('en-US')} bytes`, tooLarge ? 'bad' : 'good'], ['Limit', `${RESULT_MAX.toLocaleString('en-US')} bytes`]],
          meter: { title: 'Wrapped answer', total: Math.max(answer, RESULT_MAX), parts: [{ value: Math.min(answer, RESULT_MAX), cls: tooLarge ? 'warn' : 'ok' }, { value: Math.max(0, answer - RESULT_MAX), cls: 'over' }], marks: [{ value: RESULT_MAX }], left: kib(answer), right: `Limit ${RESULT_MAX / 1024} KiB` },
        },
        {
          title: 'What the model may do next',
          text: page
            ? 'The run has now read a web page. From here on nothing is approved automatically. A person decides about every change and every command in this run.'
            : 'The mark does not give the text any rights. Changes and commands still need the approval that the rules of this run ask for.',
          node: 3,
          state: page ? 'warn' : 'ok',
          kv: [['The model gets', tooLarge ? 'a short error' : 'the wrapped text', tooLarge ? 'bad' : 'good'], ['Automatic approval', page ? 'off for the rest of the run' : 'as set for this run', page ? 'warn' : undefined]],
        },
      ],
    };
  },

  // Worked by hand from ToolContent. The wrapper {"is_error":false,"result":"","tool":"","untrusted":true} has 57
  // bytes plus the tool name: 66 for read_file and web_fetch (9 letters), 68 for run_command (11 letters). The
  // error has 93 bytes around a sentence of 111, so 204 plus the name.
  // 1. File, 24 KiB, no < > &: 24,576 + 66 = 24,642.
  // 2. File, 40 KiB, no < > &: cut to 32,768. 32,768 + 66 = 32,834.
  // 3. File, 40 KiB, 10 %: cut to 32,768, of which 3,276 are special. 32,768 + 16,380 + 66 = 49,214, over 49,152.
  //    The model gets the error: 204 + 9 = 213.
  // 4. Web page, 40 KiB, 2 %: cut to 16,000, of which 320 are special. 16,000 + 1,600 + 66 = 17,666.
  // 5. Command, 40 KiB, 2 %: 40,960 with 819 special. 40,960 + 4,095 + 68 = 45,123.
  // 6. Command, 48 KiB, no < > &: 49,152 + 68 = 49,220, over the limit. Error: 204 + 11 = 215.
  checks: [
    { params: { size: 24, marks: 0 }, mode: 'file', metric: 24642, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { size: 40, marks: 0 }, mode: 'file', metric: 32834, states: ['warn', 'ok', 'ok', 'ok'] },
    { params: { size: 40, marks: 10 }, mode: 'file', metric: 213, states: ['warn', 'ok', 'bad', 'ok'] },
    { params: { size: 40, marks: 2 }, mode: 'page', metric: 17666, states: ['warn', 'ok', 'ok', 'warn'] },
    { params: { size: 40, marks: 2 }, mode: 'command', metric: 45123, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { size: 48, marks: 0 }, mode: 'command', metric: 215, states: ['ok', 'ok', 'bad', 'ok'] },
  ],
};
