/**
 * File: site/assets/lab/specs/mandatory-p2p-inference.js
 * Purpose: Visual Lab spec for a gateway that has no model engine of its own. It follows the `P2POnly` check in
 *          P2P-AI-Gateways/Go/internal/gateway/config.go and the trust test in `rankLocked`
 *          (P2P-AI-Gateways/Go/internal/gateway/scheduler.go): only nodes at the needed trust level may answer,
 *          and with none there is an error, never a fallback.
 * Inputs:  slider values (trusted, public and private nodes) cleaned by ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded whole numbers (CWE-20 handled by the caller); text only (CWE-79); no
 *           loops (CWE-400).
 * Source of every constant: the order public < trusted < private is `TrustPublic`, `TrustTrusted` and
 *          `TrustPrivate` in P2P-AI-Gateways/Go/internal/registry/trust.go. `DefaultConfig` sets `NodeTrust` and
 *          `DefaultMinTrust` to "trusted". `P2POnly` is false until it is set. The gateway's own engine is one
 *          node named "local-ollama" with the level private (server.go). `errNoEligibleNode` in trust.go answers
 *          503 with a retry after 2 seconds. The numbers of nodes are only an example.
 * Taken for granted: with GATEWAY_NODE_REQUIRE_APPROVAL=true every node of this lab is approved. A server that
 *          registered over HTTP and waits for approval has the state awaiting_approval and gets no work
 *          (node_approval_http.go, scheduler.go); an attached node that waits is not in the list at all.
 */

/** Seconds before a new try: `errNoEligibleNode` in trust.go and the no_capacity answer in server.go. */
const RETRY_S = 2;

/** Writes "1 node" or "3 nodes". */
const nodes = (n) => `${n} node${n === 1 ? '' : 's'}`;

export default {
  id: 'mandatory-p2p-inference',
  title: 'Every answer comes from a node you trust, or there is no answer',
  summary: 'A node is a computer that runs models for the gateway. With one setting the gateway may not run a model itself, so every answer must come from a node. Each node has a trust level: public, trusted or private. Nodes below the level a request needs are left out. If no node is left, you get an error.',
  status: 'opt-in',
  statusNote: 'GATEWAY_P2P_ONLY=true turns it on. The setting is off by default, but the main Compose files of this project turn it on. The check of the trust level always runs.',
  sources: [
    { path: 'P2P-AI-Gateways/Go/internal/gateway/config.go', symbols: ['P2POnly', 'OllamaURL', 'NodeTrust', 'DefaultMinTrust', 'GATEWAY_P2P_ONLY'] },
    { path: 'P2P-AI-Gateways/Go/internal/registry/trust.go', symbols: ['TrustPublic', 'TrustTrusted', 'TrustPrivate', 'Meets', 'StricterTrust'] },
    { path: 'P2P-AI-Gateways/Go/internal/gateway/trust.go', symbols: ['requiredTrust', 'errNoEligibleNode', 'no_eligible_node', 'setNodeTrust'] },
    { path: 'P2P-AI-Gateways/Go/internal/gateway/scheduler.go', symbols: ['rankLocked', 'excludeReason'] },
    { path: 'P2P-AI-Gateways/Go/internal/gateway/server.go', symbols: ['errNoEligibleNode', 'no_capacity', 'model_not_found', 'IsStatic'] },
  ],
  formula: 'public < trusted < private;  a node may answer if its level ≥ the needed level;  the own engine counts only if GATEWAY_P2P_ONLY is off;  none left: error',
  archetype: 'tiers',
  nodes: ['Request', 'Level it needs', 'Check each node', 'Answer or error'],
  controls: [
    { id: 'trusted', label: 'Trusted nodes', min: 0, max: 10, step: 1, value: 2, unit: 'nodes' },
    { id: 'open', label: 'Public nodes', min: 0, max: 10, step: 1, value: 3, unit: 'nodes' },
    { id: 'priv', label: 'Private nodes', min: 0, max: 10, step: 1, value: 0, unit: 'nodes' },
  ],
  modes: [
    { id: 'normal', label: 'Normal request' },
    { id: 'private', label: 'Asks for private nodes' },
    { id: 'own-engine', label: 'Setting off, own engine' },
  ],

  /**
   * @param {{trusted:number, open:number, priv:number}} p Clean slider values (whole numbers).
   * @param {string} mode 'normal' (needs trusted), 'private' (X-P2P-Trust: private) or 'own-engine'
   *                      (GATEWAY_P2P_ONLY is off and GATEWAY_OLLAMA_URL names an engine; needs trusted).
   */
  model(p, mode) {
    const needPrivate = mode === 'private';
    const own = mode === 'own-engine' ? 1 : 0; // server.go registers one static node with TrustPrivate
    // Trust.Meets: level >= required. rankLocked leaves out every node that does not meet it.
    const okTrusted = needPrivate ? 0 : p.trusted;
    const okPrivate = p.priv;
    const eligible = okTrusted + okPrivate + own;
    const all = p.trusted + p.open + p.priv + own;
    const below = all - eligible;
    const none = eligible === 0;
    // server.go: lower nodes exist -> errNoEligibleNode; no node at all -> no_capacity. A 404 comes only when
    // GATEWAY_MODEL_CATALOG_FILE is set and does not list the model (PinnedDigest says yes without a catalog).
    const code = below > 0 ? 'no_eligible_node' : 'no_capacity';
    const level = needPrivate ? 'private' : 'trusted';

    return {
      metric: { label: 'Nodes that may answer', value: eligible, unit: 'nodes', limit: null },
      steps: [
        {
          title: own ? 'The gateway has its own engine too' : 'The gateway runs no model itself',
          text: own
            ? 'GATEWAY_P2P_ONLY is off here, and GATEWAY_OLLAMA_URL names a model engine of the gateway. The gateway treats it as one more node with the level private.'
            : 'GATEWAY_P2P_ONLY is on. If somebody also sets GATEWAY_OLLAMA_URL, the address of a model engine of its own, the gateway refuses to start. So every answer has to come from a node.',
          node: 0,
          state: own ? 'warn' : 'ok',
          kv: [['Only nodes may answer', own ? 'no' : 'yes', own ? 'warn' : 'good'], ['Own engine', own ? '1, private' : 'not allowed']],
        },
        {
          title: 'Which level does the request need?',
          text: needPrivate
            ? 'The key asks for trusted nodes by default. This request sends X-P2P-Trust: private, which is stricter. A request can raise the level but never lower it.'
            : 'A key asks for trusted nodes unless an admin set another level. A request can raise the level but never lower it.',
          node: 1,
          state: 'ok',
          kv: [['Level needed', level, 'hot'], ['Order', 'public, trusted, private']],
        },
        {
          title: 'Leave out nodes below this level',
          text: `The gateway compares the level of every node. A node cannot choose its own level; the owner of the gateway sets it. In this lab all nodes are online and have the model, and the owner approved them if the gateway asks for approval.`,
          node: 2,
          state: none ? 'bad' : 'ok',
          table: {
            title: 'Nodes by level',
            head: ['Level', 'Nodes', 'May answer'],
            rows: [
              { cells: ['Private', `${p.priv + own}`, `${okPrivate + own}`], cls: okPrivate + own > 0 ? 'good' : 'dim' },
              { cells: ['Trusted', `${p.trusted}`, `${okTrusted}`], cls: okTrusted > 0 ? 'good' : 'dim' },
              { cells: ['Public', `${p.open}`, '0'], cls: 'dim' },
            ],
          },
        },
        {
          title: none ? 'No answer, only an error' : 'One of the allowed nodes answers',
          text: !none
            ? `${nodes(eligible)} may answer, and the gateway picks one. ${below === 0 ? 'No node is below the level.' : `The text of this request never goes to the ${nodes(below)} below the level.`}`
            : (below > 0
              ? `There are nodes, but none reaches the level ${level}. The gateway answers 503 no_eligible_node and says to try again after ${RETRY_S} seconds. It does not use a node with a lower level.`
              : `There is no node at all. The gateway answers 503 no_capacity and says to try again after ${RETRY_S} seconds. If the owner set a list of models and this one is not on it, the answer is 404 model_not_found.`),
          node: 3,
          state: none ? 'bad' : 'ok',
          kv: none
            ? [['Error', code, 'bad'], ['Try again after', `${RETRY_S} s`]]
            : [['May answer', nodes(eligible), 'good'], ['Left out', nodes(below)]],
          meter: {
            title: 'All nodes',
            total: Math.max(1, all),
            parts: [
              { value: okPrivate + own, cls: 'green' },
              { value: okTrusted, cls: 'cyan' },
              { value: below, cls: 'dim' },
            ],
            left: `May answer ${eligible}`,
            right: `Left out ${below}`,
          },
        },
      ],
    };
  },

  // Worked by hand from Meets, rankLocked, the P2POnly check and the error choice in server.go.
  // 1. 2 trusted, 3 public, normal request: trusted meets trusted, public does not. 2.
  // 2. 0 trusted, 3 public, normal request: none meets it, lower nodes exist, so no_eligible_node. 0.
  // 3. 2 trusted, 3 public, 1 private, asks for private: only the private node meets it. 1.
  // 4. 2 trusted, 3 public, asks for private: none. 0.
  // 5. No nodes, setting off, own engine: the own engine is private and meets trusted. 1.
  // 6. No nodes, setting on: nothing can answer. 0.
  checks: [
    { params: { trusted: 2, open: 3, priv: 0 }, mode: 'normal', metric: 2, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { trusted: 0, open: 3, priv: 0 }, mode: 'normal', metric: 0, states: ['ok', 'ok', 'bad', 'bad'] },
    { params: { trusted: 2, open: 3, priv: 1 }, mode: 'private', metric: 1, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { trusted: 2, open: 3, priv: 0 }, mode: 'private', metric: 0, states: ['ok', 'ok', 'bad', 'bad'] },
    { params: { trusted: 0, open: 0, priv: 0 }, mode: 'own-engine', metric: 1, states: ['warn', 'ok', 'ok', 'ok'] },
    { params: { trusted: 0, open: 0, priv: 0 }, mode: 'normal', metric: 0, states: ['ok', 'ok', 'bad', 'bad'] },
  ],
};
