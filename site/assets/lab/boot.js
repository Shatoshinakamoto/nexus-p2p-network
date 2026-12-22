/**
 * File: site/assets/lab/boot.js
 * Purpose: Lazy-load and mount every Visual Lab scene of this site
 *          (`.lab-embed[data-lab-scene]`). Every lab ships two views: one that
 *          walks through the steps (`./scenes/<id>.js`, the "Claude view") and
 *          one that charts the numbers (`./scenes-gemini/<id>.js`, the "Gemini
 *          view"), with a toolbar to switch between them in place. Switching
 *          destroys the old view first so WebGL resources are released.
 *
 * Inputs:  `data-lab-scene` (allow-listed scene ID), optional `data-lab-autoplay`,
 *          optional `?visualizer=structural|claude|gemini` URL query parameter,
 *          and `localStorage` key `p2p.lab.visualizer`.
 * Outputs: switcher toolbar + `LabPlayer` instance mounted into the embed host.
 *
 * Trust boundary: URL query parameters and `data-lab-scene` attributes are
 *          validated against an explicit scene-ID allow-list and fixed relative
 *          import prefixes before calling dynamic `import()`.
 *
 * Security controls:
 *   - CWE-829 / CSP (`script-src 'self'`): scene IDs must match `ID` regex AND
 *     exist in `CLAUDE_SCENES` / `GEMINI_SCENES`; modules load strictly from
 *     same-origin `./scenes/` or `./scenes-gemini/`.
 *   - CWE-79 / CSP (`style-src 'self'`): zero `innerHTML`, zero inline styles;
 *     all text written via `textContent`.
 *   - CWE-400: calls `player.destroy()` before switching engines to release
 *     Three.js geometries, materials, RAF loops, and WebGL contexts cleanly.
 *
 * Dependencies: `./core.js`, `./scenes/*.js`, `./scenes-gemini/*.js`.
 */

const ID = /^[a-z0-9][a-z0-9-]{0,48}$/;
const STORAGE_KEY = 'p2p.lab.visualizer';

/** Structural Visualizer scenes (`./scenes/<id>.js`). */
const CLAUDE_SCENES = new Set([
  'mandatory-p2p-inference',
  'distributed-tensor-pipeline',
  'stun-nat-hole-punching',
  'drafts-node-consensus',
  'segmented-docker-sandbox',
  'tandemforge-quorum-scheduler',
  'multi-upstream-dev-orchestrator',
  'ed25519-federation-hub-mesh',
  'hermes-mcp-and-workspace-sync',
  'nexus-parity-and-dual-router',
  'nexus-engine-lanes-and-fit-routing',
  'syncfabric-boards-and-foreman',
  'licence-routing-and-security-lab',
  'p2p-pipeline-stage-split',
  'p2p-kv-activation-frame',
  'p2p-backpressure-queue',
  'p2p-speculative-peer-draft',
  'p2p-moe-expert-offload',
  'p2p-vram-budget-balancer',
  'p2p-streaming-sse-relay',
  'p2p-checkpoint-failover',
  'p2p-fit-card-preflight',
  'p2p-quant-transcode-gate',
  'p2p-batch-coalescer',
  'p2p-cold-slice-prefetch',
  'p2p-quic-mtls-handshake',
  'p2p-stun-nat-mapping',
  'p2p-relay-fallback-tunnel',
  'p2p-ed25519-trust-ring',
  'p2p-byzantine-quorum-vote',
  'p2p-gossip-anti-entropy',
  'p2p-rate-limit-token-bucket',
  'p2p-split-brain-fence',
  'p2p-signed-directory-sync',
  'p2p-multi-krum-filter',
  'p2p-dp-clip-noise',
  'p2p-docker-zero-egress',
  'p2p-windows-job-sandbox',
  'p2p-tandemforge-slot-pool',
  'p2p-dev-orchestrator-dag',
  'p2p-hermes-mcp-jail',
  'p2p-cow-draft-branch',
  'p2p-syncfabric-lease-ttl',
  'p2p-foreman-work-stealing',
  'p2p-container-token-gate',
  'p2p-artifact-merkle-store',
  'p2p-cgroup-cpu-quota',
  'p2p-ssrf-egress-firewall',
  'p2p-cwe209-error-sanitizer',
  'p2p-keychain-secret-seal',
  'p2p-nexus-parity-router',
  'p2p-audit-jsonl-chain',
  'p2p-cors-origin-lock',
  'p2p-prompt-injection-fence',
  'p2p-signed-update-verify',
  'p2p-gpu-consent-guard',
  'p2p-telemetry-redactor',
  'p2p-hub-spoke-federation',
  'p2p-universal-account-id',
  'p2p-capability-token-scope',
  'p2p-lesson-bundle-federation',
  'p2p-site-bundle-federation',
  'p2p-diag-collector-caps',
  'p2p-revocation-crl-sync',
  'p2p-quorum-attestation',
  'p2p-bandwidth-fair-share',
  'p2p-airgapped-bundle-export',
  'p2p-nxdb-remote-snapshot',
]);

/** Gemini 3D Packet & Math Simulation scenes (`./scenes-gemini/<id>.js`). */
const GEMINI_SCENES = new Set([
  'mandatory-p2p-inference',
  'distributed-tensor-pipeline',
  'stun-nat-hole-punching',
  'drafts-node-consensus',
  'segmented-docker-sandbox',
  'tandemforge-quorum-scheduler',
  'multi-upstream-dev-orchestrator',
  'ed25519-federation-hub-mesh',
  'hermes-mcp-and-workspace-sync',
  'nexus-parity-and-dual-router',
  'nexus-engine-lanes-and-fit-routing',
  'syncfabric-boards-and-foreman',
  'licence-routing-and-security-lab',
  'p2p-pipeline-stage-split',
  'p2p-kv-activation-frame',
  'p2p-backpressure-queue',
  'p2p-speculative-peer-draft',
  'p2p-moe-expert-offload',
  'p2p-vram-budget-balancer',
  'p2p-streaming-sse-relay',
  'p2p-checkpoint-failover',
  'p2p-fit-card-preflight',
  'p2p-quant-transcode-gate',
  'p2p-batch-coalescer',
  'p2p-cold-slice-prefetch',
  'p2p-quic-mtls-handshake',
  'p2p-stun-nat-mapping',
  'p2p-relay-fallback-tunnel',
  'p2p-ed25519-trust-ring',
  'p2p-byzantine-quorum-vote',
  'p2p-gossip-anti-entropy',
  'p2p-rate-limit-token-bucket',
  'p2p-split-brain-fence',
  'p2p-signed-directory-sync',
  'p2p-multi-krum-filter',
  'p2p-dp-clip-noise',
  'p2p-docker-zero-egress',
  'p2p-windows-job-sandbox',
  'p2p-tandemforge-slot-pool',
  'p2p-dev-orchestrator-dag',
  'p2p-hermes-mcp-jail',
  'p2p-cow-draft-branch',
  'p2p-syncfabric-lease-ttl',
  'p2p-foreman-work-stealing',
  'p2p-container-token-gate',
  'p2p-artifact-merkle-store',
  'p2p-cgroup-cpu-quota',
  'p2p-ssrf-egress-firewall',
  'p2p-cwe209-error-sanitizer',
  'p2p-keychain-secret-seal',
  'p2p-nexus-parity-router',
  'p2p-audit-jsonl-chain',
  'p2p-cors-origin-lock',
  'p2p-prompt-injection-fence',
  'p2p-signed-update-verify',
  'p2p-gpu-consent-guard',
  'p2p-telemetry-redactor',
  'p2p-hub-spoke-federation',
  'p2p-universal-account-id',
  'p2p-capability-token-scope',
  'p2p-lesson-bundle-federation',
  'p2p-site-bundle-federation',
  'p2p-diag-collector-caps',
  'p2p-revocation-crl-sync',
  'p2p-quorum-attestation',
  'p2p-bandwidth-fair-share',
  'p2p-airgapped-bundle-export',
  'p2p-nxdb-remote-snapshot',
]);

/** Read preferred visualizer engine ('claude' | 'gemini'), validated strictly. */
function readPreferredEngine() {
  try {
    const qp = (new URLSearchParams(window.location.search).get('visualizer') || '').toLowerCase();
    if (qp === 'claude' || qp === 'structural') return 'claude';
    if (qp === 'gemini') return 'gemini';
  } catch { /* ignore malformed URL */ }
  try {
    const saved = window.localStorage.getItem(STORAGE_KEY);
    if (saved === 'claude' || saved === 'gemini') return saved;
  } catch { /* storage blocked */ }
  return 'claude';
}

/** Persist preferred visualizer engine safely. */
function savePreferredEngine(engine) {
  if (engine !== 'claude' && engine !== 'gemini') return;
  try { window.localStorage.setItem(STORAGE_KEY, engine); } catch { /* ignore */ }
}

/** Create a DOM node with class and textContent (CWE-79). */
function el(tag, cls, text) {
  const node = document.createElement(tag);
  if (cls) node.className = cls;
  if (text !== undefined && text !== null) node.textContent = String(text);
  return node;
}

/** Load one P2P-AI scene into its host container with live dual-engine switcher. */
async function start(host) {
  if (host.dataset.labStarted) return;
  host.dataset.labStarted = '1';
  const id = host.dataset.labScene || '';
  // SECURITY: strict allow-list check prevents arbitrary relative module loading (CWE-829).
  if (!ID.test(id) || (!CLAUDE_SCENES.has(id) && !GEMINI_SCENES.has(id))) {
    host.textContent = 'Unknown Visual Lab scene.';
    return;
  }

  const hasClaude = CLAUDE_SCENES.has(id);
  const hasGemini = GEMINI_SCENES.has(id);
  const autoplay = host.hasAttribute('data-lab-autoplay');

  host.textContent = '';
  const switcher = el('div', 'lab-switcher');
  switcher.setAttribute('role', 'toolbar');
  switcher.setAttribute('aria-label', 'Visualizer engine selector');
  const stageHost = el('div', 'lab-stage-host');

  let activeEngine = hasClaude && hasGemini ? readPreferredEngine() : (hasClaude ? 'claude' : 'gemini');
  let player = null;
  let loadSeq = 0;

  let btnStructural = null;
  let btnGemini = null;

  if (hasClaude && hasGemini) {
    switcher.append(el('span', 'lab-switcher-label', 'Visualizer:'));
    const grp = el('div', 'lab-switcher-group');
    btnStructural = el('button', 'btn lab-sw-btn', 'Claude view: the steps');
    btnStructural.type = 'button';
    btnStructural.dataset.engine = 'claude';
    btnGemini = el('button', 'btn lab-sw-btn', 'Gemini view: the numbers');
    btnGemini.type = 'button';
    btnGemini.dataset.engine = 'gemini';
    grp.append(btnStructural, btnGemini);
    const note = el('span', 'lab-switcher-note', 'Two views of the same lab. Switch any time.');
    switcher.append(grp, note);
  } else if (hasGemini) {
    switcher.append(
      el('span', 'lab-switcher-label', 'Visualizer:'),
      el('span', 'chip chip-req', 'Gemini view'),
      el('span', 'lab-switcher-note', 'Interactive 3D scene. Its numbers are worked examples, not measurements.'),
    );
  }

  if (switcher.childNodes.length) host.append(switcher);
  host.append(stageHost);

  const syncButtons = () => {
    if (btnStructural) {
      btnStructural.classList.toggle('is-on', activeEngine === 'claude');
      btnStructural.setAttribute('aria-pressed', String(activeEngine === 'claude'));
    }
    if (btnGemini) {
      btnGemini.classList.toggle('is-on', activeEngine === 'gemini');
      btnGemini.setAttribute('aria-pressed', String(activeEngine === 'gemini'));
    }
    host.dataset.labEngine = activeEngine;
  };

  const mount = async (engine) => {
    const seq = ++loadSeq;
    activeEngine = engine;
    syncButtons();
    if (player && typeof player.destroy === 'function') {
      player.destroy();
      player = null;
    }
    stageHost.textContent = '';
    stageHost.append(el('p', 'muted lab-loading', `Loading the ${engine === 'gemini' ? 'Gemini' : 'Claude'} view …`));
    try {
      // SECURITY: fixed allow-listed same-origin relative module paths only (CWE-829).
      const modPath = engine === 'gemini' ? `./scenes-gemini/${id}.js` : `./scenes/${id}.js`;
      const [{ LabPlayer }, mod] = await Promise.all([import('./core.js'), import(modPath)]);
      if (seq !== loadSeq) return;
      player = new LabPlayer(stageHost, mod.default, { autoplay });
      host.labPlayer = player;
    } catch (err) {
      if (seq !== loadSeq) return;
      stageHost.textContent = '';
      stageHost.append(el('p', 'muted', 'This 3D scene could not start in this browser.'));
      console.error('[lab]', engine, id, err);
    }
  };

  if (btnStructural) {
    btnStructural.addEventListener('click', () => {
      if (activeEngine === 'claude') return;
      savePreferredEngine('claude');
      mount('claude');
    });
  }
  if (btnGemini) {
    btnGemini.addEventListener('click', () => {
      if (activeEngine === 'gemini') return;
      savePreferredEngine('gemini');
      mount('gemini');
    });
  }

  await mount(activeEngine);
}

const hosts = [...document.querySelectorAll('.lab-embed[data-lab-scene]')];
if ('IntersectionObserver' in window) {
  const io = new IntersectionObserver((entries) => {
    for (const en of entries) {
      if (en.isIntersecting) { io.unobserve(en.target); start(en.target); }
    }
  }, { rootMargin: '600px 0px' });
  for (const h of hosts) io.observe(h);
} else {
  for (const h of hosts) start(h);
}
