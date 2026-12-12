/**
 * File: site/assets/lab/boot.js
 * Purpose: Lazy-load and mount every P2P-AI Three.js Visual Lab scene
 *          (`.lab-embed[data-lab-scene]`). Every one of the 10 P2P-AI scenes
 *          ships BOTH a Structural Visualizer (`./scenes/<id>.js`) and a
 *          deeper Gemini 3D Packet & Math Simulation (`./scenes-gemini/<id>.js`),
 *          with a live toolbar switcher so readers can compare both engines
 *          in-place with clean WebGL resource disposal.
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
    btnStructural = el('button', 'btn lab-sw-btn', 'Structural Visualizer');
    btnStructural.type = 'button';
    btnStructural.dataset.engine = 'claude';
    btnGemini = el('button', 'btn lab-sw-btn', 'Gemini Visualizer (3D Packet & Math Sim)');
    btnGemini.type = 'button';
    btnGemini.dataset.engine = 'gemini';
    grp.append(btnStructural, btnGemini);
    const note = el('span', 'lab-switcher-note', 'Switch live between structural flow and 3D mathematical packet simulation');
    switcher.append(grp, note);
  } else if (hasGemini) {
    switcher.append(
      el('span', 'lab-switcher-label', 'Visualizer:'),
      el('span', 'chip chip-req', 'Gemini Visualizer (3D Packet & Math Sim)'),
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
    stageHost.append(el('p', 'muted lab-loading', `Loading ${engine === 'gemini' ? 'Gemini 3D Packet & Math Sim' : 'Structural Visualizer'} …`));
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
