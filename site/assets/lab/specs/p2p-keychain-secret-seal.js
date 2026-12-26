/**
 * File: site/assets/lab/specs/p2p-keychain-secret-seal.js
 * Purpose: Visual Lab spec for how the P2P-AI desktop app keeps an account sign-in. It follows `Signed` in
 *          P2P-AI-Desktop/core/src/account.rs: a short-lived access token lives only in memory, and the
 *          long-lived refresh token lives in the system keychain and is replaced there at every refresh.
 * Inputs:  slider values (time between uses, life of an access token, number of uses) cleaned by
 *          ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded whole numbers (CWE-20 handled by the caller); text only (CWE-79); at most
 *           200 loop turns for one run (CWE-400). No secret of any kind appears here.
 * Source of every constant: `EARLY` = 60 seconds in account.rs. `remember` accepts a life of 1 to 3600 seconds and
 *          uses 300 for anything else. The account service gives 5 minutes (`AccessTTL` in
 *          P2P-AI-Gateways/Go/internal/accounts/config.go).
 */

/** EARLY: a token is used only while more than this many seconds are left. */
const EARLY_S = 60;
/** remember(): a life outside 1..3600 seconds is replaced by 300 seconds. */
const LIFE_MAX_S = 3600;
const LIFE_FALLBACK_S = 300;

export default {
  id: 'p2p-keychain-secret-seal',
  title: 'Where the desktop app keeps your account sign-in',
  summary: 'After you sign in, the desktop app gets two tokens, which are long secret texts. The short-lived one stays in memory. The long-lived one goes into the keychain, the protected store of your system. Each time it is used, a new one replaces it there before the app goes on.',
  status: 'opt-in',
  statusNote: 'Used only after you sign in on the Account page of the desktop app. There is no other place to keep the sign-in: if the keychain does not work, the app shows an error and stays signed out.',
  sources: [
    { path: 'P2P-AI-Desktop/core/src/account.rs', symbols: ['TokenStore', 'Signed', 'Stored', 'persist', 'restore', 'remember', 'token', 'EARLY'] },
    { path: 'P2P-AI-Desktop/app/src-tauri/src/account_cmds.rs', symbols: ['Keychain', 'account_wait', 'SERVICE', 'ENTRY', 'with_signed'] },
    { path: 'P2P-AI-Gateways/Go/internal/accounts/config.go', symbols: ['AccessTTL'] },
  ],
  formula: 'use the token in memory while time left > 60 s, else refresh;  keychain writes = 1 at sign-in + 1 for each refresh;  life = given value if 1 to 3600 s, else 300 s',
  archetype: 'pipeline',
  nodes: ['You sign in', 'App memory', 'System keychain', 'Account service'],
  controls: [
    { id: 'gap', label: 'Time between two uses', min: 10, max: 600, step: 10, value: 60, unit: 's' },
    { id: 'life', label: 'Life the service gives', min: 0, max: 3600, step: 60, value: 300, unit: 's' },
    { id: 'uses', label: 'Number of uses', min: 1, max: 200, step: 1, value: 60, unit: 'uses' },
  ],
  modes: [
    { id: 'open', label: 'App stays open' },
    { id: 'restart', label: 'App restarts before each use' },
    { id: 'broken', label: 'Keychain does not work' },
  ],

  /**
   * @param {{gap:number, life:number, uses:number}} p Clean slider values (whole numbers).
   * @param {string} mode 'open' (one run of the app), 'restart' (memory is empty at every use) or 'broken' (the
   *   keychain refuses to save).
   * All uses here go to the same service. The app keeps one access token in memory for each service it talks to.
   * Not counted: the Account page reads your profile right after the sign-in, at second 0. The first access token
   * serves that read, unless its life is 60 s or less. Then the real app does one refresh more than this lab shows.
   */
  model(p, mode) {
    const broken = mode === 'broken';
    const life = p.life >= 1 && p.life <= LIFE_MAX_S ? p.life : LIFE_FALLBACK_S;
    // Signed::token, once for every use. `until` is when the token in memory ends; sign-in happens at second 0.
    let until = life;
    let refreshes = 0;
    if (!broken) {
      for (let i = 1; i <= p.uses; i++) {
        const now = i * p.gap;
        // A restart loses the cache. restore() reads only the refresh token back from the keychain.
        const usable = mode !== 'restart' && until > now + EARLY_S;
        if (!usable) {
          refreshes += 1;
          until = now + life;
        }
      }
    }
    // persist(): once after sign-in (account_wait), then after every refresh.
    const writes = broken ? 0 : 1 + refreshes;
    const reused = broken ? 0 : p.uses - refreshes;
    const every = !broken && refreshes === p.uses;
    const usableS = Math.max(0, life - EARLY_S);

    return {
      metric: { label: 'Writes to the keychain', value: writes, unit: 'writes' },
      steps: [
        {
          title: broken ? 'The sign-in cannot be kept' : 'You sign in once',
          text: broken
            ? 'The browser sign-in worked, but the keychain refuses to save. The app then does not count you as signed in. It does not write the token to a normal file instead.'
            : 'You sign in with your browser. The app saves one entry in the keychain: the address of the account service, your account id and the long-lived refresh token.',
          node: 0,
          state: broken ? 'bad' : 'ok',
          kv: broken
            ? [['Saved in the keychain', 'nothing', 'bad'], ['Saved in a file instead', 'no', 'good']]
            : [['First keychain write', '1'], ['On Windows', 'Credential Manager'], ['On a Mac', 'Keychain'], ['On Linux', 'Secret Service']],
        },
        {
          title: 'The short-lived token stays in memory',
          text: broken
            ? 'There is no sign-in, so there is no token to use.'
            : (mode === 'restart'
              ? 'The short-lived access token is never saved. It is gone when the app closes, so after a restart the app has to ask for a new one.'
              : `The access token works for ${life} s. The app uses it again while more than ${EARLY_S} s are left, so it does not run out in the middle of a request.`),
          node: 1,
          state: broken || every ? 'warn' : 'ok',
          kv: [['Life of the token', `${life} s`, life === p.life ? undefined : 'warn'], ['Used again for less than', mode === 'restart' ? '0 s after a restart' : `${usableS} s`], ['Uses served from memory', `${reused} of ${p.uses}`]],
        },
        {
          title: 'The app asks for a new token',
          text: broken
            ? 'The app does not ask, because it has no refresh token.'
            : (refreshes === 0
              ? 'No use came late enough to need a new token.'
              : 'When the token in memory is too old, the app sends the refresh token to the account service. It gets a new access token and also a new refresh token. The old refresh token is then used up.'),
          node: 3,
          state: broken || every ? 'warn' : 'ok',
          kv: [['Refreshes', `${refreshes}`], ['Uses', `${p.uses}`]],
        },
        {
          title: 'The keychain gets the new one first',
          text: broken
            ? 'Nothing was written. Repair the keychain of your system, then sign in again.'
            : 'The app writes the new refresh token to the keychain before it uses the new access token. If it did this later and crashed in between, the sign-in would be lost.',
          node: 2,
          state: broken ? 'bad' : 'ok',
          kv: [['At sign-in', broken ? '0 writes' : '1 write'], ['After refreshes', refreshes === 1 ? '1 write' : `${refreshes} writes`], ['Entries kept', broken ? '0' : '1, always replaced']],
          meter: { title: 'Uses', total: p.uses, parts: [{ value: reused, cls: 'ok' }, { value: refreshes, cls: 'accent' }], left: `From memory ${reused}`, right: `With a refresh ${refreshes}` },
        },
      ],
    };
  },

  // Worked by hand from Signed::token. A token is used again only while (end - now) > 60 s.
  // 1. Life 300 s, a use every 60 s, 60 uses: uses at 60, 120 and 180 s have 240, 180 and 120 s left. At 240 s
  //    exactly 60 s are left, which is not more than 60, so it refreshes. Every 4th use refreshes: 60 / 4 = 15.
  //    1 + 15 = 16 writes.
  // 2. Life 300 s, a use every 300 s, 10 uses: 0 s are left at each use. 10 refreshes, 1 + 10 = 11 writes.
  // 3. Life 3600 s, a use every 10 s, 60 uses: the last use is at 600 s with 3000 s left. 1 + 0 = 1 write.
  // 4. Life 0 s is outside 1 to 3600, so 300 s is used. Same sum as example 1: 16 writes.
  // 5. Restart before each use, 60 uses: memory is always empty. 1 + 60 = 61 writes.
  // 6. The keychain refuses: the save at sign-in fails, so nothing is kept. 0 writes.
  checks: [
    { params: { gap: 60, life: 300, uses: 60 }, mode: 'open', metric: 16, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { gap: 300, life: 300, uses: 10 }, mode: 'open', metric: 11, states: ['ok', 'warn', 'warn', 'ok'] },
    { params: { gap: 10, life: 3600, uses: 60 }, mode: 'open', metric: 1, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { gap: 60, life: 0, uses: 60 }, mode: 'open', metric: 16, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { gap: 60, life: 300, uses: 60 }, mode: 'restart', metric: 61, states: ['ok', 'warn', 'warn', 'ok'] },
    { params: { gap: 60, life: 300, uses: 60 }, mode: 'broken', metric: 0, states: ['bad', 'warn', 'warn', 'bad'] },
  ],
};
