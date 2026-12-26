/**
 * File: site/assets/lab/specs/licence-routing-and-security-lab.js
 * Purpose: Visual Lab spec for choosing models by licence. It follows `resolveRequestLicence` and
 *          `intersectPolicies` in P2P-AI-Gateways/Go/internal/gateway/licence_headers.go and `Evaluate` in
 *          P2P-AI-Gateways/Go/internal/licence/licence.go: only licences that every rule allows are left, and an
 *          empty result is a refusal, never "no filter".
 * Inputs:  slider values (group the request accepts, groups on the key's list) cleaned by ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure lookups with bounded whole numbers (CWE-20 handled by the caller); text only (CWE-79); one loop
 *           over 4 rows (CWE-400).
 * Source of every constant: the four groups and their sizes (5, 3, 11 and 6 licences) are the entries of
 *          `acceptGroups` in licence_headers.go. How many of a group are left under a rule was counted from the
 *          flags of each licence in `registry` in licence.go. An admin writes licence names on a key; this lab
 *          uses the four groups as the list, which is a simplification.
 */

/**
 * The groups of `acceptGroups`, in the order used by the sliders (1 to 4).
 * all:      licences in the group.
 * noHost:   licences with `FlagNoHost`, which a shared network may never serve (only mnpl-0.1).
 * project:  left when the project is under MIT: `allLicencesExceptFlags(FlagNonCommercial)` takes out group 4.
 * train:    left when answers are used for training. `Evaluate` refuses `FlagUseRestrictions` and `FlagRail`, and
 *           policyFromProjectAndUses takes out `FlagDistillDeriv` (gemma, which also has use restrictions).
 *           Group 3 keeps only cc-by-sa-4.0. Group 4 keeps cc-by-nc-4.0, cc-by-nc-sa-4.0 and mnpl-0.1, and
 *           mnpl-0.1 then falls to the shared network rule.
 */
const GROUPS = [
  { name: 'permissive', example: 'apache-2.0, mit', all: 5, noHost: 0, project: 5, train: 5 },
  { name: 'copyleft', example: 'gpl-3.0, agpl-3.0', all: 3, noHost: 0, project: 3, train: 3 },
  { name: 'open-weights-policy', example: 'llama3.3, gemma', all: 11, noHost: 0, project: 11, train: 1 },
  { name: 'non-commercial', example: 'cc-by-nc-4.0', all: 6, noHost: 1, project: 0, train: 3 },
];

/** All named licences the gateway knows: 5 + 3 + 11 + 6. */
const ALL = 25;

/** Writes "1 licence" or "3 licences". */
const licences = (n) => `${n} licence${n === 1 ? '' : 's'}`;

export default {
  id: 'licence-routing-and-security-lab',
  title: 'Only models whose licence every rule allows',
  summary: 'A licence says what you may do with a model. An admin can put a list of allowed licences on an API key. A request can bring its own list, and a project can add a rule. The gateway keeps only the licences that all of them allow. If nothing is left, it refuses. It never drops a rule to find a model.',
  status: 'opt-in',
  statusNote: 'No list is set at first. An admin puts one on a key, or a request sends X-P2P-Accept-Licenses, X-P2P-Project-License or X-P2P-License-Use. Only the shared network check runs by default (GATEWAY_LICENCE_SHARED_NETWORK).',
  sources: [
    { path: 'P2P-AI-Gateways/Go/internal/gateway/licence_headers.go', symbols: ['acceptGroups', 'resolveRequestLicence', 'intersectPolicies', 'intersectEntrySets', 'policyFromKeyCeiling', 'policyFromProjectAndUses', 'EmptyAcceptedConflict', 'licence_conflict'] },
    { path: 'P2P-AI-Gateways/Go/internal/licence/licence.go', symbols: ['Evaluate', 'registry', 'matchAccepted', 'noHostForced', 'FlagNonCommercial', 'FlagUseRestrictions', 'FlagRail', 'FlagNoHost'] },
    { path: 'P2P-AI-Gateways/Go/internal/gateway/licence_facts.go', symbols: ['SharedNetwork', 'LICENCE_SHARED_NETWORK'] },
  ],
  formula: 'left = key list ∩ request list ∩ project or use rule (∩ keeps only what is in both);  minus licences that forbid a shared network;  nothing left: refuse',
  archetype: 'matrix',
  nodes: ['List on the key', 'List in the request', 'Project or use', 'Shared network'],
  controls: [
    { id: 'want', label: 'Group the request accepts', min: 1, max: 4, step: 1, value: 3 },
    { id: 'key', label: 'Groups on the key, from 1 up', min: 1, max: 4, step: 1, value: 3 },
  ],
  modes: [
    { id: 'no-project', label: 'No other rule' },
    { id: 'project', label: 'The project is under MIT' },
    { id: 'train', label: 'Answers used for training' },
  ],

  /**
   * @param {{want:number, key:number}} p Clean slider values: group 1 to 4, and how many groups the key allows.
   * @param {string} mode 'no-project', 'project' (X-P2P-Project-License: MIT) or 'train' (X-P2P-License-Use).
   */
  model(p, mode) {
    const g = GROUPS[p.want - 1];
    const onKey = GROUPS.slice(0, p.key).reduce((sum, x) => sum + x.all, 0);
    // intersectPolicies: a licence stays only if it is on both lists. The request asks for one whole group.
    const both = p.want <= p.key ? g.all : 0;
    const afterRule = both === 0 ? 0 : (mode === 'project' ? g.project : (mode === 'train' ? g.train : g.all));
    // Evaluate, step 3b: on a shared network a licence that forbids hosting is refused whatever the lists say.
    const noHost = afterRule > 0 ? g.noHost : 0;
    const left = afterRule - noHost;
    const cutByRule = both - afterRule;
    const ruleName = mode === 'project' ? 'Project under MIT' : (mode === 'train' ? 'Used for training' : 'none');
    const gone = 'Not reached. Nothing was left after an earlier step.';

    const rows = GROUPS.map((x, i) => {
      const chosen = i === p.want - 1;
      return {
        cells: [`${i + 1}. ${x.name}`, i < p.key ? 'yes' : 'no', chosen ? 'yes' : 'no', chosen ? `${left} of ${x.all}` : '0'],
        cls: chosen ? (left > 0 ? 'good' : 'bad') : 'dim',
      };
    });

    return {
      metric: { label: 'Licences left', value: left, unit: 'licences', limit: null },
      steps: [
        {
          title: 'The list on the key',
          text: `The gateway knows ${ALL} licences by name, in four groups. This key allows ${p.key === 1 ? 'group 1' : `groups 1 to ${p.key}`}. A request can make this list shorter but never longer.`,
          node: 0,
          state: 'ok',
          kv: [['Allowed by the key', licences(onKey), 'hot'], ['Known by name', licences(ALL)]],
        },
        {
          title: 'The list in the request',
          text: both > 0
            ? `The request accepts group ${p.want}, ${g.name} (for example ${g.example}). The key allows this group too, so all of it stays.`
            : `The request accepts group ${p.want}, ${g.name} (for example ${g.example}). The key does not allow this group. No licence is on both lists, so the gateway refuses with 403.`,
          node: 1,
          state: both > 0 ? 'ok' : 'bad',
          kv: [['In this group', licences(g.all)], ['On both lists', licences(both), both > 0 ? 'good' : 'bad']],
        },
        {
          title: 'The rule of the project or the use',
          text: both === 0
            ? gone
            : (mode === 'project'
              ? (afterRule === 0
                ? 'Work under MIT may be sold. So the gateway takes out every licence that forbids business use. That is this whole group, and it refuses with 403.'
                : 'Work under MIT may be sold. So the gateway takes out every licence that forbids business use. None of this group does.')
              : (mode === 'train'
                ? `The request says that the answers will train another model. Licences with extra rules on use are taken out for that. ${cutByRule === 0 ? 'None of this group has such rules.' : `This takes out ${cutByRule} of ${g.all}.`}`
                : 'The request names no project and no special use, so nothing is taken out here.')),
          node: 2,
          state: afterRule === 0 ? 'bad' : (cutByRule > 0 ? 'warn' : 'ok'),
          kv: [['Rule', ruleName], ['Taken out', licences(cutByRule), cutByRule > 0 ? 'warn' : undefined], ['Still allowed', licences(afterRule), afterRule > 0 ? 'good' : 'bad']],
        },
        {
          title: 'The rule for a shared network',
          text: afterRule === 0
            ? gone
            : (noHost > 0
              ? 'The licence mnpl-0.1 forbids offering the model as a service to others. A shared network does exactly that, so it is never allowed here. No list can change this.'
              : 'Some licences forbid offering the model as a service to others. None of the licences that are left does.'),
          node: 3,
          state: left === 0 ? 'bad' : (noHost > 0 ? 'warn' : 'ok'),
          kv: [['Taken out', licences(noHost), noHost > 0 ? 'warn' : undefined], ['May answer', licences(left), left > 0 ? 'good' : 'bad']],
        },
        {
          title: left > 0 ? 'Only these models may answer' : 'The gateway refuses',
          text: left > 0
            ? 'A model may answer if its licence is one of those left. A model with an unknown licence is refused as well. If no fitting model is running, you get an error, not another model.'
            : 'An empty list means "nothing is allowed". It does not mean "no rule". The gateway answers 403 licence_conflict and asks no model.',
          node: 3,
          state: left > 0 ? 'ok' : 'bad',
          table: { title: 'The four groups', head: ['Group', 'Key', 'Request', 'May answer'], rows },
          meter: {
            title: 'The group you asked for',
            total: g.all,
            parts: [
              { value: left, cls: 'ok' },
              { value: g.all - left, cls: 'over' },
            ],
            left: `May answer ${left}`,
            right: `Refused ${g.all - left}`,
          },
        },
      ],
    };
  },

  // Worked by hand from acceptGroups, the flags in registry, intersectPolicies and Evaluate.
  // 1. Key groups 1 to 3, request group 3, no other rule: 11 licences are on both lists, none forbids hosting. 11.
  // 2. Key groups 1 to 3, request group 4: no licence is on both lists, so the list is empty. 0.
  // 3. Key groups 1 to 4, request group 4, no other rule: 6 on both lists, minus mnpl-0.1 on a shared network. 5.
  // 4. The same with a project under MIT: all 6 carry FlagNonCommercial, so the list is empty. 0.
  // 5. Request group 3 for training: 10 of 11 carry use restrictions; cc-by-sa-4.0 is left. 1.
  // 6. Request group 4 for training: flux, qwen-research and mrl have use restrictions, 3 are left; minus
  //    mnpl-0.1 on a shared network. 2.
  checks: [
    { params: { want: 3, key: 3 }, mode: 'no-project', metric: 11, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { want: 4, key: 3 }, mode: 'no-project', metric: 0, states: ['ok', 'bad', 'bad', 'bad', 'bad'] },
    { params: { want: 4, key: 4 }, mode: 'no-project', metric: 5, states: ['ok', 'ok', 'ok', 'warn', 'ok'] },
    { params: { want: 4, key: 4 }, mode: 'project', metric: 0, states: ['ok', 'ok', 'bad', 'bad', 'bad'] },
    { params: { want: 3, key: 3 }, mode: 'train', metric: 1, states: ['ok', 'ok', 'warn', 'ok', 'ok'] },
    { params: { want: 4, key: 4 }, mode: 'train', metric: 2, states: ['ok', 'ok', 'warn', 'warn', 'ok'] },
  ],
};
