# `site/assets/lab/specs/<id>.js`: the Visual Lab spec files

Supporting-file page. Feature: [features/site-visual-lab.md](../features/site-visual-lab.md). Checker:
[commands/site-check-labs.md](../commands/site-check-labs.md).

## What it is

One file per lab. It holds everything a lab says: its title, summary, status, the source files it follows, its
formula, its sliders and cases, a `model` function, and hand-worked examples. It is JavaScript, not JSON, because
the model is code.

| Question | Answer |
|---|---|
| Where it lives | `site/assets/lab/specs/<id>.js`. The file name is the lab id |
| What reads it | The site builder (`site/tools/build.mjs` through `labs.mjs` and `lab-pages.mjs`), the checker, and the reader's browser through the two generated scene files |
| What it may contain | Constants, arithmetic and text. No `import`, no page, network, clock or random-number access. The checker refuses those |
| Who approves a change | The repository owner, like any source change. A change to the model needs the cited source read again |

## Format

The file's default export is one object.

| Field | Type | Limits | Required | Meaning |
|---|---|---|---|---|
| `id` | string | lower-case letters, digits, dashes; 3 to 64 characters; equals the file name | yes | Lab id |
| `title` | string | 70 characters | yes | Plain title, no plan row numbers |
| `summary` | string | 320 characters | yes | What the feature does, in plain words |
| `status` | string | `on`, `opt-in`, `experimental`, `planned` | yes | Whether the feature is on by default, off by default, experimental, or not built yet |
| `statusNote` | string | 240 characters | yes | How it is switched on, or what is missing |
| `sources` | list | 1 to 6 entries | yes | Each entry is `{ path, symbols }`: a repository-relative file and 1 to 8 plain names (functions, types, constants) that the file contains |
| `formula` | string | 240 characters | yes | The rule the model follows, as text |
| `archetype` | string | `tiers` (4 nodes), `tree` (4), `mesh` (6), `matrix` (4), `journal` (5), `shield` (4), `wave` (4), `pipeline` (4) | yes | The shape the steps view draws |
| `nodes` | list of strings | exactly the node count of the archetype; 22 characters each | yes | Names of the drawn nodes |
| `controls` | list | 1 to 3 | yes | Sliders: `{ id, label (28), min, max, step, value, unit (12, optional) }` with `min < max`, `step > 0`, at most 4,000 positions |
| `modes` | list | 1 to 3 | yes | Cases the reader can pick: `{ id, label (28) }` |
| `model` | function `(p, mode)` | see below | yes | Works the result out from the clean slider values `p` and the case id `mode` |
| `checks` | list | at least 2 different ones | yes | Hand-worked examples: `{ params, mode, metric, states (optional) }` |

`model` returns `{ metric, steps }`:

- `metric`: `{ label (28), value (a finite number, 0 or more), unit (12), limit (optional number) }`. This is the
  lab's main number. The chart view plots it against the first slider.
- `steps`: 2 to 8 entries of `{ title (60), text (260), node, state, kv, meter, table }`. `node` is the index of
  the node the step lights up. `state` is `ok`, `warn` or `bad`. `kv` is up to 8 rows of
  `[label (28), value (44), class]` with class `hot`, `good`, `warn` or `bad` (optional). `meter` (optional) is
  `{ title, total, parts: [{ value, cls }], marks: [{ value }], left, right }`. `table` (optional) is
  `{ title, head, rows: [{ cells, cls }] }` with at most 8 rows and 4 columns of 44 characters.

A check passes when the model's main number is within one part in a thousand of `metric` and, when `states` is
given, each step has exactly that state.

Short example (the full one is `site/assets/lab/specs/p2p-rate-limit-token-bucket.js`):

```js
export default {
  id: 'example-lab',
  title: 'Rate limit for one caller',
  summary: 'What the feature does, in one or two plain sentences.',
  status: 'on',
  statusNote: 'Always on. GATEWAY_IP_RATE_BURST changes the bucket size.',
  sources: [{ path: 'P2P-AI-Gateways/Go/internal/api/ratelimit.go', symbols: ['TokenBucket', 'Allow'] }],
  formula: 'passed = min(sent, size)',
  archetype: 'shield',
  nodes: ['Caller', 'Refill bucket', 'Take a token', 'Gateway'],
  controls: [{ id: 'burst', label: 'Bucket size', min: 1, max: 80, step: 1, value: 40, unit: 'tokens' }],
  modes: [{ id: 'burst', label: 'One burst of 60' }],
  model(p, mode) {
    const passed = Math.min(60, p.burst);
    return {
      metric: { label: 'Let through', value: passed, unit: 'requests' },
      steps: [
        { title: 'A caller sends 60 requests at once', text: 'Why this step exists.', node: 0, state: 'ok', kv: [['Sent', 60]] },
        { title: 'Each request takes one token', text: 'A full bucket holds its size in tokens.', node: 2, state: passed < 60 ? 'warn' : 'ok', kv: [['Passed', passed]] },
      ],
    };
  },
  checks: [
    { params: { burst: 40 }, mode: 'burst', metric: 40 },
    { params: { burst: 80 }, mode: 'burst', metric: 60 },
  ],
};
```

## Every lab that has a spec

1 lab(s). Each was written for the owner's request of 2026-12-22 to go through every visual lab and
replace made-up numbers with models taken from the code (project thread "Update all project sites and visual
labs"). The cited files are why each lab exists: the lab explains that code.

| Lab id | Title | Status | Follows | Added |
|---|---|---|---|---|
| `p2p-rate-limit-token-bucket` | Rate limit for one caller | on | `P2P-AI-Gateways/Go/internal/api/ratelimit.go`, `P2P-AI-Gateways/Go/internal/gateway/config.go` | 2026-12-22 |

`site/tools/fixtures/example-lab.js` is a copy of one spec used only by the tests. It is not a lab of this site.

## How to change it

- Add or convert a lab: follow [features/site-visual-lab.md](../features/site-visual-lab.md#4-how-to-use-it), then
  add its row to the table above.
- Change a model: read the cited source again, change the model, work the examples in `checks` again by hand, and
  run `node site/tools/check-labs.mjs --write --only <id>`.
- Remove a lab: delete the spec, both scene files, the page file `site/content/lab/<id>.page`, the id in both
  allow-lists in `boot.js` and any `lab:` line in another page that names it, and remove its row from the table
  above.
- The two scene files and the page file of a lab are generated. Never edit the scene files by hand. In the page
  file only the `group` and `order` lines are yours to change.

## Risks of getting it wrong

- A model that does not follow the code tells readers something false about the project. The checks reduce this
  risk. They do not remove it: a reviewer has to compare the model with the cited source.
- A status of `on` for a feature that is off by default, or anything but `planned` for a feature that has no
  code, misleads readers about what ships.
- A spec is code that runs in every reader's browser. It must stay pure arithmetic and text. The checker refuses
  the obvious ways out, and review has to catch the rest.
- A lab id added to the allow-lists in `boot.js` without a scene file gives a lab page that cannot load.
