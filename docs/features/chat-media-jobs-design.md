# Media generation jobs and safeguards for the chat app (design, ADR-062)

Status: **accepted** (2026-12-07; D1-D4 answered by the maintainer, section 9). MJ1 + MJ2 **built** 2026-12-07:
see [media-jobs.md](media-jobs.md) for what was built and where it differs from this design. It is the gateway and node part of the
the private master's chat frontend phase PRV-23k (plan items V4 "image, audio and video generation as jobs with progress,
cancel and a gallery" and V5 "media safeguards and consent records shown before generation"). The maintainer asked
on 2026-12-07 to work on it after scheduled prompts (ADR-059). Building starts after the maintainer answers the
choices in section 9.

## 1. Overview

NEXUS Engine's runtime already makes real media on a computer that has the models installed: text to image
(SD-Turbo), text to speech (Piper), music (MusicGen small), transcription (Whisper). Each output passes NEXUS's
content gate (a locked child-safety rule that cannot be switched off, plus switchable rules), gets an EU AI Act
Article 50 provenance mark signed with the installation's Ed25519 key, and is stored with a record. P2P-AI has no
media path: nodes take text only and the gateway has no media job kind.

This design adds **media jobs**: the gateway sends a media request to a node whose NEXUS runtime offers that kind,
the node runs it locally, and the gateway checks and stores the result for the person as an artifact.

## 2. How it works

```mermaid
sequenceDiagram
  participant App as Chat app
  participant GW as Go gateway
  participant N as Node (NEXUS runtime, trusted)
  App->>GW: POST /v1/media/jobs {kind, prompt, options}
  GW->>GW: own prompt gate (locked rule), caps, trust floor
  GW->>N: signed media_job command
  N->>N: NEXUS gate, generate, provenance mark
  N-->>GW: progress events, then bytes + record (digest, mark key id)
  GW->>GW: size and type check, digest, mark signature check
  GW-->>App: job state, output as an artifact (download)
```

* **Kinds (D1):** `image` (PNG, 64-768 px, 1-8 steps) and `speech` (WAV, up to 60 s) first; `music` (WAV up to
  30 s) and `video` later.
* **Nodes:** a node advertises `media: {image, speech, ...}` in its caps only when its local NEXUS runtime reports
  the backend installed (`/v1/nexus/image/contract` and similar); the node holds the runtime's management token,
  which never leaves it.
* **Gateway gate (D3):** before routing, the gateway runs its own prompt check: the same locked child-safety
  baseline as NEXUS (lexical, folded for leet-speak and zero-width characters; refuses, never rewrites), plus the
  operator's switchable rules. The node's NEXUS gate runs again on the node. A refused prompt is a `content_blocked`
  answer with the rule name, and the log line has the rule, never the prompt.
* **Output checks:** PNG or WAV magic and size (image 8 MiB, speech 16 MiB), SHA-256 matches the node's record, the
  provenance mark's signature verifies against the node's advertised NEXUS signing key (`/v1/nexus/production/
  signing-key`, pinned in the node's signed advert). A missing or bad mark refuses the output (fail closed).
* **Where (D2):** trusted or private nodes only by default; `own` (private nodes only) as an option.
* **Storage:** outputs become gateway artifacts of the key (existing `/v1/artifacts`), kept 30 days, served with
  `Content-Disposition: attachment`, `X-Content-Type-Options: nosniff` and a sandbox CSP.
* **Consent (D4):** voice cloning and likeness (identifiable person) are not offered over the network in this
  design; they stay on a person's own NEXUS install, where consent records live.
* **Caps:** media jobs per key per day (`GATEWAY_MEDIA_PER_DAY`, default 50), one running job per key, wall time
  5 minutes, cancel at any time.
* **Off by default:** `GATEWAY_MEDIA=on`.

### 2.1 Routes

| Route | Who | What |
|---|---|---|
| `POST /v1/media/jobs` | key holder | start: `kind`, `prompt`, kind options; answers the job id |
| `GET /v1/media/jobs/{id}` | owner | state, progress, artifact id when done, gate result |
| `POST /v1/media/jobs/{id}/cancel` | owner | cancel |
| `GET /v1/media/kinds` | key holder | kinds available now (nodes online) and their limits |

### 2.2 Chat app (the private master repository, after the gateway)

* **Create** mode (mode bar): kind picker, prompt, options, a safeguards card shown before the first generation
  (what is refused, that outputs are marked as AI-made, that they are stored 30 days), progress, cancel, and a
  gallery of this key's media artifacts with download and **Verify mark**.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Abusive content (child safety) | Locked rule on the gateway before routing and again on the node; fail closed; cannot be switched off | NIST SI-10, UNX-D10 |
| A node skipping its gate or faking output | Gateway gate first; output digest and provenance signature checked against the node's pinned key; trusted nodes only by default | CWE-345, CWE-347, NIST AU-10 |
| Output passed off as human-made | Provenance mark required on every output; the app shows "AI-made" and Verify mark | EU AI Act Art. 50(2) |
| Hostile files reaching the browser | Magic and size checks, `nosniff`, `attachment`, sandbox CSP; images shown via blob URLs only | CWE-434, CWE-79 |
| Voice or likeness misuse | Cloning and likeness not offered over the network | UNX-SEC-18, CWE-359 |
| Cost and load | Daily count, one running job per key, wall time, size caps | CWE-770, CWE-400 |
| Prompts in logs | Rule names only | CWE-532 |

Formal compliance (including the EU AI Act) needs an assessment; following these controls does not by itself make
the service compliant.

## 4. How to use it (when built)

```sh
export GATEWAY_MEDIA=on
curl -sS -H "Authorization: Bearer $P2P_API_KEY" -H 'content-type: application/json' \
  -d '{"kind":"image","prompt":"a lighthouse at dawn, watercolor","width":512,"height":512}' \
  https://gateway.example/v1/media/jobs
```

## 5. Dependencies

Gateway and node: Go standard library only (`crypto/ed25519`, `image/png` header check). The models and NEXUS's own
dependencies are installed by the node's owner and documented in nexus-engine `docs/features/real-media-production.md`.

## 6. Limitations and known risks

* Few volunteers will have media models installed; media may be unavailable for long periods.
* The lexical gate has false positives by design (it refuses rather than misses).
* Exported files can be shared further; deleting an artifact cannot recall copies.

## 7. Phases

| Phase | What | Repo |
|---|---|---|
| MJ1 | Node media caps from the NEXUS runtime, `media_job` command, output with record | P2P-AI |
| MJ2 | Gateway media job kind, prompt gate, output checks, artifacts, routes, caps | P2P-AI |
| MJ3 | Chat app Create mode, safeguards card, gallery, Verify mark (PRV-23k) | The private master repository |

## 8. Troubleshooting (planned messages)

* `media generation is off on this gateway`: the operator has not set `GATEWAY_MEDIA`.
* `no computer offers image generation right now`: no trusted node with the model is online.
* `content_blocked (rule)`: the prompt was refused by a safety rule; change the prompt.

## 9. Choices (all answered 2026-12-07)

* **D1 first kinds:** ANSWERED ("A but include support for B and C"): image and speech by default; music clips (at
  most 30 s) and video as operator-enabled kinds (`GATEWAY_MEDIA_KINDS`), built after image and speech with the same
  gate, provenance and artifact path.
* **D2 where media jobs run:** ANSWERED ("A but include support for B"): trusted or private nodes by default, `own`
  (private nodes only) as a per-request option, and `any` (public volunteer nodes too) only when the operator sets
  `GATEWAY_MEDIA_PUBLIC=on` and the person accepts a warning in the app. SECURITY-WARNING: on public nodes the
  gateway gate, the provenance signature and the file checks are always required (D3 option B never applies there).
* **D3 safety gate:** ANSWERED ("A but include support for B"): gateway gate plus the node's NEXUS gate plus a
  required signed provenance mark by default; an operator option `GATEWAY_MEDIA_GATE=node` skips the gateway's own
  prompt check for trusted and private nodes only. SECURITY-WARNING: the provenance signature and file checks stay
  mandatory in every mode, and public nodes always get the gateway gate.
* **D4 voice cloning and likeness:** ANSWERED ("A but include support for B"): not offered over the network by
  default; an opt-in (`GATEWAY_MEDIA_LIKENESS=own`) on the key's own private nodes only, and only with a consent
  record that the node's NEXUS install holds and confirms.

## 10. Sources

* nexus-engine `docs/features/real-media-production.md` (content gate, provenance, output registry, routes).
* The private master's chat plan items V4 and V5.

## 11. Test evidence

Built code: gateway [HistoryTest/runs/2026-12-07_130720Z_gateway_e71e673/RUN.md](../../HistoryTest/runs/2026-12-07_130720Z_gateway_e71e673/RUN.md), node [HistoryTest/runs/2026-12-07_131014Z_node_e71e673/RUN.md](../../HistoryTest/runs/2026-12-07_131014Z_node_e71e673/RUN.md) (see [media-jobs.md](media-jobs.md)).
