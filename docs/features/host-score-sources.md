# Host score sources: find providers' own scores without asking a gateway (NBS-52)

Status: built 2026-12-22 as `p2pbench hosts push|pull|keys` and `p2pbench own --source`. Nothing is sent or fetched
unless you name a source. Plan: nexus-engine `docs/roadmap/NETWORK-BENCHMARK-SCORING-PLAN.md` (row NBS-52).

## 1. Overview

A provider can sign benchmark scores of a model on their own hardware
([minimum-score routing](minimum-score-routing.md)). A gateway only knows the scores of the nodes that are attached to
it. A **host score source** is any server that keeps such signed cards and results and hands them out, so a reader finds
providers of a model that no gateway of theirs has seen.

A source remembers, it does not judge. It is never needed, no source is built into any program, and you can ask several
at once: a record is worth the same wherever it came from, because every reader checks the signature itself.

## 2. How it works

```mermaid
flowchart LR
  O[p2pbench own / host-card] -->|signed card and results| P[p2pbench hosts push]
  P --> A[(source A)]
  P --> B[(source B)]
  A --> L[p2pbench hosts pull: verify every record]
  B --> L
  L --> F[folder: one file per record, named by its content id]
  F --> J[nexus-bench host check / pick / export]
```

1. `push` reads your cards, results and bundles, verifies them and sends each provider's newest card with its results,
   at most 8 results and 1 MiB per request. If the source finds fault with a request, its records go one by one, so a bad
   record doesn't keep the others back.
2. `pull` asks every source page by page, for the models you name or for all it knows. What verifies and is about the
   model you asked for is written to a folder. Two sources with the same record give one file.
3. `nexus-bench host check|pick|export FOLDER` applies the same rules as a gateway: the newest result counts, cards
   expire, confirmations need keys you admit.

**The routes of a source.** Anybody can run one. Records are the exact signed texts of
[`nexus-bench-host-v1` and `nexus-bench-result-v1`](../files/bench-host-bundle.md), as JSON strings.

| Route | Request | Answer |
|---|---|---|
| `POST /v1/bench/hosts` | `{"card": text, "results": [text, ...]}`, either may be missing | 201 or 200 `{"kept": n, "known": n}`; `known` counts what it had, or had newer |
| `GET /v1/bench/hosts?model=CID` | optional `benchmark=ID`, `after=MARK` | `{"cards": [text], "results": [text], "next": MARK or ""}`; the mark is 64 hex digits and grows from page to page |
| `GET /v1/bench/hosts` | optional `after=CID` | `{"models": [{"model_cid": CID, "providers": n}], "next": CID or ""}` in rising order |
| `GET /v1/bench/hosts/keys` | | `{"list": text, "sig": hex}`: the text is `{"v":1,"issued_at":ms,"keys":[hex, ...]}` in rising order, signed with the operator's Ed25519 key over `NEXUS-BENCH-HOST-KEYS-V1`, a line feed and the text |

Refusals are `{"error": word}` with a 4xx or 5xx status; 400 means that something is wrong with the records. Usual words:
`not_admitted` and `blocked` (the operator's choice), `no_card` (results are only kept beside a card of the same
provider), `expired`, `too_old`, `rate_limited` with `Retry-After` (the client waits, at most a minute at a time and 30
times), `source_limit` (enough from this address for now). Other words are shown if they are short and lowercase.

## 3. How to use it

```bash
# Basic: send what you already have (a bundle, a card, results, or a folder with them)
p2pbench hosts push --source https://scores.example ~/bench/qwen-score.json

# Common: every new score goes out by itself, and what you have already goes out after the start
p2pbench own ... --source https://scores.example --source https://other.example

# Who has this model, and how good is it on their machine? Two sources, so one alone can't hide a result
p2pbench hosts pull --source https://scores.example --source https://other.example --out ~/scores \
  --model bafkrei... --benchmark gsm8k
nexus-bench host check ~/scores --model bafkrei... --benchmark gsm8k --min 0.5

# Advanced: the keys an operator admits for confirmations, one per line
p2pbench hosts keys --source https://scores.example --pin 3b6a...29 > admitted.txt
```

All flags: [p2pbench](../commands/p2pbench.md#hosts-nbs-52).

## 4. How it is secure

| Threat | Control |
|---|---|
| A source invents or edits a score | Every record is verified here before it is written (Ed25519, or Ed25519 + ML-DSA-65; `--require-pq` takes only the latter); the file name is the content id computed here (CWE-347, CWE-345, CWE-22, NIST SI-7) |
| A source sends records about something else | Dropped and counted unless the record names the model, and the benchmark, that was asked for (CWE-345) |
| A source leaves a bad result out | It can. Ask more than one: the union is written, and the newest result counts |
| Somebody on the way drops records | https only; plain http only to this computer (CWE-319) |
| Being sent on to another server | Redirects are not followed (CWE-601) |
| Endless or huge answers | 16 MiB per answer, 256 MiB per pull, 2,000 pages, marks must grow, one time limit for the whole call (CWE-400, CWE-770, CWE-835) |
| Leaking who you are | The node id, the tag and the proof of a bundle stay here; no key is read; no account or token is sent. The card shows your public benchmark key, and the source sees your address (CWE-200) |
| Text of a source in your terminal | Only short lowercase words are shown (CWE-117) |
| An old list of admitted keys | Signed by the key you pin, at most 15 minutes old (CWE-294, CWE-347) |

What you push is public: whoever asks the source gets it. Push only results you want to be seen.

## 5. Dependencies

None added. Go standard library and this repository's `sharepkg` package, so no CVE lookup was needed.

## 6. Limitations and known risks

* A signature says who made a score, not that it is true. Use `confirm` with keys you admit
  ([minimum-score routing](minimum-score-routing.md)).
* A gateway does not read sources by itself yet; it uses the cards of its attached nodes.
* The list of all models of a source can be long. Name the models you need.
* `own` asks a source that refused or did not answer again after one hour, not earlier.
* Not run on Windows or macOS yet; the code has no part that differs there except the check for links.

## 7. Troubleshooting

| Message | Meaning and fix |
|---|---|
| `a source must use https` | Plain http works only for `localhost`, `127.0.0.1` and `[::1]` |
| `"refused":{"not_admitted":N}` | This source takes scores of admitted keys only; ask its operator |
| `"refused":{"no_card":N}` | Sign a card for these results first: `p2pbench host-card`, or let `p2pbench own` do it |
| `"refused":{"expired":N}` | The card is past its date. `p2pbench own` renews it, or make a new one |
| `"bad":N` and exit code 1 | The source sent N records that do not verify or were not asked for. They were not written |
| `bad_answer` | The server is no host score source, or its pages go in a circle |
| `no signed card or result found` | None of the files verifies; `nexus-bench host verify FILE` says why |
| `old_list` | The clock of this computer or of the source is wrong by more than 15 minutes |

## 8. Test evidence

Unit tests with the race detector: [225359Z](../../HistoryTest/runs/2026-12-26_225359Z_bench_83854f9/RUN.md).
