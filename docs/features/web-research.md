# Web research through peers

Rows DSV-22 to DSV-26 of [DECENTRALIZED-SERVICES-PLAN.md](../roadmap/DECENTRALIZED-SERVICES-PLAN.md). Settings:
[gateway-compose.md](../configuration/gateway-compose.md). How a node reads a page safely: [web-fetch.md](web-fetch.md).

## 1. Overview

An app or a person with an API key can:

| Do | Route | You get |
|---|---|---|
| **Read** a page | `POST /v1/web/read` | Markdown, plain text, or sections as JSON, and the page's links |
| **Extract** fields | `POST /v1/web/extract` | Your fields, each with the words on the page that show it |
| **Map** a site | job `map` | Its addresses, without the text |
| **Crawl** a site | job `crawl` | The text of its pages |
| **Watch** a page or a search | job `watch` | What was added and removed, and when |
| **Research** a question | job `research` | An answer in which every sentence has a source, and what was not found |

The pages are read by volunteers' computers, not by a data centre. The gateway itself never opens a website.

## 2. How it works

```mermaid
flowchart LR
  A[App with an API key] --> G[Gateway: jobs, pace, limits]
  G -->|signed command for one page| N[Node of a volunteer]
  N --> W[Web runner] --> P[Egress proxy: public internet only] --> S((Website))
  G -->|page text, no tools| M[Model of the network]
```

1. **One page at a time.** Every page goes to an approved node with a web runner, chosen as for `web_fetch`.
2. **One pace per site.** All jobs of all keys share it, so many volunteers together do not overload a site. `robots.txt` can ask
   for a slower pace, up to 60 seconds.
3. **robots.txt** is followed by map, crawl, watch and research, because these choose pages themselves. When it cannot be read,
   the site is left alone. Read and extract take one address that you name, as a browser does, and do not ask it.
4. **Quotes.** For extract and research a model must copy the words that show each value or statement. The gateway looks for
   those words on the page. A value without them comes back empty with a reason; a sentence without them is dropped.
5. **Crawling** starts at your address and stays on that host, and so do the site's own lists of pages (sitemaps): a list on another
   host is not read. Pages with the same text are kept once (`same_as`).
6. **Watching** compares the page's text line by line with the last time. The first look is the starting point.
7. **Research:** the model proposes up to 3 searches (or you give your own), the gateway reads the pages found, notes statements
   with quotes, and writes the answer from the first 16,000 bytes of these notes only. The notes are marked as data, like a page.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| An address leads into a private network | Checked by the gateway, the runner and the proxy, which resolves the name itself | CWE-918 |
| A page tells the model what to do | The model that reads pages has no tools. Which pages are read is not decided by a page's text. Text from pages is marked `untrusted` | OWASP LLM01 |
| A model invents a fact | Only values and sentences with words that are on the page count | OWASP LLM09 |
| Somebody sees another key's job | A job is found by key and id together; otherwise "not found" | CWE-639, OWASP API1 |
| The network is used to overload a site | One pace per site, a cap of pages per key and day, robots.txt; a site cannot send a job to another site | CWE-406, CWE-441, CWE-770 |
| A robots.txt that is made to be slow | At most 2,000 rules are used, 400 of them with `*`, and 8 `*` in one. Beyond that a "disallow" forbids more than it says and an "allow" does not count | CWE-407 |
| Jobs fill the memory or disk | Caps on jobs, pages, bytes, time and age, for each job and for all together; 5 GiB of the disk stay free; one key has at most a sixteenth (320 MiB) of the space of all jobs | CWE-400, CWE-770 |
| Files are read by others | Owner-only folder; names are random ids of a fixed form | CWE-732, CWE-22 |
| Questions or addresses end up in a log | The log names job ids and counts only | CWE-532 |
| It is on by accident | Two switches, both off by default; the key's permission is checked again for every page | NIST CM-7, AC-3 |

## 4. How to use it

**Operator:** `GATEWAY_NET_TOOLS=all` (or `admin`), `GATEWAY_WEB_JOBS=true`, `GATEWAY_WEB_JOBS_DIR=/data/web-jobs`, and at least one
node with a web runner. Research, and watching a search, also need `GATEWAY_NET_SEARCH_URL`.

```bash
# Basic: one page as Markdown
curl -s "$GW/v1/web/read" -H "Authorization: Bearer $KEY" -d '{"url":"https://example.org/","links":20}'

# Fields with their source
curl -s "$GW/v1/web/extract" -H "Authorization: Bearer $KEY" -d '{"url":"https://example.org/plans","model":"MODEL",
  "schema":{"type":"array","items":{"type":"object","properties":{"plan":{"type":"string"},"price":{"type":"number"}},"required":["plan"]}}}'

# Crawl a part of a site, then read what was found
curl -s "$GW/v1/web/jobs" -H "Authorization: Bearer $KEY" -d '{"kind":"crawl","url":"https://example.org/docs/","include":["/docs/"],"max_pages":100}'
curl -s "$GW/v1/web/jobs/JOB_ID/pages?after=0" -H "Authorization: Bearer $KEY"

# Watch a page every 6 hours; research a question
curl -s "$GW/v1/web/jobs" -H "Authorization: Bearer $KEY" -d '{"kind":"watch","url":"https://example.org/news","interval_minutes":360}'
curl -s "$GW/v1/web/jobs" -H "Authorization: Bearer $KEY" -d '{"kind":"research","question":"Which licence does project X use?","model":"MODEL"}'
```

### Read and extract

| Field | Allowed, default | For |
|---|---|---|
| `url` | public `https` or `http` address | both |
| `format` | `markdown` (default), `text`, `json` (sections) | read |
| `links` | 0-1000, 0 | read |
| `max_chars` | up to `GATEWAY_NET_MAX_TEXT_BYTES` | read |
| `model` | a model your key may use | extract |
| `schema` | an object, or a list of objects, of at most 40 simple fields (text, number, whole number, yes/no, list) | extract |

A field of the answer is `{value, source, exact, reason}`. `exact: false` means the model worked the value out from the quoted words.
`reason` is `not_found`, `quote_not_on_page` or `wrong_type`.

### Jobs

A field that a kind does not use is refused, so a mistake is not silent.

| Field | Kinds | Allowed, default |
|---|---|---|
| `kind` | all | `map`, `crawl`, `watch`, `research` |
| `url` | map, crawl, watch | the first page |
| `max_pages` | map, crawl, research | pages to read: map 1-50 (10), crawl (50), research 1-20 (5); never above `GATEWAY_WEB_JOBS_MAX_PAGES` |
| `max_urls` | map | 1-5000 (1000) |
| `max_depth` | crawl | 1-5 clicks from the first page (2) |
| `include`, `exclude` | map, crawl | beginnings of paths, such as `/docs/` |
| `sitemap` | crawl | also start from the site's own list of pages |
| `query` | watch | a search instead of `url` |
| `interval_minutes` | watch | 15-10080 (1440) |
| `days` | watch | 1-365 (90), then it ends |
| `question`, `model` | research | |
| `queries` | research | up to 5 searches of your own |

States: `running`, `watching`, `done`, `stopped`, `failed`. When a finished job is not complete, `limit` says why: `pages`, `urls`,
`size`, `storage`, `payment`, `day`, `time` or `long_sitemap`.

**Fixed limits:** 2 running jobs per key and 32 in all; 20 watches per key; 2 hours and 20 MB per job; 64 KB of text per page; the
last 50 changes of a watch, 64 KB for one and 128 KB for all (the oldest go first, `more` counts lines that are left out); 5 GiB for the
pages of all jobs; finished jobs are kept 7 days, at most 20 per key. A deleted key takes its jobs with it.

### Paying

Free unless you ask to pay. With `X-P2P-Pay: session` each usable page draws the price of the unit `page` from your prepaid
balance ([pay-quotes.md](pay-quotes.md#units)); `read` and `extract` also take `X-P2P-Pay: paid`. A page that could not be read costs
nothing, nor does an extract without an answer. Searches and `robots.txt` are never charged. A watch cannot be paid. Model tokens
count on your key's quota.

## 5. Dependencies

None new: Go standard library and `internal/webread` of the gateway. Vulnerability check: see the security log of 2026-12-26.

## 6. Limitations and known risks

- **A quote proves that the words are on the page,** not that the page is right, nor that the sentence follows from them. Open the
  source for anything that matters.
- **The node that reads a page could change it.** Use trusted nodes for pages that matter; two nodes are not compared yet.
- No scripts run on a page, so pages that are built in the browser give little text.
- A model reads the first 16,000 bytes of a page for extract and research.
- One gateway only: the start is refused together with `GATEWAY_REDIS_URL`. A restart ends running jobs (`gateway_restart`); watches
  go on.
- Changes of a watch are fetched, not sent to you. Account sign-in tokens cannot use these routes, only API keys.
- You are responsible for the right to use what you collect. robots.txt is not a licence.

## 7. Troubleshooting

| You see | Meaning and what to do |
|---|---|
| 404 `web_jobs_off` | `GATEWAY_WEB_JOBS` is not on |
| 403 `net_not_allowed` | `GATEWAY_NET_TOOLS` does not cover your key |
| 409 `net_unavailable` | No node with a web runner is there now |
| 409 `other_site` | The address leads to another site, which is named; ask for that one |
| 422 `page_unreadable` | Not text, not there, or an error page |
| 429 `site_busy` | Other work reads this site now; try again shortly |
| 429 `web_day_limit`, `web_job_limit` | Your pages for today, or your jobs, are used up |
| 503 `storage`, or the limit `storage` | Your key's 320 MiB or the operator's space for web jobs is used up. Delete old jobs |
| 502 `model_answer_invalid` | The model did not keep the form; try a larger one |
| job error `robots_refused` | The site asks programs not to read this address |

## 8. Test evidence

`web_jobs_test.go`, `internal/webread/webread_test.go` and, on the node, `internal/webrunner/fetch_test.go`; websites, nodes and models are
test doubles. Runs: [gateway](../../HistoryTest/runs/2026-12-26_151143Z_gateway_4a2783a/RUN.md), [node programs](../../HistoryTest/runs/2026-12-26_151641Z_node-go_4a2783a/RUN.md). Not tested: a real website through a volunteer's computer, and answers of a real model. After the repairs of 2026-12-26: [gateway](../../HistoryTest/runs/2026-12-26_183108Z_gateway_b6c7939/RUN.md).
