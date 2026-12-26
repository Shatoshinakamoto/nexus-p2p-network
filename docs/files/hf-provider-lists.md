# Hugging Face lists of the benchmark provider: hosts, files, licences (NBS-41)

Three reviewed lists decide what [`p2pbench`](../commands/p2pbench.md) may download for a Hugging Face job
([feature page](../features/benchmark-hf-provider.md)). All are compiled into the program from
`P2P-AI-Nodes/Go/internal/benchprov/` and cannot be changed by a flag, a gateway or a model. Requested by the owner's
benchmark API rule (2026-12-22 07:24Z, plan row NBS-41). Entries were added 2026-12-22 unless another date is given.

## 1. Download hosts (`hfRedirectHosts` in `hf.go`)

Format: exact host names, compared with the whole host part of the address, so ports and look-alike names never match.
Requests always start at `https://huggingface.co`.

| Host | Why it is there | How it was checked |
|---|---|---|
| `huggingface.co` | The fixed start. Small files answer 307 to `/api/resolve-cache/models/<repo>/<commit>/<file>` on the same host; only that exact path is followed | Live 2026-12-22 |
| `us.aws.cdn.hf.co` | Serves LFS files (all weights) | Live 2026-12-22, and in the official list |
| `aws.cdn.hf.co`, `us-east-1.aws.cdn.hf.co`, `us-west-2.aws.cdn.hf.co`, `eu-west-3.aws.cdn.hf.co`, `ap-southeast-1.aws.cdn.hf.co` | The same service in other places. Added 2026-12-26 for providers outside the United States | Official list 2026-12-26 (`cdnDomains`) |
| `us.gcp.cdn.hf.co`, `us-east1.us.gcp.cdn.hf.co`, `us-central1.us.gcp.cdn.hf.co`, `us-west4.us.gcp.cdn.hf.co`, `europe-west4.us.gcp.cdn.hf.co`, `asia-southeast1.us.gcp.cdn.hf.co` | The same service at another cloud company. Added 2026-12-26 | Official list 2026-12-26 (`cdnDomains`) |
| `cdn-lfs.hf.co`, `cdn-lfs-us-1.hf.co`, `cdn-lfs-eu-1.hf.co` | The older servers for LFS files. Added 2026-12-26 | Official list 2026-12-26 (`lfsDomains`) |

Every host except `huggingface.co` is accepted only for files that have a SHA-256, so it can fail a download but not change
what is benchmarked.

**The official list.** Hugging Face names its download servers in
[Downloading behind a proxy or firewall](https://huggingface.co/docs/hub/models-downloading) and, for programs, in
<https://huggingface.co/.well-known/meta.json> (read 2026-12-26 17:29Z, last changed 2026-12-23). `p2pbench` does not read it
while it runs: the redirects come from the same server, so a list from there would allow whatever it redirects to. Left out on
purpose:

- `s3.us-east-1.amazonaws.com` and `s3.eu-west-3.amazonaws.com` (`lfsDomains`): any customer of Amazon can store files under
  these names (CWE-918).
- `transfer.xethub.hf.co`, `transfer.xethub-eu.hf.co` and the `cas-server` hosts: they speak the Xet protocol, which
  `p2pbench` does not use.

**The live check (2026-12-22, from one cloud machine in the United States):** a 16-byte ranged GET, with redirects shown, on
the smallest and largest LFS `.safetensors`, `.gguf`, `.json` or `.txt` file of 19 public repos (from
`stas/tiny-random-llama-2` to `deepseek-ai/DeepSeek-V3`, `openai-community/gpt2` and `TheBloke/TinyLlama-1.1B-Chat-v1.0-GGUF`):
38 of 38 requests (repos with one such file were asked twice) went `302` to `us.aws.cdn.hf.co/xet-bridge-us/...`. Repeat for one file with:

```sh
curl -sS -r 0-15 -o /dev/null -D - https://huggingface.co/stas/tiny-random-llama-2/resolve/3579d71fd57e04f5a364d824d3a2ec3e913dbb67/model.safetensors \
  | grep -iE '^(HTTP|location)' | cut -d'?' -f1
```

A new name that is not in the table fails closed, and the log names the host.

## 2. Files that are fetched

Weights: names ending in `.safetensors` or `.gguf`, each with a SHA-256 in the lease **and** in Hugging Face's list. Only the
ones in the lease: all weight files of a safetensors repo, or one complete GGUF model.

Small files (`hfSmallFiles`): exact base names, in any folder of the repo, at most 64 MiB each and 256 MiB together.
Everything else in the repo is never requested, in particular `.py`, `.bin`, `.pt`, `.pth`, `.ckpt`, `.pkl`, images
and `tokenizer.model` (a binary format).

| Name | Why |
|---|---|
| `config.json`, `generation_config.json` | Model shape and default generation settings |
| `model.safetensors.index.json` | Which shard holds which tensor |
| `tokenizer.json`, `tokenizer_config.json`, `special_tokens_map.json`, `added_tokens.json` | Tokenizer |
| `vocab.json`, `vocab.txt`, `merges.txt` | Older tokenizer formats |
| `chat_template.json`, `chat_template.jinja` | Prompt format of chat models. A Jinja template is text that a runtime evaluates: runtimes must use a sandboxed Jinja, as for the template inside `tokenizer_config.json` |
| `preprocessor_config.json`, `processor_config.json` | Input settings of vision and audio models |

### What pins each file, and what does not

| File | Model CID | SHA-256 checked | Commit in the URL | Size checked |
|---|---|---|---|---|
| Weights | yes | yes, against the lease | yes | yes, against the lease |
| Small file stored in LFS (for example a large `tokenizer.json`) | **no** | yes, against Hugging Face's list | yes | yes |
| Other small file (for example `config.json`) | **no** | **no**: Hugging Face gives none | yes | yes, against Hugging Face's list |

The last row rests on TLS to huggingface.co and on Hugging Face serving the right content for a commit. Git's own
SHA-1 blob id was left out on purpose: it comes from the same server and SHA-1 is not allowed for security here.

## 3. Accepted licences (`data/unx-license-flags.json`)

A byte-identical copy of nexus-engine `registry/unx-license-flags.json` (last changed there in e78ca219, 2026-12-26), SHA-256
`fb47b5b2815ae60e905481570f97c14e264246f9e3f0b62804fa01119e885d8e`; a unit test pins it. Format: JSON,
`licenses[] {id, spdx, flags[]}`. The rule is the existing one of `crates/nexus-share/src/licence.rs` (CSH-22): a listed
licence is accepted unless it has the flag `unknown` or `no-host`. That refuses today: missing licences, lists of
licences, `NOASSERTION`, MNPL 0.1, and every id that is not in the file (for example `openrail`).

Read from the card (`cardData.license`, or `license_name` when `license` is `other`) at the pinned commit.
**Non-commercial licences are accepted**, as in the existing rule; whether a provider that earns credits may run them
is an open question for the owner.

Why a copy: the gateway has the same table in Go (`P2P-AI-Gateways/Go/internal/licence`), but Go does not let another
module import an `internal` package, and the provider is in the nodes module. Moving that package to a shared place would
remove the copy.

## Changing the lists

- **Hosts:** look the refused name up in Hugging Face's official list (above). Add it only when it is there and ends with
  `.hf.co`, with the date, here and in `hf.go`, and correct the number in `TestHFProductionHosts`. Never add a wildcard.
- **Files:** only text formats that no program executes; say why in the table.
- **Licences:** change nexus-engine's registry first, then copy the file and update the digest in the test and here.
- A maintainer other than the author approves; add a line to the security log.

## Risks of a wrong entry

A host that is not Hugging Face's learns which models a provider fetches, and could keep a connection busy; it still
cannot pass off other weights, because of the SHA-256. A code or pickle format in the file list could run code on the
provider's machine (CWE-502). A licence accepted by mistake makes providers run a model its owner did not allow.
