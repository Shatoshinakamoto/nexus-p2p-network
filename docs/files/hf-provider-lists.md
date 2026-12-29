# Hugging Face lists of the benchmark provider: hosts, files, licences (NBS-41)

Three reviewed lists decide what [`p2pbench`](../commands/p2pbench.md) may download for a Hugging Face job
([feature page](../features/benchmark-hf-provider.md)). All are compiled into the program from
`P2P-AI-Nodes/Go/internal/benchprov/` and cannot be changed by a flag, a gateway or a model. Requested by the owner's
benchmark API rule (2026-12-22 07:24Z, plan row NBS-41); all entries were added 2026-12-22.

## 1. Download hosts (`hfRedirectHosts` in `hf.go`)

Format: exact host names, compared with the whole host part of the address, so ports and look-alike names never match.
Requests always start at `https://huggingface.co`.

| Host | Why it is there | How it was checked |
|---|---|---|
| `huggingface.co` | The fixed start. Small files answer 307 to `/api/resolve-cache/models/<repo>/<commit>/<file>` on the same host; only that exact path is followed | Live 2026-12-22 |
| `us.aws.cdn.hf.co` | Serves LFS files (all weights). Accepted only for files that have a SHA-256 | Live 2026-12-22 |

**The check (2026-12-22, from one cloud machine in the United States):** a 16-byte ranged GET, with redirects shown, on
the smallest and largest LFS `.safetensors`, `.gguf`, `.json` or `.txt` file of 19 public repos (from
`stas/tiny-random-llama-2` to `deepseek-ai/DeepSeek-V3`, `openai-community/gpt2` and `TheBloke/TinyLlama-1.1B-Chat-v1.0-GGUF`):
38 of 38 requests (repos with one such file were asked twice) went `302` to `us.aws.cdn.hf.co/xet-bridge-us/...`. Repeat for one file with:

```sh
curl -sS -r 0-15 -o /dev/null -D - https://huggingface.co/stas/tiny-random-llama-2/resolve/3579d71fd57e04f5a364d824d3a2ec3e913dbb67/model.safetensors \
  | grep -iE '^(HTTP|location)' | cut -d'?' -f1
```

**Known but not listed**, because no download was redirected there during the check: `cas-bridge.xethub.hf.co`,
`cdn-lfs.hf.co`, `cdn-lfs-us-1.hf.co` (hosts that exist and answer; the first and last are named in Hugging Face forum
posts from 2025 and 2026) and `us.gcp.cdn.hf.co` (exists; its use is not known). No official Hugging Face list of these
hosts was found. Providers in other regions may be sent elsewhere; that fails closed and the log names the host.

## 2. Files that are fetched

Weights: names ending in `.safetensors` or `.gguf`, each with a SHA-256 in the lease **and** in Hugging Face's list.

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

- **Hosts:** repeat the live check from the place that was refused, confirm that the name belongs to Hugging Face, add
  the line with the date here, in `hf.go` and in `TestHFProductionHosts`. Never add a wildcard.
- **Files:** only text formats that no program executes; say why in the table.
- **Licences:** change nexus-engine's registry first, then copy the file and update the digest in the test and here.
- A maintainer other than the author approves; add a line to the security log.

## Risks of a wrong entry

A host that is not Hugging Face's learns which models a provider fetches, and could keep a connection busy; it still
cannot pass off other weights, because of the SHA-256. A code or pickle format in the file list could run code on the
provider's machine (CWE-502). A licence accepted by mistake makes providers run a model its owner did not allow.
