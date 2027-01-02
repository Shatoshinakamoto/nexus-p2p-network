# Go client library and CLI (`p2pai`)

## 1. Overview
`P2P-AI-Clients/Go` is the first client SDK of the network (MASTER-TODO "Clients: CLI, SDKs (Go, then TypeScript and
Python)"). It has two parts:

* the library `github.com/shatoshinakamoto/p2p-ai-clients/go/p2pai`, which applications import to call a gateway, and
* the command-line client `p2pai` ([commands/p2pai.md](../commands/p2pai.md)), built on the library.

Before it, a program had to speak HTTP to the gateway itself (or use an OpenAI client, which knows nothing of files,
projects, usage or sandbox runs) and get the transport rules right on its own. The library puts those rules in one
place: https, verified certificates, no redirects, bounded answers, and errors that never hold the key.

What it covers (version 0.1.0):

| Area | Methods | Gateway routes |
|---|---|---|
| Health and models | `Health`, `Models`, `Model` | `GET /health`, `GET /v1/models`, `GET /v1/models/{id}` |
| Chat | `Chat`, `ChatStream` (with `Next`, `Chunk`, `Err`, `Close`) | `POST /v1/chat/completions` (JSON or SSE) |
| Embeddings | `Embeddings` | `POST /v1/embeddings` |
| Usage and jobs | `Usage`, `Job` | `GET /v1/usage`, `GET /v1/jobs/{id}` |
| Files | `UploadFile`, `Files`, `File`, `DownloadFile`, `DeleteFile` | `/v1/files`, `/v1/files/{id}`, `/v1/files/{id}/content` |
| Projects | `CreateProject`, `Projects`, `Project`, `DeleteProject` | `/v1/projects`, `/v1/projects/{id}` |
| Sandbox runs | `Run` | `POST /v1/runs` ([sandbox-runner.md](sandbox-runner.md)) |
| Training board | `Training`, `PostTrainingRecord`, `TrainingRecords`, `TrainingRecordBytes`, `DeleteTrainingRecord`, `UploadTrainingFile`, `DownloadTrainingFile`, `TrainingDemand`; `ValidContentID`, `ContentID` | `/v1/training/*` ([training-board.md](training-board.md)). Fetched records and named files are checked against their content id |
| Anything else | `Raw` | any clean `/v1/...` path |

## 2. How it works
```mermaid
flowchart LR
  app[Application or p2pai CLI] -->|p2pai.New: URL, key, Options| c[Client]
  c -->|checks: https or loopback, key format, id allow-list| c
  c -->|HTTPS, TLS 1.2+, Bearer key, no redirects| gw[Gateway]
  gw -->|JSON, or SSE for a stream| c
  c -->|bounded read, typed result or *APIError| app
```

* `New` checks the URL, key and options before any connection and builds an `http.Client` with its own transport:
  TLS 1.2 or newer, the system roots or a CA file, dial and handshake timeouts, and a redirect policy that never
  follows.
* Every call adds `Authorization: Bearer <key>`, a `User-Agent` (`p2pai-go/0.1.0`, optionally prefixed by the
  application's own) and, when `Options.Trust` is set, `X-P2P-Trust`.
* Calls that are not streams run under `Options.Timeout` (default 5 minutes) unless the caller's context already has
  a deadline. A JSON answer is read up to `Options.MaxResponseBytes` (16 MiB); a larger one is an error, not a cut.
* A non-2xx answer becomes `*p2pai.APIError` with the status, the gateway's `code`, `type` and `message`, the
  `X-Request-Id` and `Retry-After`. Both the current `{"error":{...}}` and the older `{"error":"text"}` forms are read.
* `ChatStream` reads the SSE stream line by line (each line at most 1 MiB), skips `:` comment lines (the gateway's
  `: p2p` progress lines) and other SSE fields, returns each `data:` chunk, ends cleanly at `data: [DONE]`, ends with an
  `*APIError` on an `error` event, and reports `io.ErrUnexpectedEOF` when the connection ends without `[DONE]`.
* `UploadFile` streams a multipart body through a pipe, so the file is never held in memory.
* `DownloadFile` copies to the caller's writer up to `Options.MaxDownloadBytes` (1 GiB), checks the length against
  `Content-Length` and the SHA-256 against the gateway's `ETag` (the content hash).
* Request fields the library does not model go in `ChatRequest.Extra`; they can never override a typed field (model,
  messages, stream). Message content is a string, or a list of parts in `Message.Parts`.

## 3. How it is secure
Threat model: the library sits between an application (trusted) and the network and gateway answers (untrusted).
Assets: the API key, prompts and files. Attackers: someone on the network path, a hostile or compromised gateway, a
redirect to another host, and other local users (for the CLI).

| Threat | Control | Standard |
|---|---|---|
| Key and prompts read on the network | https required; plain http only to 127.0.0.0/8, ::1 or localhost; `AllowInsecureHTTP` is the only way around it and is marked DEV ONLY | CWE-319, NIST SC-8 |
| A forged gateway certificate | verification always on; there is no option to skip it; a CA file replaces the roots for a private CA | CWE-295, NIST SC-13 |
| Old TLS | `MinVersion: TLS 1.2`, Go's default AEAD suites; a test refuses a TLS 1.1 server | NIST SP 800-52r2, CWE-327 |
| The key sent to another URL by a redirect | redirects are never followed; a 3xx is an `*APIError` | CWE-601, CWE-200 |
| Header injection through the key or user agent | control characters, spaces and non-ASCII refused; at most 512 bytes | CWE-113, CWE-93 |
| Credentials or extra parts in the URL | user info, query and fragment refused in `New` | CWE-598 |
| Path injection through ids | file, project and job ids allow-listed (`[A-Za-z0-9_-]{1,128}`); model names allow-listed and path-escaped; `Raw` takes only a clean `/v1/...` path; nothing is sent for a bad id | CWE-22, CWE-74 |
| Memory exhaustion by a hostile answer | JSON answers capped, SSE lines capped, error bodies capped (64 KiB), downloads capped | CWE-400, CWE-770 |
| A cut or altered download | length and SHA-256 (ETag) checked; `ErrDigestMismatch` | CWE-345, CWE-354 |
| Log or terminal forgery by an error message | control characters removed from the gateway's message, code, type and request id | CWE-117, CWE-150 |
| The key in logs or errors | no exported field holds it; `String()` prints the URL only; no error includes it (tested) | CWE-532, CWE-209 |
| `Extra` used to change the model or turn on streaming | typed fields win over `Extra` | CWE-915 |

The CLI adds its own controls ([commands/p2pai.md](../commands/p2pai.md#security)).

## 4. How to use it
Install (inside the repository; the module is not published yet):

```sh
cd P2P-AI-Clients/Go
go build -o p2pai ./cmd/p2pai        # the CLI
go test -race ./...                   # the tests
```

In another module, use a `replace` directive to a checkout until the module is published:

```
require github.com/shatoshinakamoto/p2p-ai-clients/go v0.1.0
replace github.com/shatoshinakamoto/p2p-ai-clients/go => ../P2P-AI/P2P-AI-Clients/Go
```

Basic chat:

```go
key, _ := os.ReadFile(os.ExpandEnv("$HOME/.p2pai.key"))   // 0600 file; never hard-code a key (CWE-798)
c, err := p2pai.New("https://gateway.example:8080", strings.TrimSpace(string(key)), p2pai.Options{})
if err != nil { log.Fatal(err) }
r, err := c.Chat(ctx, p2pai.ChatRequest{Model: "qwen2.5:7b",
	Messages: []p2pai.Message{{Role: "user", Content: "Say hello"}}})
var ae *p2pai.APIError
if errors.As(err, &ae) && ae.Status == 429 { time.Sleep(time.Duration(ae.RetryAfter) * time.Second) }
fmt.Println(r.Text())
```

Streaming:

```go
s, err := c.ChatStream(ctx, p2pai.ChatRequest{Model: "qwen2.5:7b", Messages: msgs})
if err != nil { return err }
defer s.Close()
for s.Next() { fmt.Print(s.Chunk().Text()) }
if err := s.Err(); err != nil { return err }   // nil after [DONE]
```

A private CA, a higher trust level and an application user agent:

```go
c, err := p2pai.New(url, key, p2pai.Options{CAFile: "/etc/p2p/gateway-ca.pem", Trust: "private",
	UserAgent: "myapp/1.2", Timeout: 2 * time.Minute})
```

Files, projects and a sandbox run:

```go
f, err := c.UploadFile(ctx, "notes.txt", file, "")                 // returns the file record (id, sha256, state)
n, err := c.DownloadFile(ctx, f.ID, out)                           // checked against the gateway's SHA-256
p, err := c.CreateProject(ctx, "demo", "made from Go")
ev, err := c.Run(ctx, p2pai.RunRequest{Steps: []p2pai.RunStep{{Argv: []string{"python3", "-c", "print(1)"}}}, WallS: 60})
```

A route the library does not wrap yet:

```go
st, err := c.Raw(ctx, "GET", "/v1/projects/"+p.ID+"/workspace", nil, nil)
```

## 5. Dependencies
| Name | Version | Purpose | CVE check |
|---|---|---|---|
| Go standard library | the toolchain the module is built with (`go 1.27.0` minimum since 2026-11-12, so the CLI gets the toolchain's secure GODEBUG defaults instead of Go 1.22's; the repository pins Go 1.27.4 for releases) | HTTP, TLS, JSON, multipart | No third-party modules, so there is nothing to pin. `govulncheck` could not reach vuln.go.dev from the cloud session on 2026-11-12 (403); CI runs it on this module (`ci-cd.yml`). Standard-library advisories depend on the toolchain: build with a current patch release. |

## 6. Limitations and known risks
* Only the routes in the table above have typed methods; others go through `Raw`. Resumable uploads, artifacts,
  exports, workspaces, agent runs (with their SSE event log) and the Ollama-style routes are not wrapped yet.
* No automatic retries: a POST is not idempotent, so the caller decides (use `APIError.RetryAfter`).
* `ChatStream` has no idle timeout of its own; give it a context with a deadline when a stalled stream matters.
* `Options.HTTPClient` replaces the client's transport and redirect policy: whoever sets it is responsible for TLS
  verification and redirects (it exists for tests).
* `AllowInsecureHTTP` sends the key in clear text off loopback. **INSECURE — DEV ONLY.**
* The module is not yet published or tagged; use it from the checkout. TypeScript and Python clients are planned.
* Writing code with these controls does not by itself make a system compliant with any standard; formal compliance
  needs an assessment.

## 7. Troubleshooting
| Error | Cause and fix |
|---|---|
| `plain http is allowed only to a loopback gateway; use https` | The URL is `http://` to another host. Use the gateway's https URL; for a lab only, set `AllowInsecureHTTP` (DEV ONLY). |
| `x509: certificate signed by unknown authority` | The gateway uses a private CA. Pass its PEM file as `Options.CAFile`. |
| `the CA file holds no PEM certificate` | The file is not PEM (DER, or a key). Convert with `openssl x509 -inform der -in ca.der -out ca.pem`. |
| `gateway answered 302 ... redirect refused` | A proxy or load balancer redirects (often http to https, or a missing trailing path). Use the final URL. |
| `gateway answered 401 (unauthenticated)` | Wrong or revoked key. |
| `gateway answered 503 ... no eligible node` | No node serves the model at the requested trust level. Check `Models`, or lower `Trust`. |
| `the response is larger than MaxResponseBytes` | Raise `Options.MaxResponseBytes`, or page the list. |
| `p2pai: invalid id` | An id has characters ids never have (a path, a space). Nothing was sent. |
| `unexpected EOF` from `ChatStream` | The connection ended before `[DONE]`; the answer may be cut. Retry. |
