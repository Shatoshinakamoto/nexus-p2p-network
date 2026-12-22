# Node to gateway TLS (C++ and Rust nodes)

## 1. Overview
All five nodes speak https to the gateway with chain and host-name verification always on, and accept the same
optional `tls{...}` block (NODE-SPEC section 10): a CA file, a client certificate for mutual TLS, and a SHA-256 pin of
the gateway's leaf certificate. Signed commands (Ed25519 envelopes) are unchanged and are still verified on top of TLS.

The Python, TypeScript and Go nodes had this from the start. This page covers the two that were added later:

* **C++ node** (`P2P-AI-Nodes/CPP`, 2026-11-02). Before, it accepted only plain HTTP and rejected every `tls.*` key.
* **Rust node** (`P2P-AI-Nodes/Rust`, 2026-11-08). Before, it spoke https with the built-in roots only and rejected
  every `tls.*` key, so mTLS needed a sidecar.

## 2. How it works
```mermaid
flowchart LR
  cfg["node.json tls{...}"] --> parse["config: validate + normalise pin + resolve paths"]
  parse --> client["gateway HTTP client"]
  client -->|"TLS >= 1.2, SNI"| gw["Gateway https"]
  gw --> verify{"verifier"}
  verify -->|"chain OK, SAN matches host, then pin matches"| ok["request proceeds"]
  verify -->|"any check fails"| fail["handshake aborted, request never sent"]
```

Both nodes do the same four things:

1. The config loader reads `tls`, rejects any value that is not a string, normalises `pin_sha256` (`AB:CD:...` becomes
   64 lowercase hex characters) and resolves relative paths next to `node.json`.
2. With `ca_file` set, those certificates replace the system or built-in roots. Without it, the defaults are used.
3. With `client_cert_file` set, the node presents that certificate. The key comes from `client_key_file`, or from the
   certificate file itself when `client_key_file` is empty (as in the Go node).
4. With `pin_sha256` set, the leaf certificate's SHA-256 must also match. The pin is checked after the chain and host
   name, never instead of them.

### C++
* `src/config.cpp` parses `tls`. `src/http.cpp` builds an `httplib::Client` with OpenSSL. It loads the client
  certificate and key, and the CA file replaces the system store when one is set.
* It installs a session verifier that checks only the pin. That verifier returns `NoDecisionMade` (or
  `CertificateRejected` on a pin mismatch), so httplib's built-in chain and host-name/IP verification always run as
  well (cpp-httplib 0.62 semantics).
* CMake option `P2PNODE_TLS` compiles this in with `CPPHTTPLIB_OPENSSL_SUPPORT`. Default ON on Linux and macOS. On Windows/MinGW (since 2026-11-23) it is ON when CMake finds OpenSSL >= 3.0's static libraries (MSYS2 `mingw-w64-x86_64-openssl`) and OFF with a message when not; the binary links OpenSSL statically, so no libssl DLL is ever loaded from `PATH` (CWE-427). Without `tls.ca_file` the Windows build also checks the chain through the Windows certificate store (Schannel); with a `ca_file`, OpenSSL alone checks it against that file.

### Rust
* `src/config.rs` parses `tls` into `tls::TlsSettings`. `config::load` resolves the paths.
* `src/tls.rs` `client_config()` builds a `rustls::ClientConfig` with the ring provider. The roots are
  `webpki-roots` (Mozilla) or the PEM certificates in `ca_file`. The protocol versions are TLS 1.3 and 1.2.
* Without a pin it uses rustls' `WebPkiServerVerifier` as is. With a pin it wraps that verifier in `PinnedVerifier`,
  which runs the full WebPKI check first and then compares the leaf hash in constant time. rustls calls any custom
  verifier "dangerous"; this one only adds a check.
* `src/http.rs` `Client::new_gateway()` hands that config to ureq. With no `tls` settings it is the same client as
  before. `src/node.rs` uses it for every gateway request, so a bad file stops the node at start.
* Redirects are never followed (`redirects(0)` on every client) and a 3xx answer is an error, so a response can't
  send the node's signed requests to another host.

## 3. How it is secure
| Threat | Control | Reference |
|---|---|---|
| Eavesdropping or tampering | https, TLS 1.2 minimum, TLS 1.3 preferred; rustls offers only AEAD cipher suites | CWE-319, NIST SC-8, SC-13, SP 800-52r2 |
| Fake gateway, untrusted issuer | C++: `SSL_get_verify_result == X509_V_OK`. Rust: WebPKI chain to the CA file or Mozilla roots, validity dates | CWE-295 |
| Valid certificate for another host | C++: `X509_check_host` (no partial wildcards) or `X509_check_ip_asc` for IP literals. Rust: WebPKI SAN match for DNS names and IP addresses | CWE-297 |
| Compromised or misissued CA | Optional `pin_sha256` over the leaf DER, compared in constant time. It is checked in addition to the chain, never instead | CWE-295, CWE-208 |
| Outage at certificate rotation, tempting operators to drop the pin | Up to four pins (current plus backups); any one must match. A malformed entry or a fifth pin is a config error, never "no pin" | CWE-295, CWE-20, NIST SC-17 |
| A reused HTTPS connection skipping the pin (TypeScript) | The TypeScript node checks the pin on every request: at once on a kept-alive socket, after the handshake on a new one (before 2026-11-12 only new sockets were checked) | CWE-295 |
| Node impersonation at the gateway | Optional client certificate (mTLS) | CWE-287, NIST IA-3 |
| Silent misconfiguration | `tls.*` with an `http://` gateway is rejected, as are a non-string value, a bad pin, a key without a certificate, unreadable or empty PEM files, a key that does not match the certificate, and (C++) https on a no-TLS build | fail closed, ASVS V1.14 |
| Redirect to another host | C++ `set_follow_location(false)`; Rust `redirects(0)` | CWE-601 |
| Disabling verification | No insecure option exists in either node | CWE-295 |
| Test keys leaking into the repo | Rust tests generate a fresh CA and keys per run with `rcgen`; nothing is committed | CWE-798 |

Following these references does not by itself make the project compliant; that needs a formal assessment.

## 4. How to use it
Build the C++ node (Linux and macOS have TLS by default):
```
sudo apt-get install -y libssl-dev            # or: dnf install openssl-devel
cmake -S P2P-AI-Nodes/CPP -B build -G Ninja   # -DP2PNODE_TLS=OFF for a plain-HTTP build
cmake --build build && ctest --test-dir build --output-on-failure
```
On Windows, in an MSYS2 MINGW64 shell (since 2026-11-23):
```
pacman -S --needed mingw-w64-x86_64-gcc mingw-w64-x86_64-cmake mingw-w64-x86_64-ninja mingw-w64-x86_64-openssl
cmake -S P2P-AI-Nodes/CPP -B build -G Ninja   # prints "p2pnode: TLS enabled (OpenSSL 3.x)"
cmake --build build && ctest --test-dir build --output-on-failure
```
Keep MSYS2's OpenSSL patched (`pacman -Syu`) and rebuild the node after an OpenSSL update, because it is linked in.

The Rust node needs nothing extra: `cargo build --release` in `P2P-AI-Nodes/Rust` (rustls is pure Rust plus ring).

Config (`node.json`, see `P2P-AI-Nodes/spec/NODE-SPEC.md` section 10). The same block works for every node:
```json
{
  "node_name": "node-1",
  "gateway_url": "https://gateway.example:8443",
  "gateway_id": "gw-1",
  "gateway_public_key_hex": "<64 hex characters from the gateway operator>",
  "tls": {
    "ca_file": "gateway-ca.pem",
    "client_cert_file": "node-1.pem",
    "client_key_file": "node-1.key",
    "pin_sha256": ""
  }
}
```
Every key in `tls` is optional, and an empty string means "not set". For local testing without TLS, use
`"gateway_url": "http://127.0.0.1:8080"` and leave out the `tls` block, because `tls.*` on an `http://` URL is a config
error.

Get a pin value with `openssl x509 -in gateway.pem -outform DER | openssl dgst -sha256`. That gives the leaf
certificate hash, the same value every node uses. The colon form printed by `openssl x509 -fingerprint -sha256` works
too.

### Backup pins and certificate rotation
`pin_sha256` takes up to four pins separated by commas (added 2026-11-12 in all five nodes, the container entrypoint
and both installers). The leaf certificate must match one of them. List the current certificate first and the next one
after it, so a rotation needs no change on the nodes at the moment the gateway switches:

1. Make the next certificate (or its key pair and CSR) ahead of time and compute its pin.
2. Give the nodes both pins: `"pin_sha256": "<current pin>,<next pin>"` (or
   `P2P_NODE_TLS_PIN_SHA256=<current>,<next>`, or `setup.sh --pin <current>,<next>`).
3. Switch the gateway to the next certificate. Nodes keep connecting, because the new leaf is the backup pin.
4. Later, drop the old pin and add the pin of the certificate after that.

A backup pin only helps if its certificate's private key is kept as safe as the live one; a leaked backup key can
impersonate the gateway to every node that lists it. Remove a pin as soon as its certificate is retired.

### Gateway certificate renewal without a restart
The Go gateway re-checks `GATEWAY_TLS_CERT` and `GATEWAY_TLS_KEY` at most every 10 seconds, from the TLS handshake
(added 2026-11-14). When either file's modification time or size changed it loads the new pair, and the next new
connection gets the new certificate on all three TLS listeners (API, node port, federation hub member port). Open
connections keep the certificate they started with. So short-lived certificates (ACME, cert-manager, an internal CA
with 24-hour certificates) work: let the renewal tool replace both files, and nothing needs a restart.

* Replace the key before or together with the certificate. A pair that does not match (or bad PEM) is refused: the
  gateway keeps serving the last good pair and logs `tls certificate reload failed, keeping the current one` once per
  change. It tries again when a file changes again.
* A file missing for a moment (a tool deleting and writing it) keeps the current pair in service.

### Why nodes do not check CRL or OCSP
Decided 2026-11-17 (security to-do sweep): nodes do not fetch CRLs or ask OCSP responders about the gateway
certificate. Revocation is handled by the two controls above instead:

* **Pins:** a node that pins the gateway trusts only the listed leaf certificates. Revoking one means removing its pin
  from the node's `tls.pin_sha256`, which takes effect at once and needs no network lookup. This is stricter than CRL
  checking, which a node could skip whenever the CRL server cannot be reached.
* **Short-lived certificates:** with ACME or an internal CA issuing certificates of a few days or less, a stolen key
  stops working when its certificate expires. The Go gateway loads renewed files without a restart.
* OCSP would not help with public certificates: Let's Encrypt shut down its OCSP service on 2025-08-06 and publishes
  CRLs only ([announcement](https://letsencrypt.org/2025/08/06/ocsp-service-has-reached-end-of-life/)).
* CRL checking in five node languages would add a network fetch on each node to a server the operator does not
  control, and a choice between failing open (no protection) and failing closed (nodes stop when the CRL server is down).

Recommended: certificates valid for 7 days or less, renewed automatically, and pins on nodes that reach the gateway
over the public internet. NIST SP 800-52 Rev. 2 recommends revocation checking for TLS clients; this design replaces it
with pinning and short lifetimes. That is recorded as an accepted risk in the security log.
* Every load logs `tls certificate loaded|reloaded (subject=... not_after=...)`; no key material is logged.
* The first load at start must succeed, or the listener does not start (fail closed).
* Nodes that pin the gateway need the new certificate's pin first (see the backup pins above). Nodes that trust the CA
  (`ca_file`) need nothing.

Keep `client_key_file` readable only by the account that runs the node (`chmod 600` on Linux and macOS).

## 5. Dependencies
| Name | Version | Purpose | CVE status |
|---|---|---|---|
| cpp-httplib (C++) | 0.62.0 (2026-10-18), single `httplib.h` pinned by SHA-256 in CMakeLists.txt | HTTP(S) client, loopback status server, test server | Upgraded from 0.18.3 on 2026-11-02. Upstream commits since 0.18.3 include fixes for HTTP response splitting, request smuggling, CRLF injection, and stack and arithmetic overflows. No live OSV or NVD lookup was possible from the sandbox. Verify with `osv-scanner` or the GitHub advisory database. |
| OpenSSL (C++) | system, >= 3.0; on Windows MSYS2 `mingw-w64-x86_64-openssl`, linked statically | TLS, X.509 | OS-managed. Keep it patched via RHSA or USN, or `pacman -Syu` on MSYS2 (then rebuild). The PC run records the exact version. |
| rustls (Rust) | 0.23.46 (`Cargo.lock`), features `ring`, `std`, `tls12`, `logging` | TLS client and verifier. It was already in the build through ureq; it is now a direct dependency with the same features, so there is still one TLS stack | `cargo audit` 0.22.2 on 2026-11-08, RustSec database commit 309392b (2026-11-06), 1422 advisories: no findings for the 139 crates in `Cargo.lock`. |
| webpki-roots (Rust) | 1.0.11 | Mozilla root certificates when `ca_file` is not set (the same data ureq already used) | Same `cargo audit` run: no findings. |
| rcgen (Rust, dev only) | 0.14.10, `ring` backend | Generates the throwaway CA, server and client certificates in `tests/tls.rs` | Same `cargo audit` run: no findings. Not part of the release binary. |

## 6. Limitations and known risks
* Windows/MinGW C++ builds have TLS only when built with a static OpenSSL (MSYS2 `mingw-w64-x86_64-openssl`); a build
  without it prints "building without TLS" and rejects `https` and `tls.*` at config load. OpenSSL is linked in, so
  an OpenSSL security update needs a rebuild of the node. The Rust node has TLS on every platform.
* No CRL or OCSP checking for the gateway certificate in any node, by decision (accepted risk, see
  [Why nodes do not check CRL or OCSP](#why-nodes-do-not-check-crl-or-ocsp)). Use short-lived certificates or the pin.
  A revoked certificate stays accepted by a node that pins it until its pin is removed from the node's list, and by an
  unpinned node until it expires.
* Pins cover the leaf certificate, not its public key, so a renewed certificate with the same key still needs a new
  pin. Up to four pins (current plus three backups).
* The Rust node's `ca_file` replaces the Mozilla roots; it does not add to them. Put every CA the gateway may use in the
  file.
* Rust uses rustls with the ring provider, which is not a FIPS 140-3 validated module. A FIPS deployment needs the
  rustls `aws-lc-rs` FIPS provider or a validated TLS sidecar.
* Ollama stays on loopback `http://` by design (see NODE-SPEC 10.1 for `ollama_url`).

## 7. Troubleshooting
| Error | Fix |
|---|---|
| `gateway_url is https:// but this build has no TLS` (C++) | Install the OpenSSL dev package and reconfigure with `-DP2PNODE_TLS=ON`. |
| `tls.* is set but gateway_url is not https://` | Use an `https://` URL, or remove the `tls` block. |
| `cannot read TLS file: ...` (C++) or `cannot read TLS file tls.ca_file` (Rust) | Check the path. Relative paths resolve next to `node.json`. |
| `tls.ca_file holds no certificate` (Rust) | The file has no `-----BEGIN CERTIFICATE-----` block. Use PEM, not DER. |
| `tls: cannot read a private key from tls.client_key_file` (Rust) | Point `client_key_file` at the PEM key, or put the key in the certificate file. |
| `tls: client certificate and key do not match or are unusable` (Rust) | The key belongs to another certificate. |
| `tls.pin_sha256 must be a 32-byte SHA-256 hex digest` (or `..., or several separated by commas`) | Use the 64-hex-character SHA-256 of the leaf DER (colons allowed); for backups, separate the pins with commas and leave no empty entry (no trailing comma). |
| `tls.pin_sha256 holds at most 4 pins` | Remove retired pins; keep the current certificate and at most three backups. |
| `SSL server verification failed` at register (C++), or `invalid peer certificate: UnknownIssuer` / `certificate not valid for name` (Rust) | The CA does not issue the gateway certificate, the host name or IP is not in its SAN, or the certificate has expired. |
| `certificate pin mismatch` (Rust) | The gateway certificate changed. Update the pin together with the new certificate. |
| Go node: `tls: refused gateway certificate host=... reason=<reason> served_leaf_sha256=... hint="..."` | Added 2026-12-12 after the PC run found the Go node silent on a refused certificate. Reasons: `unknown_ca_no_ca_file` (no `tls.ca_file`, only system roots trusted: set it), `unknown_ca` (the file's CA did not sign the gateway certificate), `host_name_mismatch`, `expired_or_not_yet_valid`, `bad_issuer`, `wrong_key_usage`, `pin_mismatch` (compare `served_leaf_sha256` with your `tls.pin_sha256`). Logged at most once per gateway and reason every 5 minutes; no pins, file paths or keys are logged (CWE-532, CWE-117). Code: `P2P-AI-Nodes/Go/internal/node/tls_reject_log.go`. |
| `received fatal alert: CertificateRequired` or `UnknownCA` (Rust) | The gateway requires mTLS. Set `client_cert_file` to a certificate from the client CA the gateway trusts. |

## 8. Test evidence
* 2026-11-23, C++ node with TLS on Windows (MSYS2 g++ 16.2.0, OpenSSL 3.6.5 linked statically): configure printed "p2pnode: TLS enabled (OpenSSL 3.6.5)" and `ctest` passed in [run 1](../../HistoryTest/runs/2026-11-23_050728Z_security_2f057d8/RUN.md); the test binary run directly passed 158 of 158 tests, including the 8 TLS tests (trusted CA, untrusted CA and wrong host rejected, pin, backup pins, client certificate, missing file, config rules), and `p2pnode.exe` imports only Windows system DLLs, no libssl: [run 2](../../HistoryTest/runs/2026-11-23_051732Z_security_3a1e4e0/RUN.md). Earlier runs for Linux, macOS and the Rust node are in the CHANGELOG entries of 2026-11-02 and 2026-11-12.
