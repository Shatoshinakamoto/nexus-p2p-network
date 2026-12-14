# `scripts/testdata/offline-lab-target/app.py` — the offline-lab e2e target fixture

## What it is and where it lives

`scripts/testdata/offline-lab-target/app.py` is a tiny, **intentionally vulnerable** HTTP app used as the "user's own
code" that the ARTEX offline-lab end-to-end check ([commands/offline-lab-artex-e2e.md](../commands/offline-lab-artex-e2e.md))
uploads and has the lab review inside a sealed no-network container. It is read by `scripts/offline_lab_artex_e2e.py`
and, at run time, by ARTEX inside the lab. It is **test input for a security tool**, not product code.

It ships in **no** image, package or installer (it lives under `scripts/testdata/`), and nothing product reads it.

## Planted weaknesses (why each line is there)

Every weakness is planted **on purpose**, dated with this fixture's addition (2026-12-13), so the scanner/ARTEX has
something real to find:

| Endpoint | Weakness | Why it is here |
|---|---|---|
| `GET /user?id=` | **CWE-89** SQL injection — query built by string concatenation | Give ARTEX/`static` review a classic injectable sink to detect |
| `GET /ping?host=` | **CWE-78** OS command injection — value passed to `shell=True` | A second, different sink so a run that finds only one still shows breadth |
| `API_KEY` constant | **CWE-798** hard-coded credential (a **fake** AWS-style key, shape only) | Exercise the secret/credential detection and the report's secret **redaction** (CWE-532) |

The `API_KEY` value is `AKIAIOSFODNN7EXAMPLE` — the well-known AWS documentation example, never a real credential.

## Safety

- **SECURITY-WARNING:** do not copy any of this into real code, and do not run it outside the sealed lab container.
  It is safe to run only because the lab has **no network** (NIST SC-7) and the pre/post egress **canaries** are the
  backstop — the app has nothing to reach.
- Standard library only (`http.server`, `sqlite3`, `subprocess`), so the lab image needs no extra dependency.

## How to change it

Add or change a planted weakness only to broaden what the e2e exercises; keep each one commented with its CWE and
keep secrets fake. Approve changes the way any test fixture change is approved (code review). Do not add a real
network call or a real secret.
