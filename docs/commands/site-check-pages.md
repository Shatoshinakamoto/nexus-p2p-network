# `site/tools/check-pages.mjs`: check the hand-written pages

*Page added 2026-12-22. Feature: [features/site-pages.md](../features/site-pages.md).*

## Purpose

Checks the pages in `site/content/` (not the lab pages, which are generated): wording, boxes, links, and that every
command, option, route, script and environment variable on a page exists in this repository. With `--only` the page is
also rendered as a trial, so that a broken link or an unknown fact shows up at once.
`node site/tools/check.mjs` runs the same text rules for all pages (kind `pages`).

Required privileges: none. It writes nothing and opens no network connection. It needs the packages of the site builder
(`cd site/tools && npm ci --ignore-scripts`, once).

## Synopsis

```text
node site/tools/check-pages.mjs [--only <section>/<id>] [--json]
```

| Flag | Argument | Default | What it does | Security note |
|---|---|---|---|---|
| `--only` | `<section>/<id>`: lower-case letters, digits and dashes, for example `learn/glossary` | all pages | Checks one page and renders it as a trial. An unknown page is a problem | The value must match a fixed pattern, so it is never a path outside the folder (CWE-22) |
| `--json` | none | off | Prints `{"checked": [...], "problems": [{"file", "msg"}]}` | Messages quote at most the word that was refused |

There are no short forms and no dangerous flags. Environment variables read: none.

| Exit code | Meaning |
|---|---|
| 0 | No problems |
| 1 | At least one problem |
| 2 | Wrong usage |

## What it refuses

| Rule | Why |
|---|---|
| A Go program, or an option of one, that is not in the source of `P2P-AI-Gateways/Go` or `P2P-AI-Nodes/Go` | The options are read from the `flag` calls of the program, so a renamed option stops the check |
| `GET /path` (or another method) that no server answers | Older pages named routes that do not exist |
| An npm script, a script file or an environment variable (`GATEWAY_...`, `P2P_...`) that is not there. `P2P_KEY` is allowed: the pages use it for the reader's own key | Same reason |
| A guide without `:::plain` or `:::honest`, without a status, or (section `learn`) without a link to a source file | A reader must see what was tested and where the code is |
| Wording that promises too much, claims of certification, long dashes, plan row ids outside code marks | The pages describe what was measured |
| A private project name, an address that is not this computer or reserved for examples, a value that looks like a key | CWE-200, CWE-798 |
| More than 2,200 words, or more than 128 KiB | Split the page (CWE-400) |

The address 169.254.169.254 is allowed: it is the well-known metadata address of cloud machines, and the pages explain
that several parts of the network refuse it.

## Examples

```sh
# Basic: all pages
node site/tools/check-pages.mjs

# Common: the page you are writing
node site/tools/check-pages.mjs --only learn/glossary

# Advanced: a list of files with problems, for a script
node site/tools/check-pages.mjs --json | node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>console.log([...new Set(JSON.parse(s).problems.map(p=>p.file))].join("\n")))'

# The tests of the rules
node --test site/tools/page-checks.test.mjs
```
