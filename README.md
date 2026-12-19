# ContextMax Audit — whole-repo security audit in one Savant call

**Built with [SubQ Savant](https://subq.ai) for the Contextmaxxing Competition**
(agent-workflow / coding-harness category).

Chunked RAG auditors see a few files at a time, so they structurally miss
the bugs that matter most: the auth check in one module, the unsafe sink in
another, the config flag in a third that silently disables both.
ContextMax uses Savant's **4M-token context** to audit the repository the
way a human reviewer wishes they could — **all of it, at once, in a single
call** — then machine-verifies every citation before reporting.

## How it works

1. **Pack** — every text source file is collected (vendored/build dirs and
   binaries skipped), line-numbered, hashed (SHA-256 manifest), and packed
   into one prompt. The CLI prints the token estimate and refuses repos
   that exceed the single-call budget instead of silently truncating.
2. **Audit** — one `subq-savant-latest` chat completion with a system
   prompt that prioritises *cross-file* flaws: broken access control
   between route and handler, untrusted-source → dangerous-sink flows
   across modules, config states that disable controls. Output is strict
   JSON findings with exact `file:line` evidence and verbatim quotes.
3. **Verify** — a deterministic citation gate re-checks every quote
   against the real source at the cited lines. Findings whose citations
   don't verify are **dropped and counted**, never displayed. This turns
   "the model said so" into evidence a maintainer can click through.
4. **Report** — severity-sorted Markdown + JSON with trace, impact, and fix
   per finding.

## Run it

```bash
export SUBQ_API_KEY=...        # subq.ai console; Savant free during contest
python3 contextmax.py audit ./your-repo --out report.md

# offline demo on the bundled intentionally-vulnerable sample app:
python3 contextmax.py audit ./sample_app --mock --out demo/report.md
python3 -m unittest discover tests -v
```

No dependencies beyond Python 3.10+ stdlib.

## Demo

`sample_app/` is a tiny intentionally-vulnerable app whose worst bug is
invisible per-file: `routes.export_all` is admin-gated, but the gate is
`settings.DEBUG or require_admin(...)`, and `settings.py` derives `DEBUG`
from the existence of `/tmp/app-debug` — a world-writable path. Only a
whole-repo read connects those two lines. See `demo/report.md` (offline mock)
and `demo/report-live.md` — a real `subq-savant-latest` run on 19 Dec 2026
(832 prompt / 7,708 completion tokens) that returned 3 citation-verified
findings, including the cross-file DEBUG bypass and a cookie-prefix auth flaw.

## Why Savant / long context

A 500k-line monorepo packs to roughly 2–3M tokens — inside Savant's 4M
window, far outside chunked-retrieval auditors. One call also means one
consistent threat model across the whole codebase, no retrieval misses,
and citations that span files. The citation gate then removes the usual
long-context failure mode (confident, wrong line numbers) deterministically.

## Limits

- Single-call budget guard: repos over ~3.97M packed tokens must be split
  by package (the CLI says so instead of truncating).
- Findings are model-generated; the gate verifies citations, not severity
  judgement. Treat output as a prioritised review queue.
