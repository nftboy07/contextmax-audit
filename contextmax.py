#!/usr/bin/env python3
"""ContextMax Audit — whole-repo security audit in ONE long-context call.

Built with SubQ Savant (subq-savant-latest, 4M-token context) for the
SubQ Contextmaxxing Competition.

Why long context matters: classic RAG/chunked auditors only ever see a few
files at a time, so cross-file bugs (auth check in one module, unsafe sink
in another, config flag in a third) are invisible to them. ContextMax packs
the ENTIRE repository — every source file, line-numbered, with a SHA-256
manifest — into a single Savant prompt, asks for structured findings with
exact file:line citations, then DETERMINISTICALLY verifies every citation
against the real source before reporting. Hallucinated citations are
dropped and counted, never shown as findings.

Usage:
  export SUBQ_API_KEY=...            # from subq.ai console
  python3 contextmax.py audit ./my-repo --out report.md
  python3 contextmax.py audit ./sample_app --mock --out demo/report.md
  python3 contextmax.py pack  ./my-repo            # stats only, no API call
"""
import argparse, hashlib, json, os, re, sys, urllib.request
from pathlib import Path

API_BASE = os.environ.get("SUBQ_API_BASE", "https://api.subq.ai/v1")
MODEL = os.environ.get("SUBQ_MODEL", "subq-savant-latest")
CONTEXT_TOKENS = 4_000_000          # Savant context window
RESERVE_TOKENS = 32_000             # prompt scaffolding + output headroom

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist",
             "build", "target", ".next", "vendor", ".idea", ".vscode"}
TEXT_EXT = {".py", ".js", ".ts", ".tsx", ".jsx", ".go", ".rs", ".java", ".c",
            ".h", ".cpp", ".hpp", ".rb", ".php", ".sol", ".sh", ".sql", ".md",
            ".txt", ".json", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".env.example"}
MAX_FILE_BYTES = 2_000_000

SYSTEM = """You are a senior application-security auditor. You are given an
ENTIRE repository in one context: every file, line-numbered. Audit it as a
whole system. Prioritise CROSS-FILE flaws that per-file review misses:
auth/authorization gaps between route and handler, data flowing from an
untrusted source in one file to a dangerous sink in another, config or
feature-flag states that silently disable a control, and trust-boundary
mistakes spanning modules. Also report serious single-file flaws.

Rules:
- Every finding MUST cite exact evidence: file path, start/end line numbers
  as shown in the line-numbered source, and a verbatim quote of the cited
  line(s). Citations are machine-verified; wrong citations are discarded.
- Only report flaws you can trace in the provided code. No speculation.
- Severity: critical | high | medium | low.
Reply with ONLY a JSON object, no prose:
{"findings":[{"title":str,"severity":str,"category":str,
 "evidence":[{"file":str,"line_start":int,"line_end":int,"quote":str}],
 "trace":str,"impact":str,"fix":str}]}
"trace" explains the cross-file data/control flow step by step."""


def collect(root: Path):
    files = []
    for p in sorted(root.rglob("*")):
        if any(part in SKIP_DIRS for part in p.parts):
            continue
        if not p.is_file() or p.suffix.lower() not in TEXT_EXT:
            continue
        if p.stat().st_size > MAX_FILE_BYTES:
            continue
        try:
            text = p.read_text(encoding="utf-8", errors="strict")
        except (UnicodeDecodeError, OSError):
            continue
        files.append((str(p.relative_to(root)), text))
    return files


def pack(files):
    """Line-numbered whole-repo pack + manifest. Returns (prompt, manifest)."""
    manifest, chunks = [], []
    for rel, text in files:
        lines = text.splitlines()
        manifest.append({"file": rel, "lines": len(lines),
                         "sha256": hashlib.sha256(text.encode()).hexdigest()[:16]})
        numbered = "\n".join(f"{i+1:>6}| {ln}" for i, ln in enumerate(lines))
        chunks.append(f"\n===== FILE: {rel} ({len(lines)} lines) =====\n{numbered}")
    header = "REPOSITORY MANIFEST\n" + "\n".join(
        f"- {m['file']}  {m['lines']} lines  sha256:{m['sha256']}" for m in manifest)
    return header + "\n" + "\n".join(chunks), manifest


def est_tokens(s: str) -> int:
    return max(1, len(s) // 4)  # conservative chars/4 estimate


def call_savant(prompt: str) -> dict:
    key = os.environ.get("SUBQ_API_KEY")
    if not key:
        sys.exit("SUBQ_API_KEY not set. Get a key at subq.ai (Savant is free "
                 "during the competition) or run with --mock for the demo.")
    body = json.dumps({"model": MODEL, "max_tokens": 16000, "messages": [
        {"role": "system", "content": SYSTEM},
        {"role": "user", "content": prompt}]}).encode()
    req = urllib.request.Request(API_BASE + "/chat/completions", data=body,
        headers={"Content-Type": "application/json",
                 "Authorization": f"Bearer {key}"}, method="POST")
    with urllib.request.urlopen(req, timeout=900) as r:
        return json.loads(r.read())


def parse_findings(content: str):
    m = re.search(r"\{.*\}", content, re.S)
    if not m:
        raise ValueError("model reply contained no JSON object")
    return json.loads(m.group(0)).get("findings", [])


def verify_citations(findings, files):
    """Deterministic gate: every cited quote must exist at the cited lines."""
    by_file = {rel: text.splitlines() for rel, text in files}
    kept, dropped = [], 0
    for f in findings:
        ok = bool(f.get("evidence"))
        for ev in f.get("evidence", []):
            lines = by_file.get(ev.get("file", ""))
            if lines is None:
                ok = False; break
            lo, hi = int(ev.get("line_start", 0)), int(ev.get("line_end", 0))
            if not (1 <= lo <= hi <= len(lines)):
                ok = False; break
            cited = "\n".join(lines[lo-1:hi])
            quote = (ev.get("quote") or "").strip()
            # quote must appear verbatim (whitespace-normalised) in cited span
            norm = lambda s: re.sub(r"\s+", " ", s).strip()
            if not quote or norm(quote) not in norm(cited):
                ok = False; break
        (kept if ok else []).append(f) if ok else None
        dropped += 0 if ok else 1
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    kept.sort(key=lambda f: order.get(f.get("severity", "low"), 4))
    return kept, dropped


def render(findings, manifest, meta, dropped):
    out = [f"# ContextMax Audit Report\n",
           f"- Engine: SubQ Savant (`{meta['model']}`), single whole-repo call",
           f"- Files audited: {len(manifest)} · packed prompt ≈ {meta['prompt_tokens']:,} tokens "
           f"of {CONTEXT_TOKENS:,} context",
           f"- Findings: {len(findings)} citation-verified · {dropped} dropped "
           f"(citation failed verification)\n"]
    for i, f in enumerate(findings, 1):
        out.append(f"## {i}. [{f.get('severity','?').upper()}] {f.get('title','')}")
        out.append(f"Category: {f.get('category','')}\n")
        for ev in f.get("evidence", []):
            out.append(f"- `{ev['file']}:{ev['line_start']}-{ev['line_end']}` — `{ev['quote'].strip()}`")
        out.append(f"\n**Trace:** {f.get('trace','')}\n")
        out.append(f"**Impact:** {f.get('impact','')}\n")
        out.append(f"**Fix:** {f.get('fix','')}\n")
    out.append("---\nBuilt with SubQ Savant for the Contextmaxxing Competition. "
               "Every citation above was machine-verified against source.")
    return "\n".join(out)


MOCK_FINDINGS = {"findings": [
    {"title": "Admin export reachable without auth when DEBUG flag file present",
     "severity": "critical", "category": "broken-access-control",
     "evidence": [
       {"file": "routes.py", "line_start": 14, "line_end": 14,
        "quote": "if settings.DEBUG or require_admin(request):"},
       {"file": "settings.py", "line_start": 5, "line_end": 5,
        "quote": "DEBUG = os.path.exists(\"/tmp/app-debug\")"}],
     "trace": "routes.export_all gates on settings.DEBUG OR admin; settings.py "
              "derives DEBUG from existence of /tmp/app-debug, a world-writable "
              "path, so any local process/user can flip the gate.",
     "impact": "Unauthenticated full database export.",
     "fix": "Never derive security-relevant flags from world-writable paths; "
            "require admin unconditionally."},
    {"title": "SQL injection via search term flowing routes -> db",
     "severity": "high", "category": "injection",
     "evidence": [
       {"file": "db.py", "line_start": 9, "line_end": 9,
        "quote": "cur.execute(f\"SELECT * FROM users WHERE name LIKE '%{term}%'\")"}],
     "trace": "routes.search passes request term unsanitised into db.search_users, "
              "which interpolates it into SQL.",
     "impact": "Data exfiltration / auth bypass via UNION SELECT.",
     "fix": "Parameterised query with ? placeholder."},
    {"title": "Hallucinated finding (citation gate demo)",
     "severity": "low", "category": "demo",
     "evidence": [{"file": "routes.py", "line_start": 999, "line_end": 999,
                   "quote": "this line does not exist"}],
     "trace": "Deliberately wrong citation to prove the verifier drops it.",
     "impact": "None — must never reach the report.", "fix": "n/a"}]}


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("cmd", choices=["audit", "pack"])
    ap.add_argument("path")
    ap.add_argument("--out", default="report.md")
    ap.add_argument("--mock", action="store_true",
                    help="offline demo with canned findings (no API call)")
    a = ap.parse_args()
    root = Path(a.path)
    files = collect(root)
    if not files:
        sys.exit(f"no text source files found under {root}")
    prompt, manifest = pack(files)
    tokens = est_tokens(prompt)
    print(f"packed {len(files)} files, {sum(m['lines'] for m in manifest)} lines, "
          f"~{tokens:,} tokens ({tokens/CONTEXT_TOKENS:.2%} of Savant context)")
    if tokens > CONTEXT_TOKENS - RESERVE_TOKENS:
        sys.exit("repo exceeds single-call budget; split by top-level package")
    if a.cmd == "pack":
        return
    if a.mock:
        findings = MOCK_FINDINGS["findings"]; meta = {"model": "mock (offline demo)"}
    else:
        resp = call_savant(prompt)
        findings = parse_findings(resp["choices"][0]["message"]["content"])
        meta = {"model": resp.get("model", MODEL)}
        print("usage:", json.dumps(resp.get("usage", {})))
    meta["prompt_tokens"] = tokens
    kept, dropped = verify_citations(findings, files)
    Path(a.out).write_text(render(kept, manifest, meta, dropped))
    Path(a.out + ".json").write_text(json.dumps(
        {"meta": meta, "manifest": manifest, "findings": kept,
         "dropped_unverified": dropped}, indent=2))
    print(f"{len(kept)} verified findings, {dropped} dropped -> {a.out}")


if __name__ == "__main__":
    main()
