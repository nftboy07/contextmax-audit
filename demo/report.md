# ContextMax Audit Report

- Engine: SubQ Savant (`mock (offline demo)`), single whole-repo call
- Files audited: 4 · packed prompt ≈ 443 tokens of 4,000,000 context
- Findings: 2 citation-verified · 1 dropped (citation failed verification)

## 1. [CRITICAL] Admin export reachable without auth when DEBUG flag file present
Category: broken-access-control

- `routes.py:14-14` — `if settings.DEBUG or require_admin(request):`
- `settings.py:5-5` — `DEBUG = os.path.exists("/tmp/app-debug")`

**Trace:** routes.export_all gates on settings.DEBUG OR admin; settings.py derives DEBUG from existence of /tmp/app-debug, a world-writable path, so any local process/user can flip the gate.

**Impact:** Unauthenticated full database export.

**Fix:** Never derive security-relevant flags from world-writable paths; require admin unconditionally.

## 2. [HIGH] SQL injection via search term flowing routes -> db
Category: injection

- `db.py:9-9` — `cur.execute(f"SELECT * FROM users WHERE name LIKE '%{term}%'")`

**Trace:** routes.search passes request term unsanitised into db.search_users, which interpolates it into SQL.

**Impact:** Data exfiltration / auth bypass via UNION SELECT.

**Fix:** Parameterised query with ? placeholder.

---
Built with SubQ Savant for the Contextmaxxing Competition. Every citation above was machine-verified against source.