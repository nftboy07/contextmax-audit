# ContextMax Audit Report — LIVE Savant run (19 Dec 2026)

- Live API usage: {"prompt_tokens": 832, "completion_tokens": 7708, "total_tokens": 8540, "prompt_tokens_details": {"cached_tokens": 0}, "completion_tokens_details": {"reasoning_tokens": 6946}}

- Engine: SubQ Savant (`subq-savant-latest`), single whole-repo call
- Files audited: 4 · packed prompt ≈ 443 tokens of 4,000,000 context
- Findings: 3 citation-verified · 0 dropped (citation failed verification)

## 1. [CRITICAL] SQL injection in user search via unsanitized query parameter
Category: SQL injection

- `routes.py:7-8` — `term = request.args.get("q", "")
    return db.search_users(term)`
- `db.py:9-9` — `cur.execute(f"SELECT * FROM users WHERE name LIKE '%{term}%'")`

**Trace:** The HTTP query parameter q is read in routes.search (routes.py:7) and passed directly to db.search_users (routes.py:8). In db.search_users, term is interpolated into the SQL text with an f-string (db.py:9) and executed against SQLite, so attacker-controlled SQL syntax becomes part of the query.

**Impact:** An unauthenticated attacker can inject arbitrary SQL, bypass the LIKE filter, read or modify the users table, and potentially access other data available to the SQLite connection.

**Fix:** Use a parameterized query, e.g. cur.execute("SELECT * FROM users WHERE name LIKE ?", (f"%{term}%",)), and never interpolate request data into SQL.

## 2. [HIGH] Admin authorization trusts a client-controlled cookie prefix
Category: Authentication bypass

- `auth.py:2-3` — `session = request.cookies.get("session", "")
    return session.startswith("admin:")`
- `routes.py:14-14` — `if settings.DEBUG or require_admin(request):`

**Trace:** require_admin reads the session cookie directly from the request (auth.py:2) and grants admin access whenever the value starts with 'admin:' (auth.py:3). The export_all route treats that boolean as sufficient authorization (routes.py:14) and returns the full user table. There is no signature, MAC, or server-side role lookup validating the cookie.

**Impact:** Any client can set session=admin:anything and pass the admin check, exposing the entire user table through the admin-only export.

**Fix:** Use signed or server-side session tokens, verify their integrity, and check an exact server-side role or permission rather than a client-supplied prefix.

## 3. [HIGH] DEBUG filesystem flag bypasses the admin check for full user export
Category: Security configuration / authorization bypass

- `settings.py:5-5` — `DEBUG = os.path.exists("/tmp/app-debug")`
- `routes.py:14-15` — `if settings.DEBUG or require_admin(request):
        return db.export_all_rows()`

**Trace:** settings.DEBUG becomes true whenever /tmp/app-debug exists (settings.py:5). In routes.export_all, Python short-circuits settings.DEBUG or require_admin(request) (routes.py:14), so when DEBUG is true require_admin is never called and db.export_all_rows() executes (routes.py:15). The flag is independent of the caller's identity.

**Impact:** If /tmp/app-debug exists in a deployed environment, any unauthenticated caller can export the full user table. A stray development artifact or any local process able to create that path silently disables the authorization control.

**Fix:** Remove DEBUG from authorization decisions; gate the export solely on a verified admin check and keep debug behavior out of production code paths.

---
Built with SubQ Savant for the Contextmaxxing Competition. Every citation above was machine-verified against source.