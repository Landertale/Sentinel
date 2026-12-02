# Sentinel — Security Incident Management Platform
## Vulnerability, Shortcut & Deviation Register (Phases 1, 2 & 3a)

**Authors:** Sentinel Engineering Squad (Lander García Dávila & Jone López San Juan)  
**Stakeholders:** CEO Miren Arriaga, CTO Eneko Bermejo, SOC Manager Nerea Agirre  
**Repository:** `/var/www/html/Sentinel`  
**Current Baseline:** Phases 1, 2 & 3a (Injection & File Handling `R1`–`R5`) implemented and verified (`21/21` unit/security tests passing)

---

### 1. Purpose & Scope

This register tracks every intentional security shortcut introduced during the Phase 1 prototype (`SC-01`–`SC-09`), the controls implemented in Phase 2 and subsequent hardening commits, the security gaps introduced or remaining open (`SC-10`–`SC-11`), and architectural deviations from the Phase 1 and Phase 2 specifications.

This register is aligned with [`Documentation/Documentation.md`](Documentation/Documentation.md).

---

### 2. Master Vulnerability & Shortcut Status Matrix (OWASP Top 10:2025 & ASVS 5.0)

| ID | Category (OWASP 2025 / ASVS 5.0) | Affected Files | Status | What Was Implemented / Current Behavior | Remaining Exposure / Follow-Up |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **SC-01** | Password Storage (`A07:2025`) | `app/services/auth_service.py`, `app/models/user.py` | **Fixed (Phase 2)** | `AuthService` hashes passwords on `/register` using `bcrypt.hashpw(..., bcrypt.gensalt())` and verifies credentials with `bcrypt.checkpw()`. Legacy non-bcrypt records are re-hashed on first valid login. | `User` model docstrings still reference plain-text storage from Phase 1. |
| **SC-02** | SQL Injection (`A05:2025` / `ASVS V1.2.4`) | `app/repositories/database.py`, `incident_repository.py`, `user_repository.py`, `comment_repository.py`, `attachment_repository.py` | **Fixed (Phase 3a R1/R2)** | `QMarkDictCursor` translates `?` placeholders to `%s` for `pymysql`. All repository queries bind user values via `?`, `search_and_filter()` escapes `%`/`_` in `LIKE ? ESCAPE '\\'`, `R1` sorting (`date`/`severity`/`title`, `asc`/`desc`) uses strict server-side allowlists (`SORT_COLUMNS`, `SORT_DIRECTIONS`), and `R2` incident editing (`update_details`) is parameterized. | Legacy `SQLite*Repository` compatibility aliases remain in `app/repositories/__init__.py`. |
| **SC-03** | Stored XSS (`A05:2025`) | `app/templates/incidents/detail.html` (L137), `app/services/incident_service.py` | **Open (Phase 3b)** | Investigation comments are persisted verbatim and rendered with `{{ comment.content \| safe }}`. | Arbitrary HTML/JavaScript in comments executes in the browser of any authenticated user viewing the incident. Remove `\| safe` or sanitize with Bleach/DOMPurify. |
| **SC-04** | Missing CSRF Protection (`A01:2025`) | `app/routes/auth_routes.py`, `app/routes/incident_routes.py`, `app/templates/` | **Open** | No CSRF tokens are generated or validated on state-changing `POST` forms (login, register, create incident, update status, delete incident, add comment, preferences). `GET /logout` also changes state via GET. | Third-party pages can trigger authenticated actions on behalf of a logged-in user. Integrate `Flask-WTF` (`CSRFProtect`) and convert `/logout` to `POST`. |
| **SC-05** | File Uploads, Path Traversal & Static Exposure (`A06:2025`, `A01:2025` / `ASVS V5.2`) | `app/services/incident_service.py`, `app/routes/incident_routes.py`, `app/repositories/attachment_repository.py`, `app/__init__.py` | **Fixed (Phase 3a R3)** | `UPLOAD_FOLDER` moved outside `app/static/` to `instance/uploads/` (blocking `/static/uploads/` direct access). `validate_file_content()` enforces extension allowlist, traversal checks, 5 MB per-file limit, `/usr/bin/file -b --mime-type`, magic-byte signatures, and HTML/script prefix checks (rejecting `.html` disguised as `.png`). Multiple attachments are stored in the `attachments` table with UUID filenames; `/uploads/<filename>` sets `as_attachment=True` and `X-Content-Type-Options: nosniff`. | Legacy `incidents.attachment_filename` column remains in schema for backwards compatibility with pre-Phase 3a records. |
| **SC-06** | Server-Side Request Forgery (`A01:2025`) | `app/services/preview_service.py` | **Open (Phase 4)** | `PreviewService.fetch_source_title()` prepends `http://` if missing and invokes `urllib.request.urlopen()` with a 5-second timeout and no URL/IP validation. | Attackers can probe loopback (`127.0.0.1`), RFC 1918 private networks, or cloud metadata endpoints (`169.254.169.254`). |
| **SC-07** | Session Management, Fixation & Cookies (`A07:2025`, `A02:2025`) | `app/__init__.py`, `app/routes/auth_routes.py`, `app/routes/incident_routes.py` | **Partially Fixed / Open** | **Implemented:** 10-minute inactivity timeout (`PERMANENT_SESSION_LIFETIME=timedelta(minutes=10)` + `@app.before_request` check on `session["last_activity"]`), `/extend-session` endpoint + modal in `base.html`, and `session.clear()` in `GET /logout`. | **Open:** `POST /login` does **not** call `session.clear()` before setting `user_id`/`role` (session fixation risk); Flask uses stateless signed cookies (captured cookies cannot be revoked server-side); `SESSION_COOKIE_SECURE` and `SESSION_COOKIE_SAMESITE` are not configured; `sentinel_severity_pref` cookie lacks `HttpOnly`, `Secure`, and `SameSite`. |
| **SC-08** | Hardcoded Secret Key (`A04:2025`) | `app/__init__.py` (L40) | **Open** | `SECRET_KEY` is hardcoded as `"sentinel-insecure-prototype-secret-key"`. | Anyone with repository access can forge Flask session cookies for any `user_id` and `role`. Load `SECRET_KEY` from environment variables or a secret store. |
| **SC-09** | Debug Server Entrypoint (`A02:2025`) | `run.py` (L18) | **Open in `run.py`** | `run.py` binds to `0.0.0.0:5000` with `debug=True`. | If executed directly in an exposed environment, the interactive Werkzeug debugger is exposed. Apache2 deployment runs via `app.wsgi` and does not invoke `run.py`'s `__main__` block. |
| **SC-10** | Self-Selected Role at Registration (`A01:2025`) | `app/routes/auth_routes.py` (L31–34), `app/templates/auth/register.html` | **Open (Phase 2)** | `POST /register` reads `role` from the public registration form and accepts `"analyst"`, `"admin"`, or `"employee"`, defaulting unknown values to `"analyst"`. | Any anonymous visitor can register an `admin` or `analyst` account, bypassing all `employee` restrictions and gaining incident deletion rights. |
| **SC-11** | Scattered Inline Authorization (`A01:2025`) | `app/routes/incident_routes.py`, `app/models/user.py` | **Open Deviation (Phase 2)** | Authorization checks (`is_authenticated()`, `session.get("role") == ...`, `incident.created_by != session.get("username")`) are duplicated inline across route handlers. `User` subclass permission methods (`can_view_all_incidents()`, `can_delete_incidents()`) are not called by routes. | Violates Phase 2 R8 (single consistent authorization mechanism) and increases the chance of missing checks on future routes. |
| **SC-12** | Server-Side File Info (`file` Tool) & Safe `subprocess` Execution (`A05:2025` / `ASVS V1.2`, `V5.2`) | `app/services/incident_service.py`, `app/templates/incidents/detail.html` | **Fixed (Phase 3a R4)** | `IncidentService.inspect_file_info()` invokes `subprocess.run(["/usr/bin/file", "-b", "--", stored_path], shell=False, capture_output=True, text=True, timeout=5)` using the server-generated UUID path. Output is stored in `attachments.file_info` and displayed in `detail.html`. Verified resistant to `;`, `$()`, and backtick shell metacharacters. | None for `R4` scope. |

---

### 3. Access-Control Request Flow Diagram

```mermaid
flowchart TD
    Req["HTTP Request"] --> StaticCheck{"Starts with /static/ ?"}
    StaticCheck -->|"Yes"| StaticAssets["Flask Static Handler (CSS/JS only; uploads moved out of app/static/)"]
    StaticCheck -->|"No"| BeforeHook["@app.before_request: enforce_session_timeout()"]
    BeforeHook --> IdleCheck{"'user_id' in session & idle > 600s?"}
    IdleCheck -->|"Yes"| TimeoutRedir["session.clear() + flash warning + 302 -> /login"]
    IdleCheck -->|"No"| Dispatch["Route Handler (auth_routes / incident_routes / main_routes)"]

    Dispatch --> AuthCheck{"Protected route & 'user_id' not in session?"}
    AuthCheck -->|"Yes"| LoginRedir["302 -> /login (or JSON 401 on /extend-session)"]
    AuthCheck -->|"No"| RoleCheck["Inline role/ownership check per route (session.get('role'))"]

    RoleCheck -->|"Employee fails incident/comment/file ownership"| FlashList["flash() + 302 -> /incidents"]
    RoleCheck -->|"Employee tries /status or non-admin tries /delete"| FlashDetail["flash() + 302 -> /incidents/<id>"]
    RoleCheck -->|"Path traversal or missing file on /uploads/<file>"| Abort404["abort(404)"]
    RoleCheck -->|"Authorized"| Allow["Render template / mutate DB / send_from_directory()"]
```

---

### 4. Deviation Log (Requirements vs. Actual Code)

| Deviation ID | Requirement / Expected Design | Observed Code Behavior | Files Involved |
| :--- | :--- | :--- | :--- |
| **DEV-01** | **Centralized Authorization (Phase 2 R8):** One consistent authorization helper/decorator rather than scattered `if role ==` checks. | Checks are implemented inline in every route in `incident_routes.py`. The `User` hierarchy's permission methods (`can_view_all_incidents()`, `can_delete_incidents()`) exist in `app/models/user.py` but are not used by the route layer. | `app/routes/incident_routes.py`, `app/models/user.py` |
| **DEV-02** | **HTTP Status Codes on Denial/Missing Objects:** Returning `403 Forbidden` / `404 Not Found`. | `detail_incident`, `update_status`, `delete_incident`, `add_comment`, and `download_attachment` (ownership check) use `flash(..., "danger")` + `redirect(...)` (`302`). Only `download_attachment` uses `abort(404)` for traversal or missing files. | `app/routes/incident_routes.py` |
| **DEV-03** | **Session Fixation Mitigation (Phase 2 R3):** Clearing/rotating session state at login. | `GET /logout` calls `session.clear()`, whereas `POST /login` assigns keys directly into `session` without clearing pre-existing state, and Flask uses client-side signed cookies. | `app/routes/auth_routes.py`, `app/__init__.py` |
| **DEV-04** | **Least-Privilege Registration (Phase 2 R5):** Default unprivileged role on public registration. | `POST /register` allows the client to choose `"admin"`, `"analyst"`, or `"employee"`, and falls back to `"analyst"` on unrecognized values. | `app/routes/auth_routes.py`, `app/templates/auth/register.html` |
| **DEV-05** | **Private Attachment Storage (Phase 2 R6 / R7 & Phase 3a R3):** Attachments inaccessible outside authorized routes. | **Resolved (Phase 3a):** `UPLOAD_FOLDER` moved to `instance/uploads/` outside `app/static/`, so `/static/uploads/<filename>` returns `404`. All downloads go through `/uploads/<filename>` with auth, ownership check, and `X-Content-Type-Options: nosniff`. | `app/__init__.py`, `app/routes/incident_routes.py` |
| **DEV-06** | **Database Backend Migration & Test Isolation:** Phase 1 prototype documentation referenced SQLite (`sentinel.db`). | **Resolved (Phase 3a):** Persistence uses MariaDB (`pymysql` + `QMarkDictCursor`); `tests/` now isolate execution against a dedicated `sentinel_test` MariaDB database (`BCRYPT_ROUNDS=4` in tests, `12` in production). `SQLite*Repository` names remain only as aliases. | `app/repositories/database.py`, `tests/test_auth.py`, `tests/test_incidents.py`, `tests/test_phase3a_security.py` |
| **DEV-07** | **Template Notice Sync:** UI notice reflects current upload controls. | **Resolved (Phase 3a):** Removed outdated R19 unvalidated-upload note in `app/templates/incidents/create.html` and replaced it with allowed types and the 5 MB per-file limit. | `app/templates/incidents/create.html`, `app/services/incident_service.py` |

---

### 5. Phase 3a Implementation & Evidence Summary

All Phase 3a requirements (`R1`–`R5`), automated tests, and negative controls have been implemented and verified (`venv/bin/python3 -m unittest discover -v tests`: **21/21 passed**). Full Injection & File Handling risk rows, the `"What We Ran / What We Did Not / Evidence"` honesty table (including minor remaining gaps such as the optional `R1` date-range filter and Phase 2 `status` naming), and the **Technical Decision Diary** (`TD-01`–`TD-04`) are maintained in Sections 7 and 8 of [`Documentation/Documentation.md`](Documentation/Documentation.md).
