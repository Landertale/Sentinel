# Sentinel — Security Incident Management Platform
## Vulnerability, Shortcut & Deviation Register (Phases 1 & 2)

**Authors:** Sentinel Engineering Squad (Lander García Dávila & Jone López San Juan)  
**Stakeholders:** CEO Miren Arriaga, CTO Eneko Bermejo, SOC Manager Nerea Agirre  
**Repository:** `/var/www/html/Sentinel`  
**Current Baseline:** Phase 1 & Phase 2 implemented, plus post-Phase 2 SQLi and file-upload hardening (`HEAD`: `1bef819`)

---

### 1. Purpose & Scope

This register tracks every intentional security shortcut introduced during the Phase 1 prototype (`SC-01`–`SC-09`), the controls implemented in Phase 2 and subsequent hardening commits, the security gaps introduced or remaining open (`SC-10`–`SC-11`), and architectural deviations from the Phase 1 and Phase 2 specifications.

This register is aligned with [`Documentation/Documentation.md`](Documentation/Documentation.md).

---

### 2. Master Vulnerability & Shortcut Status Matrix

| ID | Category | Affected Files | Status | What Was Implemented / Current Behavior | Remaining Exposure / Follow-Up |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **SC-01** | Password Storage (`A07:2021`) | `app/services/auth_service.py`, `app/models/user.py` | **Fixed (Phase 2)** | `AuthService` hashes passwords on `/register` using `bcrypt.hashpw(..., bcrypt.gensalt())` and verifies credentials with `bcrypt.checkpw()`. Legacy non-bcrypt records are re-hashed on first valid login. | `User` model docstrings still reference plain-text storage from Phase 1. |
| **SC-02** | SQL Injection (`A03:2021`) | `app/repositories/database.py`, `incident_repository.py`, `user_repository.py`, `comment_repository.py` | **Fixed (Post-Phase 2 `894f282`)** | `QMarkDictCursor` translates `?` placeholders to `%s` for `pymysql`. All queries in the MariaDB repositories now pass user inputs via `?` parameterized arguments instead of f-strings. (`get_by_roles()` generates `?, ...` from `len(roles)` and binds values as a tuple.) | None on repository SQL statements; legacy compatibility aliases named `SQLite*Repository` remain in repository modules. |
| **SC-03** | Stored XSS (`A03:2021`) | `app/templates/incidents/detail.html` (L137), `app/services/incident_service.py` | **Open** | Investigation comments are persisted verbatim and rendered with `{{ comment.content \| safe }}`. | Arbitrary HTML/JavaScript in comments executes in the browser of any authenticated user viewing the incident. Remove `\| safe` or sanitize with Bleach/DOMPurify. |
| **SC-04** | Missing CSRF Protection (`A01:2021`) | `app/routes/auth_routes.py`, `app/routes/incident_routes.py`, `app/templates/` | **Open** | No CSRF tokens are generated or validated on state-changing `POST` forms (login, register, create incident, update status, delete incident, add comment, preferences). `GET /logout` also changes state via GET. | Third-party pages can trigger authenticated actions on behalf of a logged-in user. Integrate `Flask-WTF` (`CSRFProtect`) and convert `/logout` to `POST`. |
| **SC-05** | File Uploads, Path Traversal & Static Exposure (`A04:2021` / `A01:2021`) | `app/services/incident_service.py`, `app/routes/incident_routes.py`, `app/__init__.py`, `app/templates/incidents/create.html` | **Partially Fixed / Open** | **Fixed:** `is_safe_upload()` enforces an extension whitelist (`.txt`, `.log`, `.pcap`, `.pcapng`, `.json`, `.csv`, `.pdf`, `.png`, `.jpg`, `.jpeg`, `.gif`), rejects traversal tokens (`..`, `/`, `\`, null bytes, URL-encoded variants), and saves files using random `uuid.uuid4().hex` names. `GET /uploads/<filename>` checks path containment inside `UPLOAD_FOLDER` (`abort(404)` on violation) and checks `employee` ownership (`flash` + `302` redirect). | **Open:** `UPLOAD_FOLDER` defaults to `app/static/uploads`, so Flask's built-in `/static/uploads/<uuid>.<ext>` route serves uploaded attachments to **any user (including unauthenticated users and other employees)** without auth or IDOR checks. Also, validation checks filename extension only (no magic-byte/MIME inspection), and `create.html` L86 still prints an outdated unvalidated-upload warning. |
| **SC-06** | Server-Side Request Forgery (`A10:2021`) | `app/services/preview_service.py` | **Open** | `PreviewService.fetch_source_title()` prepends `http://` if missing and invokes `urllib.request.urlopen()` with a 5-second timeout and no URL/IP validation. | Attackers can probe loopback (`127.0.0.1`), RFC 1918 private networks, or cloud metadata endpoints (`169.254.169.254`). Enforce HTTPS/HTTP scheme check, DNS resolution check, and private/loopback IP blocking. |
| **SC-07** | Session Management, Fixation & Cookies (`A05:2021` / `A07:2021`) | `app/__init__.py`, `app/routes/auth_routes.py`, `app/routes/incident_routes.py` | **Partially Fixed / Open** | **Implemented:** 10-minute inactivity timeout (`PERMANENT_SESSION_LIFETIME=timedelta(minutes=10)` + `@app.before_request` check on `session["last_activity"]`), `/extend-session` endpoint + modal in `base.html`, and `session.clear()` in `GET /logout`. | **Open:** `POST /login` does **not** call `session.clear()` before setting `user_id`/`role` (session fixation risk); Flask uses stateless client-side signed cookies (captured cookies remain valid until expiry and cannot be revoked server-side); `SESSION_COOKIE_SECURE` and `SESSION_COOKIE_SAMESITE` are not configured; `sentinel_severity_pref` cookie lacks `HttpOnly`, `Secure`, and `SameSite`. |
| **SC-08** | Hardcoded Secret Key (`A02:2021`) | `app/__init__.py` (L40) | **Open** | `SECRET_KEY` is hardcoded as `"sentinel-insecure-prototype-secret-key"`. | Anyone with repository access can forge Flask session cookies for any `user_id` and `role`. Load `SECRET_KEY` from environment variables or a secret store. |
| **SC-09** | Debug Server Entrypoint (`A05:2021`) | `run.py` (L18) | **Open in `run.py`** | `run.py` binds to `0.0.0.0:5000` with `debug=True`. | If executed directly in an exposed environment, the interactive Werkzeug debugger is exposed. Apache2 deployment runs via `app.wsgi` and does not invoke `run.py`'s `__main__` block. |
| **SC-10** | Self-Selected Role at Registration (`A01:2021`) | `app/routes/auth_routes.py` (L31–34), `app/templates/auth/register.html` | **Open (Phase 2)** | `POST /register` reads `role` from the public registration form and accepts `"analyst"`, `"admin"`, or `"employee"`, defaulting unknown values to `"analyst"`. | Any anonymous visitor can register an `admin` or `analyst` account, bypassing all `employee` restrictions and gaining incident deletion rights. Force `role="employee"` on public signup and restrict privileged account creation to admins. |
| **SC-11** | Scattered Inline Authorization (`A01:2021`) | `app/routes/incident_routes.py`, `app/models/user.py` | **Open Deviation (Phase 2)** | Authorization checks (`is_authenticated()`, `session.get("role") == ...`, `incident.created_by != session.get("username")`) are duplicated inline across route handlers. `User` subclass permission methods (`can_view_all_incidents()`, `can_delete_incidents()`) are not called by routes. | Violates Phase 2 R8 (single consistent authorization mechanism) and increases the chance of missing checks on future routes. Centralize into decorators or a service authorization policy. |

---

### 3. Access-Control Request Flow Diagram

```mermaid
flowchart TD
    Req["HTTP Request"] --> StaticCheck{"Starts with /static/ ?"}
    StaticCheck -->|"Yes"| StaticBypass["Flask Static Handler (/static/uploads/* served WITHOUT auth or IDOR check)"]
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
| **DEV-05** | **Private Attachment Storage (Phase 2 R6 / R7):** Attachments inaccessible outside authorized routes. | `UPLOAD_FOLDER` defaults to `app/static/uploads`, allowing Flask's public `/static/uploads/<filename>` route to serve files without authentication or `employee` ownership checks. | `app/__init__.py`, `app/routes/incident_routes.py` |
| **DEV-06** | **Database Backend Migration:** Phase 1 prototype documentation referenced SQLite (`sentinel.db`). | Persistence migrated to MariaDB (`pymysql` + `QMarkDictCursor`); `SQLite*Repository` names remain only as aliases. Unit tests in `tests/` still pass `DATABASE_PATH` to `create_app()`. | `app/repositories/database.py`, `tests/test_auth.py`, `tests/test_incidents.py` |
| **DEV-07** | **Template Notice Sync:** UI notice reflects current upload controls. | `app/templates/incidents/create.html` line 86 still displays `"NOTE (R19 Shortcut): Unvalidated file upload saved directly to disk."` despite `is_safe_upload()` and UUID renaming in `IncidentService`. | `app/templates/incidents/create.html`, `app/services/incident_service.py` |
