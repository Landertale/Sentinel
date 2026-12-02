# PROJECT SENTINEL — Technical & Security Architecture Report
## Systems Architecture, Attack Surface Mapping & Access Control Documentation
**Nexus Digital Solutions (NDS) · Internal Cybersecurity Platform**  
**Document Version:** 2.1 (Phases 1 & 2, including post-Phase 2 SQLi & Upload Hardening)  
**Authors:** Lander García Dávila & Jone López San Juan (Sentinel Engineering Squad)  
**Stakeholders:** CEO Miren Arriaga, CTO Eneko Bermejo, SOC Manager Nerea Agirre  
**Repository Path:** `/var/www/html/Sentinel` (`https://github.com/Landertale/Sentinel.git`)

---

## Executive Summary

This report documents the architecture, attack surface, authentication mechanisms, access control implementation, and known vulnerabilities/deviations of **Sentinel**, an internal Security Incident Management Platform developed for **Nexus Digital Solutions (NDS)**.

Following the Phase 1 prototype deployment, SOC Manager Nerea Agirre filed incident report **INC-2026-001** after observing that standard users could inspect incident records created by other users by modifying the numeric `<incident_id>` parameter in `/incidents/<incident_id>`.

This consolidated document covers:
1. **Phase 1 — Team Charter & System Design (R18, R19):** Squad roles, working agreements, Git workflow, 3-tier layered architecture, object-oriented domain model, and baseline shortcuts.
2. **Phase 2 — Attack Surface Mapping, Authentication & Access Control (R1–R9):** Complete endpoint and input inventory, trust boundaries, `bcrypt` password hashing, 10-minute inactivity session handling, server-side authorization checks, and the access-control diagram.
3. **Consolidated Risk Register & Deviation Log:** Unified status of all Phase 1 shortcuts, Phase 2 and post-Phase 2 remediations (`bcrypt`, `?` SQL parameterization, file-upload whitelist/UUID storage), remaining open vulnerabilities (including self-selected role at registration, missing `session.clear()` at login, and `/static/uploads/` direct access), and deviations from the Phase 2 requirements.

---

# 1. Team Charter (Requirement R18 — Phase 1)

### 1.1 Squad Overview & Role Assignments
* **Squad Name:** Sentinel Security Engineering Squad (Nexus Squad 4)
* **Organization:** Nexus Digital Solutions (NDS)
* **Scope:** Design, implement, document, and operate the Sentinel internal incident tracking application.

| Squad Member | Engineering Role | Responsibilities |
| :--- | :--- | :--- |
| **Lander García Dávila** | **Backend & Security Engineer** | Domain model hierarchy (`User`, `Employee`, `Analyst`, `Admin`, `Incident`, `Comment`, `Attachment`), repository interfaces (`abc.ABC`), MariaDB persistence (`pymysql` + `QMarkDictCursor`), `AuthService` (`bcrypt`), `IncidentService`, and route authorization checks. |
| **Jone López San Juan** | **Infrastructure & Frontend Engineer** | Apache2 `mod_wsgi` deployment (`app.wsgi`), MariaDB schema setup, Python virtual environment management, Jinja2 templates, CSS styling, client-side session inactivity modal (`base.html`), and user manual. |

### 1.2 Working Agreements & Definition of Done (DoD)

1. **3-Tier Layer Separation:**
   * Route handlers in `app/routes/` parse HTTP requests, read/write Flask `session` and cookies, invoke service methods, and return Jinja2 templates, JSON responses, file responses, or redirects. Routes do not execute SQL queries.
   * Service classes in `app/services/` implement business logic and coordinate repositories. Services do not render HTML or access Flask `request`/`session` objects.
2. **Object-Oriented Model & Repository Contracts:**
   * Domain entities encapsulate state using private attributes (`_id`, `_username`, `_password`, `_title`, etc.) and `@property` accessors.
   * Persistence classes implement abstract base classes (`IBaseRepository`, `IUserRepository`, `IIncidentRepository`, `ICommentRepository`) defined with `abc.ABC`.
3. **Server-Side Validation Principle:**
   * Authorization and ownership rules are checked on the server rather than relying solely on hiding UI elements in templates. (Current deviations from centralized enforcement are documented in Section 6.)
4. **Risk & Shortcut Disclosure:**
   * All deferred controls, partial mitigations, and architectural deviations are recorded in Section 5 and Section 6 of this document and mirrored in `VULNERABILITIES_AND_SHORTCUTS.md`.

### 1.3 Git Workflow & Version Control Conventions

* **Remote Repository:** `https://github.com/Landertale/Sentinel.git`
* **Branching Model:** Work is committed to the `main` branch and deployed via Apache2 `mod_wsgi` (`app.wsgi`).
* **Commit Practices:** Atomic commits covering specific functional, migration, or security changes (e.g., `d29b930 uso de MariaDB`, `f06c865 Elimination of residual code pending from when the application used sqlite.`, `d7a797e Security features: ...`, `894f282 SQLinjection prevention / no path traversal / no file injection (miau 2)`, `1bef819 changed error message when uploading bad file type`).

---

# 2. System Architecture & Design (Requirement R19 — Phase 1)

### 2.1 Application Overview & Implemented Capabilities

Sentinel is a Flask web application backed by MariaDB (`sentinel` database) and served under Apache2 `mod_wsgi`. Core implemented workflows:
* **User Registration, Login & Logout:** Account creation (`/register`), credential verification (`/login`), and session clearing on logout (`/logout`).
* **Incident Creation & Lifecycle:** Incident reporting (`/incidents/new`) with `severity` (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`), `status` (`New`, `Assigned to`, `Resolved`), and optional analyst assignment (`assigned_to`).
* **Queue Filtering & Search:** Chronological listing (`/incidents`, ordered `created_at DESC, id DESC`) with substring search (`q`), `severity` filter, and `status` filter.
* **Incident Detail & Comments:** Detailed incident view (`/incidents/<id>`) with chronological investigation comments (`POST /incidents/<id>/comments`).
* **Evidence Attachments:** Optional file upload (`POST /incidents/new`) saved with a random UUID filename under `app/static/uploads/` and served via `/uploads/<filename>`.
* **External Link Previews:** Automated retrieval of external `<title>` tags from `source_url` via `PreviewService.fetch_source_title()`.
* **Severity Filter Preferences:** 30-day HTTP cookie (`sentinel_severity_pref`) storing the default severity filter (`/preferences`).

---

### 2.2 Layered 3-Tier Architecture Diagram (R10)

```mermaid
flowchart TD
    Client["Web Browser / HTTP Client"] -->|HTTP Request| WSGI["Apache2 mod_wsgi (app.wsgi) / Flask WSGI App"]
    WSGI -->|"@app.before_request"| TimeoutHook["enforce_session_timeout (app/__init__.py)"]
    TimeoutHook -->|"Static asset (/static/*)"| StaticHandler["Flask Built-in Static Handler (app/static/)"]
    TimeoutHook -->|"Active or unauthenticated route"| RouteLayer["Route Layer: auth_bp, incident_bp, main_bp (app/routes/)"]
    RouteLayer -->|"Service calls"| ServiceLayer["Service Layer: AuthService, IncidentService, PreviewService (app/services/)"]
    ServiceLayer -->|"Domain objects"| DomainLayer["Domain Layer: User/Employee/Analyst/Admin, Incident, Comment, Attachment (app/models/)"]
    ServiceLayer -->|"ABC contracts (app/repositories/base.py)"| RepoImpl["MariaDB Repositories: User, Incident, Comment (app/repositories/)"]
    RepoImpl -->|"PyMySQL + QMarkDictCursor (? -> %s)"| DB[("MariaDB Database ('sentinel')")]
```

* **Entry Points (`run.py`, `app.wsgi`, `app/__init__.py`):** `create_app()` wires `DatabaseConnection`, repositories, services (`app.auth_service`, `app.incident_service`), blueprints, and the `enforce_session_timeout` `before_request` hook.
* **Route / Presentation Layer (`app/routes/`):** `main_routes.py`, `auth_routes.py`, and `incident_routes.py` handle routing, `session` inspection, form/query extraction, service delegation, flash messages, and template rendering/redirects.
* **Service Layer (`app/services/`):** `AuthService` (`bcrypt` hashing and authentication), `IncidentService` (incident workflow, file extension/traversal check, UUID renaming), and `PreviewService` (external HTTP title extraction).
* **Repository Layer (`app/repositories/`):** Abstract base classes (`IBaseRepository`, `IUserRepository`, `IIncidentRepository`, `ICommentRepository`) implemented by `MariaDBUserRepository`, `MariaDBIncidentRepository`, and `MariaDBCommentRepository` using `DatabaseConnection` (`QMarkDictCursor`). Note: `SQLite*Repository` names remain only as Python module-level compatibility aliases pointing to `MariaDB*Repository`.
* **Domain Layer (`app/models/`):** `User` (subclassed by `Analyst`, `Admin`, `Employee` via `user_factory`), `Incident`, `Comment`, and `Attachment`.

---

### 2.3 Object-Oriented Engineering Principles (R12–R16)

* **Encapsulation (R12, R13):** Domain classes store attributes internally with leading underscores (`_id`, `_username`, `_password`, `_title`, `_status`, `_assigned_to`, etc.) and expose `@property` getters and setters.
* **Inheritance & Polymorphism (R14):** `User` defines base methods `is_admin()`, `is_employee()`, `can_view_all_incidents()`, and `can_delete_incidents()`, which are overridden by `Analyst`, `Admin`, and `Employee`. (`user_factory()` instantiates the subclass matching the `role` string.)
* **Abstract Interfaces (R15):** `IBaseRepository(ABC, Generic[T])` and its sub-interfaces specify required CRUD and query methods.
* **Modular Packages (R16):** Organized into `app/models/`, `app/repositories/`, `app/services/`, and `app/routes/`.

---

# 3. Attack Surface Mapping (Requirements R1, R2 & R9 — Phase 2)

### 3.1 Context: Incident INC-2026-001 (IDOR)

* **Reported Behavior:** In Phase 1, `/incidents/<incident_id>` fetched an incident by primary key without checking the user's role or whether the user created the incident. Sequential integer IDs made guessing adjacent records easy, while the root cause was the absence of server-side authorization.
* **Phase 2 Scope Expansion:** To address INC-2026-001 across related workflows, an `employee` role was introduced and ownership/role checks were added to incident listing, detail viewing, commenting, status updates, deletion, and `/uploads/<filename>`.

---

### 3.2 Complete Endpoint Inventory (R1, R2)

The application exposes **13 custom route handlers** across 3 Flask blueprints plus **1 built-in Flask static route** (14 total handlers / 17 HTTP method-path pairs):

| Endpoint & Method | Handler Function | Auth Check? | Roles Intended / Permitted | Inputs & Source | Controlled By | Actual Code Behavior & Risk Vectors |
| :--- | :--- | :---: | :--- | :--- | :--- | :--- |
| **`GET /`** | `main.index` | No | Public / Any | Session cookie | Client | Checks `"user_id" in session`; redirects (`302`) to `/incidents` or `/login`. |
| **`GET /register`** | `auth.register` | No | Public / Any | None | N/A | Renders `auth/register.html`. |
| **`POST /register`** | `auth.register` | No | Public / Any | `username`, `password`, `role` (Form) | Client / Attacker | Validates `role` against `("analyst", "admin", "employee")` (defaults to `"analyst"`). Hashes password with `bcrypt`, stores user in MariaDB. **Risk:** Any unauthenticated user can self-assign `admin` or `analyst`. |
| **`GET /login`** | `auth.login` | No | Public / Any | None | N/A | Renders `auth/login.html`. |
| **`POST /login`** | `auth.login` | No | Public / Any | `username`, `password` (Form) | Client / Attacker | Verifies credentials via `AuthService.login()`. Sets `session["user_id"]`, `username`, `role`, `last_activity` without calling `session.clear()`. Redirects (`302`) to `/incidents` or re-renders with flash on failure. **Risk:** No session clearing at login (fixation); no rate limiting. |
| **`GET /logout`** | `auth.logout` | No explicit check | Any | Session cookie | Client | Calls `session.clear()`, flashes `"You have been logged out."`, redirects (`302`) to `/login`. **Risk:** State-changing `GET` endpoint (CSRF logout); does not invalidate previously copied stateless cookies server-side. |
| **`POST /extend-session`** | `auth.extend_session` | Yes (`"user_id" in session`) | Any Authenticated | Session cookie | Browser JS | Updates `session["last_activity"] = time.time()`, sets `session.modified = True`, returns JSON `200`; returns JSON `401` if unauthenticated. |
| **`GET /incidents`** | `incidents.list_incidents` | Yes (`is_authenticated()`) | Employee (own), Analyst, Admin | `q`, `severity`, `status` (Query); `sentinel_severity_pref` (Cookie) | Client / Attacker | If `role == "employee"`, filters SQL query with `created_by = session["username"]`. Uses `?` parameterized SQL (`QMarkDictCursor`). **Risk:** Cookie value is unvalidated client input. |
| **`GET /incidents/new`** | `incidents.create_incident` | Yes (`is_authenticated()`) | Employee, Analyst, Admin | None | N/A | Loads analyst/admin list (`get_analysts()`) and renders `incidents/create.html`. |
| **`POST /incidents/new`** | `incidents.create_incident` | Yes (`is_authenticated()`) | Employee (forced `New`), Analyst, Admin | `title`, `description`, `severity`, `status`, `assigned_to`, `source_url` (Form); `attachment` (File) | Client / Attacker | Forces `status="New"`, `assigned_to=None` for `employee`. Validates attachment filename via `is_safe_upload()`, saves under `app/static/uploads/<uuid>.<ext>`. Fetches `source_url` title via `PreviewService`. **Risks:** SSRF via `source_url`; no CSRF; uploaded files accessible via `/static/uploads/`. |
| **`GET /incidents/<int:incident_id>`** | `incidents.detail_incident` | Yes (`is_authenticated()`) | Employee (own), Analyst, Admin | `incident_id` (URL Path) | Client / Attacker | If incident missing: flashes warning and `302` redirects to `/incidents`. If `role == "employee"` and `incident.created_by != username`: flashes danger and `302` redirects to `/incidents`. Renders `detail.html`. **Risk:** Comments rendered with `\| safe` (Stored XSS). |
| **`POST /incidents/<int:incident_id>/status`** | `incidents.update_status` | Yes (`is_authenticated()`) | Analyst, Admin (`employee` blocked) | `incident_id` (Path); `status`, `assigned_to` (Form) | Client / Attacker | If `role == "employee"`: flashes danger and `302` redirects to `/incidents/<id>`. Otherwise updates status (`New`, `Assigned to`, `Resolved`) and `assigned_to`. **Risk:** Missing CSRF token. |
| **`POST /incidents/<int:incident_id>/delete`** | `incidents.delete_incident` | Yes (`is_authenticated()`) | Admin only | `incident_id` (URL Path) | Client / Attacker | If `role != "admin"`: flashes danger and `302` redirects to `/incidents/<id>`. Otherwise deletes incident and `302` redirects to `/incidents`. **Risk:** Missing CSRF token. |
| **`POST /incidents/<int:incident_id>/comments`** | `incidents.add_comment` | Yes (`is_authenticated()`) | Employee (own), Analyst, Admin | `incident_id` (Path); `content` (Form) | Client / Attacker | If `role == "employee"` and `incident.created_by != username`: flashes danger and `302` redirects to `/incidents`. Stores `content` verbatim. **Risks:** Stored XSS (`\| safe`), missing CSRF. |
| **`POST /preferences`** | `incidents.set_preferences` | Yes (`is_authenticated()`) | Any Authenticated | `default_severity` (Form) | Client / Attacker | Sets `sentinel_severity_pref` cookie (`max_age=30 days`) without `HttpOnly`, `Secure`, or `SameSite` flags, then `302` redirects to `/incidents`. |
| **`GET /uploads/<path:filename>`** | `incidents.download_attachment` | Yes (`is_authenticated()`) | Employee (own), Analyst, Admin | `filename` (URL Path) | Client / Attacker | Rejects traversal (`is_path_traversal` / out-of-folder path / missing file) with **`abort(404)`**. If `role == "employee"` and `filename` is not attached to any incident created by `username`, flashes danger and `302` redirects to `/incidents`. Else calls `send_from_directory(..., as_attachment=True)`. |
| **`GET /static/<path:filename>`** | Flask built-in `static` | **None** | **Unauthenticated / Public** | `filename` (URL Path) | Client / Attacker | Serves CSS **and** everything inside `app/static/`, including `app/static/uploads/<uuid>.<ext>`. **Risk:** Bypasses `enforce_session_timeout`, `is_authenticated()`, and `employee` ownership checks when the filename is known or discovered. |

---

### 3.3 Trust Boundary & Input Classification (R2)

1. **Path Identifiers (`incident_id`, `filename`):** Supplied by the client in URLs. `incident_id` is typed as `<int:incident_id>` by Werkzeug and passed as a `?` SQL parameter; ownership is checked inline for `employee`. `filename` on `/uploads/<filename>` is checked for path traversal (`abort(404)`), resolved inside `UPLOAD_FOLDER`, and checked against the `employee`'s incidents. However, `/static/uploads/<filename>` serves the same directory without checks.
2. **Search & Filter Parameters (`q`, `severity`, `status`, `sentinel_severity_pref`):** Supplied by the client via query string or cookie. Passed to `MariaDBIncidentRepository.search_and_filter()` using `?` parameterization.
3. **Registration & Login Inputs (`username`, `password`, `role`):** Supplied via POST forms. `username` and `password` are passed via `?` parameters; passwords are verified/hashed with `bcrypt`. `role` at `/register` is checked against `("analyst", "admin", "employee")`, allowing unauthenticated callers to register as `admin`.
4. **Incident Text & Comments (`title`, `description`, `content`):** Stored in MariaDB via `?` parameterized queries. `title` and `description` are auto-escaped by Jinja2 in templates, whereas `comment.content` is rendered with `{{ comment.content | safe }}` in `app/templates/incidents/detail.html` (Stored XSS).
5. **External URL (`source_url`):** Supplied via `POST /incidents/new`. `PreviewService.fetch_source_title()` prepends `http://` if missing and calls `urllib.request.urlopen()` without scheme, hostname, or IP range restrictions (SSRF).
6. **File Uploads (`attachment`):** Validated by filename in `is_safe_upload()` (no traversal tokens, non-hidden basename, lowercase extension in `ALLOWED_EXTENSIONS`), then stored in `app/static/uploads/` using `f"{uuid.uuid4().hex}{ext.lower()}"`.

---

# 4. Authentication & Access Control (Requirements R3–R9 — Phase 2)

### 4.1 Authentication & Session Lifecycle (R3, R4)

* **Password Hashing (`bcrypt`, R4):** `AuthService` (`app/services/auth_service.py`) hashes passwords on registration with `bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt())` and verifies them with `bcrypt.checkpw()`. If a legacy database row does not begin with `$2b$`, `$2a$`, or `$2y$`, `AuthService.login()` compares plain text once and re-saves the record as a `bcrypt` hash.
* **Session Storage Mechanism:** Sentinel uses Flask's default client-side signed cookie sessions (`itsdangerous`) signed with the hardcoded `SECRET_KEY` in `app/__init__.py`.
* **Session Creation at Login & Fixation Limitation (R3):** `POST /login` sets `session.permanent = True`, `user_id`, `username`, `role`, and `last_activity = time.time()`. **Observed limitation:** `login()` does **not** call `session.clear()` before setting session keys, and Flask's signed cookie backend has no server-side session ID to rotate. Session fixation at login is therefore **not** mitigated.
* **Logout (`/logout`):** Calls `session.clear()`, flashes `"You have been logged out."`, and redirects to `/login`. While this clears the client's current session cookie, it acts on logout rather than login and cannot revoke a previously captured cookie token on the server before its 10-minute lifetime expires.
* **10-Minute Inactivity Timeout (`app/__init__.py` & `base.html`):**
  * `PERMANENT_SESSION_LIFETIME = timedelta(minutes=10)`.
  * `@app.before_request def enforce_session_timeout()` checks `time.time() - session["last_activity"] > 600`; if exceeded, it calls `session.clear()`, flashes an expiration warning, and redirects (`302`) to `/login`. For active sessions, standard non-`/static`, non-`/extend-session` requests refresh `session["last_activity"]`.
  * Client-side JavaScript in `app/templates/base.html` counts down 600 seconds, resets on `click`/`keydown`/`mousemove`/`scroll` (debounced at 5 seconds), displays a modal warning at 120 seconds remaining, and calls `POST /extend-session` to update `session["last_activity"]` on the server.

---

### 4.2 Role Model & Actual Route Enforcement (R5, R6, R7, R8)

Sentinel defines three roles (`employee`, `analyst`, `admin`) in `app/models/user.py`, though route handlers check `session.get("role")` strings directly:

| Action / Endpoint | Employee (`role == "employee"`) | Analyst (`role == "analyst"`) | Admin (`role == "admin"`) | Actual Server Response When Blocked |
| :--- | :--- | :--- | :--- | :--- |
| **List Incidents (`GET /incidents`)** | Filtered by `created_by == username` | All incidents | All incidents | Filtered SQL result (`200 OK`) |
| **Create Incident (`POST /incidents/new`)** | Allowed; server forces `status="New"`, `assigned_to=None` | Allowed; can set `status` & `assigned_to` | Allowed; can set `status` & `assigned_to` | Silent overwrite of `status`/`assigned_to` for `employee` |
| **View Incident Detail (`GET /incidents/<id>`)** | Allowed only if `incident.created_by == username` | All incidents | All incidents | `flash(..., "danger")` + `302` redirect to `/incidents` |
| **Add Comment (`POST /incidents/<id>/comments`)** | Allowed only if `incident.created_by == username` | Any incident | Any incident | `flash(..., "danger")` + `302` redirect to `/incidents` |
| **Update Status/Assignee (`POST /incidents/<id>/status`)** | Denied | Allowed | Allowed | `flash(..., "danger")` + `302` redirect to `/incidents/<id>` |
| **Delete Incident (`POST /incidents/<id>/delete`)** | Denied | Denied | Allowed | `flash(..., "danger")` + `302` redirect to `/incidents/<id>` |
| **Download via `/uploads/<filename>`** | Allowed only if `filename` belongs to an incident created by `username` | Any uploaded file | Any uploaded file | `flash(..., "danger")` + `302` redirect to `/incidents` (or `abort(404)` on traversal/missing file) |
| **Download via `/static/uploads/<filename>`** | **Accessible to anyone (no auth/ownership check)** | **Accessible to anyone** | **Accessible to anyone** | **Serves file directly (`200 OK`)** — open bypass |

---

### 4.3 Access-Control Diagram (Phase 2 — R9)

The diagram below traces how an incoming HTTP request actually traverses Sentinel's authentication, session timeout, and inline authorization checks, including the unauthenticated `/static/uploads/` bypass path:

```mermaid
flowchart TD
    Req["Incoming HTTP Request"] --> StaticCheck{"Path starts with /static/ ?"}

    StaticCheck -->|"Yes (includes /static/uploads/<uuid>.<ext>)"| StaticServe["Flask Static Handler: serves file directly (NO auth, NO timeout refresh, NO IDOR check)"]

    StaticCheck -->|"No"| BeforeHook["@app.before_request: enforce_session_timeout()"]
    BeforeHook --> SessionActive{"'user_id' in session?"}
    SessionActive -->|"Yes & idle > 600s"| Expire["session.clear() + flash warning + 302 -> /login"]
    SessionActive -->|"Yes & idle <= 600s"| Refresh["Refresh session['last_activity'] (unless /extend-session) -> Route Handler"]
    SessionActive -->|"No"| RouteDispatch["Route Handler"]

    Refresh --> RouteDispatch

    RouteDispatch --> AuthGate{"Public route (/, /login, /register, /logout)?"}
    AuthGate -->|"Yes"| PublicExec["Execute route (Note: POST /login does NOT call session.clear())"]
    AuthGate -->|"No (incident_bp / /extend-session)"| IsAuth{"is_authenticated(): 'user_id' in session?"}
    IsAuth -->|"No"| RedirLogin["302 -> /login (or JSON 401 on /extend-session)"]

    IsAuth -->|"Yes"| RouteChecks{"Scattered Inline Route Checks (incident_routes.py)"}

    RouteChecks -->|"GET /incidents"| ListCheck["If role == 'employee': filter SQL by created_by = username"]
    RouteChecks -->|"GET /incidents/<id> or POST .../comments"| OwnerCheck{"Exists? & (role != 'employee' or created_by == username)?"}
    OwnerCheck -->|"Missing or Employee != creator"| FlashList["flash() + 302 -> /incidents"]
    OwnerCheck -->|"Allowed"| AllowObj["Render detail.html or save comment"]

    RouteChecks -->|"POST /incidents/<id>/status"| StatusRole{"role == 'employee'?"}
    StatusRole -->|"Yes"| FlashDetail["flash() + 302 -> /incidents/<id>"]
    StatusRole -->|"No (analyst/admin)"| UpdateStatus["Update status / assigned_to -> 302"]

    RouteChecks -->|"POST /incidents/<id>/delete"| DeleteRole{"role == 'admin'?"}
    DeleteRole -->|"No"| FlashDetail2["flash() + 302 -> /incidents/<id>"]
    DeleteRole -->|"Yes"| DoDelete["Delete incident -> 302 -> /incidents"]

    RouteChecks -->|"GET /uploads/<filename>"| TravCheck{"is_path_traversal() or outside UPLOAD_FOLDER or missing?"}
    TravCheck -->|"Yes"| Abort404["abort(404)"]
    TravCheck -->|"No"| FileOwner{"role != 'employee' or filename in employee's incidents?"}
    FileOwner -->|"No"| FlashList2["flash() + 302 -> /incidents"]
    FileOwner -->|"Yes"| SendFile["send_from_directory(..., as_attachment=True)"]
```

---

### 4.4 Code Evidence: Actual Implementation Details

1. **Incident Detail Route (`app/routes/incident_routes.py`, lines 140–160):**
   Missing records and unauthorized `employee` accesses both flash a message and return a `302` redirect to `incidents.list_incidents` (not `abort(404)` or `abort(403)`):
   ```python
   incident, comments = incident_service.get_incident_details(incident_id)

   if not incident:
       flash(f"Incident #{incident_id} not found.", "warning")
       return redirect(url_for("incidents.list_incidents"))

   # IDOR Protection: Employee cannot view incidents created by other users
   if session.get("role") == "employee" and incident.created_by != session.get("username"):
       flash("Access Denied (IDOR Protected): You do not have permission to view incidents created by other users.", "danger")
       return redirect(url_for("incidents.list_incidents"))
   ```

2. **Scattered Inline Checks vs. Centralized Mechanism:**
   Authorization logic is repeated across `list_incidents`, `create_incident`, `detail_incident`, `update_status`, `delete_incident`, `add_comment`, and `download_attachment` using direct `session.get("role")` string comparisons rather than a centralized decorator/helper or the `User` subclass methods (`can_view_all_incidents()`, `can_delete_incidents()`).

3. **Attachment Serving (`app/routes/incident_routes.py`, lines 285–313 vs. `app/__init__.py`, line 35):**
   `/uploads/<filename>` uses `abort(404)` for traversal/missing files and `flash(...) + redirect(...)` for `employee` ownership failures, while `UPLOAD_FOLDER` remains inside `app/static/uploads`, allowing unauthenticated access via `/static/uploads/<filename>`.

---

# 5. Consolidated Risk, Shortcut & Hardening Register

All Phase 1 intentional shortcuts (`SC-01`–`SC-09`), Phase 2 additions/findings (`SC-10`–`SC-11`), and their current status in the repository (`HEAD` `1bef819`) are consolidated below and mirrored in [`VULNERABILITIES_AND_SHORTCUTS.md`](../VULNERABILITIES_AND_SHORTCUTS.md):

| ID | Category | Component / File | Status | Current Implementation & Remaining Exposure |
| :--- | :--- | :--- | :--- | :--- |
| **SC-01** | Authentication / Password Storage | `app/services/auth_service.py`, `app/models/user.py` | **Fixed (Phase 2)** | Passwords hashed with `bcrypt` (`gensalt()`, `hashpw()`, `checkpw()`). Legacy plain-text passwords are upgraded on first successful login. (`User` model docstrings still reference Phase 1 plain text.) |
| **SC-02** | SQL Injection | `app/repositories/database.py`, `user_repository.py`, `incident_repository.py`, `comment_repository.py` | **Fixed (Post-Phase 2 `894f282`)** | `QMarkDictCursor` translates `?` placeholders to `%s` for `pymysql`. All repository SQL queries use `?` parameterized inputs instead of f-string interpolation. (`get_by_roles()` constructs `?, ...` count from `len(roles)` and binds role values via tuple.) |
| **SC-03** | Stored XSS | `app/templates/incidents/detail.html` (L137), `app/services/incident_service.py` | **Open** | Investigation comments are stored verbatim and rendered with `{{ comment.content \| safe }}`, allowing stored JavaScript/HTML injection. |
| **SC-04** | Missing CSRF Protection | `app/routes/auth_routes.py`, `app/routes/incident_routes.py`, `app/templates/` | **Open** | State-changing POST forms (and `GET /logout`) do not issue or verify anti-CSRF tokens. |
| **SC-05** | File Uploads, Path Traversal & Static Exposure | `app/services/incident_service.py`, `app/routes/incident_routes.py`, `app/__init__.py` | **Partially Fixed / Open** | **Fixed:** Extension whitelist (`ALLOWED_EXTENSIONS`), traversal check (`is_path_traversal()`), random UUID filenames on save, and `abort(404)` path containment check on `/uploads/<filename>`. **Open:** `UPLOAD_FOLDER` is `app/static/uploads`, so `/static/uploads/<uuid>.<ext>` serves uploaded files to any unauthenticated user or employee without IDOR checks; upload validation inspects filename extension only (no MIME/magic-byte check). |
| **SC-06** | SSRF | `app/services/preview_service.py` | **Open** | `fetch_source_title()` issues `urllib.request.urlopen()` on arbitrary `source_url` inputs without scheme, DNS, loopback, or RFC 1918 IP filtering. |
| **SC-07** | Session Management, Fixation & Cookies | `app/__init__.py`, `app/routes/auth_routes.py`, `app/routes/incident_routes.py` | **Partially Fixed / Open** | **Implemented:** 10-minute inactivity timeout (`enforce_session_timeout`), `/extend-session`, and `session.clear()` on `/logout`. **Open:** `POST /login` does **not** call `session.clear()` (session fixation risk); Flask uses stateless signed cookies without server-side revocation; `SESSION_COOKIE_SECURE` and `SESSION_COOKIE_SAMESITE` are not hardened; `sentinel_severity_pref` cookie lacks `HttpOnly`, `Secure`, and `SameSite`. |
| **SC-08** | Cryptographic Secrets | `app/__init__.py` (L40) | **Open** | `SECRET_KEY` is hardcoded to `"sentinel-insecure-prototype-secret-key"`. |
| **SC-09** | Debug Server Entrypoint | `run.py` (L18) | **Open in `run.py`** | `run.py` runs `app.run(host="0.0.0.0", port=5000, debug=True)`. Apache2 deployment uses `app.wsgi` (importing `app` without triggering `__main__`). |
| **SC-10** | Self-Selected Role at Registration | `app/routes/auth_routes.py`, `app/templates/auth/register.html` | **Open (Phase 2)** | `POST /register` accepts a user-supplied `role` (`analyst`, `admin`, `employee`). Any unauthenticated user can register an `admin` account. |
| **SC-11** | Scattered Authorization Checks | `app/routes/incident_routes.py`, `app/models/user.py` | **Open Deviation (Phase 2)** | Role and ownership checks are written inline inside each route function using `session.get("role")` strings instead of a centralized authorization decorator or `User` polymorphic methods. |

---

# 6. Deviation Log (Phase 1 & Phase 2 Plan vs. Actual Code)

| Deviation ID | Requirement / Plan | Actual Implementation in Code | Technical Impact & Follow-Up Action |
| :--- | :--- | :--- | :--- |
| **DEV-01** | **Phase 2 R8:** Centralized, consistent authorization helper/decorator instead of scattered `if role ==` checks. | Authorization is implemented inline via `is_authenticated()` and `if session.get("role") == ...` blocks across all 8 routes in `app/routes/incident_routes.py`. `User` polymorphic methods (`can_view_all_incidents()`, `can_delete_incidents()`) are unused by routes. | Increases maintenance risk if new roles or endpoints are added. Refactor into centralized decorators (e.g., `@login_required`, `@roles_required(...)`) or service-level authorization checks. |
| **DEV-02** | **HTTP 403 / 404 Error Responses:** Standard authorization denial (`403`) and missing object (`404`) responses. | `detail_incident`, `update_status`, `delete_incident`, `add_comment`, and `download_attachment` (ownership check) use `flash(..., "danger")` + `302` redirect. Only `download_attachment` (path traversal/missing file) returns `abort(404)`, and `/extend-session` returns `401` JSON. | Functional for browser UI workflows, though automated clients receive `302` redirects rather than `403`/`404` status codes. |
| **DEV-03** | **Phase 2 R3:** Session fixation prevention at authentication. | `/logout` invokes `session.clear()`, whereas `POST /login` writes session keys directly without calling `session.clear()`. | Pre-existing session values are not wiped on login, and client-side Flask cookies cannot be rotated server-side. Add `session.clear()` at login and migrate to server-side session storage. |
| **DEV-04** | **Phase 2 R5 / Registration Control:** Restricted role assignment (`employee`/`User` default, privileged roles provisioned by Admin). | `POST /register` exposes a `role` selector allowing any public user to choose `analyst`, `admin`, or `employee`. | Allows unauthenticated privilege escalation to `admin`. Restrict `/register` to `employee` by default and move `analyst`/`admin` role assignment to an admin-only endpoint. |
| **DEV-05** | **Attachment Isolation:** Uploaded files accessible only to authorized users (`employee` limited to own incidents). | `/uploads/<filename>` checks authentication and `employee` ownership, but `UPLOAD_FOLDER` is `app/static/uploads`, which Flask serves publicly at `/static/uploads/<filename>`. | Anyone possessing the UUID filename can fetch the file without logging in. Move `UPLOAD_FOLDER` outside `app/static/` (e.g., `instance/uploads/`). |
| **DEV-06** | **Phase 1 Storage Plan -> MariaDB Migration:** Initial Phase 1 docs/tests referenced SQLite (`sentinel.db`). | Application migrated to MariaDB (`pymysql` + `QMarkDictCursor`), with `SQLite*Repository` kept only as aliases. (`tests/test_auth.py` and `tests/test_incidents.py` still pass `DATABASE_PATH` to `create_app`, which is ignored by MariaDB config.) | Update test fixtures to isolate a test MariaDB schema/database or mock repository dependencies cleanly. |
| **DEV-07** | **UI Helper Text Consistency:** `incidents/create.html` form guidance. | Line 86 of `app/templates/incidents/create.html` still displays `"NOTE (R19 Shortcut): Unvalidated file upload saved directly to disk."` even though `is_safe_upload()` and UUID renaming are now active. | Minor UI documentation mismatch; remove or update the form note in a UI cleanup pass. |

---

**Document Prepared By:**  
* **Lander García Dávila** — Backend & Security Engineer  
* **Jone López San Juan** — Infrastructure & Frontend Engineer
