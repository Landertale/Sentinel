# PROJECT SENTINEL — Technical & Security Architecture Report
## Systems Architecture, Attack Surface Mapping & Access Control Documentation
**Nexus Digital Solutions (NDS) · Internal Cybersecurity Platform**  
**Document Version:** 3.0 (Phases 1, 2 & 3a — Injection & File Handling)  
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
3. **Consolidated Risk Register & Deviation Log:** Unified status of all Phase 1 shortcuts, Phase 2 and Phase 3a remediations (`bcrypt`, `?` SQL parameterization, allowlisted sorting, incident editing, private `instance/uploads/` multi-attachment handling with `/usr/bin/file` inspection), remaining open vulnerabilities (self-selected role at registration, missing `session.clear()` at login, Stored XSS in comments, SSRF, missing CSRF), and deviations.
4. **Phase 3a Injection & File Handling Assessment (Report Section 3, Part 1):** OWASP Top 10:2025 / ASVS 5.0 risk matrix, `"What We Ran / What We Did Not / Evidence"` honesty table, and Technical Decision Diary (`TD-01`–`TD-04`).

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
* **Queue Filtering, Search & Sorting:** Listing (`/incidents`) with substring search (`q`), `severity` filter, `status` filter, and allowlisted sorting (`sort`: `date`, `severity`, `title`; `dir`: `asc`, `desc`) kept in URL query parameters.
* **Incident Editing, Detail & Comments:** Incident editing (`/incidents/<id>/edit` for `title`, `description`, `severity` by owner or analyst/admin), detailed view (`/incidents/<id>`), and chronological investigation comments (`POST /incidents/<id>/comments`).
* **Multi-Attachment Evidence & File Inspection:** Multiple file uploads (`POST /incidents/new`) validated by extension allowlist, traversal check, 5 MB per-file limit, magic bytes, and `/usr/bin/file -b --mime-type`; saved with random UUID filenames under `instance/uploads/` (outside `app/static/`), tracked in the `attachments` table with metadata and `/usr/bin/file` output, and served via `/uploads/<filename>` with `X-Content-Type-Options: nosniff`.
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
* **Repository Layer (`app/repositories/`):** Abstract base classes (`IBaseRepository`, `IUserRepository`, `IIncidentRepository`, `ICommentRepository`, `IAttachmentRepository`) implemented by `MariaDBUserRepository`, `MariaDBIncidentRepository`, `MariaDBCommentRepository`, and `MariaDBAttachmentRepository` using `DatabaseConnection` (`QMarkDictCursor`). Note: `SQLite*Repository` names remain only as Python module-level compatibility aliases pointing to `MariaDB*Repository`.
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

The application exposes **14 custom route handlers** across 3 Flask blueprints plus **1 built-in Flask static route** (15 total handlers / 19 HTTP method-path pairs):

| Endpoint & Method | Handler Function | Auth Check? | Roles Intended / Permitted | Inputs & Source | Controlled By | Actual Code Behavior & Risk Vectors |
| :--- | :--- | :---: | :--- | :--- | :--- | :--- |
| **`GET /`** | `main.index` | No | Public / Any | Session cookie | Client | Checks `"user_id" in session`; redirects (`302`) to `/incidents` or `/login`. |
| **`GET /register`** | `auth.register` | No | Public / Any | None | N/A | Renders `auth/register.html`. |
| **`POST /register`** | `auth.register` | No | Public / Any | `username`, `password`, `role` (Form) | Client / Attacker | Validates `role` against `("analyst", "admin", "employee")` (defaults to `"analyst"`). Hashes password with `bcrypt`, stores user in MariaDB. **Risk:** Any unauthenticated user can self-assign `admin` or `analyst`. |
| **`GET /login`** | `auth.login` | No | Public / Any | None | N/A | Renders `auth/login.html`. |
| **`POST /login`** | `auth.login` | No | Public / Any | `username`, `password` (Form) | Client / Attacker | Verifies credentials via `AuthService.login()`. Sets `session["user_id"]`, `username`, `role`, `last_activity` without calling `session.clear()`. Redirects (`302`) to `/incidents` or re-renders with flash on failure. **Risk:** No session clearing at login (fixation); no rate limiting. |
| **`GET /logout`** | `auth.logout` | No explicit check | Any | Session cookie | Client | Calls `session.clear()`, flashes `"You have been logged out."`, redirects (`302`) to `/login`. **Risk:** State-changing `GET` endpoint (CSRF logout); does not invalidate previously copied stateless cookies server-side. |
| **`POST /extend-session`** | `auth.extend_session` | Yes (`"user_id" in session`) | Any Authenticated | Session cookie | Browser JS | Updates `session["last_activity"] = time.time()`, sets `session.modified = True`, returns JSON `200`; returns JSON `401` if unauthenticated. |
| **`GET /incidents`** | `incidents.list_incidents` | Yes (`is_authenticated()`) | Employee (own), Analyst, Admin | `q`, `severity`, `status`, `sort`, `dir` (Query); `sentinel_severity_pref` (Cookie) | Client / Attacker | If `role == "employee"`, filters SQL query with `created_by = session["username"]`. Escapes `%`/`_` in `LIKE ? ESCAPE '\\'`; maps `sort` (`date`/`severity`/`title`) and `dir` (`asc`/`desc`) via `SORT_COLUMNS`/`SORT_DIRECTIONS` allowlists. **Risk:** Cookie value is unvalidated client input. |
| **`GET /incidents/new`** | `incidents.create_incident` | Yes (`is_authenticated()`) | Employee, Analyst, Admin | None | N/A | Loads analyst/admin list (`get_analysts()`) and renders `incidents/create.html`. |
| **`POST /incidents/new`** | `incidents.create_incident` | Yes (`is_authenticated()`) | Employee (forced `New`), Analyst, Admin | `title`, `description`, `severity`, `status`, `assigned_to`, `source_url` (Form); `attachments` (Multi-File) | Client / Attacker | Forces `status="New"`, `assigned_to=None` for `employee`. Validates each file with `validate_file_content()` (extension allowlist, traversal check, 5 MB limit, magic bytes + `/usr/bin/file -b --mime-type`), saves under `instance/uploads/<uuid>.<ext>`, and stores metadata + `file_info` in `attachments`. Fetches `source_url` title via `PreviewService`. **Risks:** SSRF via `source_url`; no CSRF. |
| **`GET /incidents/<int:incident_id>`** | `incidents.detail_incident` | Yes (`is_authenticated()`) | Employee (own), Analyst, Admin | `incident_id` (URL Path) | Client / Attacker | If incident missing: flashes warning and `302` redirects to `/incidents`. If `role == "employee"` and `incident.created_by != username`: flashes danger and `302` redirects to `/incidents`. Renders `detail.html` with `attachments` metadata and `file_info`. **Risk:** Comments rendered with `\| safe` (Stored XSS). |
| **`GET /incidents/<int:incident_id>/edit`** | `incidents.edit_incident` | Yes (`is_authenticated()`) | Employee (own), Analyst, Admin | `incident_id` (URL Path) | Client / Attacker | Checks existence and `employee` ownership (`flash` + `302` redirect to `/incidents` on denial). Renders `incidents/edit.html`. |
| **`POST /incidents/<int:incident_id>/edit`** | `incidents.edit_incident` | Yes (`is_authenticated()`) | Employee (own), Analyst, Admin | `incident_id` (Path); `title`, `description`, `severity` (Form) | Client / Attacker | Checks existence and `employee` ownership (`flash` + `302` redirect). Validates non-empty fields and severity (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`), updates via `?` parameterized `update_details()`. **Risk:** Missing CSRF token. |
| **`POST /incidents/<int:incident_id>/status`** | `incidents.update_status` | Yes (`is_authenticated()`) | Analyst, Admin (`employee` blocked) | `incident_id` (Path); `status`, `assigned_to` (Form) | Client / Attacker | If `role == "employee"`: flashes danger and `302` redirects to `/incidents/<id>`. Otherwise updates status (`New`, `Assigned to`, `Resolved`) and `assigned_to`. **Risk:** Missing CSRF token. |
| **`POST /incidents/<int:incident_id>/delete`** | `incidents.delete_incident` | Yes (`is_authenticated()`) | Admin only | `incident_id` (URL Path) | Client / Attacker | If `role != "admin"`: flashes danger and `302` redirects to `/incidents/<id>`. Otherwise deletes incident and `302` redirects to `/incidents`. **Risk:** Missing CSRF token. |
| **`POST /incidents/<int:incident_id>/comments`** | `incidents.add_comment` | Yes (`is_authenticated()`) | Employee (own), Analyst, Admin | `incident_id` (Path); `content` (Form) | Client / Attacker | If `role == "employee"` and `incident.created_by != username`: flashes danger and `302` redirects to `/incidents`. Stores `content` verbatim. **Risks:** Stored XSS (`\| safe`), missing CSRF. |
| **`POST /preferences`** | `incidents.set_preferences` | Yes (`is_authenticated()`) | Any Authenticated | `default_severity` (Form) | Client / Attacker | Sets `sentinel_severity_pref` cookie (`max_age=30 days`) without `HttpOnly`, `Secure`, or `SameSite` flags, then `302` redirects to `/incidents`. |
| **`GET /uploads/<path:filename>`** | `incidents.download_attachment` | Yes (`is_authenticated()`) | Employee (own), Analyst, Admin | `filename` (URL Path) | Client / Attacker | Rejects traversal (`is_path_traversal` / out-of-folder path / missing file) with **`abort(404)`**. Checks `employee` ownership via `attachments` table and legacy `incidents.attachment_filename` (`flash` + `302` redirect on denial). Serves from `instance/uploads/` with `as_attachment=True`, `download_name=original_name`, and `X-Content-Type-Options: nosniff`. |
| **`GET /static/<path:filename>`** | Flask built-in `static` | **None** | **Unauthenticated / Public** | `filename` (URL Path) | Client / Attacker | Serves static CSS/JS inside `app/static/`. Uploaded attachments are no longer stored here (moved to `instance/uploads/`). |

---

### 3.3 Trust Boundary & Input Classification (R2)

1. **Path Identifiers (`incident_id`, `filename`):** Supplied by the client in URLs. `incident_id` is typed as `<int:incident_id>` by Werkzeug and passed as a `?` SQL parameter; ownership is checked inline for `employee`. `filename` on `/uploads/<filename>` is checked for path traversal (`abort(404)`), resolved inside `instance/uploads/`, and checked against the `employee`'s incidents.
2. **Search, Filter & Sort Parameters (`q`, `severity`, `status`, `sort`, `dir`, `sentinel_severity_pref`):** Supplied by the client via query string or cookie. Search/filter values are passed via `?` parameterization (`LIKE ? ESCAPE '\\'`), and `sort`/`dir` are mapped through server-side allowlist dictionaries (`SORT_COLUMNS`, `SORT_DIRECTIONS`).
3. **Registration & Login Inputs (`username`, `password`, `role`):** Supplied via POST forms. `username` and `password` are passed via `?` parameters; passwords are verified/hashed with `bcrypt`. `role` at `/register` is checked against `("analyst", "admin", "employee")`, allowing unauthenticated callers to register as `admin`.
4. **Incident Text & Comments (`title`, `description`, `content`):** Stored in MariaDB via `?` parameterized queries. `title` and `description` are auto-escaped by Jinja2 in templates, whereas `comment.content` is rendered with `{{ comment.content | safe }}` in `app/templates/incidents/detail.html` (Stored XSS).
5. **External URL (`source_url`):** Supplied via `POST /incidents/new`. `PreviewService.fetch_source_title()` prepends `http://` if missing and calls `urllib.request.urlopen()` without scheme, hostname, or IP range restrictions (SSRF).
6. **File Uploads (`attachments`):** Validated by `validate_file_content()` (no traversal tokens, non-hidden basename, extension in `ALLOWED_EXTENSIONS`, <= 5 MB per file, magic bytes + `/usr/bin/file -b --mime-type` match, no HTML/script prefixes in text files), then stored in `instance/uploads/` using `f"{uuid.uuid4().hex}{ext.lower()}"`.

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
| **Edit Incident (`GET/POST /incidents/<id>/edit`)** | Allowed only if `incident.created_by == username` | All incidents | All incidents | `flash(..., "danger")` + `302` redirect to `/incidents` |
| **Update Status/Assignee (`POST /incidents/<id>/status`)** | Denied | Allowed | Allowed | `flash(..., "danger")` + `302` redirect to `/incidents/<id>` |
| **Delete Incident (`POST /incidents/<id>/delete`)** | Denied | Denied | Allowed | `flash(..., "danger")` + `302` redirect to `/incidents/<id>` |
| **Download via `/uploads/<filename>`** | Allowed only if `filename` belongs to an incident created by `username` | Any uploaded file | Any uploaded file | `flash(..., "danger")` + `302` redirect to `/incidents` (or `abort(404)` on traversal/missing file) |
| **Download via `/static/uploads/<filename>`** | **404 Not Found** (uploads moved out of `app/static/`) | **404 Not Found** | **404 Not Found** | Flask static handler returns `404` |

---

### 4.3 Access-Control Diagram (Phase 2 — R9)

The diagram below traces how an incoming HTTP request traverses Sentinel's authentication, session timeout, and inline authorization checks:

```mermaid
flowchart TD
    Req["Incoming HTTP Request"] --> StaticCheck{"Path starts with /static/ ?"}

    StaticCheck -->|"Yes (CSS/JS only; uploads moved to instance/uploads/)"| StaticServe["Flask Static Handler: serves static CSS/JS assets (uploads return 404)"]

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
    RouteChecks -->|"GET /incidents/<id>, /edit, or .../comments"| OwnerCheck{"Exists? & (role != 'employee' or created_by == username)?"}
    OwnerCheck -->|"Missing or Employee != creator"| FlashList["flash() + 302 -> /incidents"]
    OwnerCheck -->|"Allowed"| AllowObj["Render detail/edit or save changes"]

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

3. **Attachment Serving (`app/routes/incident_routes.py` vs. `app/__init__.py`):**
   `UPLOAD_FOLDER` defaults to `instance/uploads/` (outside `app/static/`), and `/uploads/<filename>` uses `abort(404)` for traversal/missing files, `flash(...) + redirect(...)` for `employee` ownership failures, and `X-Content-Type-Options: nosniff` on download.

---

# 5. Consolidated Risk, Shortcut & Hardening Register

All Phase 1 intentional shortcuts (`SC-01`–`SC-09`), Phase 2 additions/findings (`SC-10`–`SC-11`), and Phase 3a tracking (`SC-12`) are consolidated below using **OWASP Top 10:2025** and **OWASP ASVS 5.0** classifications and mirrored in [`VULNERABILITIES_AND_SHORTCUTS.md`](../VULNERABILITIES_AND_SHORTCUTS.md):

| ID | Category (OWASP 2025 / ASVS 5.0) | Component / File | Status | Current Implementation & Remaining Exposure |
| :--- | :--- | :--- | :--- | :--- |
| **SC-01** | Password Storage (`A07:2025`) | `app/services/auth_service.py`, `app/models/user.py` | **Fixed (Phase 2)** | Passwords hashed with `bcrypt` (`gensalt()`, `hashpw()`, `checkpw()`). Legacy plain-text passwords are upgraded on first successful login. (`User` model docstrings still reference Phase 1 plain text.) |
| **SC-02** | SQL Injection (`A05:2025` / `ASVS V1.2.4`) | `app/repositories/database.py`, `user_repository.py`, `incident_repository.py`, `comment_repository.py`, `attachment_repository.py` | **Fixed (Phase 3a R1/R2)** | `QMarkDictCursor` translates `?` placeholders to `%s` for `pymysql`. All repository queries bind user values via `?`, `search_and_filter()` escapes `%`/`_` in `LIKE ? ESCAPE '\\'`, `R1` sorting (`date`/`severity`/`title`, `asc`/`desc`) uses strict allowlists (`SORT_COLUMNS`, `SORT_DIRECTIONS`), and `R2` incident editing (`update_details`) is parameterized. |
| **SC-03** | Stored XSS (`A05:2025`) | `app/templates/incidents/detail.html` (L137), `app/services/incident_service.py` | **Open (Phase 3b)** | Investigation comments are stored verbatim and rendered with `{{ comment.content \| safe }}`, allowing stored JavaScript/HTML injection. |
| **SC-04** | Missing CSRF Protection (`A01:2025`) | `app/routes/auth_routes.py`, `app/routes/incident_routes.py`, `app/templates/` | **Open** | State-changing POST forms (and `GET /logout`) do not issue or verify anti-CSRF tokens. |
| **SC-05** | File Uploads, Path Traversal & Static Exposure (`A06:2025`, `A01:2025` / `ASVS V5.2`) | `app/services/incident_service.py`, `app/routes/incident_routes.py`, `app/repositories/attachment_repository.py`, `app/__init__.py` | **Fixed (Phase 3a R3)** | `UPLOAD_FOLDER` moved outside `app/static/` to `instance/uploads/` (blocking `/static/uploads/` direct access). `validate_file_content()` enforces extension allowlist, traversal check, 5 MB per-file limit, magic bytes, `/usr/bin/file -b --mime-type`, and HTML/script prefix rejection (blocking disguised `.html` -> `.png`). Multiple attachments stored in `attachments` table with UUID names; `/uploads/<filename>` sets `as_attachment=True` and `X-Content-Type-Options: nosniff`. |
| **SC-06** | SSRF (`A01:2025`) | `app/services/preview_service.py` | **Open (Phase 4)** | `fetch_source_title()` issues `urllib.request.urlopen()` on arbitrary `source_url` inputs without scheme, DNS, loopback, or RFC 1918 IP filtering. |
| **SC-07** | Session Management, Fixation & Cookies (`A07:2025`, `A02:2025`) | `app/__init__.py`, `app/routes/auth_routes.py`, `app/routes/incident_routes.py` | **Partially Fixed / Open** | **Implemented:** 10-minute inactivity timeout (`enforce_session_timeout`), `/extend-session`, and `session.clear()` on `/logout`. **Open:** `POST /login` does **not** call `session.clear()` (session fixation risk); Flask uses stateless signed cookies without server-side revocation; `SESSION_COOKIE_SECURE` and `SESSION_COOKIE_SAMESITE` are not hardened; `sentinel_severity_pref` cookie lacks `HttpOnly`, `Secure`, and `SameSite`. |
| **SC-08** | Cryptographic Secrets (`A04:2025`) | `app/__init__.py` (L40) | **Open** | `SECRET_KEY` is hardcoded to `"sentinel-insecure-prototype-secret-key"`. |
| **SC-09** | Debug Server Entrypoint (`A02:2025`) | `run.py` (L18) | **Open in `run.py`** | `run.py` runs `app.run(host="0.0.0.0", port=5000, debug=True)`. Apache2 deployment uses `app.wsgi` (importing `app` without triggering `__main__`). |
| **SC-10** | Self-Selected Role at Registration (`A01:2025`) | `app/routes/auth_routes.py`, `app/templates/auth/register.html` | **Open (Phase 2)** | `POST /register` accepts a user-supplied `role` (`analyst`, `admin`, `employee`). Any unauthenticated user can register an `admin` account. |
| **SC-11** | Scattered Authorization Checks (`A01:2025`) | `app/routes/incident_routes.py`, `app/models/user.py` | **Open Deviation (Phase 2)** | Role and ownership checks are written inline inside each route function using `session.get("role")` strings instead of a centralized authorization decorator or `User` polymorphic methods. |
| **SC-12** | Server-Side File Info (`file` Tool) & Safe `subprocess` Execution (`A05:2025` / `ASVS V1.2`, `V5.2`) | `app/services/incident_service.py`, `app/templates/incidents/detail.html` | **Fixed (Phase 3a R4)** | `IncidentService.inspect_file_info()` runs `subprocess.run(["/usr/bin/file", "-b", "--", stored_path], shell=False, capture_output=True, text=True, timeout=5)` on the UUID-renamed path, saves `file_info` in `attachments`, and renders it on `detail.html`. Verified resistant to `;`, `$()`, and backticks. |

---

# 6. Deviation Log (Phase 1 & Phase 2 Plan vs. Actual Code)

| Deviation ID | Requirement / Plan | Actual Implementation in Code | Technical Impact & Follow-Up Action |
| :--- | :--- | :--- | :--- |
| **DEV-01** | **Phase 2 R8:** Centralized, consistent authorization helper/decorator instead of scattered `if role ==` checks. | Authorization is implemented inline via `is_authenticated()` and `if session.get("role") == ...` blocks across all 8 routes in `app/routes/incident_routes.py`. `User` polymorphic methods (`can_view_all_incidents()`, `can_delete_incidents()`) are unused by routes. | Increases maintenance risk if new roles or endpoints are added. Refactor into centralized decorators (e.g., `@login_required`, `@roles_required(...)`) or service-level authorization checks. |
| **DEV-02** | **HTTP 403 / 404 Error Responses:** Standard authorization denial (`403`) and missing object (`404`) responses. | `detail_incident`, `update_status`, `delete_incident`, `add_comment`, and `download_attachment` (ownership check) use `flash(..., "danger")` + `302` redirect. Only `download_attachment` (path traversal/missing file) returns `abort(404)`, and `/extend-session` returns `401` JSON. | Functional for browser UI workflows, though automated clients receive `302` redirects rather than `403`/`404` status codes. |
| **DEV-03** | **Phase 2 R3:** Session fixation prevention at authentication. | `/logout` invokes `session.clear()`, whereas `POST /login` writes session keys directly without calling `session.clear()`. | Pre-existing session values are not wiped on login, and client-side Flask cookies cannot be rotated server-side. Add `session.clear()` at login and migrate to server-side session storage. |
| **DEV-04** | **Phase 2 R5 / Registration Control:** Restricted role assignment (`employee`/`User` default, privileged roles provisioned by Admin). | `POST /register` exposes a `role` selector allowing any public user to choose `analyst`, `admin`, or `employee`. | Allows unauthenticated privilege escalation to `admin`. Restrict `/register` to `employee` by default and move `analyst`/`admin` role assignment to an admin-only endpoint. |
| **DEV-05** | **Attachment Isolation:** Uploaded files accessible only to authorized users (`employee` limited to own incidents). | **Resolved (Phase 3a):** `UPLOAD_FOLDER` moved outside `app/static/` to `instance/uploads/`, so `/static/uploads/<filename>` returns `404`. Downloads require `/uploads/<filename>` auth and ownership checks. | Closed. |
| **DEV-06** | **Phase 1 Storage Plan -> MariaDB Migration & Test Isolation:** Initial Phase 1 docs/tests referenced SQLite (`sentinel.db`). | **Resolved (Phase 3a):** Application uses MariaDB (`pymysql` + `QMarkDictCursor`); `tests/` now isolate execution against a dedicated `sentinel_test` MariaDB database (`BCRYPT_ROUNDS=4` in tests, `12` in production). | Closed (`SQLite*Repository` compatibility aliases retained). |
| **DEV-07** | **UI Helper Text Consistency:** `incidents/create.html` form guidance. | **Resolved (Phase 3a):** Outdated R19 unvalidated-upload warning removed and replaced with allowed types and 5 MB per-file limit guidance. | Closed. |

---

# 7. Phase 3a — Injection & File Handling Assessment (Report Section 3, Part 1 — Requirement R5)

This section maps the **Phase 3a Handout (R1–R5)** against Sentinel's implemented codebase, using **OWASP Top 10:2025** and **OWASP ASVS 5.0**.

### 7.1 Injection & File Handling Risk Table (Phase 3a R5)

| Risk (OWASP 2025 / ASVS 5.0) | Feature & Code Location | Why It Was a Problem | How Proved (Attack Payload) | Mitigation Applied & Why It Works | How Verified & Remaining Notes |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **SQL Injection in Search, Filters & Sorting (`A05:2025` / `ASVS V1.2.4`)** | **R1** — `incident_routes.py` (`list_incidents`), `incident_repository.py` (`search_and_filter`) | Phase 1 used f-string SQL interpolation (`LIKE '%{search_term}%'`, `created_by = '{created_by}'`), enabling filter bypass (including bypassing `employee` isolation). `ORDER BY` identifiers cannot be `?`-bound. | `q=' OR '1'='1`, `severity=' OR 1=1--`, `sort=id; DROP TABLE incidents--`, `dir=DESC; --` | `QMarkDictCursor` + `?` placeholders bind `q`, `severity`, `status`, and `created_by` separately from SQL structure; `%`/`_` are escaped in `LIKE ? ESCAPE '\\'`; `sort` (`date`, `severity`, `title`) and `dir` (`asc`, `desc`) map through strict server-side `SORT_COLUMNS`/`SORT_DIRECTIONS` allowlists. | Automated tests `test_r1_sorting_and_combined_filters`, `test_r1_sqli_in_search_and_sort_and_owner_filter`, and negative control `test_negative_control_sqli_defense` pass. Note: optional R1 date-range filter (`from`/`to`) is not implemented; status labels retain Phase 2 names (`New`/`Assigned to`/`Resolved`). |
| **SQL Injection in Auth, Forms & Incident Editing (`A05:2025` / `ASVS V1.2.4`)** | **R2** — `user_repository.py`, `incident_repository.py` (`save`, `update_details`), `comment_repository.py`, `incident_routes.py` (`edit_incident`) | Phase 1 concatenated `username`, `title`, `description`, and `content` into SQL strings, breaking on apostrophes (`O'Brien`) and allowing SQLi on login and forms. | `' OR '1'='1' --` in `/login`; real-world text `O'Brien's "Alert" — áéíóú 🛡️` | All repository queries use `?` placeholders via `QMarkDictCursor`, preserving apostrophes, quotes, accents, and emoji unchanged. `GET/POST /incidents/<id>/edit` enforces `employee` ownership (`created_by == username`). | Automated tests `test_r2_real_world_text_and_login_sqli_blocked` and `test_r2_incident_edit_authorization` pass. |
| **Disallowed / Disguised File Uploads & Oversized Files (`A06:2025` / `ASVS V5.2`)** | **R3** — `incident_routes.py` (`create_incident`), `incident_service.py` (`validate_file_content`), `attachment_repository.py` | Phase 1 saved any file without size or content checks; extension-only checks accept `.html` renamed to `.png`. | `exploit.php`, `evil_disguised.png` (`<!DOCTYPE html><script>...`), `big.log` (5 MB + 1 byte) | `validate_file_content()` checks extension allowlist, 5 MB per-file limit (`MAX_FILE_SIZE_BYTES`), magic-byte headers (`MAGIC_SIGNATURES`), `/usr/bin/file -b --mime-type`, and HTML/script prefixes in text files; stores multiple attachments in `attachments` table with UUID names. | Automated tests `test_r3_disguised_oversized_and_traversal_uploads_rejected`, `test_r3_r4_multiple_attachments_metadata_and_file_info`, and negative control `test_negative_control_disguised_file_defense` pass. |
| **Path Traversal & Public Static Storage Bypass (`A01:2025` / `ASVS V5.2`)** | **R3** — `incident_routes.py` (`download_attachment`), `incident_service.py` (`is_path_traversal`), `app/__init__.py` (`UPLOAD_FOLDER`) | Traversal sequences could read/write outside `UPLOAD_FOLDER`, and storing uploads in `app/static/uploads` exposed `/static/uploads/<uuid>` without auth or IDOR checks. | `../../etc/passwd.log` on upload; `GET /uploads/..%2f..%2fetc/passwd`; `GET /static/uploads/<uuid>` | Upload rejects `..`, `/`, `\`, `\x00`, `%2e`, `%2f`, `%5c`; `UPLOAD_FOLDER` moved to `instance/uploads/`; `/uploads/<filename>` checks containment (`abort(404)`), `employee` ownership, and sets `as_attachment=True` + `X-Content-Type-Options: nosniff`. | Verified in `test_r3_disguised_oversized_and_traversal_uploads_rejected` and `test_r3_r4_multiple_attachments_metadata_and_file_info` (`/static/uploads/...` returns `404`; `/uploads/...` sets `nosniff`). |
| **OS Command Injection in Server-Side File Info (`A05:2025` / `ASVS V1.2`)** | **R4** — `incident_service.py` (`inspect_file_info`), `detail.html` | Executing `/usr/bin/file` via a shell string with user filenames allows arbitrary command execution. | `report;touch sentinel_r4_cmd_inj_test_marker;$(id)\`uname\`.txt` | `inspect_file_info()` invokes `subprocess.run(["/usr/bin/file", "-b", "--", stored_path], shell=False, capture_output=True, text=True, timeout=5)` using the server-generated UUID path. | Automated test `test_r4_shell_metacharacters_in_filename_cannot_execute` passes (no marker file created, `File info:` rendered). |

---

### 7.2 "What We Ran / What We Did Not / Evidence" (Honesty Table — Phase 3a R5)

| Check / Test Item | Status | Observed Evidence / Honest Notes |
| :--- | :--- | :--- |
| **Full Automated `unittest` Suite (`venv/bin/python3 -m unittest discover -v tests`)** | **Passed (21/21 in 4.208s)** | Run after final Phase 3a changes against isolated `sentinel_test` MariaDB database (`BCRYPT_ROUNDS=4` in test config; `test_production_bcrypt_rounds_is_strong` verifies default `BCRYPT_ROUNDS >= 12`). |
| **Phase 3a `R1` Sorting + SQLi Automated Tests (`test_phase3a_security.py`)** | **Passed (2/2 tests)** | Verified combined `q`/`severity`/`status`/`sort`/`dir` sorting and SQLi payloads across `q`, `severity`, `status`, `sort`, `dir` without bypassing `employee` isolation. |
| **Phase 3a `R2` Real-World Text & Incident Edit Auth Tests (`test_phase3a_security.py`)** | **Passed (2/2 tests)** | Verified `O'Brien`, quotes, accents, and emoji persist unchanged across create/edit/comment; verified `employee` edit IDOR protection (`302` redirect + unchanged DB record). |
| **Phase 3a `R3` & `R4` Multi-Attachment, 5 MB, Disguised File, Private Storage & `file` Command Injection Tests** | **Passed (3/3 tests)** | Verified multi-file upload metadata, `File info:` from `/usr/bin/file`, `.html->.png`/`.php`/`>5MB`/traversal rejection, `/static/uploads/` `404`, `nosniff` header, and `;`/`$()`/backtick filename safety. |
| **Negative Control Tests (`test_negative_control_sqli_defense`, `test_negative_control_disguised_file_defense`)** | **Passed (2/2 tests)** | Proved unparameterized f-string SQL leaks `Admin Secret` to `emp_1` on `') OR 1=1 -- `, and extension-only `is_safe_upload()` accepts disguised `.html->.png` while full validation rejects it. |
| **Live Apache2 `mod_wsgi` Reload & Smoke Check** | **Passed (`HTTP 200`)** | `touch app.wsgi` reloaded WSGI process; `GET http://localhost/login` returned `200`, and `instance/uploads/` initialized on startup. |
| **Optional `R1` Date-Range Filter & Phase 3b/4 Controls (XSS, CSRF, SSRF, Session Fixation)** | **Not Implemented / Deferred** | Optional `R1` date-range filter was not added; Stored XSS (`| safe`), CSRF, SSRF, self-selected registration role, and login `session.clear()` remain open for Phases 3b/4 and are disclosed in Section 5. |

---

# 8. Technical Decision Diary (Started in Phase 3a)

Each entry follows the required `Context · Options · Decision · Consequence` structure.

### TD-01 — Database Parameterization via `QMarkDictCursor` (`?` Placeholders)
* **Context:** Phase 1 used raw f-string SQL across repositories; PyMySQL natively uses `%s` format placeholders rather than DB-API `?` qmark placeholders.
* **Options:** (1) Rewrite all queries using PyMySQL `%s` placeholders directly; (2) Add a `QMarkDictCursor` subclass in `app/repositories/database.py` translating `?` to `%s`; (3) Introduce SQLAlchemy ORM.
* **Decision:** Implemented `QMarkDictCursor(pymysql.cursors.DictCursor)` so all repository queries (`user_repository.py`, `incident_repository.py`, `comment_repository.py`) use `?` placeholders without adding an ORM dependency (honoring Phase 1 constraint).
* **Consequence:** Eliminates string interpolation for bindable data values across existing queries while keeping standard SQL syntax. Does **not** parameterize SQL identifiers (e.g., `ORDER BY` columns for upcoming Phase 3a `R1`), which will require an explicit server-side allowlist mapping.

### TD-02 — File Upload Validation, Private Storage & Multi-Attachment Schema
* **Context:** Phase 1 stored attachments by `os.path.basename()` without restriction (`SC-05`), and post-Phase 2 `is_safe_upload()` still kept `UPLOAD_FOLDER` inside `app/static/uploads` with single-file storage and extension-only checking.
* **Options:** (1) Extension-only check in `app/static/uploads`; (2) Move `UPLOAD_FOLDER` to `instance/uploads/` outside `app/static/`, add a dedicated `attachments` table, enforce 5 MB per file, and validate content using magic bytes + `/usr/bin/file -b --mime-type`.
* **Decision:** Implemented Option (2) in `app/__init__.py`, `app/repositories/attachment_repository.py`, and `IncidentService.validate_file_content()`.
* **Consequence:** Eliminates `/static/uploads/` auth/IDOR bypass, blocks `.html` disguised as `.png`, enforces `X-Content-Type-Options: nosniff` + `as_attachment=True` on `/uploads/<filename>`, and supports multiple attachments per incident with full metadata.

### TD-03 — Route-Level Flash + Redirect vs. HTTP `403`/`404` & Centralized Decorators
* **Context:** Phase 2 required server-side authorization (`employee` restricted to own incidents, `admin`-only deletion) via a consistent mechanism (`R8`).
* **Options:** (1) Return `abort(403)` / `abort(404)` via centralized decorators calling `User` model permission methods; (2) Place inline `if session.get("role") ...` checks inside each route in `incident_routes.py` returning `flash()` + `302` redirects.
* **Decision:** Retained inline route checks with `flash()` + `302` redirects for browser UX (while `download_attachment` uses `abort(404)` for traversal/missing files).
* **Consequence:** Browser users receive styled alert banners, though authorization logic remains repeated across route functions (`DEV-01`), `User` domain methods remain unused by routes, and automated clients observe `302` instead of `403`/`404` (`DEV-02`).

### TD-04 — Phase 3a Sorting Allowlist, Safe `/usr/bin/file` Execution & Test Isolation
* **Context:** Phase 3a required sortable queries (`R1`), safe server-side `file` inspection (`R4`), and fast isolated automated tests (`R5`) without weakening production `bcrypt` cost.
* **Options:** (1) Interpolate sort parameters directly or run `file` via `shell=True`; (2) Map `sort`/`dir` via static allowlist dicts (`SORT_COLUMNS`, `SORT_DIRECTIONS`), run `subprocess.run(["/usr/bin/file", "-b", "--", stored_path], shell=False, timeout=5)` on UUID paths, and isolate tests to `sentinel_test` DB with `BCRYPT_ROUNDS=4` while keeping production `BCRYPT_ROUNDS=12`.
* **Decision:** Implemented Option (2) across `MariaDBIncidentRepository`, `IncidentService`, `app/__init__.py`, and `tests/`.
* **Consequence:** Prevents SQLi in `ORDER BY` and OS command injection in `/usr/bin/file` while keeping the 21-test suite isolated from the live `sentinel` database (~4.2s runtime).

---

**Document Prepared By:**  
* **Lander García Dávila** — Backend & Security Engineer  
* **Jone López San Juan** — Infrastructure & Frontend Engineer
