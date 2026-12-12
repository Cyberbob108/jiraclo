# MyMiTRAA Project & Task Management Application — Completed Design Overview & Tech Stack

## 1. Executive Summary

This application is a lean, Jira-inspired project and task management SaaS application tailored for a small startup team (`Venkatesh`, `Pritish`, `Jatin`, `Priyanshu`, and `System Admin`). Designed around the **YAGNI** (You Aren't Gonna Need It) principle, it delivers core Jira-style workflows—strategy planning, sprint/backlog management, strict issue hierarchies, time tracking, and team dashboards—without heavy frontend build tooling or unnecessary infrastructure overhead.

---

## 2. Technology Stack

| Layer | Technology / Library | Purpose & Rationale |
|---|---|---|
| **Language & Runtime** | Python 3.12+ (tested on 3.14) | Clean type-safe domain models and fast iteration |
| **Web Framework** | **FastAPI** (`>=0.115.0`) + **Starlette** | High-performance async/sync HTTP routing, dependency injection, and middleware |
| **ASGI Server** | **Uvicorn** (`>=0.30.0`) | Production-ready ASGI server with hot-reload in dev mode |
| **Templating / UI** | **Jinja2** (`>=3.1.4`) SSR | Server-rendered HTML with contextual XSS auto-escaping and custom `jira_time` filter |
| **Frontend Styling** | Native CSS3 + CSS Custom Properties + Vanilla JS | Zero-build frontend styled after Jira + **MyMiTRAA** brand (`#514ad7`, `#6c63ff`, `Inter` font) |
| **Form Parsing** | `python-multipart` (`>=0.0.9`) | HTML form submission handling (`application/x-www-form-urlencoded` / `multipart/form-data`) |
| **Database** | **SQLite 3** (`tracker.db`) | Embedded relational database with `WAL` journal mode and `PRAGMA foreign_keys = ON` |
| **Testing** | **Pytest** (`>=8.0.0`) + **HTTPX** (`>=0.27.0`) | Unit, hierarchy, concurrency, security, and end-to-end integration tests |
| **Containerization** | **Docker** (`python:3.12-slim`) | Single-container deployment via `Dockerfile` and `manage.py` |

---

## 3. Architecture Overview

The codebase follows a clean 4-layer modular monolith inside `app/`:

```text
manage.py                  # Unified CLI: migrate, seed_demo, runserver, test
app/
├── config.py              # Environment config (DATABASE_URL, SECRET_KEY, DEBUG)
├── db.py                  # SQLite connection helper, WAL setup, idempotent DDL migrations
├── models.py              # Dataclasses, validation rules, Jira duration parser, hour rollups
├── auth.py                # PBKDF2-HMAC-SHA256 hashing, HMAC-SHA256 expiring session tokens
├── services.py            # Transactional business logic (CRUD, numbering locks, estimates)
├── main.py                # FastAPI app, security middleware, RBAC dependencies, 46 HTTP routes
├── seed.py                # Demo data generator (ENTLP, WEB, OPS projects, ENTLP-8455 & sprints)
└── templates/             # 18 Jinja2 HTML templates (base layout, board, backlog, detail, etc.)
tests/                     # 6 test suites (44 automated tests)
```

### Key Architectural Patterns

1. **Server-Side Rendering (SSR)**: All pages render directly from FastAPI routes via [`render()`](app/main.py) with shared global navigation context (`all_projects`, `all_users`).
2. **Atomic Issue Numbering**: Issue creation uses `BEGIN IMMEDIATE` SQLite write locks in [`create_issue()`](app/services.py) to increment `projects.next_issue_number` safely under concurrent load (e.g., `ENTLP-8455`, `WEB-1`).
3. **Computed-on-Read Rollups**: Epic completion percentages and hierarchical logged hours (`own_hours` + descendant `subtask`/`story`/`task`/`bug` hours) are derived dynamically from `work_logs` and `issues`, preventing stale denormalized totals.
4. **Jira Time Syntax Engine**: [`parse_jira_time_str()`](app/models.py) and [`format_jira_time()`](app/models.py) convert human-readable durations (`3w 4d 12h`, `1d 4h`, `30m`, where `1w = 40h`, `1d = 8h`) into decimal hours.

---

## 4. Database Schema (`app/db.py`)

7 relational tables with 10 performance indexes:

```mermaid
erDiagram
    USERS ||--o{ ISSUES : "assigned / reported"
    USERS ||--o{ WORK_LOGS : logs
    USERS ||--o{ COMMENTS : writes
    USERS ||--o{ STRATEGIES : owns
    PROJECTS ||--o{ SPRINTS : contains
    PROJECTS ||--o{ ISSUES : contains
    PROJECTS ||--o{ STRATEGIES : aligns
    SPRINTS ||--o{ ISSUES : schedules
    ISSUES ||--o{ ISSUES : "parent_id hierarchy"
    ISSUES ||--o{ WORK_LOGS : tracks
    ISSUES ||--o{ COMMENTS : discusses
```

- **`users`**: `id`, `username` (unique), `password_hash`, `email`, `full_name`, `is_staff` (admin/manager flag), `created_at`
- **`projects`**: `id`, `key` (2–5 uppercase letters), `name`, `description`, `is_archived`, `next_issue_number`, `created_at`
- **`sprints`**: `id`, `project_id`, `name`, `goal`, `start_date`, `end_date`, `is_active`, `is_completed`, `created_at`
- **`issues`**: `id`, `project_id`, `number`, `type` (`epic`, `story`, `task`, `bug`, `subtask`), `parent_id`, `title`, `description`, `status` (`todo`, `open`, `in_progress`, `review`, `resolved`, `closed`, `done`), `priority`, `assignee_id`, `reporter_id`, `due_date`, `estimate_hours`, `remaining_hours`, `resolution`, `labels`, `fix_version`, `component`, `security_level`, `sprint_id`, `votes`, `watchers`, `created_at`, `updated_at`
- **`work_logs`**: `id`, `issue_id`, `user_id`, `date` (`YYYY-MM-DD`), `hours` (`0.25–24.0`), `note`, `created_at`
- **`comments`**: `id`, `issue_id`, `user_id`, `body`, `created_at`, `updated_at`
- **`strategies`**: `id`, `project_id`, `title`, `description`, `quarter`, `status`, `owner_id`, `created_at`

---

## 5. Application Modules & Workflows

1. **Authentication & RBAC** (`/login`, `/logout`, `/admin/users`):
   - Case-insensitive username or email login (`admin`, `venkatesh`, `pritish`, `jatin`, `priyanshu`).
   - Role separation via [`require_user`](app/main.py) (all members) and [`require_admin`](app/main.py) (`is_staff=True` for project creation/editing, issue deletion, user provisioning, and Team Dashboard).
2. **Global Navigation & Search** (`app/templates/base.html`, `/search`, `/issues/create-global`):
   - Branded **MyMiTRAA** top navigation bar (`Dashboards`, `Projects`, `Issues`, `Boards`, `Plans`, `Tests`, `Dataplane Reports`), global `[Create]` modal, and instant key/keyword search (e.g., `ENTLP-8455` jumps directly to the issue).
3. **Projects, Active Sprints Board & Backlog** (`/projects`, `/projects/{id}/board`, `/projects/{id}/list`, `/projects/{id}/backlog`):
   - 4-column Active Sprints Kanban board (`To Do / Open`, `In Progress`, `Review`, `Done / Resolved`), synchronized multi-filter bar, dense table list view, and Sprint lifecycle management (`Create`, `Start`, `Complete`, move issues between sprints/backlog).
4. **Issue Detail, Workflow Transitions & Time Logging** (`/issues/{id}`):
   - Strict hierarchy enforcement: `Epic` (top-level) → `Story` / `Task` / `Bug` → `Subtask` (no grandchildren).
   - Jira-style workflow transition dropdown (`Start Progress`, `Create P4`, `Resolve Issue`, `Close Issue`, `Review Issue`) with automatic `Unresolved`/`Resolved` updates.
   - `More ▾` action menu (`Log work`, `Find on a board`, `Add vote`, `Stop watching`, `Create sub-task`, `Delete`).
   - **Log Work Modal** supporting Jira time strings and 4 remaining-estimate modes (`Adjust automatically`, `Use existing estimate`, `Set to`, `Reduce by`).
   - Visual Time Tracking progress bars (`Estimated`, `Remaining`, `Logged`), Agile Sprint summary, and tabbed Activity stream (`Comments`, `Work Log`, `History`, `Activity`).
5. **Plans, Releases, Components & Reports** (`/plans`, `/projects/{id}/releases`, `/projects/{id}/components`, `/projects/{id}/reports`):
   - Quarterly work strategy / OKR goals aligned with live epic completion rollups, fix-version release tracking (e.g., `cMLC_4.6.0`), component grouping, and issue/hour distribution reports.
6. **My Work & Team Dashboard** (`/my-work`, `/dashboard`, `/dashboard/user/{id}`):
   - Personal weekly logged hours and assigned open items with quick time-logging; Admin-only date-range team workload, overdue issue tracking, and unassigned triage list.

---

## 6. Production SaaS Security Controls

- **Password Storage**: `PBKDF2-HMAC-SHA256` with 100,000 iterations, random 16-byte hex salts, and `hmac.compare_digest` constant-time verification ([`app/auth.py`](app/auth.py)).
- **Signed Expiring Sessions**: HMAC-SHA256 signed `session_user` cookies embedding a 7-day expiration timestamp, `HttpOnly`, `SameSite=Lax`, and `Secure` over HTTPS.
- **Defense-in-Depth CSRF Middleware**: [`security_middleware`](app/main.py) validates `Origin` and `Referer` headers against `Host` on all state-changing HTTP methods (`POST`, `PUT`, `DELETE`, `PATCH`).
- **HTTP Security Headers**: Injects `X-Content-Type-Options: nosniff`, `X-Frame-Options: SAMEORIGIN`, `Referrer-Policy: strict-origin-when-cross-origin`, and `X-XSS-Protection: 1; mode=block`.
- **Open Redirect Mitigation**: [`safe_redirect_url()`](app/main.py) restricts `next` and `return_url` targets strictly to relative internal `/path` destinations.
- **Brute-Force Rate Limiting**: Per-IP failed login throttling (blocks after 10 consecutive failures within 5 minutes).
- **Injection & XSS Prevention**: 100% parameterized SQLite queries (`?` placeholders) and automatic Jinja2 HTML escaping across all 18 templates.

---

## 7. Verification Suite

All 44 automated tests in `tests/` verify hierarchy rules, concurrent issue numbering, hour rollups, date-range queries, role-based permissions, session signing/expiration, open-redirect protection, and case-insensitive/email authentication.
