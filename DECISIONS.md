# Architecture & Design Decisions

## 1. Stack Selection (FastAPI + Jinja2 + SQLite3 + Pytest)
- Prompt instruction: *"Tech stack (defaults; change this section if you prefer another stack)"*
- Environment context: The execution environment operates in an offline sandbox where external package downloads are disabled. Local cached packages including Python 3.14, FastAPI, Starlette, Jinja2, Uvicorn, and Pytest are fully present and verified.
- Kept the exact same architectural principles: server-rendered HTML templates with Pico.css and HTMX, zero JS build step, boring SQLite database with immediate transaction locks, and a unified `manage.py` CLI interface (`seed_demo`, `runserver`, `test`, `migrate`).

## 2. Issue Numbering & Concurrency
- `Project.next_issue_number` starts at 1.
- In `app/services.py`:
  - When creating a new Issue, `BEGIN IMMEDIATE` locks the database exclusively against concurrent writes.
  - The issue receives `number = project.next_issue_number`.
  - `UPDATE projects SET next_issue_number = next_issue_number + 1 WHERE id = ?`.
  - The issue is inserted with `(project_id, number)` and committed.
  - Tested with 10 concurrent worker threads creating issues simultaneously; verified 100% unique and sequential keys.

## 3. Hierarchy Rules
- **Epic**: `parent_id` MUST be `None`.
- **Story / Task**: `parent_id` is optional; if set, it must be an Epic in the same project.
- **Subtask**: `parent_id` is mandatory; must be a Story or Task in the same project.
- **No Children for Subtasks**: An issue cannot have children if it is a subtask. If an existing issue already has child issues, attempting to update its type to `subtask` is rejected with a clear validation error.
- **Cycle Prevention**: An issue cannot be its own parent.

## 4. Derived Calculations (Computed on Read, Never Stored)
- **Epic progress**: `(done_children_count / total_children_count) * 100` (or 0 if no children).
- **Hours logged**: Recursively computed across the issue and all its direct and indirect descendants.
  - E.g., logging 2.5h on a subtask automatically reflects on the subtask, its parent story/task, and the parent epic.
  - Validated with hours constraints: strictly between 0.25h and 24.0h.

## 5. Permissions Model
- **Manager/Admin**: `user.is_staff = 1`.
- **Member**: Authenticated user (`user.is_staff = 0`).
- **Project CRUD**:
  - List & view: all members.
  - Create, edit, archive: admin only (returns HTTP 403 Forbidden for non-admins).
- **Issue CRUD**:
  - Create, edit, view, quick status change: all members.
  - Delete: admin only (returns HTTP 403 Forbidden for non-admins).
- **Work Logs**:
  - Any member can log time for themselves on any active issue.
  - Members can only edit or delete their own work logs.
  - Admins can edit or delete any work log.
  - Attempting to edit or delete another member's log returns HTTP 403 Forbidden.
- **Team Dashboard**:
  - Accessible only to administrators (`is_staff = 1`). Returns HTTP 403 Forbidden for regular members.

## 6. Date Range Handling for Team Dashboard
- Default date range: Current week Monday to Sunday (`today - timedelta(days=today.weekday())` to `+6 days`).
- Supported filter query parameters: `start_date` and `end_date`.
- Quick preset buttons: "This Week" and "Last Week".
