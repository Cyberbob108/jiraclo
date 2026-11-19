# MiniJira ⚡

A lightweight Jira-style issue tracker built for a startup team of ~15 people.

The manager can see at a glance: who is working on what, how projects and epics are progressing, and how many hours each person has logged.

---

## 🚀 Setup & Run in Under 5 Minutes

### 1. Requirements
- Python 3.12+
- `pip` or `uv`

### 2. Quickstart

```bash
# 1. Clone repository and cd into folder
cd minijira

# 2. Create virtual environment
python -m venv .venv

# On Linux/macOS:
source .venv/bin/activate
# On Windows (PowerShell):
.\.venv\Scripts\Activate.ps1

# 3. Install dependencies
pip install -r requirements.txt

# 4. Initialize database and seed demo data
python manage.py seed_demo

# 5. Start development server
python manage.py runserver
```

Open your browser at **[http://127.0.0.1:8000](http://127.0.0.1:8000)**.

### 3. Demo Accounts

| Role | Username | Password | Notes |
|------|----------|----------|-------|
| **Admin / Manager** | `admin` | `password123` | Full access: projects create/edit, team dashboard, user management, delete issues |
| **Member** | `alice` | `password123` | Software Engineer (has open tasks and work logs) |
| **Member** | `bob` | `password123` | DevOps / Platform Engineer |
| **Member** | `charlie` | `password123` | Frontend Engineer |
| **Member** | `dana` | `password123` | Backend Engineer |

---

## 🧪 Running Tests

To run the complete test suite (32 focused tests covering hierarchy rules, concurrency, rollups, date ranges, and permissions):

```bash
python manage.py test
```

---

## 💡 Key Features & Workflow

### 1. Strict Hierarchy Validation
- **Epic**: Top-level initiative; cannot have a parent.
- **Story / Task**: Parent optional; if specified, must be an Epic in the same project.
- **Subtask**: Parent required; must be a Story or Task in the same project.
- **No Grandchildren for Subtasks**: Subtasks cannot have children. Changing an issue with existing children to a subtask is rejected with a clear error message.

### 2. Safe Issue Numbering
- Per-project sequential issue keys (`WEB-1`, `WEB-2`, `OPS-1`, `OPS-2`).
- Atomically locked under transaction locks (`BEGIN IMMEDIATE`) to prevent concurrent duplicate key collisions.

### 3. Rolled-Up Time Tracking & Epic Progress
- **Derived on Read**: Hours logged on an issue = its own work logs + all descendants' work logs.
- Logging 2.5h on a subtask automatically rolls up to its parent story/task and its grandparent epic.
- **Epic Progress**: Done children / total children (0-100%).

### 4. Interactive Project Board & List Views
- **Board View**: 3 columns (To Do, In Progress, Done) with quick move dropdowns (no drag-and-drop complexity).
- **List View**: Dense, scan-friendly table view.
- **5 Synchronized Filters**: Type, Assignee, Status, Title Search, and "Only this Epic".

### 5. My Work Page
- Personal summary of open tasks assigned to the logged-in member grouped by project.
- Weekly logged hours counter (current week Monday-Sunday).
- Quick log-time interface.

### 6. Team Dashboard (Admin Only)
- Date range filter (default: current week Mon-Sun, with one-click "This Week" and "Last Week" presets).
- **Per-person summary**: Hours logged in range, open issues, in-progress issues, and overdue issues.
- **Drilldown**: Click any team member to inspect their work logs in the date range grouped by project and issue.
- **Project summary**: Total hours logged per project in date range.
- **Unassigned open issues**: Triage list of unassigned open work items.

---

## 🔒 Permissions & Security

- **Managers/Admins** (`is_staff = 1`): Can create/edit/archive projects, delete issues, edit/delete any work logs, and access the Team Dashboard.
- **Members**: Can create, edit, view issues, change status, log time on any issue for themselves, and edit/delete their own work logs. Non-admins cannot open the dashboard or delete other members' work logs (HTTP 403 Forbidden).
- Security essentials: Password hashing using PBKDF2-SHA256 (100,000 iterations), HMAC-signed session cookies, CSRF-safe state transitions.
