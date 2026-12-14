import json
import sqlite3
from datetime import datetime, timezone
from typing import Optional, List, Dict, Any, Tuple
from decimal import Decimal
from app.models import (
    User, Issue, Project, WorkLog, Comment, Sprint, Strategy, AuditLog, ValidationError,
    validate_hierarchy, ISSUE_TYPES, STATUSES, PRIORITIES, parse_jira_time_str
)

def create_project(conn: sqlite3.Connection, key: str, name: str, description: str = "") -> Project:
    clean_key = Project.validate_key(key)
    name = name.strip()
    if not name:
        raise ValidationError("Project name is required.")

    # Check key uniqueness
    existing = conn.execute("SELECT id FROM projects WHERE key = ?", (clean_key,)).fetchone()
    if existing:
        raise ValidationError(f"Project with key '{clean_key}' already exists.")

    cursor = conn.cursor()
    cursor.execute(
        "INSERT INTO projects (key, name, description, is_archived, next_issue_number) VALUES (?, ?, ?, 0, 1)",
        (clean_key, name, description)
    )
    project_id = cursor.lastrowid
    row = conn.execute("SELECT * FROM projects WHERE id = ?", (project_id,)).fetchone()
    return Project(
        id=row["id"],
        key=row["key"],
        name=row["name"],
        description=row["description"],
        is_archived=bool(row["is_archived"]),
        next_issue_number=row["next_issue_number"],
        created_at=row["created_at"]
    )

def update_project(conn: sqlite3.Connection, project_id: int, name: str, description: str, is_archived: bool) -> None:
    name = name.strip()
    if not name:
        raise ValidationError("Project name is required.")
    conn.execute(
        "UPDATE projects SET name = ?, description = ?, is_archived = ? WHERE id = ?",
        (name, description, 1 if is_archived else 0, project_id)
    )

def create_issue(
    conn: sqlite3.Connection,
    project_id: int,
    issue_type: str,
    title: str,
    description: str = "",
    parent_id: Optional[int] = None,
    status: str = "todo",
    priority: str = "medium",
    assignee_id: Optional[int] = None,
    reporter_id: int = 1,
    due_date: Optional[str] = None,
    estimate_hours: Optional[float] = None,
    remaining_hours: Optional[float] = None,
    resolution: str = "Unresolved",
    labels: str = "",
    fix_version: str = "",
    component: str = "",
    security_level: str = "Unrestricted Access",
    sprint_id: Optional[int] = None
) -> Issue:
    title = title.strip()
    if not title:
        raise ValidationError("Issue title is required.")

    if status not in STATUSES:
        raise ValidationError(f"Invalid status: {status}")
    if priority not in PRIORITIES:
        raise ValidationError(f"Invalid priority: {priority}")

    # Enforce hierarchy validation
    validate_hierarchy(conn, issue_type, parent_id, project_id)

    if remaining_hours is None and estimate_hours is not None:
        remaining_hours = estimate_hours

    # Safe issue numbering under transaction lock
    conn.execute("BEGIN IMMEDIATE;")
    try:
        project_row = conn.execute(
            "SELECT id, key, next_issue_number FROM projects WHERE id = ?",
            (project_id,)
        ).fetchone()
        if not project_row:
            raise ValidationError("Project not found.")

        number = project_row["next_issue_number"]
        next_number = number + 1

        conn.execute(
            "UPDATE projects SET next_issue_number = ? WHERE id = ?",
            (next_number, project_id)
        )

        cursor = conn.cursor()
        cursor.execute("""
            INSERT INTO issues (
                project_id, number, type, parent_id, title, description,
                status, priority, assignee_id, reporter_id, due_date, estimate_hours,
                remaining_hours, resolution, labels, fix_version, component, security_level, sprint_id
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            project_id, number, issue_type, parent_id, title, description,
            status, priority, assignee_id, reporter_id, due_date, estimate_hours,
            remaining_hours, resolution, labels, fix_version, component, security_level, sprint_id
        ))
        issue_id = cursor.lastrowid
        conn.execute("COMMIT;")
    except Exception:
        conn.execute("ROLLBACK;")
        raise

    return get_issue_by_id(conn, issue_id)

def update_issue(
    conn: sqlite3.Connection,
    issue_id: int,
    issue_type: str,
    title: str,
    description: str,
    parent_id: Optional[int],
    status: str,
    priority: str,
    assignee_id: Optional[int],
    due_date: Optional[str] = None,
    estimate_hours: Optional[float] = None,
    remaining_hours: Optional[float] = None,
    resolution: Optional[str] = None,
    labels: Optional[str] = None,
    fix_version: Optional[str] = None,
    component: Optional[str] = None,
    sprint_id: Optional[int] = None
) -> None:
    title = title.strip()
    if not title:
        raise ValidationError("Issue title is required.")
    if status not in STATUSES:
        raise ValidationError(f"Invalid status: {status}")
    if priority not in PRIORITIES:
        raise ValidationError(f"Invalid priority: {priority}")

    existing = conn.execute("SELECT id, project_id, remaining_hours, resolution, labels, fix_version, component, sprint_id FROM issues WHERE id = ?", (issue_id,)).fetchone()
    if not existing:
        raise ValidationError("Issue not found.")

    project_id = existing["project_id"]
    validate_hierarchy(conn, issue_type, parent_id, project_id, issue_id=issue_id)

    cur_rem = remaining_hours if remaining_hours is not None else existing["remaining_hours"]
    cur_res = resolution if resolution is not None else existing["resolution"]
    cur_labels = labels if labels is not None else existing["labels"]
    cur_fix = fix_version if fix_version is not None else existing["fix_version"]
    cur_comp = component if component is not None else existing["component"]
    cur_sprint = sprint_id if sprint_id is not None else existing["sprint_id"]

    conn.execute("""
        UPDATE issues SET
            type = ?,
            title = ?,
            description = ?,
            parent_id = ?,
            status = ?,
            priority = ?,
            assignee_id = ?,
            due_date = ?,
            estimate_hours = ?,
            remaining_hours = ?,
            resolution = ?,
            labels = ?,
            fix_version = ?,
            component = ?,
            sprint_id = ?,
            updated_at = CURRENT_TIMESTAMP
        WHERE id = ?
    """, (
        issue_type, title, description, parent_id, status, priority,
        assignee_id, due_date, estimate_hours, cur_rem, cur_res, cur_labels, cur_fix, cur_comp, cur_sprint, issue_id
    ))

def update_issue_status(conn: sqlite3.Connection, issue_id: int, new_status: str, resolution: Optional[str] = None) -> None:
    if new_status not in STATUSES:
        raise ValidationError(f"Invalid status: {new_status}")
    res = resolution
    if not res:
        if new_status in ("resolved", "closed", "done"):
            res = "Resolved"
        elif new_status in ("open", "todo", "in_progress", "review"):
            res = "Unresolved"
        else:
            res = "Unresolved"

    conn.execute(
        "UPDATE issues SET status = ?, resolution = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?",
        (new_status, res, issue_id)
    )

def delete_issue(conn: sqlite3.Connection, issue_id: int) -> None:
    conn.execute("DELETE FROM issues WHERE id = ?", (issue_id,))

def get_issue_by_id(conn: sqlite3.Connection, issue_id: int) -> Issue:
    row = conn.execute("""
        SELECT i.*, 
               p.key as project_key, p.name as project_name,
               u_assignee.username as assignee_name,
               COALESCE(u_assignee.full_name, u_assignee.username) as assignee_full_name,
               u_reporter.username as reporter_name,
               COALESCE(u_reporter.full_name, u_reporter.username) as reporter_full_name,
               parent.number as parent_number,
               parent.title as parent_title,
               s.name as sprint_name
        FROM issues i
        JOIN projects p ON i.project_id = p.id
        LEFT JOIN users u_assignee ON i.assignee_id = u_assignee.id
        JOIN users u_reporter ON i.reporter_id = u_reporter.id
        LEFT JOIN issues parent ON i.parent_id = parent.id
        LEFT JOIN sprints s ON i.sprint_id = s.id
        WHERE i.id = ?
    """, (issue_id,)).fetchone()

    if not row:
        raise ValidationError(f"Issue with id {issue_id} not found.")

    parent_key = f"{row['project_key']}-{row['parent_number']}" if row['parent_number'] else None
    row_dict = dict(row)

    return Issue(
        id=row_dict["id"],
        project_id=row_dict["project_id"],
        number=row_dict["number"],
        type=row_dict["type"],
        parent_id=row_dict["parent_id"],
        title=row_dict["title"],
        description=row_dict.get("description", "") or "",
        status=row_dict["status"],
        priority=row_dict["priority"],
        assignee_id=row_dict["assignee_id"],
        reporter_id=row_dict["reporter_id"],
        due_date=row_dict["due_date"],
        estimate_hours=row_dict["estimate_hours"],
        remaining_hours=row_dict.get("remaining_hours"),
        resolution=row_dict.get("resolution") or "Unresolved",
        labels=row_dict.get("labels") or "",
        fix_version=row_dict.get("fix_version") or "",
        component=row_dict.get("component") or "",
        security_level=row_dict.get("security_level") or "Unrestricted Access",
        sprint_id=row_dict.get("sprint_id"),
        votes=int(row_dict.get("votes") or 0),
        watchers=int(row_dict.get("watchers") or 0),
        created_at=row_dict["created_at"],
        updated_at=row_dict["updated_at"],
        project_key=row_dict["project_key"],
        project_name=row_dict["project_name"],
        assignee_name=row_dict["assignee_name"],
        reporter_name=row_dict["reporter_name"],
        parent_key=parent_key,
        parent_title=row_dict["parent_title"],
        sprint_name=row_dict.get("sprint_name")
    )

def create_work_log(
    conn: sqlite3.Connection,
    issue_id: int,
    user_id: int,
    date: str,
    hours: float | Decimal | str,
    note: str = ""
) -> WorkLog:
    clean_hours = WorkLog.validate_hours(hours)
    if not date:
        raise ValidationError("Work log date is required.")
    clean_date = date.strip()[:10]
    try:
        from datetime import date as dt_date
        dt_date.fromisoformat(clean_date)
    except (ValueError, TypeError):
        raise ValidationError("Invalid date format. Expected YYYY-MM-DD.")

    cursor = conn.cursor()
    cursor.execute("""
        INSERT INTO work_logs (issue_id, user_id, date, hours, note)
        VALUES (?, ?, ?, ?, ?)
    """, (issue_id, user_id, clean_date, clean_hours, note.strip()))
    log_id = cursor.lastrowid
    row = conn.execute("SELECT * FROM work_logs WHERE id = ?", (log_id,)).fetchone()
    return WorkLog(
        id=row["id"],
        issue_id=row["issue_id"],
        user_id=row["user_id"],
        date=row["date"],
        hours=row["hours"],
        note=row["note"],
        created_at=row["created_at"]
    )

def create_work_log_with_estimate(
    conn: sqlite3.Connection,
    issue_id: int,
    user_id: int,
    date: str,
    hours: float | Decimal | str,
    note: str = "",
    remaining_mode: str = "auto",
    new_remaining: Optional[float] = None,
    reduce_by: Optional[float] = None
) -> WorkLog:
    log = create_work_log(conn, issue_id, user_id, date, hours, note)
    
    issue_row = conn.execute("SELECT estimate_hours, remaining_hours FROM issues WHERE id = ?", (issue_id,)).fetchone()
    if issue_row:
        current_rem = issue_row["remaining_hours"]
        if current_rem is None:
            current_rem = issue_row["estimate_hours"] or 0.0

        if remaining_mode == "auto":
            updated_rem = max(0.0, round(float(current_rem) - float(log.hours), 2))
        elif remaining_mode == "existing":
            updated_rem = float(current_rem)
        elif remaining_mode == "set" and new_remaining is not None:
            updated_rem = max(0.0, round(float(new_remaining), 2))
        elif remaining_mode == "reduce" and reduce_by is not None:
            updated_rem = max(0.0, round(float(current_rem) - float(reduce_by), 2))
        else:
            updated_rem = max(0.0, round(float(current_rem) - float(log.hours), 2))

        conn.execute("UPDATE issues SET remaining_hours = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?", (updated_rem, issue_id))

    return log

def update_work_log(
    conn: sqlite3.Connection,
    work_log_id: int,
    date: str,
    hours: float | Decimal | str,
    note: str = ""
) -> None:
    clean_hours = WorkLog.validate_hours(hours)
    if not date:
        raise ValidationError("Work log date is required.")
    clean_date = date.strip()[:10]
    try:
        from datetime import date as dt_date
        dt_date.fromisoformat(clean_date)
    except (ValueError, TypeError):
        raise ValidationError("Invalid date format. Expected YYYY-MM-DD.")
    conn.execute("""
        UPDATE work_logs SET date = ?, hours = ?, note = ? WHERE id = ?
    """, (clean_date, clean_hours, note.strip(), work_log_id))

def delete_work_log(conn: sqlite3.Connection, work_log_id: int) -> None:
    conn.execute("DELETE FROM work_logs WHERE id = ?", (work_log_id,))

def create_comment(conn: sqlite3.Connection, issue_id: int, user_id: int, body: str) -> Comment:
    body = body.strip()
    if not body:
        raise ValidationError("Comment cannot be empty.")
    cursor = conn.cursor()
    cursor.execute("INSERT INTO comments (issue_id, user_id, body) VALUES (?, ?, ?)", (issue_id, user_id, body))
    cid = cursor.lastrowid
    row = conn.execute("""
        SELECT c.*, u.username as user_username, u.full_name as user_full_name
        FROM comments c JOIN users u ON c.user_id = u.id WHERE c.id = ?
    """, (cid,)).fetchone()
    return Comment(
        id=row["id"], issue_id=row["issue_id"], user_id=row["user_id"],
        body=row["body"], created_at=row["created_at"], updated_at=row["updated_at"],
        user_username=row["user_username"], user_full_name=row["user_full_name"]
    )

def get_issue_comments(conn: sqlite3.Connection, issue_id: int) -> List[Comment]:
    rows = conn.execute("""
        SELECT c.*, u.username as user_username, u.full_name as user_full_name
        FROM comments c JOIN users u ON c.user_id = u.id
        WHERE c.issue_id = ? ORDER BY c.created_at ASC
    """, (issue_id,)).fetchall()
    return [
        Comment(
            id=r["id"], issue_id=r["issue_id"], user_id=r["user_id"],
            body=r["body"], created_at=r["created_at"], updated_at=r["updated_at"],
            user_username=r["user_username"], user_full_name=r["user_full_name"]
        )
        for r in rows
    ]

def delete_comment(conn: sqlite3.Connection, comment_id: int) -> None:
    conn.execute("DELETE FROM comments WHERE id = ?", (comment_id,))

def create_sprint(conn: sqlite3.Connection, project_id: int, name: str, goal: str = "", start_date: str = "", end_date: str = "") -> Sprint:
    name = name.strip()
    if not name:
        raise ValidationError("Sprint name is required.")
    cursor = conn.cursor()
    cursor.execute("""
        INSERT INTO sprints (project_id, name, goal, start_date, end_date, is_active, is_completed)
        VALUES (?, ?, ?, ?, ?, 0, 0)
    """, (project_id, name, goal.strip(), start_date or None, end_date or None))
    sid = cursor.lastrowid
    row = conn.execute("SELECT * FROM sprints WHERE id = ?", (sid,)).fetchone()
    return Sprint(
        id=row["id"], project_id=row["project_id"], name=row["name"],
        goal=row["goal"], start_date=row["start_date"], end_date=row["end_date"],
        is_active=bool(row["is_active"]), is_completed=bool(row["is_completed"]),
        created_at=row["created_at"]
    )

def get_project_sprints(conn: sqlite3.Connection, project_id: int) -> List[Sprint]:
    rows = conn.execute("SELECT * FROM sprints WHERE project_id = ? ORDER BY created_at DESC", (project_id,)).fetchall()
    return [
        Sprint(
            id=r["id"], project_id=r["project_id"], name=r["name"],
            goal=r["goal"], start_date=r["start_date"], end_date=r["end_date"],
            is_active=bool(r["is_active"]), is_completed=bool(r["is_completed"]),
            created_at=r["created_at"]
        )
        for r in rows
    ]

def get_active_sprint(conn: sqlite3.Connection, project_id: int) -> Optional[Sprint]:
    row = conn.execute("SELECT * FROM sprints WHERE project_id = ? AND is_active = 1 LIMIT 1", (project_id,)).fetchone()
    if not row:
        return None
    return Sprint(
        id=row["id"], project_id=row["project_id"], name=row["name"],
        goal=row["goal"], start_date=row["start_date"], end_date=row["end_date"],
        is_active=bool(row["is_active"]), is_completed=bool(row["is_completed"]),
        created_at=row["created_at"]
    )

def start_sprint(conn: sqlite3.Connection, sprint_id: int) -> None:
    row = conn.execute("SELECT project_id FROM sprints WHERE id = ?", (sprint_id,)).fetchone()
    if row:
        conn.execute("UPDATE sprints SET is_active = 0 WHERE project_id = ?", (row["project_id"],))
        conn.execute("UPDATE sprints SET is_active = 1 WHERE id = ?", (sprint_id,))

def complete_sprint(conn: sqlite3.Connection, sprint_id: int) -> None:
    conn.execute("UPDATE sprints SET is_active = 0, is_completed = 1 WHERE id = ?", (sprint_id,))

def create_strategy(conn: sqlite3.Connection, project_id: Optional[int], title: str, description: str = "", quarter: str = "Q4 2026", owner_id: Optional[int] = None) -> Strategy:
    title = title.strip()
    if not title:
        raise ValidationError("Strategy title is required.")
    cursor = conn.cursor()
    cursor.execute("""
        INSERT INTO strategies (project_id, title, description, quarter, status, owner_id)
        VALUES (?, ?, ?, ?, 'in_progress', ?)
    """, (project_id, title, description.strip(), quarter.strip(), owner_id))
    sid = cursor.lastrowid
    row = conn.execute("""
        SELECT s.*, COALESCE(u.full_name, u.username) as owner_name FROM strategies s LEFT JOIN users u ON s.owner_id = u.id WHERE s.id = ?
    """, (sid,)).fetchone()
    return Strategy(
        id=row["id"], project_id=row["project_id"], title=row["title"],
        description=row["description"], quarter=row["quarter"], status=row["status"],
        owner_id=row["owner_id"], owner_name=row["owner_name"], created_at=row["created_at"]
    )

def get_strategies(
    conn: sqlite3.Connection,
    project_id: Optional[int] = None,
    accessible_project_ids: Optional[List[int]] = None
) -> List[Strategy]:
    query = """
        SELECT s.*, COALESCE(u.full_name, u.username) as owner_name
        FROM strategies s LEFT JOIN users u ON s.owner_id = u.id
    """
    params: List[Any] = []
    if project_id:
        query += " WHERE s.project_id = ?"
        params.append(project_id)
    elif accessible_project_ids is not None:
        if accessible_project_ids:
            placeholders = ",".join("?" for _ in accessible_project_ids)
            query += f" WHERE (s.project_id IS NULL OR s.project_id IN ({placeholders}))"
            params.extend(accessible_project_ids)
        else:
            query += " WHERE s.project_id IS NULL"
    query += " ORDER BY s.created_at DESC"
    rows = conn.execute(query, params).fetchall()
    return [
        Strategy(
            id=r["id"], project_id=r["project_id"], title=r["title"],
            description=r["description"], quarter=r["quarter"], status=r["status"],
            owner_id=r["owner_id"], owner_name=r["owner_name"], created_at=r["created_at"]
        )
        for r in rows
    ]


# ---------------------------------------------------------------------------
# Project Access Control Helpers
# ---------------------------------------------------------------------------

def grant_project_access(
    conn: sqlite3.Connection,
    project_id: int,
    user_id: int,
    granted_by: Optional[int] = None
) -> bool:
    """Grant a member access to a project. Returns True if newly added."""
    cursor = conn.cursor()
    cursor.execute(
        "INSERT OR IGNORE INTO project_members (project_id, user_id, granted_by) VALUES (?, ?, ?)",
        (project_id, user_id, granted_by)
    )
    return cursor.rowcount > 0


def revoke_project_access(conn: sqlite3.Connection, project_id: int, user_id: int) -> bool:
    """Revoke a member's access to a project. Returns True if removed."""
    cursor = conn.cursor()
    cursor.execute(
        "DELETE FROM project_members WHERE project_id = ? AND user_id = ?",
        (project_id, user_id)
    )
    return cursor.rowcount > 0


def get_project_member_ids(conn: sqlite3.Connection, project_id: int) -> List[int]:
    rows = conn.execute(
        "SELECT user_id FROM project_members WHERE project_id = ?",
        (project_id,)
    ).fetchall()
    return [r["user_id"] for r in rows]


def get_user_project_ids(conn: sqlite3.Connection, user_id: int) -> List[int]:
    rows = conn.execute(
        "SELECT project_id FROM project_members WHERE user_id = ?",
        (user_id,)
    ).fetchall()
    return [r["project_id"] for r in rows]


def user_can_access_project(conn: sqlite3.Connection, user: User, project_id: int) -> bool:
    """Super Admins and Admins can access all projects; Members require explicit project membership."""
    if user.is_superuser or user.is_staff:
        return True
    row = conn.execute(
        "SELECT 1 FROM project_members WHERE project_id = ? AND user_id = ?",
        (project_id, user.id)
    ).fetchone()
    return row is not None


def get_accessible_project_ids(conn: sqlite3.Connection, user: User) -> Optional[List[int]]:
    """Returns None if user has access to all projects (Admin/Super Admin), else list of granted project IDs."""
    if user.is_superuser or user.is_staff:
        return None
    return get_user_project_ids(conn, user.id)


def get_project_assignable_users(conn: sqlite3.Connection, project_id: int) -> List[User]:
    """Return active users allowed on this project (Admins/Super Admins + granted Members)."""
    rows = conn.execute("""
        SELECT DISTINCT u.id, u.username, u.full_name, u.is_staff, u.is_superuser
        FROM users u
        LEFT JOIN project_members pm ON pm.user_id = u.id AND pm.project_id = ?
        WHERE u.is_active = 1
          AND (u.is_staff = 1 OR u.is_superuser = 1 OR pm.user_id IS NOT NULL)
        ORDER BY u.full_name ASC, u.username ASC
    """, (project_id,)).fetchall()
    return [
        User(
            id=r["id"],
            username=r["username"],
            password_hash="",
            full_name=r["full_name"],
            is_staff=bool(r["is_staff"]),
            is_superuser=bool(r["is_superuser"]),
        )
        for r in rows
    ]


# ---------------------------------------------------------------------------
# Audit Logging Helpers
# ---------------------------------------------------------------------------

def record_audit_log(
    conn: sqlite3.Connection,
    *,
    actor: Optional[User] = None,
    actor_id: Optional[int] = None,
    actor_username: str = "",
    actor_role: str = "",
    action: str,
    entity_type: str,
    entity_id: Optional[int] = None,
    entity_key: str = "",
    project_id: Optional[int] = None,
    issue_id: Optional[int] = None,
    summary: str,
    details: str | Dict[str, Any] = "",
    ip_address: str = "",
    method: str = "",
    path: str = "",
) -> None:
    """Persist an immutable timestamped audit entry for any access or state change."""
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    resolved_actor_id = actor.id if actor else actor_id
    resolved_username = actor.username if actor else actor_username
    if actor:
        resolved_role = actor.role_label
    elif actor_role:
        resolved_role = actor_role
    else:
        resolved_role = "ANONYMOUS"

    if isinstance(details, dict):
        details_str = json.dumps(details, ensure_ascii=False)
    else:
        details_str = str(details or "")

    conn.execute(
        """
        INSERT INTO audit_logs (
            timestamp, actor_id, actor_username, actor_role,
            action, entity_type, entity_id, entity_key,
            project_id, issue_id, summary, details,
            ip_address, method, path
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            ts, resolved_actor_id, resolved_username, resolved_role,
            action, entity_type, entity_id, entity_key,
            project_id, issue_id, summary, details_str,
            ip_address, method, path
        ),
    )


def get_audit_logs(
    conn: sqlite3.Connection,
    *,
    actor_id: Optional[int] = None,
    action_group: Optional[str] = None,
    action: Optional[str] = None,
    entity_type: Optional[str] = None,
    project_id: Optional[int] = None,
    issue_id: Optional[int] = None,
    q: Optional[str] = None,
    start_date: Optional[str] = None,
    end_date: Optional[str] = None,
    limit: int = 100,
    offset: int = 0,
) -> Tuple[List[AuditLog], int]:
    """Query audit logs with filters and pagination."""
    where_clauses: List[str] = []
    params: List[Any] = []

    if actor_id is not None:
        where_clauses.append("actor_id = ?")
        params.append(actor_id)
    if action and action.strip():
        where_clauses.append("action = ?")
        params.append(action.strip().upper())
    elif action_group == "changes":
        where_clauses.append("action NOT IN ('ACCESS', 'ACCESS_DENIED', 'LOGIN_SUCCESS', 'LOGIN_FAILED', 'LOGOUT')")
    elif action_group == "access":
        where_clauses.append("action IN ('ACCESS', 'ACCESS_DENIED', 'LOGIN_SUCCESS', 'LOGIN_FAILED', 'LOGOUT')")
    if entity_type and entity_type.strip():
        where_clauses.append("entity_type = ?")
        params.append(entity_type.strip())
    if project_id is not None:
        where_clauses.append("project_id = ?")
        params.append(project_id)
    if issue_id is not None:
        where_clauses.append("issue_id = ?")
        params.append(issue_id)
    if q and q.strip():
        term = f"%{q.strip()}%"
        where_clauses.append("(summary LIKE ? OR details LIKE ? OR actor_username LIKE ? OR entity_key LIKE ? OR path LIKE ?)")
        params.extend([term, term, term, term, term])
    if start_date and start_date.strip():
        where_clauses.append("substr(timestamp, 1, 10) >= ?")
        params.append(start_date.strip()[:10])
    if end_date and end_date.strip():
        where_clauses.append("substr(timestamp, 1, 10) <= ?")
        params.append(end_date.strip()[:10])

    where_sql = f"WHERE {' AND '.join(where_clauses)}" if where_clauses else ""
    total = conn.execute(f"SELECT COUNT(*) as c FROM audit_logs {where_sql}", params).fetchone()["c"]
    rows = conn.execute(
        f"SELECT * FROM audit_logs {where_sql} ORDER BY id DESC LIMIT ? OFFSET ?",
        params + [limit, offset]
    ).fetchall()

    items = [
        AuditLog(
            id=r["id"],
            timestamp=r["timestamp"],
            actor_id=r["actor_id"],
            actor_username=r["actor_username"] or "",
            actor_role=r["actor_role"] or "",
            action=r["action"],
            entity_type=r["entity_type"],
            entity_id=r["entity_id"],
            entity_key=r["entity_key"] or "",
            project_id=r["project_id"],
            issue_id=r["issue_id"],
            summary=r["summary"],
            details=r["details"] or "",
            ip_address=r["ip_address"] or "",
            method=r["method"] or "",
            path=r["path"] or "",
        )
        for r in rows
    ]
    return items, int(total)
