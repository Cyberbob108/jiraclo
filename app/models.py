import re
from dataclasses import dataclass
from decimal import Decimal
from typing import Optional, List, Dict, Any
import sqlite3

ISSUE_TYPES = ("epic", "story", "task", "bug", "subtask")
STATUSES = ("todo", "open", "in_progress", "review", "resolved", "closed", "done")
PRIORITIES = ("lowest", "low", "medium", "major", "high", "critical", "blocker", "trivial")

class ValidationError(Exception):
    """Raised when domain validation fails."""
    pass

@dataclass
class User:
    id: int
    username: str
    password_hash: str
    email: str = ""
    full_name: str = ""
    is_staff: bool = False
    is_superuser: bool = False
    is_active: bool = True
    created_at: str = ""

    @property
    def display_name(self) -> str:
        return self.full_name or self.username

    @property
    def is_admin(self) -> bool:
        return bool(self.is_staff or self.is_superuser)

    @property
    def role_label(self) -> str:
        if self.is_superuser:
            return "SUPER_ADMIN"
        if self.is_staff:
            return "ADMIN"
        return "MEMBER"


@dataclass
class AuditLog:
    id: int
    timestamp: str
    actor_id: Optional[int]
    actor_username: str
    actor_role: str
    action: str
    entity_type: str
    entity_id: Optional[int] = None
    entity_key: str = ""
    project_id: Optional[int] = None
    issue_id: Optional[int] = None
    summary: str = ""
    details: str = ""
    ip_address: str = ""
    method: str = ""
    path: str = ""

@dataclass
class Project:
    id: int
    key: str
    name: str
    description: str = ""
    is_archived: bool = False
    next_issue_number: int = 1
    created_at: str = ""

    @staticmethod
    def validate_key(key: str) -> str:
        clean_key = key.strip().upper()
        if not re.match(r"^[A-Z]{2,10}$", clean_key):
            raise ValidationError("Project key must be 2 to 10 uppercase letters.")
        return clean_key

@dataclass
class WorkLog:
    id: int
    issue_id: int
    user_id: int
    date: str
    hours: float
    note: str = ""
    created_at: str = ""
    user_username: Optional[str] = None
    user_full_name: Optional[str] = None
    issue_key: Optional[str] = None
    issue_title: Optional[str] = None
    project_key: Optional[str] = None
    project_name: Optional[str] = None

    @staticmethod
    def validate_hours(hours: float | Decimal | str) -> float:
        try:
            val = round(float(hours), 2)
        except (ValueError, TypeError):
            raise ValidationError("Hours must be a valid number.")
        if val < 0.25 or val > 24.0:
            raise ValidationError("Hours must be between 0.25 and 24.0.")
        return val

def parse_jira_time_str(time_str: str) -> float:
    """Parses Jira-style time strings like '3w 4d 12h', '1d 4h', '30m', '2.5h', '2h' into hours.
    Standard Jira conversions: 1w = 40h (5 days * 8h), 1d = 8h, 1h = 1h, 1m = 1/60h.
    """
    clean = str(time_str).strip().lower()
    if not clean:
        raise ValidationError("Time spent cannot be empty.")

    # Direct float check (e.g. "2.5" or "4")
    try:
        val = float(clean)
        return round(val, 2)
    except ValueError:
        pass

    pattern = re.compile(r'(?:(\d+(?:\.\d+)?)\s*w)?\s*(?:(\d+(?:\.\d+)?)\s*d)?\s*(?:(\d+(?:\.\d+)?)\s*h)?\s*(?:(\d+(?:\.\d+)?)\s*m)?')
    match = pattern.fullmatch(clean)
    if not match or not any(match.groups()):
        raise ValidationError(f"Invalid time format: '{time_str}'. Use format like '3w 4d 12h', '1d', '2h', or '30m'.")

    w, d, h, m = match.groups()
    total_hours = 0.0
    if w:
        total_hours += float(w) * 40.0
    if d:
        total_hours += float(d) * 8.0
    if h:
        total_hours += float(h)
    if m:
        total_hours += float(m) / 60.0

    return round(total_hours, 2)

def format_jira_time(hours: Optional[float]) -> str:
    """Formats hours into Jira-style string like '3w 4d 4h' or '5h'."""
    if hours is None or hours <= 0:
        return "0h"
    total_minutes = int(round(hours * 60))
    w = total_minutes // (40 * 60)
    remainder = total_minutes % (40 * 60)
    d = remainder // (8 * 60)
    remainder = remainder % (8 * 60)
    h = remainder // 60
    m = remainder % 60

    parts = []
    if w > 0:
        parts.append(f"{w}w")
    if d > 0:
        parts.append(f"{d}d")
    if h > 0:
        parts.append(f"{h}h")
    if m > 0 and not parts:
        parts.append(f"{m}m")
    return " ".join(parts) if parts else f"{round(hours, 2)}h"

@dataclass
class Comment:
    id: int
    issue_id: int
    user_id: int
    body: str
    created_at: str = ""
    updated_at: str = ""
    user_username: Optional[str] = None
    user_full_name: Optional[str] = None

@dataclass
class Sprint:
    id: int
    project_id: int
    name: str
    goal: str = ""
    start_date: Optional[str] = None
    end_date: Optional[str] = None
    is_active: bool = False
    is_completed: bool = False
    created_at: str = ""

@dataclass
class Strategy:
    id: int
    project_id: Optional[int]
    title: str
    description: str = ""
    quarter: str = "Q4 2026"
    status: str = "in_progress"
    owner_id: Optional[int] = None
    owner_name: Optional[str] = None
    created_at: str = ""

@dataclass
class Issue:
    id: int
    project_id: int
    number: int
    type: str
    title: str
    parent_id: Optional[int] = None
    description: str = ""
    status: str = "todo"
    priority: str = "medium"
    assignee_id: Optional[int] = None
    reporter_id: int = 0
    due_date: Optional[str] = None
    estimate_hours: Optional[float] = None
    remaining_hours: Optional[float] = None
    resolution: str = "Unresolved"
    labels: str = ""
    fix_version: str = ""
    component: str = ""
    security_level: str = "Unrestricted Access"
    sprint_id: Optional[int] = None
    votes: int = 0
    watchers: int = 0
    created_at: str = ""
    updated_at: str = ""
    # Joined fields for display convenience
    project_key: Optional[str] = None
    project_name: Optional[str] = None
    assignee_name: Optional[str] = None
    reporter_name: Optional[str] = None
    parent_key: Optional[str] = None
    parent_title: Optional[str] = None
    sprint_name: Optional[str] = None

    @property
    def key(self) -> str:
        prefix = self.project_key or "ISSUE"
        return f"{prefix}-{self.number}"

def validate_hierarchy(conn: sqlite3.Connection, issue_type: str, parent_id: Optional[int], project_id: int, issue_id: Optional[int] = None) -> None:
    """Enforce strict hierarchy rules:
    - epic: no parent.
    - story / task / bug: parent optional; if set, it must be an epic in the same project.
    - subtask: parent required; must be a story, task, or bug in the same project.
    - Subtasks cannot have children.
    - Reject any type/parent change that breaks these rules, with a clear message.
    """
    if issue_type not in ISSUE_TYPES:
        raise ValidationError(f"Invalid issue type: {issue_type}. Must be one of {ISSUE_TYPES}.")

    if issue_id and parent_id and issue_id == parent_id:
        raise ValidationError("An issue cannot be its own parent.")

    # Rule: If issue already has children, validate that new type doesn't break children rules
    if issue_id:
        child_rows = conn.execute("SELECT id, type FROM issues WHERE parent_id = ?", (issue_id,)).fetchall()
        if child_rows:
            if issue_type == "subtask":
                raise ValidationError("A subtask cannot have children; this issue already has sub-issues.")
            has_story_or_task = any(c["type"] in ("story", "task", "bug") for c in child_rows)
            if has_story_or_task and issue_type != "epic":
                raise ValidationError("Cannot change issue type: this issue has story or task children which require an epic parent.")
            has_subtask = any(c["type"] == "subtask" for c in child_rows)
            if has_subtask and issue_type not in ("story", "task", "bug"):
                raise ValidationError("Cannot change issue type: this issue has subtask children which require a story or task parent.")

    if issue_type == "epic":
        if parent_id is not None:
            raise ValidationError("An epic cannot have a parent issue.")
        return

    if issue_type in ("story", "task", "bug"):
        if parent_id is not None:
            parent_row = conn.execute("SELECT id, project_id, type FROM issues WHERE id = ?", (parent_id,)).fetchone()
            if not parent_row:
                raise ValidationError("Specified parent issue does not exist.")
            if parent_row["project_id"] != project_id:
                raise ValidationError("Parent issue must belong to the same project.")
            if parent_row["type"] != "epic":
                raise ValidationError("A story or task can only have an epic as its parent.")
        return

    if issue_type == "subtask":
        if parent_id is None:
            raise ValidationError("A subtask must have a parent (story or task).")
        parent_row = conn.execute("SELECT id, project_id, type FROM issues WHERE id = ?", (parent_id,)).fetchone()
        if not parent_row:
            raise ValidationError("Specified parent issue does not exist.")
        if parent_row["project_id"] != project_id:
            raise ValidationError("Parent issue must belong to the same project.")
        if parent_row["type"] not in ("story", "task", "bug"):
            raise ValidationError("A subtask parent must be a story or task.")
        return

def get_issue_descendant_ids(conn: sqlite3.Connection, issue_id: int) -> List[int]:
    """Retrieve all descendant issue IDs recursively."""
    descendants: List[int] = []
    current_ids = [issue_id]
    while current_ids:
        placeholders = ",".join("?" for _ in current_ids)
        rows = conn.execute(f"SELECT id FROM issues WHERE parent_id IN ({placeholders})", current_ids).fetchall()
        next_ids = [r["id"] for r in rows]
        descendants.extend(next_ids)
        current_ids = next_ids
    return descendants

def get_issue_rolled_up_hours(conn: sqlite3.Connection, issue_id: int) -> float:
    """Calculate rolled-up hours: its own work logs + all descendants' work logs."""
    all_ids = [issue_id] + get_issue_descendant_ids(conn, issue_id)
    placeholders = ",".join("?" for _ in all_ids)
    row = conn.execute(
        f"SELECT COALESCE(SUM(hours), 0.0) as total FROM work_logs WHERE issue_id IN ({placeholders})",
        all_ids
    ).fetchone()
    return round(float(row["total"]), 2)

def get_issue_own_hours(conn: sqlite3.Connection, issue_id: int) -> float:
    """Calculate hours logged directly on this issue."""
    row = conn.execute(
        "SELECT COALESCE(SUM(hours), 0.0) as total FROM work_logs WHERE issue_id = ?",
        (issue_id,)
    ).fetchone()
    return round(float(row["total"]), 2)

def get_epic_progress(conn: sqlite3.Connection, epic_id: int) -> Dict[str, Any]:
    """Calculate epic progress: done direct children / total direct children."""
    rows = conn.execute("SELECT status FROM issues WHERE parent_id = ?", (epic_id,)).fetchall()
    total = len(rows)
    done = sum(1 for r in rows if r["status"] in ("done", "resolved", "closed"))
    percentage = int(round((done / total) * 100)) if total > 0 else 0
    return {
        "total_children": total,
        "done_children": done,
        "percentage": percentage
    }
