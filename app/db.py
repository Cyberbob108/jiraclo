import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Generator
from app.config import get_sqlite_db_path

def get_connection(db_path: Path | str | None = None) -> sqlite3.Connection:
    if db_path is None:
        db_path = get_sqlite_db_path()
    path_obj = Path(db_path)
    if str(db_path) != ":memory:":
        path_obj.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(
        str(db_path),
        check_same_thread=False,
        isolation_level=None  # autocommit mode, transactions handled explicitly
    )
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.execute("PRAGMA journal_mode = WAL;")
    return conn

@contextmanager
def get_db(db_path: Path | str | None = None) -> Generator[sqlite3.Connection, None, None]:
    conn = get_connection(db_path)
    try:
        yield conn
    finally:
        conn.close()

def init_db(db_path: Path | str | None = None) -> None:
    """Initialize database tables and indexes."""
    conn = get_connection(db_path)
    try:
        conn.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            email TEXT DEFAULT '',
            full_name TEXT DEFAULT '',
            is_staff INTEGER NOT NULL DEFAULT 0,
            is_superuser INTEGER NOT NULL DEFAULT 0,
            is_active INTEGER NOT NULL DEFAULT 1,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS projects (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            key TEXT UNIQUE NOT NULL,
            name TEXT NOT NULL,
            description TEXT DEFAULT '',
            is_archived INTEGER NOT NULL DEFAULT 0,
            next_issue_number INTEGER NOT NULL DEFAULT 1,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS project_members (
            project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
            user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            granted_by INTEGER REFERENCES users(id) ON DELETE SET NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            PRIMARY KEY (project_id, user_id)
        );

        CREATE TABLE IF NOT EXISTS sprints (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
            name TEXT NOT NULL,
            goal TEXT DEFAULT '',
            start_date TEXT,
            end_date TEXT,
            is_active INTEGER NOT NULL DEFAULT 0,
            is_completed INTEGER NOT NULL DEFAULT 0,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS issues (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
            number INTEGER NOT NULL,
            type TEXT NOT NULL,
            parent_id INTEGER REFERENCES issues(id) ON DELETE CASCADE,
            title TEXT NOT NULL,
            description TEXT DEFAULT '',
            status TEXT NOT NULL DEFAULT 'open',
            priority TEXT NOT NULL DEFAULT 'major',
            assignee_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
            reporter_id INTEGER NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
            due_date TEXT,
            estimate_hours REAL,
            remaining_hours REAL,
            resolution TEXT DEFAULT 'Unresolved',
            labels TEXT DEFAULT '',
            fix_version TEXT DEFAULT '',
            component TEXT DEFAULT '',
            security_level TEXT DEFAULT 'Unrestricted Access',
            sprint_id INTEGER REFERENCES sprints(id) ON DELETE SET NULL,
            votes INTEGER DEFAULT 0,
            watchers INTEGER DEFAULT 0,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            UNIQUE(project_id, number)
        );

        CREATE TABLE IF NOT EXISTS comments (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            issue_id INTEGER NOT NULL REFERENCES issues(id) ON DELETE CASCADE,
            user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            body TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS work_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            issue_id INTEGER NOT NULL REFERENCES issues(id) ON DELETE CASCADE,
            user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            date TEXT NOT NULL,
            hours REAL NOT NULL,
            note TEXT DEFAULT '',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS strategies (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            project_id INTEGER REFERENCES projects(id) ON DELETE CASCADE,
            title TEXT NOT NULL,
            description TEXT DEFAULT '',
            quarter TEXT DEFAULT 'Q4 2026',
            status TEXT DEFAULT 'in_progress',
            owner_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            actor_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
            actor_username TEXT DEFAULT '',
            actor_role TEXT DEFAULT '',
            action TEXT NOT NULL,
            entity_type TEXT NOT NULL,
            entity_id INTEGER,
            entity_key TEXT DEFAULT '',
            project_id INTEGER REFERENCES projects(id) ON DELETE SET NULL,
            issue_id INTEGER REFERENCES issues(id) ON DELETE SET NULL,
            summary TEXT NOT NULL,
            details TEXT DEFAULT '',
            ip_address TEXT DEFAULT '',
            method TEXT DEFAULT '',
            path TEXT DEFAULT ''
        );

        CREATE INDEX IF NOT EXISTS idx_issues_project ON issues(project_id);
        CREATE INDEX IF NOT EXISTS idx_issues_parent ON issues(parent_id);
        CREATE INDEX IF NOT EXISTS idx_issues_assignee ON issues(assignee_id);
        CREATE INDEX IF NOT EXISTS idx_issues_status ON issues(status);
        CREATE INDEX IF NOT EXISTS idx_comments_issue ON comments(issue_id);
        CREATE INDEX IF NOT EXISTS idx_worklogs_issue ON work_logs(issue_id);
        CREATE INDEX IF NOT EXISTS idx_worklogs_user ON work_logs(user_id);
        CREATE INDEX IF NOT EXISTS idx_worklogs_date ON work_logs(date);
        CREATE INDEX IF NOT EXISTS idx_sprints_project ON sprints(project_id);
        CREATE INDEX IF NOT EXISTS idx_project_members_user ON project_members(user_id);
        CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON audit_logs(timestamp DESC);
        CREATE INDEX IF NOT EXISTS idx_audit_actor ON audit_logs(actor_id);
        CREATE INDEX IF NOT EXISTS idx_audit_entity ON audit_logs(entity_type, entity_id);
        CREATE INDEX IF NOT EXISTS idx_audit_project ON audit_logs(project_id);
        CREATE INDEX IF NOT EXISTS idx_audit_issue ON audit_logs(issue_id);
        CREATE INDEX IF NOT EXISTS idx_audit_action ON audit_logs(action);
        """)

        # Migration: Add any missing columns to issues if table was created in an older schema
        columns_to_add = [
            ("remaining_hours", "REAL"),
            ("resolution", "TEXT DEFAULT 'Unresolved'"),
            ("labels", "TEXT DEFAULT ''"),
            ("fix_version", "TEXT DEFAULT ''"),
            ("component", "TEXT DEFAULT ''"),
            ("security_level", "TEXT DEFAULT 'Unrestricted Access'"),
            ("sprint_id", "INTEGER REFERENCES sprints(id) ON DELETE SET NULL"),
            ("votes", "INTEGER DEFAULT 0"),
            ("watchers", "INTEGER DEFAULT 0"),
        ]
        for col_name, col_type in columns_to_add:
            try:
                conn.execute(f"ALTER TABLE issues ADD COLUMN {col_name} {col_type};")
            except sqlite3.OperationalError:
                pass  # column already exists

        try:
            conn.execute("ALTER TABLE users ADD COLUMN is_active INTEGER NOT NULL DEFAULT 1;")
        except sqlite3.OperationalError:
            pass

        try:
            conn.execute("ALTER TABLE users ADD COLUMN is_superuser INTEGER NOT NULL DEFAULT 0;")
        except sqlite3.OperationalError:
            pass

        # Upgrade migration: if an existing DB has staff admins but no superuser yet,
        # promote the primary admin user ('admin' or first staff user) to Super Admin.
        sup_count = conn.execute("SELECT COUNT(*) as c FROM users WHERE is_superuser = 1").fetchone()["c"]
        if sup_count == 0:
            primary_admin = conn.execute(
                "SELECT id FROM users WHERE is_staff = 1 ORDER BY (LOWER(username) = 'admin') DESC, id ASC LIMIT 1"
            ).fetchone()
            if primary_admin:
                conn.execute("UPDATE users SET is_superuser = 1 WHERE id = ?", (primary_admin["id"],))

        try:
            conn.execute("CREATE INDEX IF NOT EXISTS idx_issues_sprint ON issues(sprint_id);")
        except sqlite3.OperationalError:
            pass
    finally:
        conn.close()
