from contextlib import asynccontextmanager
import sqlite3
from datetime import date, timedelta
from typing import Optional, List, Dict, Any
from urllib.parse import urlencode

from fastapi import FastAPI, Request, Response, Form, Depends, HTTPException, Query
from fastapi.responses import HTMLResponse, RedirectResponse, JSONResponse, FileResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from app.config import (
    BASE_DIR, DEBUG, COOKIE_SECURE, SEED_DEMO_ON_STARTUP,
    ADMIN_BOOTSTRAP_USERNAME, ADMIN_BOOTSTRAP_EMAIL, ADMIN_BOOTSTRAP_PASSWORD
)
from app.db import get_connection, init_db
from app.auth import (
    sign_session, verify_session, authenticate_user,
    get_user_by_id, hash_password, verify_password
)
from app.models import (
    User, Project, Issue, WorkLog, Comment, Sprint, Strategy, ValidationError,
    ISSUE_TYPES, STATUSES, PRIORITIES,
    get_issue_rolled_up_hours, get_issue_own_hours, get_epic_progress,
    parse_jira_time_str, format_jira_time
)
from app.services import (
    create_project, update_project,
    create_issue, update_issue, update_issue_status, delete_issue, get_issue_by_id,
    create_work_log, create_work_log_with_estimate, update_work_log, delete_work_log,
    create_comment, get_issue_comments, delete_comment,
    create_sprint, get_project_sprints, get_active_sprint, start_sprint, complete_sprint,
    create_strategy, get_strategies
)

@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    if SEED_DEMO_ON_STARTUP:
        from app.seed import seed_demo_data
        seed_demo_data()
    elif ADMIN_BOOTSTRAP_PASSWORD and not ADMIN_BOOTSTRAP_PASSWORD.startswith("CHANGE_ME"):
        conn = get_connection()
        try:
            user_count = conn.execute("SELECT COUNT(*) as c FROM users").fetchone()["c"]
            if user_count == 0:
                uname = ADMIN_BOOTSTRAP_USERNAME or "admin"
                conn.execute(
                    "INSERT INTO users (username, password_hash, email, full_name, is_staff, is_active) VALUES (?, ?, ?, ?, 1, 1)",
                    (uname, hash_password(ADMIN_BOOTSTRAP_PASSWORD), ADMIN_BOOTSTRAP_EMAIL, "System Admin")
                )
        finally:
            conn.close()
    yield

import time
from urllib.parse import urlparse

app = FastAPI(title="mymitraa", debug=DEBUG, lifespan=lifespan)

STATIC_DIR = BASE_DIR / "app" / "static"
if STATIC_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

@app.get("/favicon.ico", include_in_schema=False)
def favicon():
    fav_path = STATIC_DIR / "img" / "favicon.png"
    if fav_path.exists():
        return FileResponse(str(fav_path))
    return Response(status_code=204)

# In-memory rate limiting tracker for login failures
_login_failures: Dict[str, List[float]] = {}

def safe_redirect_url(url: Optional[str], default: str = "/projects") -> str:
    """Ensure redirect URL is strictly internal to prevent open redirect vulnerabilities."""
    if not url:
        return default
    clean = url.strip()
    if not clean.startswith("/") or clean.startswith("//") or "\\" in clean:
        return default
    if ":" in clean.split("/")[0]:
        return default
    return clean

@app.middleware("http")
async def security_middleware(request: Request, call_next):
    # Defense-in-depth CSRF verification on state-modifying requests
    if request.method in ("POST", "PUT", "DELETE", "PATCH"):
        host = request.headers.get("host", "").split(":")[0].lower()
        origin = request.headers.get("origin")
        referer = request.headers.get("referer")

        target_domain = None
        if origin:
            target_domain = urlparse(origin).netloc.split(":")[0].lower()
        elif referer:
            target_domain = urlparse(referer).netloc.split(":")[0].lower()

        # Reject cross-site origin submissions if specified (allow testserver for pytest)
        if target_domain and host and target_domain != host and target_domain != "testserver":
            return Response("Forbidden: Cross-site request rejected.", status_code=403)

    response = await call_next(request)
    # Production security headers
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "SAMEORIGIN"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["X-XSS-Protection"] = "1; mode=block"
    return response

templates = Jinja2Templates(directory=str(BASE_DIR / "app" / "templates"))
templates.env.filters["jira_time"] = format_jira_time

# Dependency: Database connection
def get_db():
    conn = get_connection()
    try:
        yield conn
    finally:
        conn.close()

# Dependency: Current User (optional)
def get_current_user(request: Request, conn: sqlite3.Connection = Depends(get_db)) -> Optional[User]:
    cookie = request.cookies.get("session_user")
    if not cookie:
        return None
    user_id = verify_session(cookie)
    if not user_id:
        return None
    return get_user_by_id(conn, user_id)

# Dependency: Require Authenticated Member
def require_user(request: Request, current_user: Optional[User] = Depends(get_current_user)) -> User:
    if not current_user:
        raise HTTPException(status_code=303, headers={"Location": f"/login?next={request.url.path}"})
    return current_user

# Dependency: Require Admin (is_staff)
def require_admin(request: Request, current_user: User = Depends(require_user)) -> User:
    if not current_user.is_staff:
        raise HTTPException(status_code=403, detail="Forbidden: Admin access required.")
    return current_user

# Global template context helper
def render(template_name: str, request: Request, context: dict, current_user: Optional[User] = None):
    ctx = {
        "request": request,
        "current_user": current_user,
        "debug": DEBUG,
        "message": request.query_params.get("message"),
        "error": request.query_params.get("error"),
        **context
    }
    if current_user and "all_projects" not in ctx:
        c_temp = None
        try:
            c_temp = get_connection()
            p_rows = c_temp.execute("SELECT id, key, name, is_archived FROM projects ORDER BY name ASC").fetchall()
            ctx["all_projects"] = [dict(p) for p in p_rows]
            u_rows = c_temp.execute("SELECT id, username, full_name, is_staff FROM users WHERE is_active = 1 ORDER BY full_name ASC, username ASC").fetchall()
            ctx["all_users"] = [dict(u) for u in u_rows]
        except Exception:
            ctx["all_projects"] = []
            ctx["all_users"] = []
        finally:
            if c_temp:
                c_temp.close()
    return templates.TemplateResponse(request=request, name=template_name, context=ctx)


# ---------------------------------------------------------------------------
# Auth Routes
# ---------------------------------------------------------------------------

@app.get("/", response_class=HTMLResponse)
def index(current_user: Optional[User] = Depends(get_current_user)):
    if current_user:
        return RedirectResponse("/projects", status_code=303)
    return RedirectResponse("/login", status_code=303)

@app.get("/login", response_class=HTMLResponse)
def login_get(request: Request, next: str = "/projects", current_user: Optional[User] = Depends(get_current_user)):
    if current_user:
        return RedirectResponse(safe_redirect_url(next, "/projects"), status_code=303)
    return render("auth/login.html", request, {"next_url": safe_redirect_url(next, "/projects")})

@app.post("/login", response_class=HTMLResponse)
def login_post(
    request: Request,
    username: str = Form(...),
    password: str = Form(...),
    next: str = Form("/projects"),
    conn: sqlite3.Connection = Depends(get_db)
):
    target_next = safe_redirect_url(next, "/projects")
    client_ip = request.client.host if request.client else "unknown"
    now = time.time()
    
    # Rate limit: max 10 failed login attempts per 5 minutes per IP
    recent_failures = [t for t in _login_failures.get(client_ip, []) if now - t < 300]
    _login_failures[client_ip] = recent_failures
    if len(recent_failures) >= 10:
        return render("auth/login.html", request, {
            "error": "Too many failed login attempts. Please wait 5 minutes before trying again.",
            "username": username,
            "next_url": target_next
        })

    user = authenticate_user(conn, username, password)
    if not user:
        _login_failures.setdefault(client_ip, []).append(now)
        return render("auth/login.html", request, {
            "error": "Invalid username or password.",
            "username": username,
            "next_url": target_next
        })

    # Clear rate limit history on success
    _login_failures.pop(client_ip, None)

    response = RedirectResponse(target_next, status_code=303)
    cookie_val = sign_session(user.id)
    if COOKIE_SECURE == "true":
        is_secure = True
    elif COOKIE_SECURE == "false":
        is_secure = False
    else:
        forwarded_proto = request.headers.get("x-forwarded-proto", "").lower()
        is_secure = request.url.scheme == "https" or forwarded_proto == "https"
    response.set_cookie(
        key="session_user",
        value=cookie_val,
        httponly=True,
        samesite="lax",
        secure=is_secure,
        max_age=7 * 24 * 3600
    )
    return response

@app.get("/health")
def health_check(conn: sqlite3.Connection = Depends(get_db)):
    conn.execute("SELECT 1").fetchone()
    return JSONResponse({"status": "ok"})

@app.get("/logout")
def logout():
    response = RedirectResponse("/login", status_code=303)
    response.delete_cookie("session_user")
    return response


# ---------------------------------------------------------------------------
# Projects Routes
# ---------------------------------------------------------------------------

@app.get("/projects", response_class=HTMLResponse)
def projects_list(
    request: Request,
    current_user: User = Depends(require_user),
    conn: sqlite3.Connection = Depends(get_db)
):
    rows = conn.execute("SELECT * FROM projects ORDER BY is_archived ASC, name ASC").fetchall()
    projects = [
        Project(
            id=r["id"],
            key=r["key"],
            name=r["name"],
            description=r["description"],
            is_archived=bool(r["is_archived"]),
            next_issue_number=r["next_issue_number"],
            created_at=r["created_at"]
        ) for r in rows
    ]
    return render("projects/list.html", request, {"projects": projects}, current_user)

@app.get("/projects/new", response_class=HTMLResponse)
def projects_new_get(
    request: Request,
    current_user: User = Depends(require_admin)
):
    return render("projects/form.html", request, {"project": None}, current_user)

@app.post("/projects/new", response_class=HTMLResponse)
def projects_new_post(
    request: Request,
    key: str = Form(...),
    name: str = Form(...),
    description: str = Form(""),
    current_user: User = Depends(require_admin),
    conn: sqlite3.Connection = Depends(get_db)
):
    try:
        project = create_project(conn, key, name, description)
        return RedirectResponse(f"/projects/{project.id}/board", status_code=303)
    except ValidationError as e:
        return render("projects/form.html", request, {
            "project": None,
            "key": key,
            "name": name,
            "description": description,
            "error": str(e)
        }, current_user)

@app.get("/projects/{project_id}/edit", response_class=HTMLResponse)
def projects_edit_get(
    project_id: int,
    request: Request,
    current_user: User = Depends(require_admin),
    conn: sqlite3.Connection = Depends(get_db)
):
    row = conn.execute("SELECT * FROM projects WHERE id = ?", (project_id,)).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="Project not found.")
    project = Project(
        id=row["id"], key=row["key"], name=row["name"], description=row["description"],
        is_archived=bool(row["is_archived"]), next_issue_number=row["next_issue_number"],
        created_at=row["created_at"]
    )
    return render("projects/form.html", request, {"project": project}, current_user)

@app.post("/projects/{project_id}/edit", response_class=HTMLResponse)
def projects_edit_post(
    project_id: int,
    request: Request,
    name: str = Form(...),
    description: str = Form(""),
    is_archived: Optional[str] = Form(None),
    current_user: User = Depends(require_admin),
    conn: sqlite3.Connection = Depends(get_db)
):
    try:
        update_project(conn, project_id, name, description, bool(is_archived))
        return RedirectResponse("/projects", status_code=303)
    except ValidationError as e:
        row = conn.execute("SELECT * FROM projects WHERE id = ?", (project_id,)).fetchone()
        project = Project(
            id=row["id"], key=row["key"], name=row["name"], description=row["description"],
            is_archived=bool(is_archived), next_issue_number=row["next_issue_number"],
            created_at=row["created_at"]
        )
        return render("projects/form.html", request, {"project": project, "error": str(e)}, current_user)


# ---------------------------------------------------------------------------
# Project Views: Board & List with Filters
# ---------------------------------------------------------------------------

def get_project_filtered_issues(
    conn: sqlite3.Connection,
    project_id: int,
    q: Optional[str] = None,
    issue_type: Optional[str] = None,
    assignee_id: Optional[str] = None,
    status: Optional[str] = None,
    epic_id: Optional[str] = None
) -> List[Issue]:
    sql = """
        SELECT i.*, 
               p.key as project_key, p.name as project_name,
               u_assignee.username as assignee_name,
               u_reporter.username as reporter_name,
               parent.number as parent_number,
               parent.title as parent_title
        FROM issues i
        JOIN projects p ON i.project_id = p.id
        LEFT JOIN users u_assignee ON i.assignee_id = u_assignee.id
        JOIN users u_reporter ON i.reporter_id = u_reporter.id
        LEFT JOIN issues parent ON i.parent_id = parent.id
        WHERE i.project_id = ?
    """
    params: List[Any] = [project_id]

    if q and q.strip():
        sql += " AND (i.title LIKE ? OR i.description LIKE ?)"
        term = f"%{q.strip()}%"
        params.extend([term, term])

    if issue_type and issue_type.strip():
        sql += " AND i.type = ?"
        params.append(issue_type.strip())

    if assignee_id and assignee_id.strip():
        if assignee_id.strip() == "unassigned":
            sql += " AND i.assignee_id IS NULL"
        else:
            try:
                sql += " AND i.assignee_id = ?"
                params.append(int(assignee_id.strip()))
            except ValueError:
                pass

    if status and status.strip():
        sql += " AND i.status = ?"
        params.append(status.strip())

    if epic_id and epic_id.strip():
        try:
            eid = int(epic_id.strip())
            # Include the epic itself and all its descendants!
            from app.models import get_issue_descendant_ids
            epic_family = [eid] + get_issue_descendant_ids(conn, eid)
            placeholders = ",".join("?" for _ in epic_family)
            sql += f" AND i.id IN ({placeholders})"
            params.extend(epic_family)
        except ValueError:
            pass

    sql += " ORDER BY i.number ASC"
    rows = conn.execute(sql, params).fetchall()

    issues: List[Issue] = []
    for r in rows:
        parent_key = f"{r['project_key']}-{r['parent_number']}" if r["parent_number"] else None
        r_dict = dict(r)
        issue = Issue(
            id=r_dict["id"],
            project_id=r_dict["project_id"],
            number=r_dict["number"],
            type=r_dict["type"],
            parent_id=r_dict["parent_id"],
            title=r_dict["title"],
            description=r_dict.get("description") or "",
            status=r_dict["status"],
            priority=r_dict["priority"],
            assignee_id=r_dict["assignee_id"],
            reporter_id=r_dict["reporter_id"],
            due_date=r_dict["due_date"],
            estimate_hours=r_dict["estimate_hours"],
            remaining_hours=r_dict.get("remaining_hours"),
            resolution=r_dict.get("resolution") or "Unresolved",
            labels=r_dict.get("labels") or "",
            fix_version=r_dict.get("fix_version") or "",
            component=r_dict.get("component") or "",
            security_level=r_dict.get("security_level") or "Unrestricted Access",
            sprint_id=r_dict.get("sprint_id"),
            votes=int(r_dict.get("votes") or 0),
            watchers=int(r_dict.get("watchers") or 0),
            created_at=r_dict["created_at"],
            updated_at=r_dict["updated_at"],
            project_key=r_dict["project_key"],
            project_name=r_dict["project_name"],
            assignee_name=r_dict["assignee_name"],
            reporter_name=r_dict["reporter_name"],
            parent_key=parent_key,
            parent_title=r_dict["parent_title"]
        )
        setattr(issue, "rolled_up_hours", get_issue_rolled_up_hours(conn, issue.id))
        issues.append(issue)

    return issues

@app.get("/projects/{project_id}/board", response_class=HTMLResponse)
def project_board(
    project_id: int,
    request: Request,
    q: Optional[str] = None,
    type: Optional[str] = None,
    assignee_id: Optional[str] = None,
    status: Optional[str] = None,
    epic_id: Optional[str] = None,
    current_user: User = Depends(require_user),
    conn: sqlite3.Connection = Depends(get_db)
):
    project_row = conn.execute("SELECT * FROM projects WHERE id = ?", (project_id,)).fetchone()
    if not project_row:
        raise HTTPException(status_code=404, detail="Project not found.")
    project = Project(
        id=project_row["id"], key=project_row["key"], name=project_row["name"],
        description=project_row["description"], is_archived=bool(project_row["is_archived"]),
        next_issue_number=project_row["next_issue_number"], created_at=project_row["created_at"]
    )

    issues = get_project_filtered_issues(conn, project_id, q, type, assignee_id, status, epic_id)
    columns = {
        "todo": [i for i in issues if i.status in ("todo", "open")],
        "in_progress": [i for i in issues if i.status == "in_progress"],
        "review": [i for i in issues if i.status == "review"],
        "done": [i for i in issues if i.status in ("done", "resolved", "closed")]
    }

    users_rows = conn.execute("SELECT id, username, full_name FROM users ORDER BY username ASC").fetchall()
    users = [User(id=r["id"], username=r["username"], password_hash="", full_name=r["full_name"]) for r in users_rows]

    epics_rows = conn.execute("SELECT id, number, title FROM issues WHERE project_id = ? AND type = 'epic' ORDER BY number ASC", (project_id,)).fetchall()
    epics = [{"id": r["id"], "key": f"{project.key}-{r['number']}", "title": r["title"]} for r in epics_rows]

    # Preserve filter query params
    filter_params = {k: v for k, v in {"q": q, "type": type, "assignee_id": assignee_id, "status": status, "epic_id": epic_id}.items() if v}
    query_string = urlencode(filter_params)

    return render("projects/board.html", request, {
        "project": project,
        "columns": columns,
        "users": users,
        "epics": epics,
        "filters": {"q": q, "type": type, "assignee_id": assignee_id, "status": status, "epic_id": epic_id},
        "query_string": query_string
    }, current_user)

@app.get("/projects/{project_id}/list", response_class=HTMLResponse)
def project_list_view(
    project_id: int,
    request: Request,
    q: Optional[str] = None,
    type: Optional[str] = None,
    assignee_id: Optional[str] = None,
    status: Optional[str] = None,
    epic_id: Optional[str] = None,
    current_user: User = Depends(require_user),
    conn: sqlite3.Connection = Depends(get_db)
):
    project_row = conn.execute("SELECT * FROM projects WHERE id = ?", (project_id,)).fetchone()
    if not project_row:
        raise HTTPException(status_code=404, detail="Project not found.")
    project = Project(
        id=project_row["id"], key=project_row["key"], name=project_row["name"],
        description=project_row["description"], is_archived=bool(project_row["is_archived"]),
        next_issue_number=project_row["next_issue_number"], created_at=project_row["created_at"]
    )

    issues = get_project_filtered_issues(conn, project_id, q, type, assignee_id, status, epic_id)

    users_rows = conn.execute("SELECT id, username, full_name FROM users ORDER BY username ASC").fetchall()
    users = [User(id=r["id"], username=r["username"], password_hash="", full_name=r["full_name"]) for r in users_rows]

    epics_rows = conn.execute("SELECT id, number, title FROM issues WHERE project_id = ? AND type = 'epic' ORDER BY number ASC", (project_id,)).fetchall()
    epics = [{"id": r["id"], "key": f"{project.key}-{r['number']}", "title": r["title"]} for r in epics_rows]

    filter_params = {k: v for k, v in {"q": q, "type": type, "assignee_id": assignee_id, "status": status, "epic_id": epic_id}.items() if v}
    query_string = urlencode(filter_params)

    return render("projects/table.html", request, {
        "project": project,
        "issues": issues,
        "users": users,
        "epics": epics,
        "filters": {"q": q, "type": type, "assignee_id": assignee_id, "status": status, "epic_id": epic_id},
        "query_string": query_string
    }, current_user)


# ---------------------------------------------------------------------------
# Issue CRUD Routes
# ---------------------------------------------------------------------------

@app.get("/projects/{project_id}/issues/new", response_class=HTMLResponse)
def issue_new_get(
    project_id: int,
    request: Request,
    parent_id: Optional[int] = None,
    current_user: User = Depends(require_user),
    conn: sqlite3.Connection = Depends(get_db)
):
    project_row = conn.execute("SELECT * FROM projects WHERE id = ?", (project_id,)).fetchone()
    if not project_row:
        raise HTTPException(status_code=404, detail="Project not found.")
    project = Project(
        id=project_row["id"], key=project_row["key"], name=project_row["name"],
        description=project_row["description"], is_archived=bool(project_row["is_archived"]),
        next_issue_number=project_row["next_issue_number"], created_at=project_row["created_at"]
    )

    # Valid parent candidates in the same project
    parent_rows = conn.execute(
        "SELECT id, number, type, title FROM issues WHERE project_id = ? AND type != 'subtask' ORDER BY number ASC",
        (project_id,)
    ).fetchall()
    parent_candidates = [
        {"id": r["id"], "key": f"{project.key}-{r['number']}", "type": r["type"], "title": r["title"]}
        for r in parent_rows
    ]

    users_rows = conn.execute("SELECT id, username, full_name FROM users ORDER BY username ASC").fetchall()
    users = [User(id=r["id"], username=r["username"], password_hash="", full_name=r["full_name"]) for r in users_rows]

    # Pre-select type if parent provided
    selected_type = "task"
    if parent_id:
        p_row = conn.execute("SELECT type FROM issues WHERE id = ?", (parent_id,)).fetchone()
        if p_row:
            selected_type = "subtask" if p_row["type"] in ("story", "task") else "story"

    return render("issues/form.html", request, {
        "project": project,
        "issue": None,
        "parent_candidates": parent_candidates,
        "users": users,
        "selected_parent_id": parent_id,
        "selected_type": selected_type
    }, current_user)

@app.post("/projects/{project_id}/issues/new", response_class=HTMLResponse)
def issue_new_post(
    project_id: int,
    request: Request,
    type: str = Form(...),
    title: str = Form(...),
    description: str = Form(""),
    parent_id: Optional[str] = Form(None),
    status: str = Form("todo"),
    priority: str = Form("medium"),
    assignee_id: Optional[str] = Form(None),
    due_date: Optional[str] = Form(None),
    estimate_hours: Optional[str] = Form(None),
    current_user: User = Depends(require_user),
    conn: sqlite3.Connection = Depends(get_db)
):
    try:
        clean_parent_id = int(parent_id) if parent_id and parent_id.strip() else None
        clean_assignee_id = int(assignee_id) if assignee_id and assignee_id.strip() else None
        clean_due = due_date.strip() if due_date and due_date.strip() else None
        try:
            clean_estimate = float(estimate_hours.strip()) if estimate_hours and estimate_hours.strip() else None
            if clean_estimate is not None and clean_estimate < 0:
                raise ValidationError("Estimate hours cannot be negative.")
        except ValueError:
            raise ValidationError("Estimate hours must be a valid number.")

        new_issue = create_issue(
            conn,
            project_id=project_id,
            issue_type=type,
            title=title,
            description=description,
            parent_id=clean_parent_id,
            status=status,
            priority=priority,
            assignee_id=clean_assignee_id,
            reporter_id=current_user.id,
            due_date=clean_due,
            estimate_hours=clean_estimate
        )
        return RedirectResponse(f"/issues/{new_issue.id}", status_code=303)
    except ValidationError as e:
        project_row = conn.execute("SELECT * FROM projects WHERE id = ?", (project_id,)).fetchone()
        project = Project(
            id=project_row["id"], key=project_row["key"], name=project_row["name"],
            description=project_row["description"], is_archived=bool(project_row["is_archived"]),
            next_issue_number=project_row["next_issue_number"], created_at=project_row["created_at"]
        )
        parent_rows = conn.execute(
            "SELECT id, number, type, title FROM issues WHERE project_id = ? AND type != 'subtask' ORDER BY number ASC",
            (project_id,)
        ).fetchall()
        parent_candidates = [
            {"id": r["id"], "key": f"{project.key}-{r['number']}", "type": r["type"], "title": r["title"]}
            for r in parent_rows
        ]
        users_rows = conn.execute("SELECT id, username, full_name FROM users ORDER BY username ASC").fetchall()
        users = [User(id=r["id"], username=r["username"], password_hash="", full_name=r["full_name"]) for r in users_rows]

        return render("issues/form.html", request, {
            "project": project,
            "issue": None,
            "parent_candidates": parent_candidates,
            "users": users,
            "title": title,
            "description": description,
            "selected_type": type,
            "selected_parent_id": clean_parent_id,
            "status": status,
            "priority": priority,
            "assignee_id": clean_assignee_id,
            "due_date": clean_due,
            "estimate_hours": clean_estimate,
            "error": str(e)
        }, current_user)

@app.get("/issues/{issue_id}", response_class=HTMLResponse)
def issue_detail(
    issue_id: int,
    request: Request,
    tab: str = Query("comments"),
    current_user: User = Depends(require_user),
    conn: sqlite3.Connection = Depends(get_db)
):
    try:
        issue = get_issue_by_id(conn, issue_id)
    except ValidationError:
        raise HTTPException(status_code=404, detail="Issue not found.")

    # Calculate breadcrumb parents
    breadcrumb_parents = []
    curr_parent_id = issue.parent_id
    while curr_parent_id:
        p_row = conn.execute("""
            SELECT i.id, i.number, i.type, i.title, i.parent_id, p.key as project_key
            FROM issues i JOIN projects p ON i.project_id = p.id
            WHERE i.id = ?
        """, (curr_parent_id,)).fetchone()
        if not p_row:
            break
        breadcrumb_parents.insert(0, {
            "id": p_row["id"],
            "key": f"{p_row['project_key']}-{p_row['number']}",
            "type": p_row["type"],
            "title": p_row["title"]
        })
        curr_parent_id = p_row["parent_id"]

    # Child issues
    child_rows = conn.execute("""
        SELECT i.*, p.key as project_key, u.username as assignee_name
        FROM issues i
        JOIN projects p ON i.project_id = p.id
        LEFT JOIN users u ON i.assignee_id = u.id
        WHERE i.parent_id = ?
        ORDER BY i.number ASC
    """, (issue_id,)).fetchall()
    children = []
    for cr in child_rows:
        ch = Issue(
            id=cr["id"], project_id=cr["project_id"], number=cr["number"], type=cr["type"],
            parent_id=cr["parent_id"], title=cr["title"], description=cr["description"] or "",
            status=cr["status"], priority=cr["priority"], assignee_id=cr["assignee_id"],
            reporter_id=cr["reporter_id"], due_date=cr["due_date"], estimate_hours=cr["estimate_hours"],
            created_at=cr["created_at"], updated_at=cr["updated_at"],
            project_key=cr["project_key"], assignee_name=cr["assignee_name"]
        )
        setattr(ch, "rolled_up_hours", get_issue_rolled_up_hours(conn, ch.id))
        children.append(ch)

    # Work logs on this issue
    wl_rows = conn.execute("""
        SELECT w.*, u.username as user_username, u.full_name as user_full_name
        FROM work_logs w
        JOIN users u ON w.user_id = u.id
        WHERE w.issue_id = ?
        ORDER BY w.date DESC, w.id DESC
    """, (issue_id,)).fetchall()
    work_logs = [
        WorkLog(
            id=w["id"], issue_id=w["issue_id"], user_id=w["user_id"], date=w["date"],
            hours=w["hours"], note=w["note"], created_at=w["created_at"],
            user_username=w["user_username"], user_full_name=w["user_full_name"]
        ) for w in wl_rows
    ]

    comments = get_issue_comments(conn, issue_id)
    project_row = conn.execute("SELECT * FROM projects WHERE id = ?", (issue.project_id,)).fetchone()
    project = Project(
        id=project_row["id"], key=project_row["key"], name=project_row["name"],
        description=project_row["description"], is_archived=bool(project_row["is_archived"]),
        next_issue_number=project_row["next_issue_number"], created_at=project_row["created_at"]
    )
    sprints = get_project_sprints(conn, issue.project_id)
    active_sprint = get_active_sprint(conn, issue.project_id)
    completed_sprints = [s for s in sprints if s.is_completed]
    users_rows = conn.execute("SELECT id, username, full_name FROM users ORDER BY full_name ASC, username ASC").fetchall()
    users = [User(id=r["id"], username=r["username"], password_hash="", full_name=r["full_name"]) for r in users_rows]

    own_hours = get_issue_own_hours(conn, issue_id)
    rolled_up_hours = get_issue_rolled_up_hours(conn, issue_id)
    epic_progress = get_epic_progress(conn, issue_id) if issue.type == "epic" else None

    # Calculate time tracking progress bars
    est_h = issue.estimate_hours or 0.0
    rem_h = issue.remaining_hours if issue.remaining_hours is not None else est_h
    log_h = rolled_up_hours or own_hours
    max_h = max(est_h, rem_h + log_h, log_h, 1.0)
    est_pct = min(100, int((est_h / max_h) * 100)) if max_h > 0 else 0
    rem_pct = min(100, int((rem_h / max_h) * 100)) if max_h > 0 else 0
    log_pct = min(100, int((log_h / max_h) * 100)) if max_h > 0 else 0

    return render("issues/detail.html", request, {
        "issue": issue,
        "project": project,
        "breadcrumb_parents": breadcrumb_parents,
        "children": children,
        "work_logs": work_logs,
        "comments": comments,
        "active_tab": tab,
        "sprints": sprints,
        "active_sprint": active_sprint,
        "completed_sprints": completed_sprints,
        "users": users,
        "own_hours": own_hours,
        "rolled_up_hours": rolled_up_hours,
        "epic_progress": epic_progress,
        "time_bars": {
            "est_h": est_h,
            "rem_h": rem_h,
            "log_h": log_h,
            "est_pct": est_pct,
            "rem_pct": rem_pct,
            "log_pct": log_pct
        },
        "today": date.today().isoformat()
    }, current_user)

@app.get("/issues/{issue_id}/edit", response_class=HTMLResponse)
def issue_edit_get(
    issue_id: int,
    request: Request,
    current_user: User = Depends(require_user),
    conn: sqlite3.Connection = Depends(get_db)
):
    try:
        issue = get_issue_by_id(conn, issue_id)
    except ValidationError:
        raise HTTPException(status_code=404, detail="Issue not found.")

    project_row = conn.execute("SELECT * FROM projects WHERE id = ?", (issue.project_id,)).fetchone()
    project = Project(
        id=project_row["id"], key=project_row["key"], name=project_row["name"],
        description=project_row["description"], is_archived=bool(project_row["is_archived"]),
        next_issue_number=project_row["next_issue_number"], created_at=project_row["created_at"]
    )

    parent_rows = conn.execute(
        "SELECT id, number, type, title FROM issues WHERE project_id = ? AND id != ? AND type != 'subtask' ORDER BY number ASC",
        (issue.project_id, issue.id)
    ).fetchall()
    parent_candidates = [
        {"id": r["id"], "key": f"{project.key}-{r['number']}", "type": r["type"], "title": r["title"]}
        for r in parent_rows
    ]

    users_rows = conn.execute("SELECT id, username, full_name FROM users ORDER BY username ASC").fetchall()
    users = [User(id=r["id"], username=r["username"], password_hash="", full_name=r["full_name"]) for r in users_rows]

    return render("issues/form.html", request, {
        "project": project,
        "issue": issue,
        "parent_candidates": parent_candidates,
        "users": users
    }, current_user)

@app.post("/issues/{issue_id}/edit", response_class=HTMLResponse)
def issue_edit_post(
    issue_id: int,
    request: Request,
    type: str = Form(...),
    title: str = Form(...),
    description: str = Form(""),
    parent_id: Optional[str] = Form(None),
    status: str = Form(...),
    priority: str = Form(...),
    assignee_id: Optional[str] = Form(None),
    due_date: Optional[str] = Form(None),
    estimate_hours: Optional[str] = Form(None),
    current_user: User = Depends(require_user),
    conn: sqlite3.Connection = Depends(get_db)
):
    try:
        clean_parent_id = int(parent_id) if parent_id and parent_id.strip() else None
        clean_assignee_id = int(assignee_id) if assignee_id and assignee_id.strip() else None
        clean_due = due_date.strip() if due_date and due_date.strip() else None
        try:
            clean_estimate = float(estimate_hours.strip()) if estimate_hours and estimate_hours.strip() else None
            if clean_estimate is not None and clean_estimate < 0:
                raise ValidationError("Estimate hours cannot be negative.")
        except ValueError:
            raise ValidationError("Estimate hours must be a valid number.")

        update_issue(
            conn,
            issue_id=issue_id,
            issue_type=type,
            title=title,
            description=description,
            parent_id=clean_parent_id,
            status=status,
            priority=priority,
            assignee_id=clean_assignee_id,
            due_date=clean_due,
            estimate_hours=clean_estimate
        )
        return RedirectResponse(f"/issues/{issue_id}", status_code=303)
    except ValidationError as e:
        issue = get_issue_by_id(conn, issue_id)
        project_row = conn.execute("SELECT * FROM projects WHERE id = ?", (issue.project_id,)).fetchone()
        project = Project(
            id=project_row["id"], key=project_row["key"], name=project_row["name"],
            description=project_row["description"], is_archived=bool(project_row["is_archived"]),
            next_issue_number=project_row["next_issue_number"], created_at=project_row["created_at"]
        )
        parent_rows = conn.execute(
            "SELECT id, number, type, title FROM issues WHERE project_id = ? AND id != ? AND type != 'subtask' ORDER BY number ASC",
            (issue.project_id, issue.id)
        ).fetchall()
        parent_candidates = [
            {"id": r["id"], "key": f"{project.key}-{r['number']}", "type": r["type"], "title": r["title"]}
            for r in parent_rows
        ]
        users_rows = conn.execute("SELECT id, username, full_name FROM users ORDER BY username ASC").fetchall()
        users = [User(id=r["id"], username=r["username"], password_hash="", full_name=r["full_name"]) for r in users_rows]

        return render("issues/form.html", request, {
            "project": project,
            "issue": issue,
            "parent_candidates": parent_candidates,
            "users": users,
            "error": str(e)
        }, current_user)

@app.post("/issues/{issue_id}/status")
def issue_quick_status(
    issue_id: int,
    status: str = Form(...),
    resolution: Optional[str] = Form(None),
    return_url: Optional[str] = Form(None),
    current_user: User = Depends(require_user),
    conn: sqlite3.Connection = Depends(get_db)
):
    update_issue_status(conn, issue_id, status, resolution)
    redirect_target = safe_redirect_url(return_url, f"/issues/{issue_id}")
    return RedirectResponse(redirect_target, status_code=303)

@app.post("/issues/{issue_id}/assign")
def issue_quick_assign(
    issue_id: int,
    assignee_id: Optional[str] = Form(None),
    return_url: Optional[str] = Form(None),
    current_user: User = Depends(require_user),
    conn: sqlite3.Connection = Depends(get_db)
):
    aid = int(assignee_id) if assignee_id and assignee_id.isdigit() else None
    conn.execute("UPDATE issues SET assignee_id = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?", (aid, issue_id))
    return RedirectResponse(safe_redirect_url(return_url, f"/issues/{issue_id}?message=Assignee+updated"), status_code=303)

@app.post("/issues/{issue_id}/vote")
def issue_vote_toggle(
    issue_id: int,
    current_user: User = Depends(require_user),
    conn: sqlite3.Connection = Depends(get_db)
):
    conn.execute("UPDATE issues SET votes = votes + 1, updated_at = CURRENT_TIMESTAMP WHERE id = ?", (issue_id,))
    return RedirectResponse(f"/issues/{issue_id}?message=Vote+recorded", status_code=303)

@app.post("/issues/{issue_id}/watch")
def issue_watch_toggle(
    issue_id: int,
    current_user: User = Depends(require_user),
    conn: sqlite3.Connection = Depends(get_db)
):
    row = conn.execute("SELECT watchers FROM issues WHERE id = ?", (issue_id,)).fetchone()
    current_w = row["watchers"] if row else 0
    new_w = max(0, current_w - 1) if current_w > 0 else 1
    conn.execute("UPDATE issues SET watchers = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?", (new_w, issue_id))
    return RedirectResponse(f"/issues/{issue_id}", status_code=303)

@app.post("/issues/{issue_id}/comments")
def issue_comment_create(
    issue_id: int,
    body: str = Form(...),
    current_user: User = Depends(require_user),
    conn: sqlite3.Connection = Depends(get_db)
):
    try:
        create_comment(conn, issue_id, current_user.id, body)
    except ValidationError as e:
        return RedirectResponse(f"/issues/{issue_id}?tab=comments&error={str(e)}", status_code=303)
    return RedirectResponse(f"/issues/{issue_id}?tab=comments&message=Comment+added", status_code=303)

@app.post("/comments/{comment_id}/delete")
def comment_delete(
    comment_id: int,
    return_url: str = Form("/projects"),
    current_user: User = Depends(require_user),
    conn: sqlite3.Connection = Depends(get_db)
):
    comment_row = conn.execute("SELECT user_id FROM comments WHERE id = ?", (comment_id,)).fetchone()
    if not comment_row:
        raise HTTPException(status_code=404, detail="Comment not found.")
    if not current_user.is_staff and comment_row["user_id"] != current_user.id:
        raise HTTPException(status_code=403, detail="Forbidden: You cannot delete this comment.")
    delete_comment(conn, comment_id)
    return RedirectResponse(safe_redirect_url(return_url, "/projects"), status_code=303)

@app.post("/issues/create-global")
def issue_create_global(
    request: Request,
    project_id: int = Form(...),
    type: str = Form(...),
    title: str = Form(...),
    description: str = Form(""),
    parent_id: Optional[str] = Form(None),
    priority: str = Form("major"),
    assignee_id: Optional[str] = Form(None),
    due_date: Optional[str] = Form(None),
    estimate: Optional[str] = Form(None),
    labels: str = Form(""),
    fix_version: str = Form(""),
    component: str = Form(""),
    sprint_id: Optional[str] = Form(None),
    current_user: User = Depends(require_user),
    conn: sqlite3.Connection = Depends(get_db)
):
    pid = int(parent_id) if parent_id and parent_id.isdigit() else None
    aid = int(assignee_id) if assignee_id and assignee_id.isdigit() else None
    sid = int(sprint_id) if sprint_id and sprint_id.isdigit() else None
    est = None
    if estimate and estimate.strip():
        try:
            est = parse_jira_time_str(estimate)
        except ValidationError:
            pass
    try:
        new_issue = create_issue(
            conn, project_id=project_id, issue_type=type, title=title,
            description=description, parent_id=pid, status="open", priority=priority,
            assignee_id=aid, reporter_id=current_user.id, due_date=due_date or None,
            estimate_hours=est, remaining_hours=est, labels=labels, fix_version=fix_version,
            component=component, sprint_id=sid
        )
        return RedirectResponse(f"/issues/{new_issue.id}?message=Issue+{new_issue.key}+created+successfully", status_code=303)
    except ValidationError as e:
        return RedirectResponse(f"/projects/{project_id}/board?error={str(e)}", status_code=303)

@app.get("/search", response_class=HTMLResponse)
def search_issues(
    request: Request,
    q: str = Query(""),
    current_user: User = Depends(require_user),
    conn: sqlite3.Connection = Depends(get_db)
):
    import re
    query = q.strip()
    if not query:
        return RedirectResponse("/projects", status_code=303)

    match = re.match(r"^([A-Z]{2,5})-(\d+)$", query, re.IGNORECASE)
    if match:
        p_key, num = match.groups()
        row = conn.execute("""
            SELECT i.id FROM issues i JOIN projects p ON i.project_id = p.id
            WHERE UPPER(p.key) = ? AND i.number = ?
        """, (p_key.upper(), int(num))).fetchone()
        if row:
            return RedirectResponse(f"/issues/{row['id']}", status_code=303)

    rows = conn.execute("""
        SELECT i.*, p.key as project_key, p.name as project_name, u.username as assignee_name
        FROM issues i
        JOIN projects p ON i.project_id = p.id
        LEFT JOIN users u ON i.assignee_id = u.id
        WHERE i.title LIKE ? OR i.description LIKE ?
        ORDER BY i.updated_at DESC LIMIT 50
    """, (f"%{query}%", f"%{query}%")).fetchall()
    results = [
        Issue(
            id=r["id"], project_id=r["project_id"], number=r["number"], type=r["type"],
            parent_id=r["parent_id"], title=r["title"], description=r["description"] or "",
            status=r["status"], priority=r["priority"], assignee_id=r["assignee_id"],
            reporter_id=r["reporter_id"], due_date=r["due_date"], estimate_hours=r["estimate_hours"],
            created_at=r["created_at"], updated_at=r["updated_at"],
            project_key=r["project_key"], project_name=r["project_name"], assignee_name=r["assignee_name"]
        )
        for r in rows
    ]
    return render("projects/list.html", request, {
        "project": None,
        "issues": results,
        "search_query": query,
        "is_global_search": True
    }, current_user)

@app.get("/projects/{project_id}/backlog", response_class=HTMLResponse)
def project_backlog(
    project_id: int,
    request: Request,
    current_user: User = Depends(require_user),
    conn: sqlite3.Connection = Depends(get_db)
):
    project_row = conn.execute("SELECT * FROM projects WHERE id = ?", (project_id,)).fetchone()
    if not project_row:
        raise HTTPException(status_code=404, detail="Project not found.")
    project = Project(
        id=project_row["id"], key=project_row["key"], name=project_row["name"],
        description=project_row["description"], is_archived=bool(project_row["is_archived"]),
        next_issue_number=project_row["next_issue_number"], created_at=project_row["created_at"]
    )
    sprints = get_project_sprints(conn, project_id)
    all_issues = get_project_filtered_issues(conn, project_id)
    
    sprint_issues_map = {}
    backlog_issues = []
    for issue in all_issues:
        if issue.sprint_id:
            sprint_issues_map.setdefault(issue.sprint_id, []).append(issue)
        else:
            backlog_issues.append(issue)

    return render("projects/backlog.html", request, {
        "project": project,
        "sprints": sprints,
        "sprint_issues_map": sprint_issues_map,
        "backlog_issues": backlog_issues
    }, current_user)

@app.post("/projects/{project_id}/sprints/new")
def project_sprint_new(
    project_id: int,
    name: str = Form(...),
    goal: str = Form(""),
    start_date: Optional[str] = Form(None),
    end_date: Optional[str] = Form(None),
    current_user: User = Depends(require_user),
    conn: sqlite3.Connection = Depends(get_db)
):
    try:
        create_sprint(conn, project_id, name, goal, start_date or "", end_date or "")
    except ValidationError as e:
        return RedirectResponse(f"/projects/{project_id}/backlog?error={str(e)}", status_code=303)
    return RedirectResponse(f"/projects/{project_id}/backlog?message=Sprint+created", status_code=303)

@app.post("/sprints/{sprint_id}/start")
def sprint_start_post(
    sprint_id: int,
    return_url: str = Form("/projects"),
    current_user: User = Depends(require_user),
    conn: sqlite3.Connection = Depends(get_db)
):
    start_sprint(conn, sprint_id)
    return RedirectResponse(safe_redirect_url(return_url, "/projects"), status_code=303)

@app.post("/sprints/{sprint_id}/complete")
def sprint_complete_post(
    sprint_id: int,
    return_url: str = Form("/projects"),
    current_user: User = Depends(require_user),
    conn: sqlite3.Connection = Depends(get_db)
):
    complete_sprint(conn, sprint_id)
    return RedirectResponse(safe_redirect_url(return_url, "/projects"), status_code=303)

@app.post("/issues/{issue_id}/sprint")
def issue_move_sprint(
    issue_id: int,
    sprint_id: Optional[str] = Form(None),
    return_url: Optional[str] = Form(None),
    current_user: User = Depends(require_user),
    conn: sqlite3.Connection = Depends(get_db)
):
    sid = int(sprint_id) if sprint_id and sprint_id.isdigit() else None
    conn.execute("UPDATE issues SET sprint_id = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?", (sid, issue_id))
    return RedirectResponse(safe_redirect_url(return_url, f"/issues/{issue_id}"), status_code=303)

@app.get("/projects/{project_id}/releases", response_class=HTMLResponse)
def project_releases(
    project_id: int,
    request: Request,
    current_user: User = Depends(require_user),
    conn: sqlite3.Connection = Depends(get_db)
):
    project_row = conn.execute("SELECT * FROM projects WHERE id = ?", (project_id,)).fetchone()
    if not project_row:
        raise HTTPException(status_code=404, detail="Project not found.")
    project = Project(
        id=project_row["id"], key=project_row["key"], name=project_row["name"],
        description=project_row["description"], is_archived=bool(project_row["is_archived"]),
        next_issue_number=project_row["next_issue_number"], created_at=project_row["created_at"]
    )
    issues = get_project_filtered_issues(conn, project_id)
    versions = {}
    for i in issues:
        v = i.fix_version or "cMLC_4.6.0"
        versions.setdefault(v, []).append(i)
    return render("projects/releases.html", request, {
        "project": project,
        "versions": versions
    }, current_user)

@app.get("/projects/{project_id}/reports", response_class=HTMLResponse)
def project_reports(
    project_id: int,
    request: Request,
    current_user: User = Depends(require_user),
    conn: sqlite3.Connection = Depends(get_db)
):
    project_row = conn.execute("SELECT * FROM projects WHERE id = ?", (project_id,)).fetchone()
    if not project_row:
        raise HTTPException(status_code=404, detail="Project not found.")
    project = Project(
        id=project_row["id"], key=project_row["key"], name=project_row["name"],
        description=project_row["description"], is_archived=bool(project_row["is_archived"]),
        next_issue_number=project_row["next_issue_number"], created_at=project_row["created_at"]
    )
    issues = get_project_filtered_issues(conn, project_id)
    status_counts = {}
    type_counts = {}
    for i in issues:
        status_counts[i.status] = status_counts.get(i.status, 0) + 1
        type_counts[i.type] = type_counts.get(i.type, 0) + 1
    total_hours = conn.execute("""
        SELECT COALESCE(SUM(w.hours), 0.0) as total FROM work_logs w JOIN issues i ON w.issue_id = i.id WHERE i.project_id = ?
    """, (project_id,)).fetchone()["total"]
    return render("projects/reports.html", request, {
        "project": project,
        "total_issues": len(issues),
        "status_counts": status_counts,
        "type_counts": type_counts,
        "total_hours": round(float(total_hours), 2)
    }, current_user)

@app.get("/projects/{project_id}/components", response_class=HTMLResponse)
def project_components(
    project_id: int,
    request: Request,
    current_user: User = Depends(require_user),
    conn: sqlite3.Connection = Depends(get_db)
):
    project_row = conn.execute("SELECT * FROM projects WHERE id = ?", (project_id,)).fetchone()
    if not project_row:
        raise HTTPException(status_code=404, detail="Project not found.")
    project = Project(
        id=project_row["id"], key=project_row["key"], name=project_row["name"],
        description=project_row["description"], is_archived=bool(project_row["is_archived"]),
        next_issue_number=project_row["next_issue_number"], created_at=project_row["created_at"]
    )
    issues = get_project_filtered_issues(conn, project_id)
    components = {}
    for i in issues:
        c = i.component or "General"
        components.setdefault(c, []).append(i)
    return render("projects/components.html", request, {
        "project": project,
        "components": components
    }, current_user)

@app.get("/plans", response_class=HTMLResponse)
@app.get("/projects/{project_id}/plans", response_class=HTMLResponse)
def plans_strategy_view(
    request: Request,
    project_id: Optional[int] = None,
    current_user: User = Depends(require_user),
    conn: sqlite3.Connection = Depends(get_db)
):
    strategies = get_strategies(conn, project_id)
    project = None
    if project_id:
        p_row = conn.execute("SELECT * FROM projects WHERE id = ?", (project_id,)).fetchone()
        if p_row:
            project = Project(
                id=p_row["id"], key=p_row["key"], name=p_row["name"],
                description=p_row["description"], is_archived=bool(p_row["is_archived"]),
                next_issue_number=p_row["next_issue_number"], created_at=p_row["created_at"]
            )
    epics_rows = conn.execute("""
        SELECT i.*, p.key as project_key, p.name as project_name
        FROM issues i JOIN projects p ON i.project_id = p.id
        WHERE i.type = 'epic' ORDER BY i.created_at DESC
    """).fetchall()
    epics_with_progress = []
    for er in epics_rows:
        ep = Issue(
            id=er["id"], project_id=er["project_id"], number=er["number"], type=er["type"],
            parent_id=er["parent_id"], title=er["title"], description=er["description"] or "",
            status=er["status"], priority=er["priority"], assignee_id=er["assignee_id"],
            reporter_id=er["reporter_id"], due_date=er["due_date"], estimate_hours=er["estimate_hours"],
            created_at=er["created_at"], updated_at=er["updated_at"],
            project_key=er["project_key"], project_name=er["project_name"]
        )
        prog = get_epic_progress(conn, ep.id)
        epics_with_progress.append({"epic": ep, "progress": prog})

    return render("projects/plans.html", request, {
        "project": project,
        "strategies": strategies,
        "epics": epics_with_progress
    }, current_user)

@app.post("/plans/new")
def plan_strategy_new(
    title: str = Form(...),
    description: str = Form(""),
    quarter: str = Form("Q4 2026"),
    project_id: Optional[str] = Form(None),
    return_url: str = Form("/plans"),
    current_user: User = Depends(require_user),
    conn: sqlite3.Connection = Depends(get_db)
):
    pid = int(project_id) if project_id and project_id.isdigit() else None
    target_url = safe_redirect_url(return_url, "/plans")
    try:
        create_strategy(conn, pid, title, description, quarter, current_user.id)
    except ValidationError as e:
        return RedirectResponse(f"{target_url}?error={str(e)}", status_code=303)
    return RedirectResponse(f"{target_url}?message=Strategy+created", status_code=303)

@app.post("/plans/{strategy_id}/delete")
def plan_strategy_delete(
    strategy_id: int,
    return_url: str = Form("/plans"),
    current_user: User = Depends(require_user),
    conn: sqlite3.Connection = Depends(get_db)
):
    conn.execute("DELETE FROM strategies WHERE id = ?", (strategy_id,))
    return RedirectResponse(safe_redirect_url(return_url, "/plans"), status_code=303)

@app.post("/issues/{issue_id}/delete")
def issue_delete_post(
    issue_id: int,
    current_user: User = Depends(require_admin),
    conn: sqlite3.Connection = Depends(get_db)
):
    issue = get_issue_by_id(conn, issue_id)
    project_id = issue.project_id
    delete_issue(conn, issue_id)
    return RedirectResponse(f"/projects/{project_id}/board", status_code=303)


# ---------------------------------------------------------------------------
# Work Logs Routes
# ---------------------------------------------------------------------------

@app.post("/issues/{issue_id}/worklogs")
def issue_worklog_create(
    issue_id: int,
    date: str = Form(...),
    hours: Optional[str] = Form(None),
    time_spent: Optional[str] = Form(None),
    note: str = Form(""),
    remaining_mode: str = Form("auto"),
    new_remaining: Optional[str] = Form(None),
    reduce_by: Optional[str] = Form(None),
    current_user: User = Depends(require_user),
    conn: sqlite3.Connection = Depends(get_db)
):
    try:
        raw_time = time_spent if time_spent and time_spent.strip() else hours
        if not raw_time:
            raise ValidationError("Time spent is required.")
        parsed_hours = parse_jira_time_str(raw_time)

        parsed_new_rem = None
        if new_remaining and new_remaining.strip():
            try:
                parsed_new_rem = parse_jira_time_str(new_remaining)
            except ValidationError:
                pass

        parsed_reduce_by = None
        if reduce_by and reduce_by.strip():
            try:
                parsed_reduce_by = parse_jira_time_str(reduce_by)
            except ValidationError:
                pass

        create_work_log_with_estimate(
            conn, issue_id, current_user.id, date, parsed_hours, note,
            remaining_mode=remaining_mode,
            new_remaining=parsed_new_rem,
            reduce_by=parsed_reduce_by
        )
    except ValidationError as e:
        return RedirectResponse(f"/issues/{issue_id}?tab=worklog&error={str(e)}", status_code=303)
    return RedirectResponse(f"/issues/{issue_id}?tab=worklog&message=Time+logged+successfully", status_code=303)

@app.post("/worklogs/{worklog_id}/edit")
def worklog_edit(
    worklog_id: int,
    date: str = Form(...),
    hours: str = Form(...),
    note: str = Form(""),
    return_url: Optional[str] = Form(None),
    current_user: User = Depends(require_user),
    conn: sqlite3.Connection = Depends(get_db)
):
    row = conn.execute("SELECT * FROM work_logs WHERE id = ?", (worklog_id,)).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="Work log not found.")

    # Permissions: Only creator or admin can edit
    if not current_user.is_staff and current_user.id != row["user_id"]:
        raise HTTPException(status_code=403, detail="Forbidden: You can only edit your own work logs.")

    from app.services import update_work_log
    try:
        update_work_log(conn, worklog_id, date, hours, note)
    except ValidationError as e:
        raise HTTPException(status_code=400, detail=str(e))

    target = safe_redirect_url(return_url, f"/issues/{row['issue_id']}")
    return RedirectResponse(target, status_code=303)

@app.post("/worklogs/{worklog_id}/delete")
def worklog_delete(
    worklog_id: int,
    issue_id: Optional[int] = Form(None),
    return_url: Optional[str] = Form(None),
    current_user: User = Depends(require_user),
    conn: sqlite3.Connection = Depends(get_db)
):
    row = conn.execute("SELECT * FROM work_logs WHERE id = ?", (worklog_id,)).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="Work log not found.")

    # Permissions: Only creator or admin can delete
    if not current_user.is_staff and current_user.id != row["user_id"]:
        raise HTTPException(status_code=403, detail="Forbidden: You can only delete your own work logs.")

    delete_work_log(conn, worklog_id)
    default_dest = f"/issues/{issue_id}" if issue_id else f"/issues/{row['issue_id']}"
    target = safe_redirect_url(return_url, default_dest)
    return RedirectResponse(target, status_code=303)


# ---------------------------------------------------------------------------
# My Work Page
# ---------------------------------------------------------------------------

@app.get("/my-work", response_class=HTMLResponse)
def my_work_page(
    request: Request,
    current_user: User = Depends(require_user),
    conn: sqlite3.Connection = Depends(get_db)
):
    today = date.today()
    this_monday = today - timedelta(days=today.weekday())
    this_sunday = this_monday + timedelta(days=6)

    # My hours logged this week
    row_hours = conn.execute("""
        SELECT COALESCE(SUM(hours), 0.0) as total
        FROM work_logs
        WHERE user_id = ? AND date >= ? AND date <= ?
    """, (current_user.id, this_monday.isoformat(), this_sunday.isoformat())).fetchone()
    hours_this_week = round(float(row_hours["total"]), 2)

    # My open issues (todo, in_progress) grouped by project
    rows_issues = conn.execute("""
        SELECT i.*, p.id as p_id, p.key as project_key, p.name as project_name
        FROM issues i
        JOIN projects p ON i.project_id = p.id
        WHERE i.assignee_id = ? AND i.status IN ('todo', 'in_progress')
        ORDER BY p.name ASC, i.number ASC
    """, (current_user.id,)).fetchall()

    project_map: Dict[int, Dict[str, Any]] = {}
    total_open_issues = len(rows_issues)
    for r in rows_issues:
        pid = r["p_id"]
        if pid not in project_map:
            project_map[pid] = {
                "project": {"id": pid, "key": r["project_key"], "name": r["project_name"]},
                "issues": []
            }
        iss = Issue(
            id=r["id"], project_id=r["project_id"], number=r["number"], type=r["type"],
            parent_id=r["parent_id"], title=r["title"], description=r["description"],
            status=r["status"], priority=r["priority"], assignee_id=r["assignee_id"],
            reporter_id=r["reporter_id"], due_date=r["due_date"], estimate_hours=r["estimate_hours"],
            created_at=r["created_at"], updated_at=r["updated_at"],
            project_key=r["project_key"]
        )
        setattr(iss, "rolled_up_hours", get_issue_rolled_up_hours(conn, iss.id))
        project_map[pid]["issues"].append(iss)

    project_groups = list(project_map.values())

    # Loggable issues for quick log time dropdown: all issues in active projects
    all_issues_rows = conn.execute("""
        SELECT i.id, i.number, i.title, i.assignee_id, p.key as project_key
        FROM issues i
        JOIN projects p ON i.project_id = p.id
        WHERE p.is_archived = 0
        ORDER BY (i.assignee_id = ?) DESC, p.key ASC, i.number ASC
    """, (current_user.id,)).fetchall()
    loggable_issues = [
        {"id": r["id"], "key": f"{r['project_key']}-{r['number']}", "title": r["title"], "assignee_id": r["assignee_id"], "project_key": r["project_key"]}
        for r in all_issues_rows
    ]

    return render("my_work/index.html", request, {
        "hours_this_week": hours_this_week,
        "total_open_issues": total_open_issues,
        "project_groups": project_groups,
        "loggable_issues": loggable_issues,
        "today": today.isoformat()
    }, current_user)

@app.post("/my-work/quick-log")
def my_work_quick_log(
    issue_id: int = Form(...),
    date: str = Form(...),
    hours: str = Form(...),
    note: str = Form(""),
    current_user: User = Depends(require_user),
    conn: sqlite3.Connection = Depends(get_db)
):
    try:
        create_work_log(conn, issue_id, current_user.id, date, hours, note)
        return RedirectResponse("/my-work?message=Time+logged+successfully", status_code=303)
    except ValidationError as e:
        return RedirectResponse(f"/my-work?error={str(e)}", status_code=303)


# ---------------------------------------------------------------------------
# Team Dashboard (Admin Only)
# ---------------------------------------------------------------------------

@app.get("/dashboard", response_class=HTMLResponse)
def team_dashboard(
    request: Request,
    start_date: Optional[str] = None,
    end_date: Optional[str] = None,
    current_user: User = Depends(require_admin),
    conn: sqlite3.Connection = Depends(get_db)
):
    today = date.today()
    this_monday = today - timedelta(days=today.weekday())
    this_sunday = this_monday + timedelta(days=6)
    last_monday = this_monday - timedelta(days=7)
    last_sunday = last_monday + timedelta(days=6)

    # Defaults to current week Monday-Sunday
    effective_start = start_date or this_monday.isoformat()
    effective_end = end_date or this_sunday.isoformat()

    # Table per person: hours logged in range, open issues, in-progress issues, overdue issues
    users_rows = conn.execute("SELECT id, username, full_name, is_staff FROM users ORDER BY is_staff DESC, username ASC").fetchall()
    members_summary = []
    for u in users_rows:
        uid = u["id"]
        # Hours logged in date range
        h_row = conn.execute("""
            SELECT COALESCE(SUM(hours), 0.0) as total
            FROM work_logs
            WHERE user_id = ? AND date >= ? AND date <= ?
        """, (uid, effective_start, effective_end)).fetchone()
        hours_logged = round(float(h_row["total"]), 2)

        # Open issues (status in 'todo', 'in_progress')
        open_count = conn.execute(
            "SELECT COUNT(*) as count FROM issues WHERE assignee_id = ? AND status IN ('todo', 'in_progress')",
            (uid,)
        ).fetchone()["count"]

        # In-progress issues
        prog_count = conn.execute(
            "SELECT COUNT(*) as count FROM issues WHERE assignee_id = ? AND status = 'in_progress'",
            (uid,)
        ).fetchone()["count"]

        # Overdue issues (due_date < today and status != 'done')
        overdue_count = conn.execute(
            "SELECT COUNT(*) as count FROM issues WHERE assignee_id = ? AND status != 'done' AND due_date IS NOT NULL AND due_date < ?",
            (uid, today.isoformat())
        ).fetchone()["count"]

        members_summary.append({
            "user_id": uid,
            "username": u["username"],
            "full_name": u["full_name"],
            "is_staff": bool(u["is_staff"]),
            "hours_logged": hours_logged,
            "open_issues": open_count,
            "in_progress_issues": prog_count,
            "overdue_issues": overdue_count
        })

    # Table of hours per project in range
    p_rows = conn.execute("""
        SELECT p.id as project_id, p.key as project_key, p.name as project_name,
               COALESCE(SUM(w.hours), 0.0) as total_hours
        FROM projects p
        LEFT JOIN issues i ON i.project_id = p.id
        LEFT JOIN work_logs w ON w.issue_id = i.id AND w.date >= ? AND w.date <= ?
        GROUP BY p.id, p.key, p.name
        ORDER BY total_hours DESC, p.name ASC
    """, (effective_start, effective_end)).fetchall()
    project_hours = [
        {"project_id": pr["project_id"], "project_key": pr["project_key"], "project_name": pr["project_name"], "total_hours": round(float(pr["total_hours"]), 2)}
        for pr in p_rows
    ]

    # List of unassigned open issues
    unassigned_rows = conn.execute("""
        SELECT i.*, p.key as project_key, p.name as project_name
        FROM issues i
        JOIN projects p ON i.project_id = p.id
        WHERE i.assignee_id IS NULL AND i.status != 'done'
        ORDER BY i.priority = 'high' DESC, i.number ASC
    """).fetchall()
    unassigned_issues = [
        Issue(
            id=ur["id"], project_id=ur["project_id"], number=ur["number"], type=ur["type"],
            parent_id=ur["parent_id"], title=ur["title"], description=ur["description"],
            status=ur["status"], priority=ur["priority"], assignee_id=None,
            reporter_id=ur["reporter_id"], due_date=ur["due_date"], estimate_hours=ur["estimate_hours"],
            created_at=ur["created_at"], updated_at=ur["updated_at"],
            project_key=ur["project_key"], project_name=ur["project_name"]
        ) for ur in unassigned_rows
    ]

    presets = {
        "this_week_start": this_monday.isoformat(),
        "this_week_end": this_sunday.isoformat(),
        "last_week_start": last_monday.isoformat(),
        "last_week_end": last_sunday.isoformat()
    }

    return render("dashboard/index.html", request, {
        "start_date": effective_start,
        "end_date": effective_end,
        "members_summary": members_summary,
        "project_hours": project_hours,
        "unassigned_issues": unassigned_issues,
        "presets": presets
    }, current_user)

@app.get("/dashboard/user/{user_id}", response_class=HTMLResponse)
def team_dashboard_user_detail(
    user_id: int,
    request: Request,
    start_date: Optional[str] = None,
    end_date: Optional[str] = None,
    current_user: User = Depends(require_admin),
    conn: sqlite3.Connection = Depends(get_db)
):
    today = date.today()
    this_monday = today - timedelta(days=today.weekday())
    this_sunday = this_monday + timedelta(days=6)
    effective_start = start_date or this_monday.isoformat()
    effective_end = end_date or this_sunday.isoformat()

    member = get_user_by_id(conn, user_id)
    if not member:
        raise HTTPException(status_code=404, detail="User not found.")

    # Fetch work logs in range grouped by project and issue
    rows = conn.execute("""
        SELECT w.*, i.id as issue_id, i.number as issue_number, i.type as issue_type, i.title as issue_title,
               p.id as project_id, p.key as project_key, p.name as project_name
        FROM work_logs w
        JOIN issues i ON w.issue_id = i.id
        JOIN projects p ON i.project_id = p.id
        WHERE w.user_id = ? AND w.date >= ? AND w.date <= ?
        ORDER BY p.name ASC, i.number ASC, w.date DESC, w.id DESC
    """, (user_id, effective_start, effective_end)).fetchall()

    total_hours = round(sum(float(r["hours"]) for r in rows), 2)

    # Group by project -> issue
    projects_dict: Dict[int, Dict[str, Any]] = {}
    for r in rows:
        pid = r["project_id"]
        iid = r["issue_id"]
        if pid not in projects_dict:
            projects_dict[pid] = {
                "project_key": r["project_key"],
                "project_name": r["project_name"],
                "total_hours": 0.0,
                "issues": {}
            }
        if iid not in projects_dict[pid]["issues"]:
            projects_dict[pid]["issues"][iid] = {
                "issue_id": iid,
                "issue_key": f"{r['project_key']}-{r['issue_number']}",
                "issue_type": r["issue_type"],
                "issue_title": r["issue_title"],
                "total_hours": 0.0,
                "logs": []
            }
        log_item = WorkLog(
            id=r["id"], issue_id=r["issue_id"], user_id=r["user_id"], date=r["date"],
            hours=float(r["hours"]), note=r["note"], created_at=r["created_at"]
        )
        projects_dict[pid]["issues"][iid]["logs"].append(log_item)
        projects_dict[pid]["issues"][iid]["total_hours"] = round(projects_dict[pid]["issues"][iid]["total_hours"] + float(r["hours"]), 2)
        projects_dict[pid]["total_hours"] = round(projects_dict[pid]["total_hours"] + float(r["hours"]), 2)

    project_groups = []
    for p_data in projects_dict.values():
        p_data["issues"] = list(p_data["issues"].values())
        project_groups.append(p_data)

    return render("dashboard/user_detail.html", request, {
        "member": member,
        "start_date": effective_start,
        "end_date": effective_end,
        "total_hours": total_hours,
        "project_groups": project_groups
    }, current_user)


# ---------------------------------------------------------------------------
# Self-Service Account Password Change & Admin User Management
# ---------------------------------------------------------------------------

@app.get("/account/password", response_class=HTMLResponse)
def account_password_get(request: Request, current_user: User = Depends(require_user)):
    return render("auth/change_password.html", request, {}, current_user)

@app.post("/account/password", response_class=HTMLResponse)
def account_password_post(
    request: Request,
    current_password: str = Form(...),
    new_password: str = Form(...),
    confirm_password: str = Form(...),
    current_user: User = Depends(require_user),
    conn: sqlite3.Connection = Depends(get_db)
):
    if not verify_password(current_password, current_user.password_hash):
        return render("auth/change_password.html", request, {"error": "Current password is incorrect."}, current_user)
    if len(new_password) < 8:
        return render("auth/change_password.html", request, {"error": "New password must be at least 8 characters."}, current_user)
    if new_password != confirm_password:
        return render("auth/change_password.html", request, {"error": "New passwords do not match."}, current_user)

    conn.execute("UPDATE users SET password_hash = ? WHERE id = ?", (hash_password(new_password), current_user.id))
    return RedirectResponse("/account/password?message=Password+updated+successfully", status_code=303)

@app.get("/admin/users", response_class=HTMLResponse)
def admin_users_list(
    request: Request,
    current_user: User = Depends(require_admin),
    conn: sqlite3.Connection = Depends(get_db)
):
    rows = conn.execute("SELECT * FROM users ORDER BY is_active DESC, is_staff DESC, username ASC").fetchall()
    users = [
        User(
            id=r["id"], username=r["username"], password_hash="", email=r["email"],
            full_name=r["full_name"], is_staff=bool(r["is_staff"]),
            is_active=bool(dict(r).get("is_active", 1)), created_at=r["created_at"]
        ) for r in rows
    ]
    return render("admin/users.html", request, {"users": users}, current_user)

@app.post("/admin/users/new", response_class=HTMLResponse)
def admin_users_create(
    request: Request,
    username: str = Form(...),
    password: str = Form(...),
    full_name: str = Form(""),
    email: str = Form(""),
    is_staff: Optional[str] = Form(None),
    current_user: User = Depends(require_admin),
    conn: sqlite3.Connection = Depends(get_db)
):
    username_clean = username.strip().lower()
    email_clean = email.strip()
    if not username_clean:
        return RedirectResponse("/admin/users?error=Username+is+required", status_code=303)
    if len(password) < 8:
        return RedirectResponse("/admin/users?error=Password+must+be+at+least+8+characters", status_code=303)

    existing = conn.execute("SELECT id FROM users WHERE LOWER(username) = LOWER(?)", (username_clean,)).fetchone()
    if existing:
        return RedirectResponse(f"/admin/users?error=User+'{username_clean}'+already+exists", status_code=303)
    if email_clean:
        existing_email = conn.execute("SELECT id FROM users WHERE LOWER(email) = LOWER(?)", (email_clean,)).fetchone()
        if existing_email:
            return RedirectResponse("/admin/users?error=Email+address+already+in+use", status_code=303)

    pw_hash = hash_password(password)
    conn.execute(
        "INSERT INTO users (username, password_hash, full_name, email, is_staff, is_active) VALUES (?, ?, ?, ?, ?, 1)",
        (username_clean, pw_hash, full_name.strip(), email_clean, 1 if is_staff else 0)
    )
    return RedirectResponse("/admin/users?message=User+created+successfully", status_code=303)

@app.post("/admin/users/{user_id}/reset-password")
def admin_users_reset_password(
    user_id: int,
    new_password: str = Form(...),
    current_user: User = Depends(require_admin),
    conn: sqlite3.Connection = Depends(get_db)
):
    if len(new_password) < 8:
        return RedirectResponse("/admin/users?error=Password+must+be+at+least+8+characters", status_code=303)
    row = conn.execute("SELECT id FROM users WHERE id = ?", (user_id,)).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="User not found.")
    conn.execute("UPDATE users SET password_hash = ? WHERE id = ?", (hash_password(new_password), user_id))
    return RedirectResponse("/admin/users?message=Password+reset+successfully", status_code=303)

@app.post("/admin/users/{user_id}/toggle-active")
def admin_users_toggle_active(
    user_id: int,
    current_user: User = Depends(require_admin),
    conn: sqlite3.Connection = Depends(get_db)
):
    if user_id == current_user.id:
        return RedirectResponse("/admin/users?error=You+cannot+disable+your+own+account", status_code=303)
    row = conn.execute("SELECT id, is_active FROM users WHERE id = ?", (user_id,)).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="User not found.")
    next_state = 0 if row["is_active"] else 1
    conn.execute("UPDATE users SET is_active = ? WHERE id = ?", (next_state, user_id))
    status_msg = "User+enabled" if next_state else "User+disabled"
    return RedirectResponse(f"/admin/users?message={status_msg}", status_code=303)
