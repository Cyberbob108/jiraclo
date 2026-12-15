from contextlib import asynccontextmanager
import re
import sqlite3
from datetime import date, timedelta
from typing import Optional, List, Dict, Any, Tuple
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
    User, Project, Issue, WorkLog, Comment, Sprint, Strategy, AuditLog, ValidationError,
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
    create_strategy, get_strategies,
    grant_project_access, revoke_project_access, get_project_member_ids,
    get_user_project_ids, user_can_access_project, get_accessible_project_ids,
    get_project_assignable_users, record_audit_log, get_audit_logs,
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
                    "INSERT INTO users (username, password_hash, email, full_name, is_staff, is_superuser, is_active) VALUES (?, ?, ?, ?, 1, 1, 1)",
                    (uname, hash_password(ADMIN_BOOTSTRAP_PASSWORD), ADMIN_BOOTSTRAP_EMAIL, "System Super Admin")
                )
        finally:
            conn.close()
    yield

import logging
import time
from urllib.parse import urlparse
from fastapi.exceptions import RequestValidationError
from starlette.exceptions import HTTPException as StarletteHTTPException

logger = logging.getLogger("jiraclo")

app = FastAPI(
    title="mymitraa",
    debug=DEBUG,
    lifespan=lifespan,
    docs_url="/docs" if DEBUG else None,
    redoc_url="/redoc" if DEBUG else None,
    openapi_url="/openapi.json" if DEBUG else None,
)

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

def get_client_ip(request: Request) -> str:
    # Prefer X-Real-IP (overwritten by Nginx from $remote_addr) or socket/uvicorn proxy client host
    # Avoid trusting leftmost X-Forwarded-For which can be spoofed by clients to bypass rate limits.
    x_real = request.headers.get("x-real-ip", "").strip()
    if x_real:
        return x_real
    return request.client.host if request.client else "unknown"

def _resolve_db_from_overrides():
    provider = app.dependency_overrides.get(get_db, get_db)
    gen = provider()
    conn = next(gen)
    return conn, gen

def _close_db_from_overrides(gen) -> None:
    try:
        gen.close()
    except Exception:
        pass

def _extract_path_context(conn: sqlite3.Connection, path: str) -> Tuple[Optional[int], Optional[int]]:
    m_proj = re.match(r"^/projects/(\d+)(?:/|$)", path)
    if m_proj:
        pid = int(m_proj.group(1))
        exists = conn.execute("SELECT id FROM projects WHERE id = ?", (pid,)).fetchone()
        return (pid if exists else None), None
    m_issue = re.match(r"^/issues/(\d+)(?:/|$)", path)
    if m_issue:
        iid = int(m_issue.group(1))
        row = conn.execute("SELECT id, project_id FROM issues WHERE id = ?", (iid,)).fetchone()
        if row:
            return row["project_id"], row["id"]
    return None, None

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

    # Audit logging for every page/resource access and 403 access denial
    path = request.url.path
    if not path.startswith("/static") and path not in ("/favicon.ico", "/health"):
        should_log_denied = response.status_code == 403
        should_log_access = (
            request.method == "GET"
            and response.status_code == 200
            and path not in ("/login", "/logout")
        )
        if should_log_denied or should_log_access:
            gen = None
            try:
                conn, gen = _resolve_db_from_overrides()
                cookie = request.cookies.get("session_user")
                uid = verify_session(cookie) if cookie else None
                actor = get_user_by_id(conn, uid) if uid else None
                if should_log_denied or actor is not None:
                    pid, iid = _extract_path_context(conn, path)
                    q_str = request.url.query
                    full_path = f"{path}?{q_str}" if q_str else path
                    if should_log_denied:
                        record_audit_log(
                            conn,
                            actor=actor,
                            action="ACCESS_DENIED",
                            entity_type="route",
                            entity_key=path,
                            project_id=pid,
                            issue_id=iid,
                            summary=f"Access denied (403) on {request.method} {path}",
                            ip_address=get_client_ip(request),
                            method=request.method,
                            path=full_path,
                        )
                    else:
                        record_audit_log(
                            conn,
                            actor=actor,
                            action="ACCESS",
                            entity_type="route",
                            entity_key=path,
                            project_id=pid,
                            issue_id=iid,
                            summary=f"Accessed {full_path}",
                            ip_address=get_client_ip(request),
                            method="GET",
                            path=full_path,
                        )
            except Exception:
                pass
            finally:
                if gen is not None:
                    _close_db_from_overrides(gen)

    # Production security headers
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "SAMEORIGIN"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["X-XSS-Protection"] = "1; mode=block"
    return response

templates = Jinja2Templates(directory=str(BASE_DIR / "app" / "templates"))
templates.env.filters["jira_time"] = format_jira_time

@app.exception_handler(StarletteHTTPException)
async def custom_http_exception_handler(request: Request, exc: StarletteHTTPException):
    if 300 <= exc.status_code < 400 and exc.headers and "Location" in exc.headers:
        return RedirectResponse(url=exc.headers["Location"], status_code=exc.status_code)

    titles = {
        400: "Bad Request",
        403: "Access Denied",
        404: "Page Not Found",
        405: "Method Not Allowed",
    }
    safe_messages = {
        400: str(exc.detail) if exc.detail else "The request could not be processed.",
        403: str(exc.detail) if exc.detail else "You do not have permission to access this resource.",
        404: "The requested page or item could not be found.",
        405: "This action is not allowed.",
    }
    title = titles.get(exc.status_code, "Request Error")
    message = safe_messages.get(exc.status_code, "Unable to complete your request.")
    return templates.TemplateResponse(
        request=request,
        name="error.html",
        context={"status_code": exc.status_code, "title": title, "message": message},
        status_code=exc.status_code,
    )

@app.exception_handler(RequestValidationError)
async def validation_exception_handler(request: Request, exc: RequestValidationError):
    # Never expose internal Pydantic/FastAPI field names, types, or schemas
    return templates.TemplateResponse(
        request=request,
        name="error.html",
        context={
            "status_code": 400,
            "title": "Invalid Request",
            "message": "One or more request parameters are invalid or missing.",
        },
        status_code=400,
    )

@app.exception_handler(Exception)
async def unhandled_exception_handler(request: Request, exc: Exception):
    logger.exception("Unhandled server exception on %s %s", request.method, request.url.path)
    return templates.TemplateResponse(
        request=request,
        name="error.html",
        context={
            "status_code": 500,
            "title": "Something Went Wrong",
            "message": "An unexpected internal error occurred. Please try again or contact your administrator.",
        },
        status_code=500,
    )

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

# Dependency: Require Admin or Super Admin
def require_admin(request: Request, current_user: User = Depends(require_user)) -> User:
    if not (current_user.is_staff or current_user.is_superuser):
        raise HTTPException(status_code=403, detail="Forbidden: Admin access required.")
    return current_user

# Dependency: Require Super Admin only
def require_superadmin(request: Request, current_user: User = Depends(require_user)) -> User:
    if not current_user.is_superuser:
        raise HTTPException(status_code=403, detail="Forbidden: Super Admin access required.")
    return current_user

def require_project_access(conn: sqlite3.Connection, current_user: User, project_id: int) -> Project:
    row = conn.execute("SELECT * FROM projects WHERE id = ?", (project_id,)).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="Project not found.")
    if not user_can_access_project(conn, current_user, project_id):
        raise HTTPException(status_code=403, detail="Forbidden: You do not have access to this project.")
    return Project(
        id=row["id"], key=row["key"], name=row["name"],
        description=row["description"], is_archived=bool(row["is_archived"]),
        next_issue_number=row["next_issue_number"], created_at=row["created_at"]
    )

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
        gen = None
        try:
            c_temp, gen = _resolve_db_from_overrides()
            if current_user.is_superuser or current_user.is_staff:
                p_rows = c_temp.execute("SELECT id, key, name, is_archived FROM projects ORDER BY name ASC").fetchall()
            else:
                p_rows = c_temp.execute("""
                    SELECT p.id, p.key, p.name, p.is_archived
                    FROM projects p
                    JOIN project_members pm ON pm.project_id = p.id
                    WHERE pm.user_id = ?
                    ORDER BY p.name ASC
                """, (current_user.id,)).fetchall()
            ctx["all_projects"] = [dict(p) for p in p_rows]
            u_rows = c_temp.execute("SELECT id, username, full_name, is_staff, is_superuser FROM users WHERE is_active = 1 ORDER BY full_name ASC, username ASC").fetchall()
            ctx["all_users"] = [dict(u) for u in u_rows]
        except Exception:
            ctx["all_projects"] = []
            ctx["all_users"] = []
        finally:
            if gen is not None:
                _close_db_from_overrides(gen)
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
    client_ip = get_client_ip(request)
    now = time.time()
    
    # Rate limit: max 10 failed login attempts per 5 minutes per IP
    if len(_login_failures) > 2000:
        stale_ips = [ip for ip, ts_list in _login_failures.items() if not any(now - t < 300 for t in ts_list)]
        for ip in stale_ips:
            _login_failures.pop(ip, None)
    recent_failures = [t for t in _login_failures.get(client_ip, []) if now - t < 300]
    _login_failures[client_ip] = recent_failures
    if len(recent_failures) >= 10:
        record_audit_log(
            conn,
            actor_username=username.strip().lower(),
            actor_role="ANONYMOUS",
            action="LOGIN_FAILED",
            entity_type="auth",
            entity_key=username.strip().lower(),
            summary=f"Login rate-limited for '{username.strip()}'",
            ip_address=client_ip,
            method="POST",
            path="/login",
        )
        return render("auth/login.html", request, {
            "error": "Too many failed login attempts. Please wait 5 minutes before trying again.",
            "username": username,
            "next_url": target_next
        })

    user = authenticate_user(conn, username, password)
    if not user:
        _login_failures.setdefault(client_ip, []).append(now)
        record_audit_log(
            conn,
            actor_username=username.strip().lower(),
            actor_role="ANONYMOUS",
            action="LOGIN_FAILED",
            entity_type="auth",
            entity_key=username.strip().lower(),
            summary=f"Failed login attempt for '{username.strip()}'",
            ip_address=client_ip,
            method="POST",
            path="/login",
        )
        return render("auth/login.html", request, {
            "error": "Invalid username or password.",
            "username": username,
            "next_url": target_next
        })

    # Clear rate limit history on success
    _login_failures.pop(client_ip, None)
    record_audit_log(
        conn,
        actor=user,
        action="LOGIN_SUCCESS",
        entity_type="auth",
        entity_id=user.id,
        entity_key=user.username,
        summary=f"User '{user.username}' signed in",
        ip_address=client_ip,
        method="POST",
        path="/login",
    )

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
def logout(
    request: Request,
    current_user: Optional[User] = Depends(get_current_user),
    conn: sqlite3.Connection = Depends(get_db)
):
    if current_user:
        record_audit_log(
            conn,
            actor=current_user,
            action="LOGOUT",
            entity_type="auth",
            entity_id=current_user.id,
            entity_key=current_user.username,
            summary=f"User '{current_user.username}' signed out",
            ip_address=get_client_ip(request),
            method="GET",
            path="/logout",
        )
    response = RedirectResponse("/login", status_code=303)
    response.delete_cookie("session_user")
    return response


# ---------------------------------------------------------------------------
# Projects Routes
# ---------------------------------------------------------------------------

def _get_project_access_context(conn: sqlite3.Connection, project_id: int) -> Dict[str, Any]:
    member_rows = conn.execute(
        "SELECT id, username, full_name, email FROM users WHERE is_active = 1 AND is_staff = 0 AND is_superuser = 0 ORDER BY full_name ASC, username ASC"
    ).fetchall()
    members = [User(id=r["id"], username=r["username"], password_hash="", full_name=r["full_name"], email=r["email"]) for r in member_rows]
    granted_member_ids = set(get_project_member_ids(conn, project_id))
    return {"members": members, "granted_member_ids": granted_member_ids}

@app.get("/projects", response_class=HTMLResponse)
def projects_list(
    request: Request,
    current_user: User = Depends(require_user),
    conn: sqlite3.Connection = Depends(get_db)
):
    if current_user.is_superuser or current_user.is_staff:
        rows = conn.execute("SELECT * FROM projects ORDER BY is_archived ASC, name ASC").fetchall()
    else:
        rows = conn.execute("""
            SELECT p.* FROM projects p
            JOIN project_members pm ON pm.project_id = p.id
            WHERE pm.user_id = ?
            ORDER BY p.is_archived ASC, p.name ASC
        """, (current_user.id,)).fetchall()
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
        record_audit_log(
            conn,
            actor=current_user,
            action="CREATE",
            entity_type="project",
            entity_id=project.id,
            entity_key=project.key,
            project_id=project.id,
            summary=f"Created project {project.key} ({project.name})",
            details={"key": project.key, "name": project.name, "description": project.description},
            ip_address=get_client_ip(request),
            method="POST",
            path=request.url.path,
        )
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
    access_ctx = _get_project_access_context(conn, project_id)
    return render("projects/form.html", request, {"project": project, **access_ctx}, current_user)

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
    old_row = conn.execute("SELECT * FROM projects WHERE id = ?", (project_id,)).fetchone()
    if not old_row:
        raise HTTPException(status_code=404, detail="Project not found.")
    try:
        new_archived = bool(is_archived)
        update_project(conn, project_id, name, description, new_archived)
        changes: Dict[str, Any] = {}
        if old_row["name"] != name.strip():
            changes["name"] = {"from": old_row["name"], "to": name.strip()}
        if (old_row["description"] or "") != description:
            changes["description"] = {"from": old_row["description"] or "", "to": description}
        if bool(old_row["is_archived"]) != new_archived:
            changes["is_archived"] = {"from": bool(old_row["is_archived"]), "to": new_archived}
        record_audit_log(
            conn,
            actor=current_user,
            action="UPDATE",
            entity_type="project",
            entity_id=project_id,
            entity_key=old_row["key"],
            project_id=project_id,
            summary=f"Updated project {old_row['key']}",
            details=changes,
            ip_address=get_client_ip(request),
            method="POST",
            path=request.url.path,
        )
        return RedirectResponse("/projects", status_code=303)
    except ValidationError as e:
        project = Project(
            id=old_row["id"], key=old_row["key"], name=old_row["name"], description=old_row["description"],
            is_archived=bool(is_archived), next_issue_number=old_row["next_issue_number"],
            created_at=old_row["created_at"]
        )
        access_ctx = _get_project_access_context(conn, project_id)
        return render("projects/form.html", request, {"project": project, "error": str(e), **access_ctx}, current_user)

@app.post("/projects/{project_id}/members")
def projects_members_update(
    project_id: int,
    request: Request,
    user_ids: List[int] = Form(default=[]),
    current_user: User = Depends(require_admin),
    conn: sqlite3.Connection = Depends(get_db)
):
    proj_row = conn.execute("SELECT id, key, name FROM projects WHERE id = ?", (project_id,)).fetchone()
    if not proj_row:
        raise HTTPException(status_code=404, detail="Project not found.")

    valid_members = conn.execute(
        "SELECT id, username FROM users WHERE is_active = 1 AND is_staff = 0 AND is_superuser = 0"
    ).fetchall()
    member_map = {r["id"]: r["username"] for r in valid_members}
    desired_ids = {uid for uid in user_ids if uid in member_map}
    current_ids = set(get_project_member_ids(conn, project_id))

    added = desired_ids - current_ids
    removed = current_ids - desired_ids

    ip = get_client_ip(request)
    for uid in sorted(added):
        if grant_project_access(conn, project_id, uid, current_user.id):
            record_audit_log(
                conn,
                actor=current_user,
                action="GRANT_ACCESS",
                entity_type="project_member",
                entity_id=uid,
                entity_key=f"{proj_row['key']}:@{member_map.get(uid, uid)}",
                project_id=project_id,
                summary=f"Granted @{member_map.get(uid, uid)} access to project {proj_row['key']}",
                details={"project_id": project_id, "project_key": proj_row["key"], "user_id": uid, "username": member_map.get(uid, "")},
                ip_address=ip,
                method="POST",
                path=request.url.path,
            )

    for uid in sorted(removed):
        if revoke_project_access(conn, project_id, uid):
            u_name = member_map.get(uid)
            if not u_name:
                u_row = conn.execute("SELECT username FROM users WHERE id = ?", (uid,)).fetchone()
                u_name = u_row["username"] if u_row else str(uid)
            record_audit_log(
                conn,
                actor=current_user,
                action="REVOKE_ACCESS",
                entity_type="project_member",
                entity_id=uid,
                entity_key=f"{proj_row['key']}:@{u_name}",
                project_id=project_id,
                summary=f"Revoked @{u_name} access from project {proj_row['key']}",
                details={"project_id": project_id, "project_key": proj_row["key"], "user_id": uid, "username": u_name},
                ip_address=ip,
                method="POST",
                path=request.url.path,
            )

    return RedirectResponse(f"/projects/{project_id}/edit?message=Project+access+updated", status_code=303)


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
    project = require_project_access(conn, current_user, project_id)

    issues = get_project_filtered_issues(conn, project_id, q, type, assignee_id, status, epic_id)
    columns = {
        "todo": [i for i in issues if i.status in ("todo", "open")],
        "in_progress": [i for i in issues if i.status == "in_progress"],
        "review": [i for i in issues if i.status == "review"],
        "done": [i for i in issues if i.status in ("done", "resolved", "closed")]
    }

    users = get_project_assignable_users(conn, project_id)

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
    project = require_project_access(conn, current_user, project_id)

    issues = get_project_filtered_issues(conn, project_id, q, type, assignee_id, status, epic_id)

    users = get_project_assignable_users(conn, project_id)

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

def _validate_project_assignee(conn: sqlite3.Connection, project_id: int, assignee_id: Optional[int]) -> None:
    if assignee_id is None:
        return
    row = conn.execute("SELECT id, is_staff, is_superuser, is_active FROM users WHERE id = ?", (assignee_id,)).fetchone()
    if not row or not row["is_active"]:
        raise ValidationError("Selected assignee does not exist or is disabled.")
    if row["is_staff"] or row["is_superuser"]:
        return
    mem = conn.execute(
        "SELECT 1 FROM project_members WHERE project_id = ? AND user_id = ?",
        (project_id, assignee_id)
    ).fetchone()
    if not mem:
        raise ValidationError("Selected assignee does not have access to this project.")

@app.get("/projects/{project_id}/issues/new", response_class=HTMLResponse)
def issue_new_get(
    project_id: int,
    request: Request,
    parent_id: Optional[int] = None,
    current_user: User = Depends(require_user),
    conn: sqlite3.Connection = Depends(get_db)
):
    project = require_project_access(conn, current_user, project_id)

    # Valid parent candidates in the same project
    parent_rows = conn.execute(
        "SELECT id, number, type, title FROM issues WHERE project_id = ? AND type != 'subtask' ORDER BY number ASC",
        (project_id,)
    ).fetchall()
    parent_candidates = [
        {"id": r["id"], "key": f"{project.key}-{r['number']}", "type": r["type"], "title": r["title"]}
        for r in parent_rows
    ]

    users = get_project_assignable_users(conn, project_id)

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
    project = require_project_access(conn, current_user, project_id)
    clean_parent_id = int(parent_id) if parent_id and parent_id.strip() else None
    clean_assignee_id = int(assignee_id) if assignee_id and assignee_id.strip() else None
    clean_due = due_date.strip() if due_date and due_date.strip() else None
    clean_estimate = None
    try:
        try:
            clean_estimate = float(estimate_hours.strip()) if estimate_hours and estimate_hours.strip() else None
            if clean_estimate is not None and clean_estimate < 0:
                raise ValidationError("Estimate hours cannot be negative.")
        except ValueError:
            raise ValidationError("Estimate hours must be a valid number.")

        _validate_project_assignee(conn, project_id, clean_assignee_id)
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
        record_audit_log(
            conn,
            actor=current_user,
            action="CREATE",
            entity_type="issue",
            entity_id=new_issue.id,
            entity_key=new_issue.key,
            project_id=project_id,
            issue_id=new_issue.id,
            summary=f"Created {new_issue.type} {new_issue.key}: {new_issue.title}",
            details={"type": new_issue.type, "status": new_issue.status, "priority": new_issue.priority, "assignee_id": new_issue.assignee_id},
            ip_address=get_client_ip(request),
            method="POST",
            path=request.url.path,
        )
        return RedirectResponse(f"/issues/{new_issue.id}", status_code=303)
    except ValidationError as e:
        parent_rows = conn.execute(
            "SELECT id, number, type, title FROM issues WHERE project_id = ? AND type != 'subtask' ORDER BY number ASC",
            (project_id,)
        ).fetchall()
        parent_candidates = [
            {"id": r["id"], "key": f"{project.key}-{r['number']}", "type": r["type"], "title": r["title"]}
            for r in parent_rows
        ]
        users = get_project_assignable_users(conn, project_id)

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

    project = require_project_access(conn, current_user, issue.project_id)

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
    sprints = get_project_sprints(conn, issue.project_id)
    active_sprint = get_active_sprint(conn, issue.project_id)
    completed_sprints = [s for s in sprints if s.is_completed]
    users = get_project_assignable_users(conn, issue.project_id)
    issue_audit_logs, _ = get_audit_logs(conn, issue_id=issue_id, limit=100)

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
        "issue_audit_logs": issue_audit_logs,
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

    project = require_project_access(conn, current_user, issue.project_id)

    parent_rows = conn.execute(
        "SELECT id, number, type, title FROM issues WHERE project_id = ? AND id != ? AND type != 'subtask' ORDER BY number ASC",
        (issue.project_id, issue.id)
    ).fetchall()
    parent_candidates = [
        {"id": r["id"], "key": f"{project.key}-{r['number']}", "type": r["type"], "title": r["title"]}
        for r in parent_rows
    ]

    users = get_project_assignable_users(conn, issue.project_id)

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
        old_issue = get_issue_by_id(conn, issue_id)
    except ValidationError:
        raise HTTPException(status_code=404, detail="Issue not found.")
    project = require_project_access(conn, current_user, old_issue.project_id)

    clean_parent_id = int(parent_id) if parent_id and parent_id.strip() else None
    clean_assignee_id = int(assignee_id) if assignee_id and assignee_id.strip() else None
    clean_due = due_date.strip() if due_date and due_date.strip() else None
    clean_estimate = None
    try:
        try:
            clean_estimate = float(estimate_hours.strip()) if estimate_hours and estimate_hours.strip() else None
            if clean_estimate is not None and clean_estimate < 0:
                raise ValidationError("Estimate hours cannot be negative.")
        except ValueError:
            raise ValidationError("Estimate hours must be a valid number.")

        _validate_project_assignee(conn, old_issue.project_id, clean_assignee_id)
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
        changes: Dict[str, Any] = {}
        if old_issue.type != type:
            changes["type"] = {"from": old_issue.type, "to": type}
        if old_issue.title != title.strip():
            changes["title"] = {"from": old_issue.title, "to": title.strip()}
        if old_issue.description != description:
            changes["description"] = "updated"
        if old_issue.parent_id != clean_parent_id:
            changes["parent_id"] = {"from": old_issue.parent_id, "to": clean_parent_id}
        if old_issue.status != status:
            changes["status"] = {"from": old_issue.status, "to": status}
        if old_issue.priority != priority:
            changes["priority"] = {"from": old_issue.priority, "to": priority}
        if old_issue.assignee_id != clean_assignee_id:
            changes["assignee_id"] = {"from": old_issue.assignee_id, "to": clean_assignee_id}
        if old_issue.due_date != clean_due:
            changes["due_date"] = {"from": old_issue.due_date, "to": clean_due}
        if old_issue.estimate_hours != clean_estimate:
            changes["estimate_hours"] = {"from": old_issue.estimate_hours, "to": clean_estimate}

        record_audit_log(
            conn,
            actor=current_user,
            action="UPDATE",
            entity_type="issue",
            entity_id=issue_id,
            entity_key=old_issue.key,
            project_id=old_issue.project_id,
            issue_id=issue_id,
            summary=f"Updated {old_issue.key}" + (f" ({', '.join(changes.keys())})" if changes else ""),
            details=changes,
            ip_address=get_client_ip(request),
            method="POST",
            path=request.url.path,
        )
        return RedirectResponse(f"/issues/{issue_id}", status_code=303)
    except ValidationError as e:
        parent_rows = conn.execute(
            "SELECT id, number, type, title FROM issues WHERE project_id = ? AND id != ? AND type != 'subtask' ORDER BY number ASC",
            (old_issue.project_id, old_issue.id)
        ).fetchall()
        parent_candidates = [
            {"id": r["id"], "key": f"{project.key}-{r['number']}", "type": r["type"], "title": r["title"]}
            for r in parent_rows
        ]
        users = get_project_assignable_users(conn, old_issue.project_id)

        return render("issues/form.html", request, {
            "project": project,
            "issue": old_issue,
            "parent_candidates": parent_candidates,
            "users": users,
            "error": str(e)
        }, current_user)

@app.post("/issues/{issue_id}/status")
def issue_quick_status(
    issue_id: int,
    request: Request,
    status: str = Form(...),
    resolution: Optional[str] = Form(None),
    return_url: Optional[str] = Form(None),
    current_user: User = Depends(require_user),
    conn: sqlite3.Connection = Depends(get_db)
):
    try:
        issue = get_issue_by_id(conn, issue_id)
    except ValidationError:
        raise HTTPException(status_code=404, detail="Issue not found.")
    require_project_access(conn, current_user, issue.project_id)
    update_issue_status(conn, issue_id, status, resolution)
    record_audit_log(
        conn,
        actor=current_user,
        action="STATUS_CHANGE",
        entity_type="issue",
        entity_id=issue_id,
        entity_key=issue.key,
        project_id=issue.project_id,
        issue_id=issue_id,
        summary=f"Changed {issue.key} status from '{issue.status}' to '{status}'",
        details={"from": issue.status, "to": status, "resolution": resolution},
        ip_address=get_client_ip(request),
        method="POST",
        path=request.url.path,
    )
    redirect_target = safe_redirect_url(return_url, f"/issues/{issue_id}")
    return RedirectResponse(redirect_target, status_code=303)

@app.post("/issues/{issue_id}/assign")
def issue_quick_assign(
    issue_id: int,
    request: Request,
    assignee_id: Optional[str] = Form(None),
    return_url: Optional[str] = Form(None),
    current_user: User = Depends(require_user),
    conn: sqlite3.Connection = Depends(get_db)
):
    try:
        issue = get_issue_by_id(conn, issue_id)
    except ValidationError:
        raise HTTPException(status_code=404, detail="Issue not found.")
    require_project_access(conn, current_user, issue.project_id)
    aid = int(assignee_id) if assignee_id and assignee_id.isdigit() else None
    try:
        _validate_project_assignee(conn, issue.project_id, aid)
    except ValidationError as e:
        return RedirectResponse(f"/issues/{issue_id}?error={str(e)}", status_code=303)
    conn.execute("UPDATE issues SET assignee_id = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?", (aid, issue_id))
    new_assignee = "Unassigned"
    if aid:
        u_row = conn.execute("SELECT username FROM users WHERE id = ?", (aid,)).fetchone()
        new_assignee = f"@{u_row['username']}" if u_row else str(aid)
    record_audit_log(
        conn,
        actor=current_user,
        action="ASSIGN",
        entity_type="issue",
        entity_id=issue_id,
        entity_key=issue.key,
        project_id=issue.project_id,
        issue_id=issue_id,
        summary=f"Assigned {issue.key} to {new_assignee}",
        details={"from_assignee_id": issue.assignee_id, "to_assignee_id": aid},
        ip_address=get_client_ip(request),
        method="POST",
        path=request.url.path,
    )
    return RedirectResponse(safe_redirect_url(return_url, f"/issues/{issue_id}?message=Assignee+updated"), status_code=303)

@app.post("/issues/{issue_id}/vote")
def issue_vote_toggle(
    issue_id: int,
    request: Request,
    current_user: User = Depends(require_user),
    conn: sqlite3.Connection = Depends(get_db)
):
    try:
        issue = get_issue_by_id(conn, issue_id)
    except ValidationError:
        raise HTTPException(status_code=404, detail="Issue not found.")
    require_project_access(conn, current_user, issue.project_id)
    conn.execute("UPDATE issues SET votes = votes + 1, updated_at = CURRENT_TIMESTAMP WHERE id = ?", (issue_id,))
    record_audit_log(
        conn,
        actor=current_user,
        action="VOTE",
        entity_type="issue",
        entity_id=issue_id,
        entity_key=issue.key,
        project_id=issue.project_id,
        issue_id=issue_id,
        summary=f"Voted for {issue.key}",
        ip_address=get_client_ip(request),
        method="POST",
        path=request.url.path,
    )
    return RedirectResponse(f"/issues/{issue_id}?message=Vote+recorded", status_code=303)

@app.post("/issues/{issue_id}/watch")
def issue_watch_toggle(
    issue_id: int,
    request: Request,
    current_user: User = Depends(require_user),
    conn: sqlite3.Connection = Depends(get_db)
):
    try:
        issue = get_issue_by_id(conn, issue_id)
    except ValidationError:
        raise HTTPException(status_code=404, detail="Issue not found.")
    require_project_access(conn, current_user, issue.project_id)
    new_w = max(0, issue.watchers - 1) if issue.watchers > 0 else 1
    conn.execute("UPDATE issues SET watchers = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?", (new_w, issue_id))
    record_audit_log(
        conn,
        actor=current_user,
        action="WATCH_TOGGLE",
        entity_type="issue",
        entity_id=issue_id,
        entity_key=issue.key,
        project_id=issue.project_id,
        issue_id=issue_id,
        summary=f"Toggled watch on {issue.key} (watchers: {new_w})",
        ip_address=get_client_ip(request),
        method="POST",
        path=request.url.path,
    )
    return RedirectResponse(f"/issues/{issue_id}", status_code=303)

@app.post("/issues/{issue_id}/comments")
def issue_comment_create(
    issue_id: int,
    request: Request,
    body: str = Form(...),
    current_user: User = Depends(require_user),
    conn: sqlite3.Connection = Depends(get_db)
):
    try:
        issue = get_issue_by_id(conn, issue_id)
    except ValidationError:
        raise HTTPException(status_code=404, detail="Issue not found.")
    require_project_access(conn, current_user, issue.project_id)
    try:
        comment = create_comment(conn, issue_id, current_user.id, body)
        record_audit_log(
            conn,
            actor=current_user,
            action="CREATE",
            entity_type="comment",
            entity_id=comment.id,
            entity_key=issue.key,
            project_id=issue.project_id,
            issue_id=issue_id,
            summary=f"Added comment on {issue.key}",
            details={"excerpt": comment.body[:120]},
            ip_address=get_client_ip(request),
            method="POST",
            path=request.url.path,
        )
    except ValidationError as e:
        return RedirectResponse(f"/issues/{issue_id}?tab=comments&error={str(e)}", status_code=303)
    return RedirectResponse(f"/issues/{issue_id}?tab=comments&message=Comment+added", status_code=303)

@app.post("/comments/{comment_id}/delete")
def comment_delete(
    comment_id: int,
    request: Request,
    return_url: str = Form("/projects"),
    current_user: User = Depends(require_user),
    conn: sqlite3.Connection = Depends(get_db)
):
    comment_row = conn.execute("""
        SELECT c.id, c.user_id, c.issue_id, c.body, i.project_id, i.number, p.key as project_key
        FROM comments c
        JOIN issues i ON c.issue_id = i.id
        JOIN projects p ON i.project_id = p.id
        WHERE c.id = ?
    """, (comment_id,)).fetchone()
    if not comment_row:
        raise HTTPException(status_code=404, detail="Comment not found.")
    require_project_access(conn, current_user, comment_row["project_id"])
    if not (current_user.is_staff or current_user.is_superuser) and comment_row["user_id"] != current_user.id:
        raise HTTPException(status_code=403, detail="Forbidden: You cannot delete this comment.")
    issue_key = f"{comment_row['project_key']}-{comment_row['number']}"
    delete_comment(conn, comment_id)
    record_audit_log(
        conn,
        actor=current_user,
        action="DELETE",
        entity_type="comment",
        entity_id=comment_id,
        entity_key=issue_key,
        project_id=comment_row["project_id"],
        issue_id=comment_row["issue_id"],
        summary=f"Deleted comment #{comment_id} on {issue_key}",
        details={"excerpt": (comment_row["body"] or "")[:120]},
        ip_address=get_client_ip(request),
        method="POST",
        path=request.url.path,
    )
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
    require_project_access(conn, current_user, project_id)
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
        _validate_project_assignee(conn, project_id, aid)
        new_issue = create_issue(
            conn, project_id=project_id, issue_type=type, title=title,
            description=description, parent_id=pid, status="open", priority=priority,
            assignee_id=aid, reporter_id=current_user.id, due_date=due_date or None,
            estimate_hours=est, remaining_hours=est, labels=labels, fix_version=fix_version,
            component=component, sprint_id=sid
        )
        record_audit_log(
            conn,
            actor=current_user,
            action="CREATE",
            entity_type="issue",
            entity_id=new_issue.id,
            entity_key=new_issue.key,
            project_id=project_id,
            issue_id=new_issue.id,
            summary=f"Created {new_issue.type} {new_issue.key}: {new_issue.title}",
            details={"type": new_issue.type, "priority": new_issue.priority, "assignee_id": aid},
            ip_address=get_client_ip(request),
            method="POST",
            path=request.url.path,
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
    query = q.strip()
    if not query:
        return RedirectResponse("/projects", status_code=303)

    accessible_ids = get_accessible_project_ids(conn, current_user)
    if accessible_ids is not None and len(accessible_ids) == 0:
        return render("projects/list.html", request, {
            "project": None,
            "issues": [],
            "search_query": query,
            "is_global_search": True
        }, current_user)

    match = re.match(r"^([A-Z]{2,10})-(\d+)$", query, re.IGNORECASE)
    if match:
        p_key, num = match.groups()
        row = conn.execute("""
            SELECT i.id, i.project_id FROM issues i JOIN projects p ON i.project_id = p.id
            WHERE UPPER(p.key) = ? AND i.number = ?
        """, (p_key.upper(), int(num))).fetchone()
        if row and (accessible_ids is None or row["project_id"] in accessible_ids):
            return RedirectResponse(f"/issues/{row['id']}", status_code=303)

    sql = """
        SELECT i.*, p.key as project_key, p.name as project_name, u.username as assignee_name
        FROM issues i
        JOIN projects p ON i.project_id = p.id
        LEFT JOIN users u ON i.assignee_id = u.id
        WHERE (i.title LIKE ? OR i.description LIKE ?)
    """
    params: List[Any] = [f"%{query}%", f"%{query}%"]
    if accessible_ids is not None:
        placeholders = ",".join("?" for _ in accessible_ids)
        sql += f" AND i.project_id IN ({placeholders})"
        params.extend(accessible_ids)
    sql += " ORDER BY i.updated_at DESC LIMIT 50"

    rows = conn.execute(sql, params).fetchall()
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
    project = require_project_access(conn, current_user, project_id)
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
    request: Request,
    name: str = Form(...),
    goal: str = Form(""),
    start_date: Optional[str] = Form(None),
    end_date: Optional[str] = Form(None),
    current_user: User = Depends(require_user),
    conn: sqlite3.Connection = Depends(get_db)
):
    project = require_project_access(conn, current_user, project_id)
    try:
        sp = create_sprint(conn, project_id, name, goal, start_date or "", end_date or "")
        record_audit_log(
            conn,
            actor=current_user,
            action="CREATE",
            entity_type="sprint",
            entity_id=sp.id,
            entity_key=f"{project.key}:{sp.name}",
            project_id=project_id,
            summary=f"Created sprint '{sp.name}' in {project.key}",
            details={"goal": sp.goal, "start_date": sp.start_date, "end_date": sp.end_date},
            ip_address=get_client_ip(request),
            method="POST",
            path=request.url.path,
        )
    except ValidationError as e:
        return RedirectResponse(f"/projects/{project_id}/backlog?error={str(e)}", status_code=303)
    return RedirectResponse(f"/projects/{project_id}/backlog?message=Sprint+created", status_code=303)

@app.post("/sprints/{sprint_id}/start")
def sprint_start_post(
    sprint_id: int,
    request: Request,
    return_url: str = Form("/projects"),
    current_user: User = Depends(require_user),
    conn: sqlite3.Connection = Depends(get_db)
):
    sp_row = conn.execute("SELECT s.*, p.key as project_key FROM sprints s JOIN projects p ON s.project_id = p.id WHERE s.id = ?", (sprint_id,)).fetchone()
    if not sp_row:
        raise HTTPException(status_code=404, detail="Sprint not found.")
    require_project_access(conn, current_user, sp_row["project_id"])
    start_sprint(conn, sprint_id)
    record_audit_log(
        conn,
        actor=current_user,
        action="START_SPRINT",
        entity_type="sprint",
        entity_id=sprint_id,
        entity_key=f"{sp_row['project_key']}:{sp_row['name']}",
        project_id=sp_row["project_id"],
        summary=f"Started sprint '{sp_row['name']}' in {sp_row['project_key']}",
        ip_address=get_client_ip(request),
        method="POST",
        path=request.url.path,
    )
    return RedirectResponse(safe_redirect_url(return_url, "/projects"), status_code=303)

@app.post("/sprints/{sprint_id}/complete")
def sprint_complete_post(
    sprint_id: int,
    request: Request,
    return_url: str = Form("/projects"),
    current_user: User = Depends(require_user),
    conn: sqlite3.Connection = Depends(get_db)
):
    sp_row = conn.execute("SELECT s.*, p.key as project_key FROM sprints s JOIN projects p ON s.project_id = p.id WHERE s.id = ?", (sprint_id,)).fetchone()
    if not sp_row:
        raise HTTPException(status_code=404, detail="Sprint not found.")
    require_project_access(conn, current_user, sp_row["project_id"])
    complete_sprint(conn, sprint_id)
    record_audit_log(
        conn,
        actor=current_user,
        action="COMPLETE_SPRINT",
        entity_type="sprint",
        entity_id=sprint_id,
        entity_key=f"{sp_row['project_key']}:{sp_row['name']}",
        project_id=sp_row["project_id"],
        summary=f"Completed sprint '{sp_row['name']}' in {sp_row['project_key']}",
        ip_address=get_client_ip(request),
        method="POST",
        path=request.url.path,
    )
    return RedirectResponse(safe_redirect_url(return_url, "/projects"), status_code=303)

@app.post("/issues/{issue_id}/sprint")
def issue_move_sprint(
    issue_id: int,
    request: Request,
    sprint_id: Optional[str] = Form(None),
    return_url: Optional[str] = Form(None),
    current_user: User = Depends(require_user),
    conn: sqlite3.Connection = Depends(get_db)
):
    try:
        issue = get_issue_by_id(conn, issue_id)
    except ValidationError:
        raise HTTPException(status_code=404, detail="Issue not found.")
    require_project_access(conn, current_user, issue.project_id)
    sid = int(sprint_id) if sprint_id and sprint_id.isdigit() else None
    if sid is not None:
        sp = conn.execute("SELECT id, project_id, name FROM sprints WHERE id = ?", (sid,)).fetchone()
        if not sp or sp["project_id"] != issue.project_id:
            raise HTTPException(status_code=400, detail="Invalid sprint for this project.")
    conn.execute("UPDATE issues SET sprint_id = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?", (sid, issue_id))
    record_audit_log(
        conn,
        actor=current_user,
        action="MOVE_SPRINT",
        entity_type="issue",
        entity_id=issue_id,
        entity_key=issue.key,
        project_id=issue.project_id,
        issue_id=issue_id,
        summary=f"Updated sprint assignment on {issue.key}",
        details={"from_sprint_id": issue.sprint_id, "to_sprint_id": sid},
        ip_address=get_client_ip(request),
        method="POST",
        path=request.url.path,
    )
    return RedirectResponse(safe_redirect_url(return_url, f"/issues/{issue_id}"), status_code=303)

@app.get("/projects/{project_id}/releases", response_class=HTMLResponse)
def project_releases(
    project_id: int,
    request: Request,
    current_user: User = Depends(require_user),
    conn: sqlite3.Connection = Depends(get_db)
):
    project = require_project_access(conn, current_user, project_id)
    issues = get_project_filtered_issues(conn, project_id)
    versions = {}
    for i in issues:
        v = i.fix_version or "Unassigned Release"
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
    project = require_project_access(conn, current_user, project_id)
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
    project = require_project_access(conn, current_user, project_id)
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
    project = None
    accessible_ids = get_accessible_project_ids(conn, current_user)
    if project_id:
        project = require_project_access(conn, current_user, project_id)

    strategies = get_strategies(conn, project_id, accessible_project_ids=accessible_ids)

    if project_id:
        epics_rows = conn.execute("""
            SELECT i.*, p.key as project_key, p.name as project_name
            FROM issues i JOIN projects p ON i.project_id = p.id
            WHERE i.type = 'epic' AND i.project_id = ? ORDER BY i.created_at DESC
        """, (project_id,)).fetchall()
    elif accessible_ids is None:
        epics_rows = conn.execute("""
            SELECT i.*, p.key as project_key, p.name as project_name
            FROM issues i JOIN projects p ON i.project_id = p.id
            WHERE i.type = 'epic' ORDER BY i.created_at DESC
        """).fetchall()
    elif accessible_ids:
        placeholders = ",".join("?" for _ in accessible_ids)
        epics_rows = conn.execute(f"""
            SELECT i.*, p.key as project_key, p.name as project_name
            FROM issues i JOIN projects p ON i.project_id = p.id
            WHERE i.type = 'epic' AND i.project_id IN ({placeholders}) ORDER BY i.created_at DESC
        """, accessible_ids).fetchall()
    else:
        epics_rows = []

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
    request: Request,
    title: str = Form(...),
    description: str = Form(""),
    quarter: str = Form("Q4 2026"),
    project_id: Optional[str] = Form(None),
    return_url: str = Form("/plans"),
    current_user: User = Depends(require_user),
    conn: sqlite3.Connection = Depends(get_db)
):
    pid = int(project_id) if project_id and project_id.isdigit() else None
    if pid is not None:
        require_project_access(conn, current_user, pid)
    target_url = safe_redirect_url(return_url, "/plans")
    try:
        st = create_strategy(conn, pid, title, description, quarter, current_user.id)
        record_audit_log(
            conn,
            actor=current_user,
            action="CREATE",
            entity_type="strategy",
            entity_id=st.id,
            entity_key=st.quarter,
            project_id=pid,
            summary=f"Created strategy '{st.title}' ({st.quarter})",
            ip_address=get_client_ip(request),
            method="POST",
            path=request.url.path,
        )
    except ValidationError as e:
        return RedirectResponse(f"{target_url}?error={str(e)}", status_code=303)
    return RedirectResponse(f"{target_url}?message=Strategy+created", status_code=303)

@app.post("/plans/{strategy_id}/delete")
def plan_strategy_delete(
    strategy_id: int,
    request: Request,
    return_url: str = Form("/plans"),
    current_user: User = Depends(require_user),
    conn: sqlite3.Connection = Depends(get_db)
):
    row = conn.execute("SELECT * FROM strategies WHERE id = ?", (strategy_id,)).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="Strategy not found.")
    if row["project_id"] is not None:
        require_project_access(conn, current_user, row["project_id"])
    elif not (current_user.is_staff or current_user.is_superuser) and row["owner_id"] != current_user.id:
        raise HTTPException(status_code=403, detail="Forbidden: You cannot delete this global strategy.")
    conn.execute("DELETE FROM strategies WHERE id = ?", (strategy_id,))
    record_audit_log(
        conn,
        actor=current_user,
        action="DELETE",
        entity_type="strategy",
        entity_id=strategy_id,
        entity_key=row["quarter"] or "",
        project_id=row["project_id"],
        summary=f"Deleted strategy '{row['title']}'",
        ip_address=get_client_ip(request),
        method="POST",
        path=request.url.path,
    )
    return RedirectResponse(safe_redirect_url(return_url, "/plans"), status_code=303)

@app.post("/issues/{issue_id}/delete")
def issue_delete_post(
    issue_id: int,
    request: Request,
    current_user: User = Depends(require_admin),
    conn: sqlite3.Connection = Depends(get_db)
):
    try:
        issue = get_issue_by_id(conn, issue_id)
    except ValidationError:
        raise HTTPException(status_code=404, detail="Issue not found.")
    project_id = issue.project_id
    issue_key = issue.key
    issue_title = issue.title
    delete_issue(conn, issue_id)
    record_audit_log(
        conn,
        actor=current_user,
        action="DELETE",
        entity_type="issue",
        entity_id=issue_id,
        entity_key=issue_key,
        project_id=project_id,
        summary=f"Deleted issue {issue_key}: {issue_title}",
        details={"type": issue.type, "title": issue_title},
        ip_address=get_client_ip(request),
        method="POST",
        path=request.url.path,
    )
    return RedirectResponse(f"/projects/{project_id}/board", status_code=303)


# ---------------------------------------------------------------------------
# Work Logs Routes
# ---------------------------------------------------------------------------

@app.post("/issues/{issue_id}/worklogs")
def issue_worklog_create(
    issue_id: int,
    request: Request,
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
        issue = get_issue_by_id(conn, issue_id)
    except ValidationError:
        raise HTTPException(status_code=404, detail="Issue not found.")
    require_project_access(conn, current_user, issue.project_id)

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

        wl = create_work_log_with_estimate(
            conn, issue_id, current_user.id, date, parsed_hours, note,
            remaining_mode=remaining_mode,
            new_remaining=parsed_new_rem,
            reduce_by=parsed_reduce_by
        )
        record_audit_log(
            conn,
            actor=current_user,
            action="CREATE",
            entity_type="work_log",
            entity_id=wl.id,
            entity_key=issue.key,
            project_id=issue.project_id,
            issue_id=issue_id,
            summary=f"Logged {wl.hours}h on {issue.key} for {wl.date}",
            details={"hours": wl.hours, "date": wl.date, "note": wl.note, "remaining_mode": remaining_mode},
            ip_address=get_client_ip(request),
            method="POST",
            path=request.url.path,
        )
    except ValidationError as e:
        return RedirectResponse(f"/issues/{issue_id}?tab=worklog&error={str(e)}", status_code=303)
    return RedirectResponse(f"/issues/{issue_id}?tab=worklog&message=Time+logged+successfully", status_code=303)

@app.post("/worklogs/{worklog_id}/edit")
def worklog_edit(
    worklog_id: int,
    request: Request,
    date: str = Form(...),
    hours: str = Form(...),
    note: str = Form(""),
    return_url: Optional[str] = Form(None),
    current_user: User = Depends(require_user),
    conn: sqlite3.Connection = Depends(get_db)
):
    row = conn.execute("""
        SELECT w.*, i.project_id, i.number, p.key as project_key
        FROM work_logs w
        JOIN issues i ON w.issue_id = i.id
        JOIN projects p ON i.project_id = p.id
        WHERE w.id = ?
    """, (worklog_id,)).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="Work log not found.")

    require_project_access(conn, current_user, row["project_id"])

    # Permissions: Only creator or admin/superadmin can edit
    if not (current_user.is_staff or current_user.is_superuser) and current_user.id != row["user_id"]:
        raise HTTPException(status_code=403, detail="Forbidden: You can only edit your own work logs.")

    from app.services import update_work_log
    try:
        update_work_log(conn, worklog_id, date, hours, note)
    except ValidationError as e:
        raise HTTPException(status_code=400, detail=str(e))

    issue_key = f"{row['project_key']}-{row['number']}"
    record_audit_log(
        conn,
        actor=current_user,
        action="UPDATE",
        entity_type="work_log",
        entity_id=worklog_id,
        entity_key=issue_key,
        project_id=row["project_id"],
        issue_id=row["issue_id"],
        summary=f"Edited work log #{worklog_id} on {issue_key}",
        details={
            "from": {"date": row["date"], "hours": row["hours"], "note": row["note"]},
            "to": {"date": date, "hours": hours, "note": note},
        },
        ip_address=get_client_ip(request),
        method="POST",
        path=request.url.path,
    )

    target = safe_redirect_url(return_url, f"/issues/{row['issue_id']}")
    return RedirectResponse(target, status_code=303)

@app.post("/worklogs/{worklog_id}/delete")
def worklog_delete(
    worklog_id: int,
    request: Request,
    issue_id: Optional[int] = Form(None),
    return_url: Optional[str] = Form(None),
    current_user: User = Depends(require_user),
    conn: sqlite3.Connection = Depends(get_db)
):
    row = conn.execute("""
        SELECT w.*, i.project_id, i.number, p.key as project_key
        FROM work_logs w
        JOIN issues i ON w.issue_id = i.id
        JOIN projects p ON i.project_id = p.id
        WHERE w.id = ?
    """, (worklog_id,)).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="Work log not found.")

    require_project_access(conn, current_user, row["project_id"])

    # Permissions: Only creator or admin/superadmin can delete
    if not (current_user.is_staff or current_user.is_superuser) and current_user.id != row["user_id"]:
        raise HTTPException(status_code=403, detail="Forbidden: You can only delete your own work logs.")

    issue_key = f"{row['project_key']}-{row['number']}"
    delete_work_log(conn, worklog_id)
    record_audit_log(
        conn,
        actor=current_user,
        action="DELETE",
        entity_type="work_log",
        entity_id=worklog_id,
        entity_key=issue_key,
        project_id=row["project_id"],
        issue_id=row["issue_id"],
        summary=f"Deleted work log #{worklog_id} ({row['hours']}h on {row['date']}) on {issue_key}",
        details={"date": row["date"], "hours": row["hours"], "note": row["note"]},
        ip_address=get_client_ip(request),
        method="POST",
        path=request.url.path,
    )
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

    accessible_ids = get_accessible_project_ids(conn, current_user)

    # My open issues (todo, in_progress) grouped by project (filtered by project access)
    if accessible_ids is None:
        rows_issues = conn.execute("""
            SELECT i.*, p.id as p_id, p.key as project_key, p.name as project_name
            FROM issues i
            JOIN projects p ON i.project_id = p.id
            WHERE i.assignee_id = ? AND i.status IN ('todo', 'in_progress')
            ORDER BY p.name ASC, i.number ASC
        """, (current_user.id,)).fetchall()
    elif accessible_ids:
        placeholders = ",".join("?" for _ in accessible_ids)
        rows_issues = conn.execute(f"""
            SELECT i.*, p.id as p_id, p.key as project_key, p.name as project_name
            FROM issues i
            JOIN projects p ON i.project_id = p.id
            WHERE i.assignee_id = ? AND i.status IN ('todo', 'in_progress') AND i.project_id IN ({placeholders})
            ORDER BY p.name ASC, i.number ASC
        """, [current_user.id] + accessible_ids).fetchall()
    else:
        rows_issues = []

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

    # Loggable issues for quick log time dropdown: active accessible projects only
    if accessible_ids is None:
        all_issues_rows = conn.execute("""
            SELECT i.id, i.number, i.title, i.assignee_id, p.key as project_key
            FROM issues i
            JOIN projects p ON i.project_id = p.id
            WHERE p.is_archived = 0
            ORDER BY (i.assignee_id = ?) DESC, p.key ASC, i.number ASC
        """, (current_user.id,)).fetchall()
    elif accessible_ids:
        placeholders = ",".join("?" for _ in accessible_ids)
        all_issues_rows = conn.execute(f"""
            SELECT i.id, i.number, i.title, i.assignee_id, p.key as project_key
            FROM issues i
            JOIN projects p ON i.project_id = p.id
            WHERE p.is_archived = 0 AND i.project_id IN ({placeholders})
            ORDER BY (i.assignee_id = ?) DESC, p.key ASC, i.number ASC
        """, accessible_ids + [current_user.id]).fetchall()
    else:
        all_issues_rows = []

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
    request: Request,
    issue_id: int = Form(...),
    date: str = Form(...),
    hours: str = Form(...),
    note: str = Form(""),
    current_user: User = Depends(require_user),
    conn: sqlite3.Connection = Depends(get_db)
):
    try:
        issue = get_issue_by_id(conn, issue_id)
    except ValidationError:
        raise HTTPException(status_code=404, detail="Issue not found.")
    require_project_access(conn, current_user, issue.project_id)
    try:
        wl = create_work_log(conn, issue_id, current_user.id, date, hours, note)
        record_audit_log(
            conn,
            actor=current_user,
            action="CREATE",
            entity_type="work_log",
            entity_id=wl.id,
            entity_key=issue.key,
            project_id=issue.project_id,
            issue_id=issue_id,
            summary=f"Quick-logged {wl.hours}h on {issue.key} for {wl.date}",
            details={"hours": wl.hours, "date": wl.date, "note": wl.note},
            ip_address=get_client_ip(request),
            method="POST",
            path=request.url.path,
        )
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
    users_rows = conn.execute("SELECT id, username, full_name, is_staff, is_superuser FROM users ORDER BY is_superuser DESC, is_staff DESC, username ASC").fetchall()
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
            "is_superuser": bool(dict(u).get("is_superuser", 0)),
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
    record_audit_log(
        conn,
        actor=current_user,
        action="CHANGE_PASSWORD",
        entity_type="user",
        entity_id=current_user.id,
        entity_key=f"@{current_user.username}",
        summary=f"User @{current_user.username} changed their own password",
        ip_address=get_client_ip(request),
        method="POST",
        path=request.url.path,
    )
    return RedirectResponse("/account/password?message=Password+updated+successfully", status_code=303)

@app.get("/admin/users", response_class=HTMLResponse)
def admin_users_list(
    request: Request,
    current_user: User = Depends(require_admin),
    conn: sqlite3.Connection = Depends(get_db)
):
    rows = conn.execute(
        "SELECT * FROM users ORDER BY is_active DESC, is_superuser DESC, is_staff DESC, username ASC"
    ).fetchall()
    users = [
        User(
            id=r["id"], username=r["username"], password_hash="", email=r["email"],
            full_name=r["full_name"], is_staff=bool(r["is_staff"]),
            is_superuser=bool(dict(r).get("is_superuser", 0)),
            is_active=bool(dict(r).get("is_active", 1)), created_at=r["created_at"]
        ) for r in rows
    ]
    proj_rows = conn.execute("SELECT id, key, name, is_archived FROM projects ORDER BY is_archived ASC, name ASC").fetchall()
    projects_list = [
        Project(id=p["id"], key=p["key"], name=p["name"], is_archived=bool(p["is_archived"]))
        for p in proj_rows
    ]
    proj_key_map = {p.id: p.key for p in projects_list}
    user_projects_map: Dict[int, List[int]] = {}
    pm_rows = conn.execute("SELECT user_id, project_id FROM project_members").fetchall()
    for pm in pm_rows:
        user_projects_map.setdefault(pm["user_id"], []).append(pm["project_id"])

    return render("admin/users.html", request, {
        "users": users,
        "projects_list": projects_list,
        "proj_key_map": proj_key_map,
        "user_projects_map": user_projects_map,
    }, current_user)

@app.post("/admin/users/new", response_class=HTMLResponse)
def admin_users_create(
    request: Request,
    username: str = Form(...),
    password: str = Form(...),
    full_name: str = Form(""),
    email: str = Form(""),
    is_staff: Optional[str] = Form(None),
    project_ids: List[int] = Form(default=[]),
    current_user: User = Depends(require_admin),
    conn: sqlite3.Connection = Depends(get_db)
):
    wants_admin = bool(is_staff)
    if wants_admin and not current_user.is_superuser:
        raise HTTPException(status_code=403, detail="Forbidden: Only Super Admin can create administrator accounts.")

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
    cursor = conn.cursor()
    cursor.execute(
        "INSERT INTO users (username, password_hash, full_name, email, is_staff, is_superuser, is_active) VALUES (?, ?, ?, ?, ?, 0, 1)",
        (username_clean, pw_hash, full_name.strip(), email_clean, 1 if wants_admin else 0)
    )
    new_user_id = cursor.lastrowid
    role_str = "ADMIN" if wants_admin else "MEMBER"
    ip = get_client_ip(request)
    record_audit_log(
        conn,
        actor=current_user,
        action="CREATE",
        entity_type="user",
        entity_id=new_user_id,
        entity_key=f"@{username_clean}",
        summary=f"Created {role_str} user @{username_clean}",
        details={"username": username_clean, "full_name": full_name.strip(), "email": email_clean, "role": role_str},
        ip_address=ip,
        method="POST",
        path=request.url.path,
    )

    if not wants_admin and project_ids:
        proj_rows = conn.execute("SELECT id, key FROM projects").fetchall()
        proj_map = {p["id"]: p["key"] for p in proj_rows}
        for pid in set(project_ids):
            if pid in proj_map and grant_project_access(conn, pid, new_user_id, current_user.id):
                record_audit_log(
                    conn,
                    actor=current_user,
                    action="GRANT_ACCESS",
                    entity_type="project_member",
                    entity_id=new_user_id,
                    entity_key=f"{proj_map[pid]}:@{username_clean}",
                    project_id=pid,
                    summary=f"Granted @{username_clean} access to project {proj_map[pid]}",
                    ip_address=ip,
                    method="POST",
                    path=request.url.path,
                )

    return RedirectResponse("/admin/users?message=User+created+successfully", status_code=303)

@app.post("/admin/users/{user_id}/role")
def admin_users_update_role(
    user_id: int,
    request: Request,
    role: str = Form(...),
    current_user: User = Depends(require_superadmin),
    conn: sqlite3.Connection = Depends(get_db)
):
    row = conn.execute("SELECT id, username, is_staff, is_superuser FROM users WHERE id = ?", (user_id,)).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="User not found.")
    if row["is_superuser"]:
        return RedirectResponse("/admin/users?error=Cannot+change+role+of+Super+Admin", status_code=303)
    if role not in ("admin", "member"):
        return RedirectResponse("/admin/users?error=Invalid+role", status_code=303)

    new_staff = 1 if role == "admin" else 0
    old_role_str = "ADMIN" if row["is_staff"] else "MEMBER"
    new_role_str = "ADMIN" if new_staff else "MEMBER"
    conn.execute("UPDATE users SET is_staff = ? WHERE id = ?", (new_staff, user_id))
    record_audit_log(
        conn,
        actor=current_user,
        action="UPDATE_ROLE",
        entity_type="user",
        entity_id=user_id,
        entity_key=f"@{row['username']}",
        summary=f"Changed @{row['username']} role from {old_role_str} to {new_role_str}",
        details={"from": old_role_str, "to": new_role_str},
        ip_address=get_client_ip(request),
        method="POST",
        path=request.url.path,
    )
    return RedirectResponse(f"/admin/users?message=Updated+@{row['username']}+role+to+{new_role_str}", status_code=303)

@app.post("/admin/users/{user_id}/projects")
def admin_users_update_projects(
    user_id: int,
    request: Request,
    project_ids: List[int] = Form(default=[]),
    current_user: User = Depends(require_admin),
    conn: sqlite3.Connection = Depends(get_db)
):
    u_row = conn.execute("SELECT id, username, is_staff, is_superuser FROM users WHERE id = ?", (user_id,)).fetchone()
    if not u_row:
        raise HTTPException(status_code=404, detail="User not found.")
    if u_row["is_staff"] or u_row["is_superuser"]:
        return RedirectResponse("/admin/users?message=Admins+and+Super+Admins+have+access+to+all+projects", status_code=303)

    proj_rows = conn.execute("SELECT id, key FROM projects").fetchall()
    proj_map = {p["id"]: p["key"] for p in proj_rows}
    desired_ids = {pid for pid in project_ids if pid in proj_map}
    current_ids = set(get_user_project_ids(conn, user_id))

    added = desired_ids - current_ids
    removed = current_ids - desired_ids
    ip = get_client_ip(request)
    for pid in sorted(added):
        if grant_project_access(conn, pid, user_id, current_user.id):
            record_audit_log(
                conn,
                actor=current_user,
                action="GRANT_ACCESS",
                entity_type="project_member",
                entity_id=user_id,
                entity_key=f"{proj_map[pid]}:@{u_row['username']}",
                project_id=pid,
                summary=f"Granted @{u_row['username']} access to project {proj_map[pid]}",
                ip_address=ip,
                method="POST",
                path=request.url.path,
            )
    for pid in sorted(removed):
        if revoke_project_access(conn, pid, user_id):
            record_audit_log(
                conn,
                actor=current_user,
                action="REVOKE_ACCESS",
                entity_type="project_member",
                entity_id=user_id,
                entity_key=f"{proj_map[pid]}:@{u_row['username']}",
                project_id=pid,
                summary=f"Revoked @{u_row['username']} access from project {proj_map[pid]}",
                ip_address=ip,
                method="POST",
                path=request.url.path,
            )
    return RedirectResponse(f"/admin/users?message=Updated+project+access+for+@{u_row['username']}", status_code=303)

@app.post("/admin/users/{user_id}/reset-password")
def admin_users_reset_password(
    user_id: int,
    request: Request,
    new_password: str = Form(...),
    current_user: User = Depends(require_admin),
    conn: sqlite3.Connection = Depends(get_db)
):
    if len(new_password) < 8:
        return RedirectResponse("/admin/users?error=Password+must+be+at+least+8+characters", status_code=303)
    row = conn.execute("SELECT id, username, is_staff, is_superuser FROM users WHERE id = ?", (user_id,)).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="User not found.")
    if (row["is_staff"] or row["is_superuser"]) and not current_user.is_superuser:
        raise HTTPException(status_code=403, detail="Forbidden: Only Super Admin can reset an administrator's password.")
    conn.execute("UPDATE users SET password_hash = ? WHERE id = ?", (hash_password(new_password), user_id))
    record_audit_log(
        conn,
        actor=current_user,
        action="RESET_PASSWORD",
        entity_type="user",
        entity_id=user_id,
        entity_key=f"@{row['username']}",
        summary=f"Reset password for @{row['username']}",
        ip_address=get_client_ip(request),
        method="POST",
        path=request.url.path,
    )
    return RedirectResponse("/admin/users?message=Password+reset+successfully", status_code=303)

@app.post("/admin/users/{user_id}/toggle-active")
def admin_users_toggle_active(
    user_id: int,
    request: Request,
    current_user: User = Depends(require_admin),
    conn: sqlite3.Connection = Depends(get_db)
):
    if user_id == current_user.id:
        return RedirectResponse("/admin/users?error=You+cannot+disable+your+own+account", status_code=303)
    row = conn.execute("SELECT id, username, is_active, is_staff, is_superuser FROM users WHERE id = ?", (user_id,)).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="User not found.")
    if row["is_superuser"]:
        raise HTTPException(status_code=403, detail="Forbidden: Super Admin account cannot be disabled.")
    if row["is_staff"] and not current_user.is_superuser:
        raise HTTPException(status_code=403, detail="Forbidden: Only Super Admin can disable or enable an administrator.")

    next_state = 0 if row["is_active"] else 1
    conn.execute("UPDATE users SET is_active = ? WHERE id = ?", (next_state, user_id))
    status_msg = "User+enabled" if next_state else "User+disabled"
    record_audit_log(
        conn,
        actor=current_user,
        action="TOGGLE_ACTIVE",
        entity_type="user",
        entity_id=user_id,
        entity_key=f"@{row['username']}",
        summary=f"{'Enabled' if next_state else 'Disabled'} user @{row['username']}",
        details={"is_active": bool(next_state)},
        ip_address=get_client_ip(request),
        method="POST",
        path=request.url.path,
    )
    return RedirectResponse(f"/admin/users?message={status_msg}", status_code=303)


# ---------------------------------------------------------------------------
# Audit Logs Viewer (Admin & Super Admin)
# ---------------------------------------------------------------------------

@app.get("/admin/audit-logs", response_class=HTMLResponse)
def admin_audit_logs(
    request: Request,
    actor_id: Optional[str] = None,
    action_group: Optional[str] = None,
    entity_type: Optional[str] = None,
    project_id: Optional[str] = None,
    q: Optional[str] = None,
    start_date: Optional[str] = None,
    end_date: Optional[str] = None,
    page: int = Query(1, ge=1),
    current_user: User = Depends(require_admin),
    conn: sqlite3.Connection = Depends(get_db)
):
    aid = int(actor_id) if actor_id and actor_id.isdigit() else None
    pid = int(project_id) if project_id and project_id.isdigit() else None
    per_page = 50
    offset = (page - 1) * per_page

    logs, total_count = get_audit_logs(
        conn,
        actor_id=aid,
        action_group=action_group,
        entity_type=entity_type,
        project_id=pid,
        q=q,
        start_date=start_date,
        end_date=end_date,
        limit=per_page,
        offset=offset,
    )
    total_pages = max(1, (total_count + per_page - 1) // per_page)

    users_rows = conn.execute("SELECT id, username, full_name FROM users ORDER BY username ASC").fetchall()
    users = [User(id=r["id"], username=r["username"], password_hash="", full_name=r["full_name"]) for r in users_rows]

    proj_rows = conn.execute("SELECT id, key, name FROM projects ORDER BY name ASC").fetchall()
    projects = [Project(id=r["id"], key=r["key"], name=r["name"]) for r in proj_rows]

    filter_params = {
        k: v for k, v in {
            "actor_id": actor_id,
            "action_group": action_group,
            "entity_type": entity_type,
            "project_id": project_id,
            "q": q,
            "start_date": start_date,
            "end_date": end_date,
        }.items() if v
    }

    return render("admin/audit_logs.html", request, {
        "logs": logs,
        "total_count": total_count,
        "page": page,
        "total_pages": total_pages,
        "users": users,
        "projects": projects,
        "filters": {
            "actor_id": aid,
            "action_group": action_group or "",
            "entity_type": entity_type or "",
            "project_id": pid,
            "q": q or "",
            "start_date": start_date or "",
            "end_date": end_date or "",
        },
        "query_string": urlencode(filter_params),
    }, current_user)
