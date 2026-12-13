import pytest
from app.models import parse_jira_time_str, format_jira_time, ValidationError
from app.services import (
    create_project, create_issue, create_work_log_with_estimate,
    create_comment, get_issue_comments, delete_comment,
    create_sprint, get_project_sprints, start_sprint, complete_sprint,
    create_strategy, get_strategies, update_issue_status
)

def test_parse_jira_time_str():
    assert parse_jira_time_str("2h") == 2.0
    assert parse_jira_time_str("1d") == 8.0
    assert parse_jira_time_str("1w") == 40.0
    assert parse_jira_time_str("30m") == 0.5
    assert parse_jira_time_str("1d 2h") == 10.0
    assert parse_jira_time_str("3w 4d 12h") == (3 * 40.0 + 4 * 8.0 + 12.0)
    assert parse_jira_time_str("2.5") == 2.5

    with pytest.raises(ValidationError):
        parse_jira_time_str("")

    with pytest.raises(ValidationError):
        parse_jira_time_str("invalid_time")

def test_format_jira_time():
    assert format_jira_time(0.0) == "0h"
    assert format_jira_time(2.0) == "2h"
    assert format_jira_time(10.0) == "1d 2h"
    assert format_jira_time(48.0) == "1w 1d"

def test_bug_hierarchy_and_subtasks(db_conn):
    p = create_project(db_conn, "BUG", "Bug Project")
    epic = create_issue(db_conn, p.id, "epic", "Epic 1")
    
    # Standalone Bug
    bug1 = create_issue(db_conn, p.id, "bug", "Standalone Crash")
    assert bug1.type == "bug"
    assert bug1.parent_id is None

    # Bug under Epic
    bug2 = create_issue(db_conn, p.id, "bug", "Bug under Epic", parent_id=epic.id)
    assert bug2.parent_id == epic.id

    # Subtask under Bug
    sub = create_issue(db_conn, p.id, "subtask", "Reproduction steps subtask", parent_id=bug2.id)
    assert sub.parent_id == bug2.id

def test_work_log_with_remaining_estimate_modes(db_conn):
    p = create_project(db_conn, "PRJ", "Project")
    issue = create_issue(db_conn, p.id, "task", "Task with Estimate", estimate_hours=20.0, remaining_hours=20.0)

    # 1. Auto adjust: log 5h -> remaining becomes 15h
    create_work_log_with_estimate(db_conn, issue.id, 1, "2026-11-19", 5.0, "Work 1", remaining_mode="auto")
    r1 = db_conn.execute("SELECT remaining_hours FROM issues WHERE id = ?", (issue.id,)).fetchone()
    assert r1["remaining_hours"] == 15.0

    # 2. Existing estimate: log 3h -> remaining stays 15h
    create_work_log_with_estimate(db_conn, issue.id, 1, "2026-11-19", 3.0, "Work 2", remaining_mode="existing")
    r2 = db_conn.execute("SELECT remaining_hours FROM issues WHERE id = ?", (issue.id,)).fetchone()
    assert r2["remaining_hours"] == 15.0

    # 3. Set to: log 2h, set remaining to 8h
    create_work_log_with_estimate(db_conn, issue.id, 1, "2026-11-19", 2.0, "Work 3", remaining_mode="set", new_remaining=8.0)
    r3 = db_conn.execute("SELECT remaining_hours FROM issues WHERE id = ?", (issue.id,)).fetchone()
    assert r3["remaining_hours"] == 8.0

    # 4. Reduce by: log 1h, reduce remaining by 3h -> remaining becomes 5h
    create_work_log_with_estimate(db_conn, issue.id, 1, "2026-11-19", 1.0, "Work 4", remaining_mode="reduce", reduce_by=3.0)
    r4 = db_conn.execute("SELECT remaining_hours FROM issues WHERE id = ?", (issue.id,)).fetchone()
    assert r4["remaining_hours"] == 5.0

def test_comments_crud(db_conn):
    p = create_project(db_conn, "PRJ", "Project")
    issue = create_issue(db_conn, p.id, "task", "Task")

    c1 = create_comment(db_conn, issue.id, 1, "First comment on task")
    assert c1.body == "First comment on task"

    c2 = create_comment(db_conn, issue.id, 2, "Second comment")
    
    comments = get_issue_comments(db_conn, issue.id)
    assert len(comments) == 2
    assert comments[0].body == "First comment on task"
    assert comments[1].body == "Second comment"

    delete_comment(db_conn, c1.id)
    comments_after = get_issue_comments(db_conn, issue.id)
    assert len(comments_after) == 1
    assert comments_after[0].id == c2.id

def test_sprints_lifecycle(db_conn):
    p = create_project(db_conn, "PRJ", "Project")
    sp = create_sprint(db_conn, p.id, "Sprint 1", "Finish MVP", "2026-11-01", "2026-11-15")
    assert sp.is_active is False
    assert sp.is_completed is False

    start_sprint(db_conn, sp.id)
    sprints = get_project_sprints(db_conn, p.id)
    assert sprints[0].is_active is True

    complete_sprint(db_conn, sp.id)
    sprints_after = get_project_sprints(db_conn, p.id)
    assert sprints_after[0].is_active is False
    assert sprints_after[0].is_completed is True

def test_strategies_lifecycle(db_conn):
    p = create_project(db_conn, "PRJ", "Project")
    st = create_strategy(db_conn, p.id, "Scale Platform", "Reach 100k users", "Q4 2026", 1)
    assert st.title == "Scale Platform"
    assert st.quarter == "Q4 2026"

    strategies = get_strategies(db_conn, p.id)
    assert len(strategies) >= 1
    assert strategies[0].title == "Scale Platform"

def test_status_workflow_transitions(db_conn):
    p = create_project(db_conn, "PRJ", "Project")
    issue = create_issue(db_conn, p.id, "story", "Story", status="open")
    assert issue.status == "open"
    assert issue.resolution == "Unresolved"

    update_issue_status(db_conn, issue.id, "in_progress")
    r1 = db_conn.execute("SELECT status, resolution FROM issues WHERE id = ?", (issue.id,)).fetchone()
    assert r1["status"] == "in_progress"
    assert r1["resolution"] == "Unresolved"

    update_issue_status(db_conn, issue.id, "resolved")
    r2 = db_conn.execute("SELECT status, resolution FROM issues WHERE id = ?", (issue.id,)).fetchone()
    assert r2["status"] == "resolved"
    assert r2["resolution"] == "Resolved"

def test_safe_redirect_url_prevents_open_redirect():
    from app.main import safe_redirect_url
    assert safe_redirect_url("/projects", "/default") == "/projects"
    assert safe_redirect_url("/issues/1?tab=worklog", "/default") == "/issues/1?tab=worklog"
    # Malicious inputs
    assert safe_redirect_url("https://evil.com", "/default") == "/default"
    assert safe_redirect_url("//evil.com", "/default") == "/default"
    assert safe_redirect_url("javascript:alert(1)", "/default") == "/default"
    assert safe_redirect_url(None, "/default") == "/default"
    assert safe_redirect_url("", "/default") == "/default"

def test_session_signing_expiration_and_tampering():
    from app.auth import sign_session, verify_session
    token = sign_session(42, max_age=3600)
    assert verify_session(token) == 42

    # Expired token
    expired_token = sign_session(42, max_age=-10)
    assert verify_session(expired_token) is None

    # Tampered token
    tampered = token[:-4] + "abcd"
    assert verify_session(tampered) is None

    # Empty / garbage token
    assert verify_session("") is None
    assert verify_session("invalid:data") is None

def test_work_log_date_validation(db_conn):
    from app.services import create_work_log
    p = create_project(db_conn, "PRJ", "Project")
    issue = create_issue(db_conn, p.id, "task", "Task")

    # Valid date
    log = create_work_log(db_conn, issue.id, 1, "2026-11-20", 2.0, "Valid date")
    assert log.date == "2026-11-20"

    # Invalid dates
    with pytest.raises(ValidationError):
        create_work_log(db_conn, issue.id, 1, "not-a-date", 2.0)

    with pytest.raises(ValidationError):
        create_work_log(db_conn, issue.id, 1, "2026-99-99", 2.0)

def test_authenticate_user_case_insensitive_and_email(db_conn):
    from app.auth import authenticate_user
    # conftest seeds id=1 username='admin', email='admin@test.com', password='password123'
    assert authenticate_user(db_conn, "admin", "password123") is not None
    assert authenticate_user(db_conn, "Admin", "password123") is not None
    assert authenticate_user(db_conn, "admin@test.com", "password123") is not None
    assert authenticate_user(db_conn, "ADMIN@TEST.COM", "password123") is not None
    assert authenticate_user(db_conn, "admin", "wrong") is None
    assert authenticate_user(db_conn, "", "password123") is None

def test_health_and_project_module_routes(auth_client_admin, db_conn):
    h = auth_client_admin.get("/health")
    assert h.status_code == 200
    assert h.json() == {"status": "ok"}

    p = create_project(db_conn, "TST", "Test Project")
    sp = create_sprint(db_conn, p.id, "Sprint Alpha", "Verify sprint backlog", "2026-12-01", "2026-12-14")
    issue = create_issue(db_conn, p.id, "story", "Verify Sprint Display", sprint_id=sp.id, fix_version="v1.0", component="API")

    bl = auth_client_admin.get(f"/projects/{p.id}/backlog")
    assert bl.status_code == 200
    assert "Sprint Alpha" in bl.text
    assert issue.key in bl.text

    for path in [
        f"/projects/{p.id}/board",
        f"/projects/{p.id}/list",
        f"/projects/{p.id}/releases",
        f"/projects/{p.id}/reports",
        f"/projects/{p.id}/components",
        f"/projects/{p.id}/plans",
        "/plans",
        "/dashboard/user/1",
    ]:
        r = auth_client_admin.get(path)
        assert r.status_code == 200, f"Expected 200 on {path}, got {r.status_code}"



