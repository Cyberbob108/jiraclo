from app.services import (
    create_project, create_issue, create_comment, create_sprint, create_strategy,
    grant_project_access, revoke_project_access, get_audit_logs
)


def test_only_superadmin_can_add_and_manage_admins(client, db_conn):
    from app.auth import sign_session

    # Regular Admin (id=4) CAN create a regular Member
    client.cookies.set("session_user", sign_session(4))
    res_member = client.post("/admin/users/new", data={
        "username": "charlie",
        "password": "Password123",
        "full_name": "Charlie Dev",
        "email": "charlie@test.com",
    })
    assert res_member.status_code == 303
    charlie = db_conn.execute("SELECT id, is_staff, is_superuser FROM users WHERE username = 'charlie'").fetchone()
    assert charlie is not None
    assert charlie["is_staff"] == 0
    assert charlie["is_superuser"] == 0

    # Regular Admin CANNOT create an Admin (is_staff=1) -> 403
    res_admin_fail = client.post("/admin/users/new", data={
        "username": "rogueadmin",
        "password": "Password123",
        "is_staff": "1",
    })
    assert res_admin_fail.status_code == 403
    assert db_conn.execute("SELECT id FROM users WHERE username = 'rogueadmin'").fetchone() is None

    # Regular Admin CANNOT promote someone to Admin -> 403
    res_role_fail = client.post(f"/admin/users/{charlie['id']}/role", data={"role": "admin"})
    assert res_role_fail.status_code == 403

    # Regular Admin CANNOT reset Super Admin password or disable Super Admin -> 403
    assert client.post("/admin/users/1/reset-password", data={"new_password": "NewPassword99"}).status_code == 403
    assert client.post("/admin/users/1/toggle-active").status_code == 403

    # Regular Admin CAN reset Member password and toggle Member active status
    assert client.post(f"/admin/users/{charlie['id']}/reset-password", data={"new_password": "UpdatedPass99"}).status_code == 303
    assert client.post(f"/admin/users/{charlie['id']}/toggle-active").status_code == 303
    assert db_conn.execute("SELECT is_active FROM users WHERE id = ?", (charlie["id"],)).fetchone()["is_active"] == 0

    # Super Admin (id=1) CAN create a new Admin
    client.cookies.set("session_user", sign_session(1))
    res_admin_ok = client.post("/admin/users/new", data={
        "username": "lead_admin",
        "password": "StrongAdmin99",
        "full_name": "Lead Admin",
        "is_staff": "1",
    })
    assert res_admin_ok.status_code == 303
    lead = db_conn.execute("SELECT id, is_staff, is_superuser FROM users WHERE username = 'lead_admin'").fetchone()
    assert lead is not None
    assert lead["is_staff"] == 1
    assert lead["is_superuser"] == 0

    # Regular Admin CANNOT disable or reset password of the new Admin -> 403
    client.cookies.set("session_user", sign_session(4))
    assert client.post(f"/admin/users/{lead['id']}/reset-password", data={"new_password": "HackPassword99"}).status_code == 403
    assert client.post(f"/admin/users/{lead['id']}/toggle-active").status_code == 403

    # Super Admin CAN promote Charlie to Admin, then demote back to Member
    client.cookies.set("session_user", sign_session(1))
    assert client.post(f"/admin/users/{charlie['id']}/role", data={"role": "admin"}).status_code == 303
    assert db_conn.execute("SELECT is_staff FROM users WHERE id = ?", (charlie["id"],)).fetchone()["is_staff"] == 1
    assert client.post(f"/admin/users/{charlie['id']}/role", data={"role": "member"}).status_code == 303
    assert db_conn.execute("SELECT is_staff FROM users WHERE id = ?", (charlie["id"],)).fetchone()["is_staff"] == 0


def test_cross_team_project_isolation_and_grant_revoke(client, db_conn):
    from app.auth import sign_session

    p_alpha = create_project(db_conn, "ALP", "Alpha Team")
    p_beta = create_project(db_conn, "BET", "Beta Team")
    sp_beta = create_sprint(db_conn, p_beta.id, "Beta Sprint 1")
    issue_alpha = create_issue(db_conn, p_alpha.id, "story", "Alpha Secret Story", assignee_id=2)
    issue_beta = create_issue(db_conn, p_beta.id, "story", "Beta Confidential Story", assignee_id=3)
    c_beta = create_comment(db_conn, issue_beta.id, 3, "Beta internal note")
    create_strategy(db_conn, p_beta.id, "Beta Q4 Strategy", owner_id=3)

    # Admin (regular admin id=4) grants Alice (id=2) access ONLY to Alpha, and Bob (id=3) ONLY to Beta
    client.cookies.set("session_user", sign_session(4))
    res_g1 = client.post(f"/projects/{p_alpha.id}/members", data={"user_ids": ["2"]})
    assert res_g1.status_code == 303
    res_g2 = client.post(f"/projects/{p_beta.id}/members", data={"user_ids": ["3"]})
    assert res_g2.status_code == 303

    # Switch to Alice (Member, id=2)
    client.cookies.set("session_user", sign_session(2))

    # Alice sees Alpha on /projects, NOT Beta
    proj_list = client.get("/projects")
    assert proj_list.status_code == 200
    assert "Alpha Team" in proj_list.text
    assert "Beta Team" not in proj_list.text

    # Alice CAN access Alpha endpoints
    for ok_url in [
        f"/projects/{p_alpha.id}/board",
        f"/projects/{p_alpha.id}/list",
        f"/projects/{p_alpha.id}/backlog",
        f"/projects/{p_alpha.id}/releases",
        f"/projects/{p_alpha.id}/reports",
        f"/projects/{p_alpha.id}/components",
        f"/projects/{p_alpha.id}/plans",
        f"/issues/{issue_alpha.id}",
    ]:
        assert client.get(ok_url).status_code == 200, f"Expected 200 for Alice on {ok_url}"

    # Alice CANNOT access Beta endpoints -> 403
    for blocked_url in [
        f"/projects/{p_beta.id}/board",
        f"/projects/{p_beta.id}/list",
        f"/projects/{p_beta.id}/backlog",
        f"/projects/{p_beta.id}/releases",
        f"/projects/{p_beta.id}/reports",
        f"/projects/{p_beta.id}/components",
        f"/projects/{p_beta.id}/plans",
        f"/projects/{p_beta.id}/issues/new",
        f"/issues/{issue_beta.id}",
        f"/issues/{issue_beta.id}/edit",
    ]:
        assert client.get(blocked_url).status_code == 403, f"Expected 403 for Alice on {blocked_url}"

    # Alice CANNOT mutate anything in Beta -> 403
    assert client.post(f"/projects/{p_beta.id}/issues/new", data={"type": "task", "title": "Sneak"}).status_code == 403
    assert client.post("/issues/create-global", data={"project_id": p_beta.id, "type": "task", "title": "Sneak"}).status_code == 403
    assert client.post(f"/issues/{issue_beta.id}/status", data={"status": "done"}).status_code == 403
    assert client.post(f"/issues/{issue_beta.id}/comments", data={"body": "Cross team comment"}).status_code == 403
    assert client.post(f"/issues/{issue_beta.id}/worklogs", data={"date": "2026-12-14", "time_spent": "1h"}).status_code == 403
    assert client.post("/my-work/quick-log", data={"issue_id": issue_beta.id, "date": "2026-12-14", "hours": "1"}).status_code == 403
    assert client.post(f"/sprints/{sp_beta.id}/start").status_code == 403
    assert client.post(f"/comments/{c_beta.id}/delete").status_code == 403

    # Search and Plans do not leak Beta items to Alice
    s_key = client.get(f"/search?q={issue_beta.key}")
    assert s_key.status_code == 200
    assert "Beta Confidential Story" not in s_key.text

    s_kw = client.get("/search?q=Confidential")
    assert s_kw.status_code == 200
    assert "Beta Confidential Story" not in s_kw.text

    plans = client.get("/plans")
    assert plans.status_code == 200
    assert "Beta Q4 Strategy" not in plans.text

    my_work = client.get("/my-work")
    assert my_work.status_code == 200
    assert issue_alpha.key in my_work.text
    assert issue_beta.key not in my_work.text

    # Admin revokes Alice's access to Alpha -> immediately 403
    client.cookies.set("session_user", sign_session(4))
    client.post(f"/projects/{p_alpha.id}/members", data={})
    client.cookies.set("session_user", sign_session(2))
    assert client.get(f"/projects/{p_alpha.id}/board").status_code == 403


def test_audit_logs_capture_access_denials_and_changes(client, db_conn):
    from app.auth import sign_session

    p = create_project(db_conn, "AUD", "Audit Project")
    grant_project_access(db_conn, p.id, 2, 1)

    # 1. Failed login + successful login + logout
    bad_login = client.post("/login", data={"username": "alice", "password": "wrongpassword"})
    assert bad_login.status_code == 200
    ok_login = client.post("/login", data={"username": "alice", "password": "password123"})
    assert ok_login.status_code == 303

    # 2. Authenticated GET access logged
    assert client.get(f"/projects/{p.id}/board").status_code == 200

    # 3. Issue creation, status change, comment, and worklog logged
    res_issue = client.post(f"/projects/{p.id}/issues/new", data={
        "type": "task",
        "title": "Audit Trail Task",
        "status": "todo",
        "priority": "high",
    })
    assert res_issue.status_code == 303
    issue_row = db_conn.execute("SELECT id FROM issues WHERE project_id = ?", (p.id,)).fetchone()
    iid = issue_row["id"]

    assert client.post(f"/issues/{iid}/status", data={"status": "in_progress"}).status_code == 303
    assert client.post(f"/issues/{iid}/comments", data={"body": "Checking audit log"}).status_code == 303
    assert client.post(f"/issues/{iid}/worklogs", data={"date": "2026-12-14", "time_spent": "2h", "note": "Audit work"}).status_code == 303

    # 4. Access denied (403) when Member tries /admin/audit-logs -> logged!
    assert client.get("/admin/audit-logs").status_code == 403

    # 5. Admin & Super Admin can view /admin/audit-logs
    client.cookies.set("session_user", sign_session(4))
    audit_page = client.get("/admin/audit-logs")
    assert audit_page.status_code == 200
    assert "AUD-1" in audit_page.text
    assert "LOGIN_FAILED" in audit_page.text
    assert "LOGIN_SUCCESS" in audit_page.text
    assert "ACCESS_DENIED" in audit_page.text
    assert "STATUS_CHANGE" in audit_page.text

    # 6. Verify DB audit rows have timestamps and accurate fields
    logs, total = get_audit_logs(db_conn, limit=50)
    assert total >= 8
    actions = {l.action for l in logs}
    assert {"LOGIN_FAILED", "LOGIN_SUCCESS", "ACCESS", "CREATE", "STATUS_CHANGE", "ACCESS_DENIED"}.issubset(actions)
    for l in logs:
        assert l.timestamp.endswith("UTC")

    # 7. Verify Issue History tab shows audit entries
    issue_hist = client.get(f"/issues/{iid}?tab=history")
    assert issue_hist.status_code == 200
    assert "Changed AUD-1 status" in issue_hist.text


def test_security_hardening_no_schema_or_backend_error_leakage(auth_client_member):
    # 1. Swagger / OpenAPI schema disabled in non-debug mode
    for doc_path in ["/openapi.json", "/docs", "/redoc"]:
        r = auth_client_member.get(doc_path)
        assert r.status_code == 404, f"Expected 404 on {doc_path}, got {r.status_code}"

    # 2. Invalid path param must not leak Pydantic/FastAPI validation JSON internals
    r_bad = auth_client_member.get("/issues/abc")
    assert r_bad.status_code == 400
    assert "int_parsing" not in r_bad.text
    assert '"loc"' not in r_bad.text
    assert "Invalid Request" in r_bad.text

    # 3. 404 & 403 render safe HTML error pages without tracebacks
    r_404 = auth_client_member.get("/issues/999999")
    assert r_404.status_code == 404
    assert "Page Not Found" in r_404.text
    assert "Traceback" not in r_404.text

    r_403 = auth_client_member.get("/admin/users")
    assert r_403.status_code == 403
    assert "Access Denied" in r_403.text
    assert "Traceback" not in r_403.text

    # 4. Login page contains zero leftover demo passwords
    r_login = auth_client_member.get("/login")
    assert "password123" not in r_login.text
    assert "fillDemoLogin" not in r_login.text
