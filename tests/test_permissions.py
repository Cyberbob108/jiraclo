from app.services import create_project, create_issue, create_work_log, grant_project_access

def test_unauthenticated_redirects_to_login(client):
    res = client.get("/projects")
    assert res.status_code == 303
    assert "/login" in res.headers["location"]

def test_member_cannot_open_team_dashboard(auth_client_member):
    res = auth_client_member.get("/dashboard")
    assert res.status_code == 403

def test_admin_can_open_team_dashboard(auth_client_admin):
    res = auth_client_admin.get("/dashboard")
    assert res.status_code == 200

def test_member_cannot_create_project(auth_client_member):
    res_get = auth_client_member.get("/projects/new")
    assert res_get.status_code == 403

    res_post = auth_client_member.post("/projects/new", data={"key": "FAIL", "name": "Fail Project"})
    assert res_post.status_code == 403

def test_member_cannot_edit_or_archive_project(auth_client_member, db_conn):
    p = create_project(db_conn, "PRJ", "Project")
    res_get = auth_client_member.get(f"/projects/{p.id}/edit")
    assert res_get.status_code == 403

    res_post = auth_client_member.post(f"/projects/{p.id}/edit", data={"name": "Hacked", "is_archived": "1"})
    assert res_post.status_code == 403

def test_admin_can_edit_and_archive_project(auth_client_admin, db_conn):
    p = create_project(db_conn, "PRJ", "Project")
    res_get = auth_client_admin.get(f"/projects/{p.id}/edit")
    assert res_get.status_code == 200

    res_post = auth_client_admin.post(f"/projects/{p.id}/edit", data={"name": "Renamed", "description": "Desc", "is_archived": "1"})
    assert res_post.status_code == 303
    assert "/projects" in res_post.headers["location"]

def test_member_cannot_delete_issues(auth_client_member, db_conn):
    p = create_project(db_conn, "PRJ", "Project")
    issue = create_issue(db_conn, p.id, "task", "Task")

    res = auth_client_member.post(f"/issues/{issue.id}/delete")
    assert res.status_code == 403

def test_admin_can_delete_issues(auth_client_admin, db_conn):
    p = create_project(db_conn, "PRJ", "Project")
    issue = create_issue(db_conn, p.id, "task", "Task to Delete")

    res = auth_client_admin.post(f"/issues/{issue.id}/delete")
    assert res.status_code == 303
    assert f"/projects/{p.id}/board" in res.headers["location"]

def test_member_cannot_edit_other_member_work_log(auth_client_member, db_conn):
    p = create_project(db_conn, "PRJ", "Project")
    issue = create_issue(db_conn, p.id, "task", "Task")
    bob_id = 3  # Not Alice (auth_client_member is Alice, id=2)
    log = create_work_log(db_conn, issue.id, bob_id, "2026-11-10", 2.0, "Bob's log")

    # Alice tries to edit Bob's work log
    res = auth_client_member.post(f"/worklogs/{log.id}/edit", data={"date": "2026-11-10", "hours": "3.0", "note": "Hacked"})
    assert res.status_code == 403

def test_member_can_edit_own_work_log(auth_client_member, db_conn):
    p = create_project(db_conn, "PRJ", "Project")
    alice_id = 2
    grant_project_access(db_conn, p.id, alice_id, 1)
    issue = create_issue(db_conn, p.id, "task", "Task")
    log = create_work_log(db_conn, issue.id, alice_id, "2026-11-10", 2.0, "Alice log")

    res = auth_client_member.post(f"/worklogs/{log.id}/edit", data={"date": "2026-11-10", "hours": "3.5", "note": "Updated"})
    assert res.status_code == 303

def test_admin_can_edit_any_work_log(auth_client_admin, db_conn):
    p = create_project(db_conn, "PRJ", "Project")
    issue = create_issue(db_conn, p.id, "task", "Task")
    bob_id = 3
    log = create_work_log(db_conn, issue.id, bob_id, "2026-11-10", 2.0, "Bob's log")

    res = auth_client_admin.post(f"/worklogs/{log.id}/edit", data={"date": "2026-11-10", "hours": "4.0", "note": "Admin fixed"})
    assert res.status_code == 303

def test_member_cannot_delete_other_member_work_log(auth_client_member, db_conn):
    p = create_project(db_conn, "PRJ", "Project")
    alice_id = 2
    grant_project_access(db_conn, p.id, alice_id, 1)
    issue = create_issue(db_conn, p.id, "task", "Task")
    bob_id = 3  # Not Alice (auth_client_member is Alice, id=2)
    log = create_work_log(db_conn, issue.id, bob_id, "2026-11-10", 2.0, "Bob's log")

    # Alice tries to delete Bob's work log
    res = auth_client_member.post(f"/worklogs/{log.id}/delete")
    assert res.status_code == 403

def test_member_can_delete_own_work_log(auth_client_member, db_conn):
    p = create_project(db_conn, "PRJ", "Project")
    alice_id = 2  # Alice is user 2
    grant_project_access(db_conn, p.id, alice_id, 1)
    issue = create_issue(db_conn, p.id, "task", "Task")
    log = create_work_log(db_conn, issue.id, alice_id, "2026-11-10", 3.0, "Alice's own log")

    res = auth_client_member.post(f"/worklogs/{log.id}/delete")
    assert res.status_code == 303

def test_admin_can_delete_any_work_log(auth_client_admin, db_conn):
    p = create_project(db_conn, "PRJ", "Project")
    issue = create_issue(db_conn, p.id, "task", "Task")
    bob_id = 3
    log = create_work_log(db_conn, issue.id, bob_id, "2026-11-10", 2.0, "Bob's log")

    # Admin deletes Bob's log
    res = auth_client_admin.post(f"/worklogs/{log.id}/delete")
    assert res.status_code == 303
