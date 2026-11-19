from datetime import date, timedelta
from app.services import create_project, create_issue, create_work_log

def test_this_week_vs_last_week_totals(client, auth_client_admin, db_conn):
    p = create_project(db_conn, "PRJ", "Project")
    alice_id = 2
    bob_id = 3

    t1 = create_issue(db_conn, p.id, "task", "Task 1", assignee_id=alice_id)
    t2 = create_issue(db_conn, p.id, "task", "Task 2", assignee_id=bob_id)

    today = date.today()
    this_monday = today - timedelta(days=today.weekday())
    this_sunday = this_monday + timedelta(days=6)

    last_monday = this_monday - timedelta(days=7)
    last_sunday = last_monday + timedelta(days=6)

    # Alice logs: 5.5h this week, 8.0h last week
    create_work_log(db_conn, t1.id, alice_id, (this_monday + timedelta(days=1)).isoformat(), 5.5, "Alice this week")
    create_work_log(db_conn, t1.id, alice_id, (last_monday + timedelta(days=1)).isoformat(), 8.0, "Alice last week")

    # Bob logs: 7.0h this week, 4.0h last week
    create_work_log(db_conn, t2.id, bob_id, (this_monday + timedelta(days=2)).isoformat(), 7.0, "Bob this week")
    create_work_log(db_conn, t2.id, bob_id, (last_monday + timedelta(days=2)).isoformat(), 4.0, "Bob last week")

    # Request dashboard for THIS week
    res_this_week = auth_client_admin.get(f"/dashboard?start_date={this_monday.isoformat()}&end_date={this_sunday.isoformat()}")
    assert res_this_week.status_code == 200
    html_this = res_this_week.text
    # Check Alice has 5.5h and Bob has 7.0h
    assert "5.5h" in html_this
    assert "7.0h" in html_this

    # Request dashboard for LAST week
    res_last_week = auth_client_admin.get(f"/dashboard?start_date={last_monday.isoformat()}&end_date={last_sunday.isoformat()}")
    assert res_last_week.status_code == 200
    html_last = res_last_week.text
    # Check Alice has 8.0h and Bob has 4.0h
    assert "8.0h" in html_last
    assert "4.0h" in html_last

def test_overdue_issues_metric(auth_client_admin, db_conn):
    p = create_project(db_conn, "PRJ", "Project")
    alice_id = 2
    today = date.today()
    yesterday = today - timedelta(days=1)
    tomorrow = today + timedelta(days=1)

    # Overdue: due yesterday, not done
    create_issue(db_conn, p.id, "task", "Overdue Task", assignee_id=alice_id, due_date=yesterday.isoformat(), status="todo")
    # Not overdue: due yesterday, but DONE
    create_issue(db_conn, p.id, "task", "Completed Task", assignee_id=alice_id, due_date=yesterday.isoformat(), status="done")
    # Not overdue: due tomorrow
    create_issue(db_conn, p.id, "task", "Future Task", assignee_id=alice_id, due_date=tomorrow.isoformat(), status="in_progress")

    res = auth_client_admin.get("/dashboard")
    assert res.status_code == 200
    # Exactly 1 overdue issue should appear for Alice
    assert "1 overdue" in res.text
