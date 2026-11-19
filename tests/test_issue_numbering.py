import threading
from app.db import get_connection
from app.services import create_project, create_issue

def test_sequential_numbering_per_project(db_conn):
    project = create_project(db_conn, "WEB", "Web App")

    i1 = create_issue(db_conn, project.id, "epic", "Epic 1")
    i2 = create_issue(db_conn, project.id, "story", "Story 1")
    i3 = create_issue(db_conn, project.id, "task", "Task 1")

    assert i1.number == 1
    assert i1.key == "WEB-1"

    assert i2.number == 2
    assert i2.key == "WEB-2"

    assert i3.number == 3
    assert i3.key == "WEB-3"

def test_independent_numbering_across_projects(db_conn):
    p1 = create_project(db_conn, "WEB", "Web App")
    p2 = create_project(db_conn, "OPS", "Operations")

    w1 = create_issue(db_conn, p1.id, "task", "Web Task 1")
    w2 = create_issue(db_conn, p1.id, "task", "Web Task 2")

    o1 = create_issue(db_conn, p2.id, "task", "Ops Task 1")
    o2 = create_issue(db_conn, p2.id, "task", "Ops Task 2")

    assert w1.key == "WEB-1"
    assert w2.key == "WEB-2"

    assert o1.key == "OPS-1"
    assert o2.key == "OPS-2"

def test_concurrent_issue_creation(temp_db_path):
    conn = get_connection(temp_db_path)
    project = create_project(conn, "CONC", "Concurrent Project")
    project_id = project.id
    conn.close()

    created_keys = []
    errors = []
    lock = threading.Lock()

    def worker(worker_id):
        try:
            w_conn = get_connection(temp_db_path)
            # Short busy retry if database is temporarily locked by another thread
            w_conn.execute("PRAGMA busy_timeout = 5000;")
            issue = create_issue(w_conn, project_id, "task", f"Task from worker {worker_id}")
            with lock:
                created_keys.append(issue.key)
            w_conn.close()
        except Exception as e:
            with lock:
                errors.append(e)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(10)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert len(errors) == 0, f"Errors during concurrent creation: {errors}"
    assert len(created_keys) == 10
    # Every key must be unique and sequential CONC-1 to CONC-10
    expected_keys = {f"CONC-{i}" for i in range(1, 11)}
    assert set(created_keys) == expected_keys
