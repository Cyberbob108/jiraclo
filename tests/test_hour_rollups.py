import pytest
from app.models import (
    ValidationError, get_issue_rolled_up_hours, get_issue_own_hours, get_epic_progress
)
from app.services import (
    create_project, create_issue, create_work_log, update_issue_status
)

def test_subtask_hours_rollup_to_parent_and_epic(db_conn):
    p = create_project(db_conn, "WEB", "Web Portal")
    admin_id = 1
    alice_id = 2

    # Epic -> Story -> Subtask
    epic = create_issue(db_conn, p.id, "epic", "Auth Overhaul", reporter_id=admin_id)
    story = create_issue(db_conn, p.id, "story", "Sign Up", parent_id=epic.id, reporter_id=admin_id)
    subtask = create_issue(db_conn, p.id, "subtask", "Registration Form", parent_id=story.id, reporter_id=admin_id)

    # Initially all rolled up hours are 0
    assert get_issue_rolled_up_hours(db_conn, subtask.id) == 0.0
    assert get_issue_rolled_up_hours(db_conn, story.id) == 0.0
    assert get_issue_rolled_up_hours(db_conn, epic.id) == 0.0

    # Alice logs 2.5h on subtask
    create_work_log(db_conn, subtask.id, alice_id, "2026-11-10", 2.5, "Form fields")

    # Verify: 2.5h appears on subtask, parent story, and epic roll-up
    assert get_issue_own_hours(db_conn, subtask.id) == 2.5
    assert get_issue_rolled_up_hours(db_conn, subtask.id) == 2.5

    assert get_issue_own_hours(db_conn, story.id) == 0.0
    assert get_issue_rolled_up_hours(db_conn, story.id) == 2.5

    assert get_issue_own_hours(db_conn, epic.id) == 0.0
    assert get_issue_rolled_up_hours(db_conn, epic.id) == 2.5

    # Log 1.5h directly on story
    create_work_log(db_conn, story.id, alice_id, "2026-11-11", 1.5, "Backend route")

    assert get_issue_own_hours(db_conn, story.id) == 1.5
    assert get_issue_rolled_up_hours(db_conn, story.id) == 4.0
    assert get_issue_rolled_up_hours(db_conn, epic.id) == 4.0

def test_work_log_hours_boundary_validation(db_conn):
    p = create_project(db_conn, "PRJ", "Project")
    task = create_issue(db_conn, p.id, "task", "Task")
    user_id = 1

    # Valid minimum: 0.25h
    log_min = create_work_log(db_conn, task.id, user_id, "2026-11-10", 0.25, "15 min work")
    assert log_min.hours == 0.25

    # Valid maximum: 24.0h
    log_max = create_work_log(db_conn, task.id, user_id, "2026-11-10", 24.0, "All day")
    assert log_max.hours == 24.0

    # Below minimum rejected
    with pytest.raises(ValidationError, match="Hours must be between 0.25 and 24.0"):
        create_work_log(db_conn, task.id, user_id, "2026-11-10", 0.1)

    # Above maximum rejected
    with pytest.raises(ValidationError, match="Hours must be between 0.25 and 24.0"):
        create_work_log(db_conn, task.id, user_id, "2026-11-10", 24.25)

def test_epic_progress_calculation(db_conn):
    p = create_project(db_conn, "PRJ", "Project")
    epic = create_issue(db_conn, p.id, "epic", "Epic Progress Test")

    # 0 children -> 0%
    assert get_epic_progress(db_conn, epic.id)["percentage"] == 0

    c1 = create_issue(db_conn, p.id, "story", "Story 1", parent_id=epic.id, status="todo")
    c2 = create_issue(db_conn, p.id, "task", "Task 1", parent_id=epic.id, status="in_progress")

    # 2 children, 0 done -> 0%
    prog = get_epic_progress(db_conn, epic.id)
    assert prog["total_children"] == 2
    assert prog["done_children"] == 0
    assert prog["percentage"] == 0

    # Complete child 1 -> 50%
    update_issue_status(db_conn, c1.id, "done")
    prog = get_epic_progress(db_conn, epic.id)
    assert prog["total_children"] == 2
    assert prog["done_children"] == 1
    assert prog["percentage"] == 50

    # Complete child 2 -> 100%
    update_issue_status(db_conn, c2.id, "done")
    prog = get_epic_progress(db_conn, epic.id)
    assert prog["total_children"] == 2
    assert prog["done_children"] == 2
    assert prog["percentage"] == 100
