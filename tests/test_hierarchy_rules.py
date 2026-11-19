import pytest
from app.models import ValidationError
from app.services import create_project, create_issue, update_issue

def test_valid_hierarchy(db_conn):
    p = create_project(db_conn, "PRJ", "Project 1")
    # 1. Epic with no parent
    epic = create_issue(db_conn, p.id, "epic", "Epic 1")
    assert epic.type == "epic"
    assert epic.parent_id is None

    # 2. Story under Epic
    story = create_issue(db_conn, p.id, "story", "Story 1", parent_id=epic.id)
    assert story.parent_id == epic.id

    # 3. Task under Epic
    task = create_issue(db_conn, p.id, "task", "Task 1", parent_id=epic.id)
    assert task.parent_id == epic.id

    # 4. Subtask under Story
    sub1 = create_issue(db_conn, p.id, "subtask", "Subtask 1", parent_id=story.id)
    assert sub1.parent_id == story.id

    # 5. Subtask under Task
    sub2 = create_issue(db_conn, p.id, "subtask", "Subtask 2", parent_id=task.id)
    assert sub2.parent_id == task.id

    # 6. Stand-alone Story and Task (parent is optional for story/task)
    standalone_story = create_issue(db_conn, p.id, "story", "Standalone Story", parent_id=None)
    assert standalone_story.parent_id is None
    standalone_task = create_issue(db_conn, p.id, "task", "Standalone Task", parent_id=None)
    assert standalone_task.parent_id is None

def test_epic_cannot_have_parent(db_conn):
    p = create_project(db_conn, "PRJ", "Project 1")
    epic1 = create_issue(db_conn, p.id, "epic", "Epic 1")
    with pytest.raises(ValidationError, match="An epic cannot have a parent issue"):
        create_issue(db_conn, p.id, "epic", "Epic 2", parent_id=epic1.id)

def test_story_or_task_parent_must_be_epic(db_conn):
    p = create_project(db_conn, "PRJ", "Project 1")
    story1 = create_issue(db_conn, p.id, "story", "Story 1")
    task1 = create_issue(db_conn, p.id, "task", "Task 1")

    # Story cannot have Story as parent
    with pytest.raises(ValidationError, match="A story or task can only have an epic as its parent"):
        create_issue(db_conn, p.id, "story", "Story 2", parent_id=story1.id)

    # Task cannot have Task as parent
    with pytest.raises(ValidationError, match="A story or task can only have an epic as its parent"):
        create_issue(db_conn, p.id, "task", "Task 2", parent_id=task1.id)

def test_subtask_requires_parent(db_conn):
    p = create_project(db_conn, "PRJ", "Project 1")
    with pytest.raises(ValidationError, match="A subtask must have a parent"):
        create_issue(db_conn, p.id, "subtask", "Subtask No Parent", parent_id=None)

def test_subtask_parent_must_be_story_or_task(db_conn):
    p = create_project(db_conn, "PRJ", "Project 1")
    epic = create_issue(db_conn, p.id, "epic", "Epic 1")

    # Subtask cannot directly parent to an Epic
    with pytest.raises(ValidationError, match="A subtask parent must be a story or task"):
        create_issue(db_conn, p.id, "subtask", "Subtask under Epic", parent_id=epic.id)

def test_parent_must_belong_to_same_project(db_conn):
    p1 = create_project(db_conn, "PONE", "Project One")
    p2 = create_project(db_conn, "PTWO", "Project Two")

    epic_p1 = create_issue(db_conn, p1.id, "epic", "Epic in P1")

    # Cannot set parent from another project
    with pytest.raises(ValidationError, match="Parent issue must belong to the same project"):
        create_issue(db_conn, p2.id, "story", "Story in P2", parent_id=epic_p1.id)

def test_subtask_cannot_have_children(db_conn):
    p = create_project(db_conn, "PRJ", "Project 1")
    epic = create_issue(db_conn, p.id, "epic", "Epic 1")
    story = create_issue(db_conn, p.id, "story", "Story 1", parent_id=epic.id)
    sub = create_issue(db_conn, p.id, "subtask", "Subtask 1", parent_id=story.id)

    # Cannot add child to a subtask
    with pytest.raises(ValidationError, match="A subtask parent must be a story or task"):
        create_issue(db_conn, p.id, "subtask", "Nested Subtask", parent_id=sub.id)

    # Cannot convert an issue that has children into a subtask
    with pytest.raises(ValidationError, match="A subtask cannot have children"):
        update_issue(
            db_conn,
            issue_id=story.id,
            issue_type="subtask",
            title=story.title,
            description=story.description,
            parent_id=epic.id,
            status=story.status,
            priority=story.priority,
            assignee_id=story.assignee_id
        )

def test_issue_cannot_be_its_own_parent(db_conn):
    p = create_project(db_conn, "PRJ", "Project 1")
    story = create_issue(db_conn, p.id, "story", "Story 1")
    with pytest.raises(ValidationError, match="An issue cannot be its own parent"):
        update_issue(
            db_conn,
            issue_id=story.id,
            issue_type="story",
            title=story.title,
            description=story.description,
            parent_id=story.id,
            status=story.status,
            priority=story.priority,
            assignee_id=story.assignee_id
        )

def test_epic_with_children_cannot_become_story_or_task(db_conn):
    p = create_project(db_conn, "PRJ", "Project 1")
    epic = create_issue(db_conn, p.id, "epic", "Epic 1")
    create_issue(db_conn, p.id, "story", "Story 1", parent_id=epic.id)

    with pytest.raises(ValidationError, match="Cannot change issue type: this issue has story or task children"):
        update_issue(
            db_conn,
            issue_id=epic.id,
            issue_type="story",
            title=epic.title,
            description=epic.description,
            parent_id=None,
            status=epic.status,
            priority=epic.priority,
            assignee_id=epic.assignee_id
        )

def test_story_with_subtasks_cannot_become_epic(db_conn):
    p = create_project(db_conn, "PRJ", "Project 1")
    epic = create_issue(db_conn, p.id, "epic", "Epic 1")
    story = create_issue(db_conn, p.id, "story", "Story 1", parent_id=epic.id)
    create_issue(db_conn, p.id, "subtask", "Subtask 1", parent_id=story.id)

    with pytest.raises(ValidationError, match="Cannot change issue type: this issue has subtask children"):
        update_issue(
            db_conn,
            issue_id=story.id,
            issue_type="epic",
            title=story.title,
            description=story.description,
            parent_id=None,
            status=story.status,
            priority=story.priority,
            assignee_id=story.assignee_id
        )

