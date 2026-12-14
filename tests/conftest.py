import os
import tempfile
import sqlite3
import pytest
from pathlib import Path
from fastapi.testclient import TestClient

from app.db import init_db, get_connection
from app.auth import hash_password, sign_session
from app.main import app, get_db
from app.services import create_project, create_issue, create_work_log

@pytest.fixture
def temp_db_path(tmp_path: Path):
    db_file = tmp_path / "test_tracker.db"
    init_db(db_file)
    conn = get_connection(db_file)
    pw = hash_password("password123")
    conn.execute(
        "INSERT INTO users (id, username, password_hash, email, full_name, is_staff, is_superuser) VALUES (1, 'admin', ?, 'admin@test.com', 'Admin User', 1, 1)",
        (pw,)
    )
    conn.execute(
        "INSERT INTO users (id, username, password_hash, email, full_name, is_staff, is_superuser) VALUES (2, 'alice', ?, 'alice@test.com', 'Alice Member', 0, 0)",
        (pw,)
    )
    conn.execute(
        "INSERT INTO users (id, username, password_hash, email, full_name, is_staff, is_superuser) VALUES (3, 'bob', ?, 'bob@test.com', 'Bob Member', 0, 0)",
        (pw,)
    )
    conn.execute(
        "INSERT INTO users (id, username, password_hash, email, full_name, is_staff, is_superuser) VALUES (4, 'manager', ?, 'manager@test.com', 'Manager Admin', 1, 0)",
        (pw,)
    )
    conn.close()
    return db_file

@pytest.fixture
def db_conn(temp_db_path: Path):
    conn = get_connection(temp_db_path)
    yield conn
    conn.close()

@pytest.fixture
def client(temp_db_path: Path):
    # Override get_db dependency
    def override_get_db():
        conn = get_connection(temp_db_path)
        try:
            yield conn
        finally:
            conn.close()

    app.dependency_overrides[get_db] = override_get_db

    with TestClient(app, follow_redirects=False) as c:
        yield c

    app.dependency_overrides.clear()


@pytest.fixture
def auth_client_admin(client: TestClient):
    cookie_val = sign_session(1)  # Super Admin ID
    client.cookies.set("session_user", cookie_val)
    return client

@pytest.fixture
def auth_client_superadmin(client: TestClient):
    cookie_val = sign_session(1)  # Super Admin ID
    client.cookies.set("session_user", cookie_val)
    return client

@pytest.fixture
def auth_client_regular_admin(client: TestClient):
    cookie_val = sign_session(4)  # Regular Admin (is_staff=1, is_superuser=0)
    client.cookies.set("session_user", cookie_val)
    return client

@pytest.fixture
def auth_client_member(client: TestClient):
    cookie_val = sign_session(2)  # Alice ID
    client.cookies.set("session_user", cookie_val)
    return client

@pytest.fixture
def auth_client_bob(client: TestClient):
    cookie_val = sign_session(3)  # Bob ID
    client.cookies.set("session_user", cookie_val)
    return client
