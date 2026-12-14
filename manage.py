#!/usr/bin/env python
import sys
import os

def main():
    base_dir = os.path.dirname(os.path.abspath(__file__))
    if base_dir not in sys.path:
        sys.path.insert(0, base_dir)
    os.chdir(base_dir)

    if len(sys.argv) < 2:
        print("Usage: python manage.py [seed_demo|reset_live|create_admin|runserver|test|migrate]")
        sys.exit(1)

    command = sys.argv[1]

    if command == "seed_demo":
        from app.seed import seed_demo_data
        force = "--force" in sys.argv or "-f" in sys.argv
        seed_demo_data(force=force)
    elif command == "reset_live":
        import secrets
        from app.db import init_db, get_connection
        from app.auth import hash_password
        init_db()
        conn = get_connection()
        try:
            conn.execute("DELETE FROM audit_logs")
            conn.execute("DELETE FROM project_members")
            conn.execute("DELETE FROM work_logs")
            conn.execute("DELETE FROM comments")
            conn.execute("DELETE FROM strategies")
            conn.execute("DELETE FROM issues")
            conn.execute("DELETE FROM sprints")
            conn.execute("DELETE FROM projects")
            conn.execute("DELETE FROM users")
            uname = os.environ.get("ADMIN_BOOTSTRAP_USERNAME", "admin").strip().lower() or "admin"
            email = os.environ.get("ADMIN_BOOTSTRAP_EMAIL", "admin@mymitraa.com").strip()
            pwd = os.environ.get("ADMIN_BOOTSTRAP_PASSWORD", "").strip()
            if not pwd or pwd.startswith("CHANGE_ME"):
                pwd = secrets.token_urlsafe(12)
            conn.execute(
                "INSERT INTO users (username, password_hash, email, full_name, is_staff, is_superuser, is_active) VALUES (?, ?, ?, ?, 1, 1, 1)",
                (uname, hash_password(pwd), email, "System Super Admin")
            )
            print("Database reset to clean LIVE state (all demo projects, issues, logs, and demo users removed).")
            print(f"Bootstrap Super Admin created -> username: {uname} | email: {email} | password: {pwd}")
        finally:
            conn.close()
    elif command == "create_admin":
        import getpass
        from app.db import init_db, get_connection
        from app.auth import hash_password
        init_db()
        is_super = "--superadmin" in sys.argv
        uname = input("Admin username [admin]: ").strip().lower() or "admin"
        email = input("Admin email [admin@mymitraa.com]: ").strip() or "admin@mymitraa.com"
        full_name = input("Full name [System Admin]: ").strip() or "System Admin"
        pwd = getpass.getpass("Password (min 8 chars): ")
        if len(pwd) < 8:
            print("Error: Password must be at least 8 characters.")
            sys.exit(1)
        conn = get_connection()
        try:
            existing = conn.execute("SELECT id FROM users WHERE LOWER(username) = LOWER(?)", (uname,)).fetchone()
            if existing:
                conn.execute(
                    "UPDATE users SET password_hash = ?, email = ?, full_name = ?, is_staff = 1, is_superuser = ?, is_active = 1 WHERE id = ?",
                    (hash_password(pwd), email, full_name, 1 if is_super else 0, existing["id"])
                )
                print(f"Updated {'super admin' if is_super else 'admin'} user '{uname}'.")
            else:
                conn.execute(
                    "INSERT INTO users (username, password_hash, email, full_name, is_staff, is_superuser, is_active) VALUES (?, ?, ?, ?, 1, ?, 1)",
                    (uname, hash_password(pwd), email, full_name, 1 if is_super else 0)
                )
                print(f"Created {'super admin' if is_super else 'admin'} user '{uname}'.")
        finally:
            conn.close()
    elif command == "migrate":
        from app.db import init_db
        init_db()
        print("Database initialized successfully.")
    elif command == "runserver":
        import uvicorn
        prod = "--prod" in sys.argv
        if prod:
            sk = os.environ.get("SECRET_KEY", "").strip()
            if (
                not sk
                or sk.startswith("CHANGE_ME")
                or sk == "minijira-insecure-secret-key-change-in-production-123456789"
                or len(sk) < 32
            ):
                print("ERROR: Refusing to start in --prod mode without a strong SECRET_KEY (32+ chars) in environment/.env.")
                sys.exit(1)
        host = os.environ.get("HOST", "0.0.0.0" if prod else "127.0.0.1")
        port = int(os.environ.get("PORT", "8000"))
        if len(sys.argv) > 2 and not sys.argv[2].startswith("-"):
            try:
                port = int(sys.argv[2])
            except ValueError:
                pass
        print(f"Starting server on http://{host}:{port}...")
        uvicorn.run(
            "app.main:app",
            host=host,
            port=port,
            reload=not prod,
            proxy_headers=True,
            forwarded_allow_ips="*"
        )
    elif command == "test":
        import pytest
        exit_code = pytest.main(["tests", "-p", "no:cov", "-p", "no:xdist"] + sys.argv[2:])
        sys.exit(exit_code)
    else:
        print(f"Unknown command: {command}")
        print("Available commands: seed_demo, runserver, test, migrate")
        sys.exit(1)

if __name__ == "__main__":
    main()
