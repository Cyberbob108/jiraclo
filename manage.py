#!/usr/bin/env python
import sys
import os

def main():
    base_dir = os.path.dirname(os.path.abspath(__file__))
    if base_dir not in sys.path:
        sys.path.insert(0, base_dir)
    os.chdir(base_dir)

    if len(sys.argv) < 2:
        print("Usage: python manage.py [seed_demo|runserver|test|migrate]")
        sys.exit(1)

    command = sys.argv[1]

    if command == "seed_demo":
        from app.seed import seed_demo_data
        force = "--force" in sys.argv or "-f" in sys.argv
        seed_demo_data(force=force)
    elif command == "migrate":
        from app.db import init_db
        init_db()
        print("Database initialized successfully.")
    elif command == "runserver":
        import uvicorn
        prod = "--prod" in sys.argv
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
