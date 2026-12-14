from datetime import date, timedelta
from app.db import get_connection, init_db
from app.auth import hash_password
from app.services import create_project, create_issue, create_work_log, grant_project_access

def seed_demo_data(db_path=None, force=False) -> None:
    init_db(db_path)
    conn = get_connection(db_path)
    try:
        if force:
            conn.execute("DELETE FROM audit_logs")
            conn.execute("DELETE FROM project_members")
            conn.execute("DELETE FROM work_logs")
            conn.execute("DELETE FROM comments")
            conn.execute("DELETE FROM strategies")
            conn.execute("DELETE FROM issues")
            conn.execute("DELETE FROM sprints")
            conn.execute("DELETE FROM projects")
            conn.execute("DELETE FROM users")
        else:
            # Check if ENTLP already seeded
            existing_entlp = conn.execute("SELECT COUNT(*) as count FROM projects WHERE key = 'ENTLP'").fetchone()["count"]
            if existing_entlp > 0:
                print("Database already contains ENTLP demo data. Skipping demo seeding.")
                return


        print("Seeding demo data...")
        # 1 Super Admin, 1 Admin (Venkatesh), and Members (Pritish, Jatin, Priyanshu)
        pw = hash_password("password123")
        users_to_create = [
            ("admin", pw, "admin@mymitraa.com", "System Super Admin", 1, 1),
            ("venkatesh", pw, "venkatesh@mymitraa.com", "Venkatesh", 1, 0),
            ("pritish", pw, "pritish@mymitraa.com", "Pritish", 0, 0),
            ("jatin", pw, "jatin@mymitraa.com", "Jatin", 0, 0),
            ("priyanshu", pw, "priyanshu@mymitraa.com", "Priyanshu", 0, 0),
        ]
        for username, password_hash, email, full_name, is_staff, is_superuser in users_to_create:
            conn.execute(
                "INSERT INTO users (username, password_hash, email, full_name, is_staff, is_superuser) VALUES (?, ?, ?, ?, ?, ?)",
                (username, password_hash, email, full_name, is_staff, is_superuser)
            )

        admin_id = conn.execute("SELECT id FROM users WHERE username = 'admin'").fetchone()["id"]
        venkatesh_id = conn.execute("SELECT id FROM users WHERE username = 'venkatesh'").fetchone()["id"]
        pritish_id = conn.execute("SELECT id FROM users WHERE username = 'pritish'").fetchone()["id"]
        jatin_id = conn.execute("SELECT id FROM users WHERE username = 'jatin'").fetchone()["id"]
        priyanshu_id = conn.execute("SELECT id FROM users WHERE username = 'priyanshu'").fetchone()["id"]

        # 2 Projects: WEB and OPS
        web_project = create_project(conn, "WEB", "Customer Portal", "Main customer-facing web application")
        ops_project = create_project(conn, "OPS", "Platform Ops", "Internal infrastructure and DevOps automation")

        today = date.today()
        # Find current week Monday
        this_monday = today - timedelta(days=today.weekday())
        # Last week Monday
        last_monday = this_monday - timedelta(days=7)

        # WEB Project Issues
        # WEB-1: Epic
        epic_web = create_issue(
            conn, web_project.id, "epic", "User Authentication & Onboarding",
            "Complete overhaul of user authentication and account creation",
            status="in_progress", priority="high", assignee_id=pritish_id, reporter_id=admin_id,
            due_date=(today + timedelta(days=14)).isoformat(), estimate_hours=40.0
        )
        # WEB-2: Story under Epic
        story_web = create_issue(
            conn, web_project.id, "story", "User Sign Up & Email Verification",
            "Enable users to sign up with email and verify their address",
            parent_id=epic_web.id, status="done", priority="high", assignee_id=pritish_id, reporter_id=admin_id,
            due_date=(today - timedelta(days=2)).isoformat(), estimate_hours=16.0
        )
        # WEB-3: Subtask under Story
        subtask1_web = create_issue(
            conn, web_project.id, "subtask", "Create registration form with validation",
            "Responsive form using modern stylesheet",
            parent_id=story_web.id, status="done", priority="medium", assignee_id=pritish_id, reporter_id=pritish_id,
            due_date=(today - timedelta(days=3)).isoformat(), estimate_hours=4.0
        )
        # WEB-4: Subtask under Story
        subtask2_web = create_issue(
            conn, web_project.id, "subtask", "Configure transactional email verification sender",
            "Setup SMTP verification token generation",
            parent_id=story_web.id, status="done", priority="medium", assignee_id=jatin_id, reporter_id=pritish_id,
            due_date=(today - timedelta(days=2)).isoformat(), estimate_hours=4.0
        )
        # WEB-5: Task under Epic
        task_web = create_issue(
            conn, web_project.id, "task", "OAuth Google Login Integration",
            "Add Google Sign-In button and token exchange",
            parent_id=epic_web.id, status="in_progress", priority="medium", assignee_id=priyanshu_id, reporter_id=admin_id,
            due_date=(today + timedelta(days=3)).isoformat(), estimate_hours=12.0
        )
        # WEB-6: Subtask under Task
        subtask3_web = create_issue(
            conn, web_project.id, "subtask", "Set up Google Developer Console credentials",
            "Register OAuth2 application credentials",
            parent_id=task_web.id, status="in_progress", priority="low", assignee_id=priyanshu_id, reporter_id=priyanshu_id,
            due_date=(today + timedelta(days=1)).isoformat(), estimate_hours=2.0
        )
        # WEB-7: Second Epic
        epic2_web = create_issue(
            conn, web_project.id, "epic", "Billing & Subscriptions Integration",
            "Subscription plans and billing portal",
            status="todo", priority="high", assignee_id=venkatesh_id, reporter_id=admin_id,
            due_date=(today + timedelta(days=30)).isoformat(), estimate_hours=60.0
        )
        # WEB-8: Story under Epic 2
        create_issue(
            conn, web_project.id, "story", "Stripe Checkout Flow Integration",
            "Embed Stripe checkout sessions",
            parent_id=epic2_web.id, status="todo", priority="high", assignee_id=venkatesh_id, reporter_id=admin_id,
            due_date=(today + timedelta(days=20)).isoformat(), estimate_hours=20.0
        )

        # OPS Project Issues
        # OPS-1: Epic
        epic_ops = create_issue(
            conn, ops_project.id, "epic", "Cloud Platform & Kubernetes Staging",
            "Migrate workloads to managed Kubernetes cluster",
            status="in_progress", priority="high", assignee_id=jatin_id, reporter_id=admin_id,
            due_date=(today + timedelta(days=10)).isoformat(), estimate_hours=50.0
        )
        # OPS-2: Task under Epic
        task_ops = create_issue(
            conn, ops_project.id, "task", "Setup Kubernetes staging cluster manifests",
            "Write Helm charts and namespace isolation",
            parent_id=epic_ops.id, status="done", priority="high", assignee_id=jatin_id, reporter_id=admin_id,
            due_date=(today - timedelta(days=1)).isoformat(), estimate_hours=15.0
        )
        # OPS-3: Subtask under Task
        subtask_ops = create_issue(
            conn, ops_project.id, "subtask", "Configure Helm values and ingress secrets",
            "Configure ingress rules and TLS secrets",
            parent_id=task_ops.id, status="done", priority="medium", assignee_id=jatin_id, reporter_id=jatin_id,
            due_date=(today - timedelta(days=1)).isoformat(), estimate_hours=4.0
        )
        # OPS-4: Stand-alone Task (no parent)
        create_issue(
            conn, ops_project.id, "task", "Stand-alone SSL certificate renewal",
            "Renew wildcard certificate before expiry",
            parent_id=None, status="done", priority="low", assignee_id=venkatesh_id, reporter_id=admin_id,
            due_date=(today - timedelta(days=4)).isoformat(), estimate_hours=2.0
        )
        # OPS-5: Unassigned open issue
        create_issue(
            conn, ops_project.id, "task", "Investigate redis memory leak in staging",
            "Investigate slow memory creep observed on staging workers",
            parent_id=None, status="todo", priority="high", assignee_id=None, reporter_id=jatin_id,
            due_date=(today - timedelta(days=1)).isoformat(), estimate_hours=6.0
        )

        # Work Logs
        # This week work logs:
        # Pritish logged 2.5h on WEB-3 (subtask)
        create_work_log(conn, subtask1_web.id, pritish_id, (this_monday + timedelta(days=1)).isoformat(), 2.5, "Implemented registration form fields and validation rules")
        # Jatin logged 3.0h on WEB-4 (subtask)
        create_work_log(conn, subtask2_web.id, jatin_id, (this_monday + timedelta(days=2)).isoformat(), 3.0, "Wired verification token generation and dispatch")
        # Priyanshu logged 1.5h on WEB-6 (subtask)
        create_work_log(conn, subtask3_web.id, priyanshu_id, (this_monday + timedelta(days=2)).isoformat(), 1.5, "Generated API credentials in cloud console")
        # Jatin logged 4.0h on OPS-3 (subtask)
        create_work_log(conn, subtask_ops.id, jatin_id, (this_monday + timedelta(days=1)).isoformat(), 4.0, "Drafted ingress manifests and tested staging certs")

        # Last week work logs:
        # Pritish logged 5.0h last week
        create_work_log(conn, story_web.id, pritish_id, (last_monday + timedelta(days=2)).isoformat(), 5.0, "Designed initial auth flow wireframes")
        # Jatin logged 6.0h last week
        create_work_log(conn, task_ops.id, jatin_id, (last_monday + timedelta(days=3)).isoformat(), 6.0, "Benchmarked cluster network throughput")
        # Venkatesh logged 2.0h last week
        create_work_log(conn, epic2_web.id, venkatesh_id, (last_monday + timedelta(days=4)).isoformat(), 2.0, "Researched Stripe subscriptions pricing matrix")

        # 3. ENTLP Project (ENT Location Platforms Common Project - Exact match from screenshots!)
        from app.services import create_sprint, create_comment, create_strategy
        entlp_project = create_project(conn, "ENTLP", "ENT Location Platforms Common Project", "ARCHIVE_Seahawks_vMLC1x Location Platform core QA & services")
        
        # Sprints for ENTLP matching Screenshot 1
        s1 = create_sprint(conn, entlp_project.id, "QA cMLC 2026-10-20", "Sprint 1 validation", "2026-10-06", "2026-10-20")
        conn.execute("UPDATE sprints SET is_completed = 1 WHERE id = ?", (s1.id,))
        s2 = create_sprint(conn, entlp_project.id, "QA cMLC 2026-11-03", "Sprint 2 regression", "2026-10-21", "2026-11-03")
        conn.execute("UPDATE sprints SET is_completed = 1 WHERE id = ?", (s2.id,))
        s3 = create_sprint(conn, entlp_project.id, "QA cMLC 2026-11-17", "Sprint 3 integration", "2026-11-04", "2026-11-17")
        conn.execute("UPDATE sprints SET is_completed = 1 WHERE id = ?", (s3.id,))
        s4 = create_sprint(conn, entlp_project.id, "QA cMLC 2026-12-01", "Sprint 4 cMLC 4.6.0 release candidate", "2026-11-18", "2026-11-30")
        conn.execute("UPDATE sprints SET is_active = 1 WHERE id = ?", (s4.id,))

        # ENTLP Epic: Platform AON Delivery
        entlp_epic = create_issue(
            conn, entlp_project.id, "epic", "Platform AON Infrastructure & QA",
            "Platform AON QA and enterprise release testing",
            status="in_progress", priority="major", assignee_id=venkatesh_id, reporter_id=venkatesh_id,
            estimate_hours=120.0, remaining_hours=70.0
        )

        # Primary Story from Screenshots: ENTLP-8455 (Platform AON QA - Venkatesh M)
        # Fast-forward issue number to 8455 for exact key match
        conn.execute("UPDATE projects SET next_issue_number = 8455 WHERE id = ?", (entlp_project.id,))
        entlp_story = create_issue(
            conn, entlp_project.id, "story", "Platform AON QA - Venkatesh M",
            "QA verification and test automation for Platform AON modules.",
            parent_id=entlp_epic.id,
            status="open",
            priority="major",
            assignee_id=venkatesh_id,
            reporter_id=venkatesh_id,
            estimate_hours=51.0,
            remaining_hours=60.0,
            resolution="Unresolved",
            labels="QA",
            fix_version="cMLC_4.6.0",
            security_level="Unrestricted Access",
            sprint_id=s4.id
        )
        conn.execute("UPDATE issues SET watchers = 2, votes = 0 WHERE id = ?", (entlp_story.id,))

        # Subtasks under ENTLP-8455
        sub1 = create_issue(
            conn, entlp_project.id, "subtask", "Automate smoke tests for AON endpoints",
            "Develop Cypress and PyTest automated suites for AON endpoints",
            parent_id=entlp_story.id,
            status="in_progress",
            priority="major",
            assignee_id=venkatesh_id,
            reporter_id=venkatesh_id,
            estimate_hours=20.0,
            remaining_hours=12.0
        )
        sub2 = create_issue(
            conn, entlp_project.id, "subtask", "Regression execution on cMLC build 4.6.0",
            "Execute test matrix across all staging environments",
            parent_id=entlp_story.id,
            status="done",
            priority="medium",
            assignee_id=pritish_id,
            reporter_id=venkatesh_id,
            estimate_hours=16.0,
            remaining_hours=0.0
        )
        # Bug under ENTLP
        create_issue(
            conn, entlp_project.id, "bug", "AON payload latency spike on high throughput",
            "Observed 450ms latency spike when processing over 1200 concurrent geofence requests",
            parent_id=entlp_epic.id,
            status="open",
            priority="critical",
            assignee_id=jatin_id,
            reporter_id=priyanshu_id,
            estimate_hours=10.0,
            remaining_hours=10.0,
            labels="QA,Perf"
        )

        # Work logs on ENTLP-8455: Total 98h logged (matching Screenshot 1: Estimated 51h, Remaining 60h, Logged 98h!)
        create_work_log(conn, entlp_story.id, venkatesh_id, (today - timedelta(days=7)).isoformat(), 24.0, "Initial test case design and environment configuration")
        create_work_log(conn, entlp_story.id, venkatesh_id, (today - timedelta(days=5)).isoformat(), 24.0, "End-to-end workflow validation on build 4.6.0-rc1")
        create_work_log(conn, entlp_story.id, venkatesh_id, (today - timedelta(days=3)).isoformat(), 24.0, "Load and performance testing on AON endpoints")
        create_work_log(conn, entlp_story.id, venkatesh_id, (today - timedelta(days=1)).isoformat(), 24.0, "Defect triage and re-testing with dev team")
        create_work_log(conn, entlp_story.id, venkatesh_id, today.isoformat(), 2.0, "Weekly sprint test sign-off meeting")

        # Comment on ENTLP-8455
        create_comment(conn, entlp_story.id, pritish_id, "Please verify fixes in build 4.6.0-rc2 before the release cut.")

        # Strategy Goal for Plans module
        create_strategy(
            conn, entlp_project.id,
            "Platform AON Quality & 99.99% Availability Assurance",
            "Establish comprehensive automated regression test suite and ensure zero blocker defects for cMLC 4.6.0 release.",
            "Q4 2026",
            venkatesh_id
        )
        create_strategy(
            conn, web_project.id,
            "Modern User Onboarding & Subscription Experience",
            "Deliver unified customer self-service billing and OAuth authentication across web clients.",
            "Q4 2026",
            pritish_id
        )

        print("Demo data seeded successfully:")
        print("Users: admin, venkatesh, pritish, jatin, priyanshu (password: password123)")
        print("Projects: ENTLP (ENT Location Platforms Common Project), WEB (Customer Portal), OPS (Platform Ops)")
    finally:
        conn.close()
