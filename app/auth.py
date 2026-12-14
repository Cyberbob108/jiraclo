import hashlib
import hmac
import os
import secrets
import sqlite3
from typing import Optional
from fastapi import Request, HTTPException, Depends
from fastapi.responses import RedirectResponse
from app.config import SECRET_KEY
from app.models import User

def hash_password(password: str) -> str:
    salt = secrets.token_hex(16)
    iterations = 100_000
    hash_bytes = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), iterations)
    return f"pbkdf2_sha256${iterations}${salt}${hash_bytes.hex()}"

def verify_password(password: str, hashed: str) -> bool:
    try:
        parts = hashed.split("$")
        if len(parts) != 4 or parts[0] != "pbkdf2_sha256":
            return False
        iterations = int(parts[1])
        salt = parts[2]
        expected_hash = parts[3]
        computed_hash = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), iterations).hex()
        return hmac.compare_digest(expected_hash, computed_hash)
    except Exception:
        return False

import time

SESSION_MAX_AGE_SECONDS = 7 * 24 * 3600  # 7 days

def sign_session(user_id: int, max_age: int = SESSION_MAX_AGE_SECONDS) -> str:
    expires_at = int(time.time()) + max_age
    raw = f"{user_id}:{expires_at}"
    signature = hmac.new(SECRET_KEY.encode("utf-8"), raw.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"{raw}:{signature}"

def verify_session(cookie_value: str) -> Optional[int]:
    if not cookie_value:
        return None
    parts = cookie_value.split(":")
    if len(parts) == 3:
        raw_uid, raw_exp, signature = parts
        raw = f"{raw_uid}:{raw_exp}"
        expected_sig = hmac.new(SECRET_KEY.encode("utf-8"), raw.encode("utf-8"), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(signature, expected_sig):
            return None
        try:
            if time.time() > int(raw_exp):
                return None  # Session expired
            return int(raw_uid)
        except ValueError:
            return None
    elif len(parts) == 2:
        # Backward-compatible with non-timestamped test sessions
        raw, signature = parts
        expected_sig = hmac.new(SECRET_KEY.encode("utf-8"), raw.encode("utf-8"), hashlib.sha256).hexdigest()
        if hmac.compare_digest(signature, expected_sig):
            try:
                return int(raw)
            except ValueError:
                return None
    return None

def _row_to_user(row: sqlite3.Row) -> User:
    row_dict = dict(row)
    is_sup = bool(row_dict.get("is_superuser", 0))
    return User(
        id=row_dict["id"],
        username=row_dict["username"],
        password_hash=row_dict["password_hash"],
        email=row_dict["email"],
        full_name=row_dict["full_name"],
        is_staff=bool(row_dict["is_staff"]) or is_sup,
        is_superuser=is_sup,
        is_active=bool(row_dict.get("is_active", 1)),
        created_at=row_dict["created_at"]
    )

def get_user_by_id(conn: sqlite3.Connection, user_id: int) -> Optional[User]:
    row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    if not row:
        return None
    user = _row_to_user(row)
    if not user.is_active:
        return None
    return user

def authenticate_user(conn: sqlite3.Connection, username: str, password: str) -> Optional[User]:
    identifier = username.strip()
    if not identifier:
        return None
    row = conn.execute(
        "SELECT * FROM users WHERE LOWER(username) = LOWER(?) OR (email != '' AND LOWER(email) = LOWER(?))",
        (identifier, identifier)
    ).fetchone()
    if not row:
        return None
    user = _row_to_user(row)
    if not user.is_active:
        return None
    if verify_password(password, user.password_hash):
        return user
    return None
