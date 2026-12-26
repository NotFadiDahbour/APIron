import os
import re
import time
import logging
import sqlite3
from datetime import datetime, timedelta, timezone
import jwt
from flask import Flask, request, jsonify, g
from werkzeug.security import check_password_hash, generate_password_hash
from functools import wraps
from pathlib import Path

DB_NAME = os.environ.get("LMS_DB", "DB/LMS.db")

USERS, U_ID, U_NAME, U_ROLE = "users", "id", "username", "role"
U_PASS2 = "password_hash_v2"    # salted hash column used by v2 (v1 keeps its MD5 column)
STUDENTS, S_ID, S_USER, S_FULL, S_EMAIL, S_MAJOR = "students", "id", "user_id", "full_name", "email", "major"
RECORDS, R_ID, R_STUDENT, R_COURSE, R_GRADE, R_SEM = "records", "id", "student_id", "course_name", "grade", "semester"

# SEC-04 getting the signing secret from the environment not from the source code
JWT_SECRET = os.environ.get("JWT_SECRET", "")
JWT_ALG = "HS256"
TOKEN_TTL_MIN = 30

CERT_FILE = os.environ.get("TLS_CERT", "cert.pem")
KEY_FILE = os.environ.get("TLS_KEY", "key.pem")
LOG_FILE = os.environ.get("V2_LOG", "v2_security.log")
PORT = 5443

MAX_FAILS, LOCK_SECONDS = 5, 300    # simple brute-force protection
USERNAME_RE = re.compile(r"^[\w.@-]{1,64}$")
SEARCH_RE = re.compile(r"^[\w\s.@-]{0,50}$")
EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]+\.[^@\s]+$")

# Used to make unknown usernames cost the same time as wrong passwords
DUMMY_HASH = generate_password_hash("dummy-password-for-timing")

app = Flask(__name__)
failed_attempts = {}    # (ip, username) -> [timestamps]


# SEC-06 Security logging 
logger = logging.getLogger("security")
logger.setLevel(logging.INFO)
_fmt = logging.Formatter("%(asctime)s | %(levelname)s | %(message)s")
for _h in (logging.FileHandler(LOG_FILE, encoding="utf-8"), logging.StreamHandler()):
    _h.setFormatter(_fmt)
    logger.addHandler(_h)

def clean(value):
    """Shorten and strip line breaks so attacker input cannot forge log lines."""
    return str(value)[:60].replace("\n", " ").replace("\r", " ")

def log_event(event, detail="", level=logging.WARNING):
    user = getattr(g, "user", None)
    who = f"user_id={user['id']}" if user else "anonymous"
    logger.log(level, "%s | %s | ip=%s | %s %s | %s",
               event, who, request.remote_addr, request.method, request.path, clean(detail))

# DB Connection
def connect_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_NAME)
        g.db.row_factory = sqlite3.Row
    return g.db

# Terminate DB connection when application context (each request processing) ends
@app.teardown_appcontext
def close_db(_exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()

# SEC-04 SEC-02 Authentication by token so every route except /login needs a valid token so its denied by default
PUBLIC_ENDPOINTS = {"login"}

def deny(status, public_message, reason):
    log_event("ACCESS_DENIED", reason)
    return jsonify(error=public_message), status

@app.before_request
def authenticate_everything():
    if request.endpoint is None or request.endpoint in PUBLIC_ENDPOINTS:
        return None
    header = request.headers.get("Authorization", "")
    if not header.startswith("Bearer "):
        return deny(401, "authentication required", "missing token")
    try:
        claims = jwt.decode(header[7:], JWT_SECRET, algorithms=[JWT_ALG],
                            options={"require": ["exp", "sub"]})
        user_id = int(claims["sub"])
    except jwt.ExpiredSignatureError:
        return deny(401, "token expired", "expired token")
    except (jwt.InvalidTokenError, ValueError):
        return deny(401, "invalid token", "tampered or invalid token")
    # Role is read from the DB not from the client
    row = connect_db().execute(
        f"SELECT {U_ID},{U_NAME},{U_ROLE} FROM {USERS} WHERE {U_ID} = ?", (user_id,)).fetchone()
    if not row:
        return deny(401, "invalid token", "token for unknown user")
    g.user = {"id": row[U_ID], "username": row[U_NAME], "role": row[U_ROLE]}
    return None

# SEC-02 role check on every administrator function
def admin_only(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if g.user["role"] != "admin":
            return deny(403, "forbidden", "admin function called by non-admin")
        return fn(*args, **kwargs)
    return wrapper
# SEC-01 owner or administrator can access information only 
def may_access_student(student_id):
    if g.user["role"] == "admin":
        return True
    row = connect_db().execute(
        f"SELECT 1 FROM {STUDENTS} WHERE {S_ID} = ? AND {S_USER} = ?",
        (student_id, g.user["id"])).fetchone()
    return row is not None

# FR-01  Login
def too_many_failures(key):
    now = time.time()
    recent = [t for t in failed_attempts.get(key, []) if now - t < LOCK_SECONDS]
    failed_attempts[key] = recent
    return len(recent) >= MAX_FAILS

@app.post("/login")
def login():
    data = request.get_json(silent=True) or {}
    username, password = data.get("username"), data.get("password")
    # SEC-03 type and format validation so login route rejecting unsafe input 
    if (not isinstance(username, str) or not isinstance(password, str)
            or not USERNAME_RE.match(username) or not (1 <= len(password) <= 128)):
        log_event("LOGIN_FAILED", f"rejected input for username={clean(username)}")
        return jsonify(error="invalid request"), 400

    key = (request.remote_addr, username)
    if too_many_failures(key):
        log_event("LOGIN_BLOCKED", f"too many attempts username={clean(username)}")
        return jsonify(error="too many attempts, try later"), 429

    # SEC-03 parameterized query
    row = connect_db().execute(
        f"SELECT {U_ID},{U_NAME},{U_ROLE},{U_PASS2} FROM {USERS} WHERE {U_NAME} = ?",
        (username,)).fetchone()

    # SEC-04 salted hash check also its work whether the user exists or not
    stored = row[U_PASS2] if row and row[U_PASS2] else DUMMY_HASH
    valid = check_password_hash(stored, password) and row is not None and bool(row[U_PASS2])

    if not valid:
        failed_attempts.setdefault(key, []).append(time.time())
        log_event("LOGIN_FAILED", f"username={clean(username)}")
        return jsonify(error="invalid credentials"), 401   # same message for both cases

    failed_attempts.pop(key, None)
    now = datetime.now(timezone.utc)
    token = jwt.encode(
        {"sub": str(row[U_ID]), "iat": now, "exp": now + timedelta(minutes=TOKEN_TTL_MIN)},
        JWT_SECRET, algorithm=JWT_ALG)    # SEC-04 signed + expiring
    logger.info("LOGIN_OK | user_id=%s | ip=%s", row[U_ID], request.remote_addr)
    return jsonify(token=token, role=row[U_ROLE], expires_in_minutes=TOKEN_TTL_MIN)

# FR-02  Student views only own profile and records
@app.get("/students/<int:student_id>")
def student_profile(student_id):
    if not may_access_student(student_id):     # SEC-01
        return deny(403, "forbidden", f"student {student_id} not owned by caller")
    # SEC-04 explicit columns and the password hash can never be returned
    row = connect_db().execute(
        f"SELECT s.{S_ID}, s.{S_FULL}, s.{S_EMAIL}, s.{S_MAJOR}, u.{U_NAME} "
        f"FROM {STUDENTS} s JOIN {USERS} u ON u.{U_ID} = s.{S_USER} WHERE s.{S_ID} = ?",
        (student_id,)).fetchone()
    if not row:
        return jsonify(error="student not found"), 404
    return jsonify(dict(row))

@app.get("/students/<int:student_id>/records")
def student_records(student_id):
    if not may_access_student(student_id):      # SEC-01
        return deny(403, "forbidden", f"records of student {student_id} not owned by caller")
    rows = connect_db().execute(
        f"SELECT {R_ID},{R_COURSE},{R_GRADE},{R_SEM} FROM {RECORDS} WHERE {R_STUDENT} = ?",
        (student_id,)).fetchall()
    return jsonify([dict(r) for r in rows])

# FR-04  Search -- reject unsafe input , parameterized , user only find themselve
@app.get("/students/search")
def search_students():
    q = request.args.get("q", "")
    if not SEARCH_RE.match(q):
        log_event("INPUT_REJECTED", f"search q={clean(q)}")
        return jsonify(error="invalid search text"), 400
    sql = (f"SELECT {S_ID},{S_FULL},{S_EMAIL},{S_MAJOR} FROM {STUDENTS} "
           f"WHERE {S_FULL} LIKE ?")
    params = [f"%{q}%"]
    if g.user["role"] != "admin":
        sql += f" AND {S_USER} = ?"
        params.append(g.user["id"])
    rows = connect_db().execute(sql, params).fetchall()
    return jsonify([dict(r) for r in rows])

# FR-03  Administrator functions
@app.get("/admin/students")
@admin_only
def admin_list_students():
    rows = connect_db().execute(
        f"SELECT s.{S_ID}, s.{S_FULL}, s.{S_EMAIL}, s.{S_MAJOR}, u.{U_NAME}, u.{U_ROLE} "
        f"FROM {STUDENTS} s JOIN {USERS} u ON u.{U_ID} = s.{S_USER}").fetchall()
    return jsonify([dict(r) for r in rows])


@app.put("/admin/students/<int:student_id>")
@admin_only
def admin_update_student(student_id):
    data = request.get_json(silent=True) or {}
    updates = {}
    for field, col in (("full_name", S_FULL), ("email", S_EMAIL), ("major", S_MAJOR)):
        if field in data:
            val = data[field]
            if not isinstance(val, str) or not (1 <= len(val) <= 100):
                return jsonify(error=f"invalid {field}"), 400
            if field == "email" and not EMAIL_RE.match(val):
                return jsonify(error="invalid email"), 400
            updates[col] = val
    if not updates:
        return jsonify(error="no valid fields to update"), 400
    db = connect_db()
    if not db.execute(f"SELECT 1 FROM {STUDENTS} WHERE {S_ID} = ?", (student_id,)).fetchone():
        return jsonify(error="student not found"), 404
    for col, val in updates.items():    # col names come from the code not from the client
        db.execute(f"UPDATE {STUDENTS} SET {col} = ? WHERE {S_ID} = ?", (val, student_id))
    db.commit()
    log_event("ADMIN_ACTION", f"updated student {student_id}", logging.INFO)
    return jsonify(message="student updated")

@app.delete("/admin/students/<int:student_id>")
@admin_only
def admin_delete_student(student_id):
    db = connect_db()
    if not db.execute(f"SELECT 1 FROM {STUDENTS} WHERE {S_ID} = ?", (student_id,)).fetchone():
        return jsonify(error="student not found"), 404
    db.execute(f"DELETE FROM {RECORDS} WHERE {R_STUDENT} = ?", (student_id,))
    db.execute(f"DELETE FROM {STUDENTS} WHERE {S_ID} = ?", (student_id,))
    db.commit()
    log_event("ADMIN_ACTION", f"deleted student {student_id}", logging.INFO)
    return jsonify(message="student deleted")

# Generic errors and headers so no internal details leaked
@app.errorhandler(404)
def not_found(_e):
    return jsonify(error="not found"), 404


@app.errorhandler(405)
def bad_method(_e):
    return jsonify(error="method not allowed"), 405


@app.errorhandler(Exception)
def server_error(exc):
    logger.error("SERVER_ERROR | %s | %s", request.path, type(exc).__name__)
    return jsonify(error="internal server error"), 500


@app.after_request
def secure_headers(resp):
    resp.headers["Cache-Control"] = "no-store"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    return resp


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=PORT, ssl_context=(CERT_FILE, KEY_FILE), debug=False)