import os
import base64
import hashlib
import sqlite3
from functools import wraps
from flask import Flask, request, jsonify, g

# Table and column names.
USERS, U_ID, U_NAME, U_PASS, U_ROLE = "users", "id", "username", "password_hash", "role"
STUDENTS, S_ID, S_USER, S_FULL, S_EMAIL, S_MAJOR = "students", "id", "user_id", "full_name", "email", "major"
RECORDS, R_ID, R_STUDENT, R_COURSE, R_GRADE, R_SEM = "records", "id", "student_id", "course_name", "grade", "semester"

DB_NAME = os.environ.get("LMS_DB", "DB/LMS.db")

app = Flask(__name__)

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

# Unsalted MD5
def md5(text):
    return hashlib.md5(text.encode()).hexdigest()

# Verbose DB errors
def sql_error(exc, query):
    return jsonify(error=str(exc), query=query), 500

# Token = base64("id:username:role"): no signature, no expiry
def make_token(user_id, username, role):
    return base64.b64encode(f"{user_id}:{username}:{role}".encode()).decode()

# Reading token
def read_token():
    header = request.headers.get("Authorization", "")
    if not header.startswith("Bearer "):
        return None
    try:
        uid, username, role = base64.b64decode(header[7:]).decode().split(":")
        return {"id": int(uid), "username": username, "role": role}
    except Exception:
        return None

# Check the token to run the function or not
def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        user = read_token()
        if not user:
            return jsonify(error="authentication required"), 401
        g.user = user
        return fn(*args, **kwargs)
    return wrapper


# FR-01  Login -- without validation , Rate limiting and lockout
@app.post("/login")
def login():
    data = request.get_json(force=True, silent=True) or {}
    username = data.get("username", "")
    password = data.get("password", "")

    query = (f"SELECT {U_ID},{U_NAME},{U_ROLE} FROM {USERS} "
             f"WHERE {U_NAME}='{username}' AND {U_PASS}='{md5(password)}'")
    try:
        row = connect_db().execute(query).fetchone()
    except Exception as exc:
        return sql_error(exc, query)

    if not row:
        return jsonify(error="invalid credentials"), 401
    token = make_token(row[U_ID], row[U_NAME], row[U_ROLE])
    return jsonify(token=token, role=row[U_ROLE])


# FR-02  Student views profile and records -- no check that student_id belongs to the logged-in user and leaks the password hash in the response
@app.get("/students/<int:student_id>")
@login_required
def student_profile(student_id):
    row = connect_db().execute(
        f"SELECT s.*, u.{U_NAME}, u.{U_PASS}, u.{U_ROLE} "
        f"FROM {STUDENTS} s JOIN {USERS} u ON u.{U_ID} = s.{S_USER} "
        f"WHERE s.{S_ID} = ?", (student_id,)).fetchone()
    if not row:
        return jsonify(error="student not found"), 404
    return jsonify(dict(row))

# Logged-in user can read any student grades by changing the ID
@app.get("/students/<int:student_id>/records")
@login_required
def student_records(student_id):
    rows = connect_db().execute(
        f"SELECT * FROM {RECORDS} WHERE {R_STUDENT} = ?", (student_id,)).fetchall()
    return jsonify([dict(r) for r in rows])


# FR-04  Search -- searches for students by part of the full name and returns the matches as JSON
@app.get("/students/search")
@login_required
def search_students():
    q = request.args.get("q", "")
    query = (f"SELECT {S_ID},{S_FULL},{S_EMAIL},{S_MAJOR} FROM {STUDENTS} "
             f"WHERE {S_FULL} LIKE '%{q}%'")
    try:
        rows = connect_db().execute(query).fetchall()
    except Exception as exc:
        return sql_error(exc, query)
    return jsonify([dict(r) for r in rows])


# FR-03  Administrator functions -- no role check
@app.get("/admin/students")
@login_required
def admin_list_students():
    rows = connect_db().execute(
        f"SELECT s.*, u.{U_NAME}, u.{U_PASS}, u.{U_ROLE} "
        f"FROM {STUDENTS} s JOIN {USERS} u ON u.{U_ID} = s.{S_USER}").fetchall()
    return jsonify([dict(r) for r in rows])

@app.put("/admin/students/<int:student_id>")
@login_required
def admin_update_student(student_id):
    data = request.get_json(force=True, silent=True) or {}
    db = connect_db()
    for field, col in (("full_name", S_FULL), ("email", S_EMAIL), ("major", S_MAJOR)):
        if field in data:
            db.execute(f"UPDATE {STUDENTS} SET {col} = ? WHERE {S_ID} = ?",
                       (data[field], student_id))
    db.commit()
    return jsonify(message="student updated")

@app.delete("/admin/students/<int:student_id>")
@login_required
def admin_delete_student(student_id):
    db = connect_db()
    db.execute(f"DELETE FROM {RECORDS} WHERE {R_STUDENT} = ?", (student_id,))
    db.execute(f"DELETE FROM {STUDENTS} WHERE {S_ID} = ?", (student_id,))
    db.commit()
    return jsonify(message="student deleted")

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
