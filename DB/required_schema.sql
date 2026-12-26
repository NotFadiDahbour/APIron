-- Tables/columns that v1 (and later v2) need in YOUR existing SQLite DB.
-- Structure only, NO data. Run only the parts your DB is missing.
-- Names must match the constants at the top of v1_vulnerable.py (or edit them there).

CREATE TABLE IF NOT EXISTS users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    username      TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,          -- v1 expects an MD5 hex string
    role          TEXT NOT NULL           -- 'student' or 'admin'
);

CREATE TABLE IF NOT EXISTS students (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id   INTEGER NOT NULL REFERENCES users(id),
    full_name TEXT,
    email     TEXT,
    major     TEXT
);

CREATE TABLE IF NOT EXISTS records (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    student_id  INTEGER NOT NULL REFERENCES students(id),
    course_name TEXT,
    grade       INTEGER,
    semester    TEXT
);

-- If a table exists but lacks a column, add it, for example:
-- ALTER TABLE students ADD COLUMN major TEXT;
