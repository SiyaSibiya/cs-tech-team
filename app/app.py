import os
import re
import secrets
import shutil
import sqlite3
import time
from functools import wraps
import csv
import io
from flask import Response

import psutil
from flask import (Flask, g, render_template, request, redirect,
                   url_for, session, flash, abort, jsonify)
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
DB_PATH = os.environ.get("DB_PATH", "/data/app.db")

app.secret_key = os.environ.get("SECRET_KEY")
if not app.secret_key:
    raise RuntimeError("SECRET_KEY environment variable is required")

app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    MAX_CONTENT_LENGTH=16 * 1024,
)
MAX_LOGS_PER_USER = 5
STATUSES = ["Operational", "Degraded", "Down", "Resolved"]
USERNAME_RE = re.compile(r"^[A-Za-z0-9_]{3,32}$")

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    username      TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_hash TEXT NOT NULL,
    role          TEXT NOT NULL DEFAULT 'user' CHECK (role IN ('user', 'admin')),
    is_locked     INTEGER NOT NULL DEFAULT 0,
    created_at    TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS logs (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id      INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    service_name TEXT NOT NULL,
    status       TEXT NOT NULL,
    description  TEXT NOT NULL,
    is_flagged   INTEGER NOT NULL DEFAULT 0,
    created_at   TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS login_attempts (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    username     TEXT NOT NULL COLLATE NOCASE,
    ip           TEXT NOT NULL,
    attempted_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_attempts ON login_attempts(username, attempted_at);
CREATE TABLE IF NOT EXISTS audit (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    admin_id   INTEGER REFERENCES users(id) ON DELETE SET NULL,
    admin_name TEXT NOT NULL,
    action     TEXT NOT NULL,
    detail     TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
"""


# ---------- database ----------

def connect():
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def get_db():
    if "db" not in g:
        g.db = connect()
    return g.db


@app.teardown_appcontext
def close_db(exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    conn = connect()
    conn.executescript(SCHEMA)

    has_admin = conn.execute("SELECT 1 FROM users WHERE role = 'admin'").fetchone()
    if not has_admin:
        name = os.environ.get("ADMIN_USERNAME", "admin")
        password = os.environ.get("ADMIN_PASSWORD")
        if not password:
            raise RuntimeError(
                "ADMIN_PASSWORD is required when creating the initial administrator"
            )
        try:
            conn.execute(
                "INSERT INTO users (username, password_hash, role) VALUES (?, ?, 'admin')",
                (name, generate_password_hash(password, method="pbkdf2:sha256")))
            conn.commit()
        except sqlite3.IntegrityError:
            pass
    conn.close()


init_db()


# ---------- auth ----------

@app.before_request
def before_request():
    g.nonce = secrets.token_urlsafe(16)
    g.user = None
    user_id = session.get("user_id")
    if user_id is not None:
        g.user = get_db().execute(
            "SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()

    if request.method == "POST":
        token = request.form.get("csrf_token", "")
        expected = session.get("csrf_token", "")
        if not token or not secrets.compare_digest(token.encode(), expected.encode()):
            abort(400, "Invalid CSRF token")


@app.context_processor
def template_vars():
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_hex(16)
    return {"csrf_token": session["csrf_token"], "current_user": g.user, "nonce": g.nonce}


@app.after_request
def security_headers(resp):
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self' 'nonce-%s'; style-src 'self'; "
        "frame-ancestors 'none'; form-action 'self'; base-uri 'none'" % getattr(g, "nonce", ""))
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "same-origin"
    return resp


def login_required(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        if g.user is None:
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapper


def admin_required(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        if g.user is None:
            return redirect(url_for("login"))
        if g.user["role"] != "admin":
            abort(403)
        return view(*args, **kwargs)
    return wrapper

def audit(db, action, detail):
    db.execute(
        "INSERT INTO audit (admin_id, admin_name, action, detail) VALUES (?, ?, ?, ?)",
        (g.user["id"], g.user["username"], action, detail))

@app.route("/")
def index():
    return redirect(url_for("dashboard" if g.user else "login"))


@app.route("/health")
def health():
    return {"status": "ok"}


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        confirm = request.form.get("confirm", "")

        if not USERNAME_RE.match(username):
            flash("Username must be 3-32 characters: letters, numbers, underscore.", "error")
        elif len(password) < 8:
            flash("Password must be at least 8 characters.", "error")
        elif password != confirm:
            flash("Passwords do not match.", "error")
        else:
            try:
                db = get_db()
                db.execute(
                    "INSERT INTO users (username, password_hash) VALUES (?, ?)",
                    (username, generate_password_hash(password, method="pbkdf2:sha256")))
                db.commit()
                flash("Account created. Please log in.", "ok")
                return redirect(url_for("login"))
            except sqlite3.IntegrityError:
                flash("That username is already taken.", "error")
    return render_template("register.html")

LOGIN_MAX_FAILS = 5        # per username
LOGIN_IP_MAX_FAILS = 20    # per IP (higher, as many students may share one NAT address)
LOGIN_WINDOW = 300         # seconds


def login_blocked(db, username, ip):
    since = int(time.time()) - LOGIN_WINDOW
    by_user = db.execute(
        "SELECT COUNT(*) FROM login_attempts WHERE username = ? AND attempted_at > ?",
        (username, since)).fetchone()[0]
    by_ip = db.execute(
        "SELECT COUNT(*) FROM login_attempts WHERE ip = ? AND attempted_at > ?",
        (ip, since)).fetchone()[0]
    return by_user >= LOGIN_MAX_FAILS or by_ip >= LOGIN_IP_MAX_FAILS

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()[:64]
        password = request.form.get("password", "")
        ip = request.remote_addr or "unknown"
        db = get_db()

        if login_blocked(db, username, ip):
            flash("Too many failed attempts. Please try again in a few minutes.", "error")
            return render_template("login.html"), 429

        user = db.execute(
            "SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        if user and check_password_hash(user["password_hash"], password):
            db.execute("DELETE FROM login_attempts WHERE username = ?", (username,))
            db.commit()
            session.clear()
            session["user_id"] = user["id"]
            return redirect(url_for("dashboard"))

        now = int(time.time())
        db.execute("INSERT INTO login_attempts (username, ip, attempted_at) VALUES (?, ?, ?)",
                   (username, ip, now))
        db.execute("DELETE FROM login_attempts WHERE attempted_at < ?", (now - LOGIN_WINDOW,))
        db.commit()
        flash("Invalid username or password.", "error")
    return render_template("login.html")

@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect(url_for("login"))


# ---------- dashboard ----------

@app.route("/metrics")
@login_required
def metrics():
    mem = psutil.virtual_memory()
    disk = shutil.disk_usage(os.path.dirname(os.path.abspath(DB_PATH)))
    mb = 1024 * 1024
    gb = 1024 ** 3
    data = {
        "cpu_percent": psutil.cpu_percent(interval=0.2),
        "cpu_count": psutil.cpu_count(),
        "mem_used_mb": round((mem.total - mem.available) / mb),
        "mem_total_mb": round(mem.total / mb),
        "mem_percent": mem.percent,
        "disk_used_gb": round(disk.used / gb, 2),
        "disk_total_gb": round(disk.total / gb, 2),
        "disk_percent": round(disk.used / disk.total * 100, 1),
        "uptime_seconds": int(time.time() - psutil.Process(1).create_time()),
    }
    if g.user["role"] == "admin":
        procs = []
        for p in psutil.process_iter(["pid", "name", "memory_info"]):
            mi = p.info.get("memory_info")
            if mi:
                procs.append({"pid": p.info["pid"], "name": p.info["name"] or "?",
                              "rss_mb": round(mi.rss / mb, 1)})
        procs.sort(key=lambda x: x["rss_mb"], reverse=True)
        data["top_processes"] = procs[:5]
    return jsonify(data)


@app.route("/dashboard")
@login_required
def dashboard():
    logs = get_db().execute(
        "SELECT * FROM logs WHERE user_id = ? ORDER BY id DESC",
        (g.user["id"],)).fetchall()
    return render_template("dashboard.html", logs=logs, used=len(logs),
                           limit=MAX_LOGS_PER_USER, statuses=STATUSES)


@app.route("/logs", methods=["POST"])
@login_required
def submit_log():
    if g.user["is_locked"]:
        flash("Your account is locked. You cannot submit new logs.", "error")
        return redirect(url_for("dashboard"))

    service = request.form.get("service_name", "").strip()
    status = request.form.get("status", "")
    description = request.form.get("description", "").strip()

    if not service or len(service) > 100:
        flash("Service name is required (max 100 characters).", "error")
    elif status not in STATUSES:
        flash("Please choose a valid status.", "error")
    elif not description or len(description) > 1000:
        flash("Description is required (max 1000 characters).", "error")
    else:
        # insert only if the user is still under the limit
        db = get_db()
        cur = db.execute(
            """INSERT INTO logs (user_id, service_name, status, description)
               SELECT ?, ?, ?, ?
               WHERE (SELECT COUNT(*) FROM logs WHERE user_id = ?) < ?""",
            (g.user["id"], service, status, description,
             g.user["id"], MAX_LOGS_PER_USER))
        db.commit()
        if cur.rowcount == 0:
            flash(f"Submission limit reached ({MAX_LOGS_PER_USER} entries per user).", "error")
        else:
            flash("Log entry submitted.", "ok")
    return redirect(url_for("dashboard"))


# ---------- admin ----------

@app.route("/admin")
@admin_required
def admin_console():
    flagged_only = request.args.get("filter") == "flagged"
    query = """SELECT logs.*, users.username
               FROM logs JOIN users ON users.id = logs.user_id"""
    if flagged_only:
        query += " WHERE logs.is_flagged = 1"
    query += " ORDER BY logs.id DESC"

    db = get_db()
    logs = db.execute(query).fetchall()
    users = db.execute(
        """SELECT u.*, (SELECT COUNT(*) FROM logs WHERE user_id = u.id) AS log_count
           FROM users u ORDER BY u.id""").fetchall()
    audit_rows = db.execute("SELECT * FROM audit ORDER BY id DESC LIMIT 50").fetchall()
    return render_template("admin.html", logs=logs, users=users,
                            audit=audit_rows, flagged_only=flagged_only)


@app.route("/admin/logs/<int:log_id>/flag", methods=["POST"])
@admin_required
def admin_flag_log(log_id):
    db = get_db()
    row = db.execute(
        """SELECT logs.is_flagged, logs.service_name, users.username
           FROM logs JOIN users ON users.id = logs.user_id WHERE logs.id = ?""",
        (log_id,)).fetchone()
    if row is None:
        abort(404)
    new = 1 - row["is_flagged"]
    db.execute("UPDATE logs SET is_flagged = ? WHERE id = ?", (new, log_id))
    audit(db, "flag" if new else "unflag",
          f"log #{log_id} ({row['service_name']}) by {row['username']}")
    db.commit()
    return redirect(url_for("admin_console"))


@app.route("/admin/logs/<int:log_id>/delete", methods=["POST"])
@admin_required
def admin_delete_log(log_id):
    db = get_db()
    row = db.execute(
        """SELECT logs.service_name, users.username
           FROM logs JOIN users ON users.id = logs.user_id WHERE logs.id = ?""",
        (log_id,)).fetchone()
    if row is None:
        abort(404)
    db.execute("DELETE FROM logs WHERE id = ?", (log_id,))
    audit(db, "delete", f"log #{log_id} ({row['service_name']}) by {row['username']}")
    db.commit()
    flash("Log deleted.", "ok")
    return redirect(url_for("admin_console"))


@app.route("/admin/users/<int:user_id>/lock", methods=["POST"])
@admin_required
def admin_toggle_lock(user_id):
    db = get_db()
    row = db.execute(
        "SELECT username, is_locked FROM users WHERE id = ? AND role = 'user'",
        (user_id,)).fetchone()
    if row is None:
        flash("Only standard user accounts can be locked.", "error")
    else:
        new = 1 - row["is_locked"]
        db.execute("UPDATE users SET is_locked = ? WHERE id = ?", (new, user_id))
        audit(db, "lock" if new else "unlock", f"user {row['username']}")
        db.commit()
        flash("User lock status updated.", "ok")
    return redirect(url_for("admin_console"))

def csv_safe(value):
    # Stop spreadsheet apps from running cells that start with = + - @ as formulas
    s = str(value)
    return "'" + s if s and s[0] in "=+-@\t\r" else s


@app.route("/admin/export.csv")
@admin_required
def admin_export_csv():
    db = get_db()
    rows = db.execute(
        """SELECT logs.id, users.username, logs.service_name, logs.status,
                  logs.description, logs.is_flagged, logs.created_at
           FROM logs JOIN users ON users.id = logs.user_id ORDER BY logs.id""").fetchall()
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["id", "user", "service", "status", "description", "flagged", "created_utc"])
    for r in rows:
        w.writerow([r["id"], csv_safe(r["username"]), csv_safe(r["service_name"]),
                    csv_safe(r["status"]), csv_safe(r["description"]),
                    r["is_flagged"], r["created_at"]])
    audit(db, "export", f"exported {len(rows)} logs to CSV")
    db.commit()
    return Response(buf.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": "attachment; filename=logs.csv"})