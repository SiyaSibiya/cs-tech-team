"""Add demo users and logs. Run manually; safe to run more than once."""
import secrets

from werkzeug.security import generate_password_hash

from app import MAX_LOGS_PER_USER, connect

# (username, role, is_locked)
USERS = [
    ("demo_admin", "admin", 0),
    ("thabo", "user", 0),
    ("lerato", "user", 0),
    ("sipho", "user", 1),
]

# username -> (service_name, status, description, is_flagged)
LOGS = {
    "thabo": [
        ("Campus Wi-Fi", "Degraded", "Slow connection in the library.", 0),
        ("Email", "Down", "Cannot send or receive staff email.", 0),
        ("Print Server", "Resolved", "Print queue cleared after a restart.", 0),
    ],
    "lerato": [  # at the limit, to demonstrate the cap
        ("VPN", "Down", "Connection times out from off campus.", 0),
        ("Student Portal", "Operational", "Login works again after maintenance.", 0),
        ("File Share", "Degraded", "Large uploads are very slow.", 0),
        ("Lab PCs", "Down", "Several machines in Lab 2 will not boot.", 0),
        ("DNS", "Resolved", "Internal names resolve correctly again.", 0),
    ],
    "sipho": [  # locked account with flagged entries
        ("Test", "Down", "asdf asdf asdf", 1),
        ("Free prizes", "Operational", "Click here to win!", 1),
    ],
}


def seed():
    conn = connect()
    created = []
    with conn:  # one transaction: commits on success, rolls back on error
        for username, role, is_locked in USERS:
            if conn.execute("SELECT 1 FROM users WHERE username = ?",
                            (username,)).fetchone():
                print(f"Skipped {username}: already exists")
                continue
            password = secrets.token_urlsafe(12)
            cur = conn.execute(
                "INSERT INTO users (username, password_hash, role, is_locked) "
                "VALUES (?, ?, ?, ?)",
                (username, generate_password_hash(password, method="pbkdf2:sha256"),
                 role, is_locked))
            conn.executemany(
                "INSERT INTO logs (user_id, service_name, status, description, is_flagged) "
                "VALUES (?, ?, ?, ?, ?)",
                [(cur.lastrowid, *log)
                 for log in LOGS.get(username, [])[:MAX_LOGS_PER_USER]])
            created.append((username, role, password))
    conn.close()

    if created:
        print("\nNew demo accounts (passwords are shown only now):")
        for username, role, password in created:
            print(f"  {username:<12} {role:<6} {password}")


if __name__ == "__main__":
    seed()