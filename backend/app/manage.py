import os
import sys

from .db import connect, init_db, rows_to_dicts, utcnow
from .security import hash_password


def usage() -> int:
    print(
        "Usage:\n"
        "  python -m app.manage init-db\n"
        "  DASHBOARD_BOOTSTRAP_PASSWORD=... python -m app.manage create-user <username> [display_name]\n"
        "  DASHBOARD_BOOTSTRAP_PASSWORD=... python -m app.manage reset-password <username>\n"
        "  python -m app.manage list-users"
    )
    return 2


def password_from_env() -> str:
    password = os.getenv("DASHBOARD_BOOTSTRAP_PASSWORD", "")
    if len(password) < 12:
        raise SystemExit("DASHBOARD_BOOTSTRAP_PASSWORD absent ou trop court (minimum 12 caractères)")
    return password


def create_user(username: str, display_name: str = "") -> None:
    init_db()
    password = password_from_env()
    now = utcnow()
    with connect() as conn:
        conn.execute(
            """
            INSERT INTO users (username, password_hash, display_name, must_change_password, created_at, updated_at)
            VALUES (?, ?, ?, 1, ?, ?)
            """,
            (username, hash_password(password), display_name, now, now),
        )
        conn.commit()
    print(f"Utilisateur créé: {username}")


def reset_password(username: str) -> None:
    init_db()
    password = password_from_env()
    now = utcnow()
    with connect() as conn:
        cursor = conn.execute(
            "UPDATE users SET password_hash = ?, must_change_password = 1, updated_at = ? WHERE username = ?",
            (hash_password(password), now, username),
        )
        conn.execute("DELETE FROM sessions WHERE user_id IN (SELECT id FROM users WHERE username = ?)", (username,))
        conn.commit()
    if cursor.rowcount == 0:
        raise SystemExit("Utilisateur introuvable")
    print(f"Mot de passe réinitialisé: {username}")


def list_users() -> None:
    init_db()
    with connect() as conn:
        rows = rows_to_dicts(conn.execute("SELECT id, username, display_name, must_change_password, created_at FROM users ORDER BY username").fetchall())
    for row in rows:
        print(f"{row['id']}\t{row['username']}\t{row['display_name']}\tmust_change={row['must_change_password']}")


def main() -> int:
    if len(sys.argv) < 2:
        return usage()
    command = sys.argv[1]
    try:
        if command == "init-db":
            init_db()
            print("Base initialisée")
            return 0
        if command == "create-user":
            if len(sys.argv) < 3:
                return usage()
            create_user(sys.argv[2], sys.argv[3] if len(sys.argv) > 3 else "")
            return 0
        if command == "reset-password":
            if len(sys.argv) < 3:
                return usage()
            reset_password(sys.argv[2])
            return 0
        if command == "list-users":
            list_users()
            return 0
    except Exception as exc:
        print(f"Erreur: {exc}", file=sys.stderr)
        return 1
    return usage()


if __name__ == "__main__":
    raise SystemExit(main())
