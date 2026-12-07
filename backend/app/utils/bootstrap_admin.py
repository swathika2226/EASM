"""Secure CLI utility to bootstrap the initial Admin account without hardcoded credentials."""

import argparse
import getpass
import os
import sys

from app.authentication.password_handler import hash_password
from app.database.connection import db_connection
from app.models.collections import COLLECTIONS, utc_now


def bootstrap_admin(name: str, email: str, password: str) -> None:
    if len(password) < 8 or not any(c.isalpha() for c in password) or not any(
        c.isdigit() for c in password
    ):
        raise ValueError(
            "Admin password must be at least 8 characters and include letters and numbers."
        )

    db = db_connection.get_database()
    users_col = db[COLLECTIONS["users"]]
    normalized_email = email.strip().lower()

    if users_col.find_one({"email": normalized_email}):
        print(f"Admin/user with email '{normalized_email}' already exists.")
        return

    result = users_col.insert_one(
        {
            "name": name.strip(),
            "email": normalized_email,
            "password_hash": hash_password(password),
            "role": "admin",
            "is_active": True,
            "organization_name": "SentinelScope Administration",
            "created_at": utc_now(),
        }
    )
    print(f"Created initial Admin account with ID: {result.inserted_id}")


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Securely create the initial SentinelScope Admin account."
    )
    parser.add_argument(
        "--name",
        default=os.getenv("INITIAL_ADMIN_NAME", "SentinelScope Admin"),
    )
    parser.add_argument(
        "--email",
        default=os.getenv("INITIAL_ADMIN_EMAIL", ""),
    )
    args = parser.parse_args()

    email = args.email.strip() or input("Initial Admin Email: ").strip()
    password = os.getenv("INITIAL_ADMIN_PASSWORD", "") or getpass.getpass(
        "Initial Admin Password: "
    )

    try:
        bootstrap_admin(args.name, email, password)
        return 0
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    finally:
        db_connection.close()


if __name__ == "__main__":
    raise SystemExit(main())
