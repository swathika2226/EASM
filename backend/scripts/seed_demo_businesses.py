r"""
CLI helper to idempotently seed the 5-business synthetic demo environment for a user email.

Run from backend/:
  .\.venv\Scripts\python.exe scripts/seed_demo_businesses.py --email client@example.com
"""
import argparse
from pathlib import Path
import sys

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.authentication.password_handler import hash_password  # noqa: E402
from app.database.connection import db_connection  # noqa: E402
from app.models.collections import COLLECTIONS, serialize_document, utc_now  # noqa: E402
from app.services import demo_seed_service  # noqa: E402


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Idempotently seed 5 SentinelScope demo businesses for an owner email."
    )
    parser.add_argument(
        "--email",
        default="demo.client@sentinelscope.invalid",
        help="Owner user email to scope the 5 demo businesses to.",
    )
    args = parser.parse_args()
    email = args.email.strip().lower()

    db = db_connection.connect()
    users_col = db[COLLECTIONS["users"]]
    raw_user = users_col.find_one({"email": email})
    if raw_user is None:
        res = users_col.insert_one(
            {
                "name": "Demo Workspace Client",
                "email": email,
                "password_hash": hash_password("DemoClient123!"),
                "role": "client",
                "is_active": True,
                "created_at": utc_now(),
            }
        )
        raw_user = users_col.find_one({"_id": res.inserted_id})

    user = serialize_document(raw_user)
    assert user is not None
    result = demo_seed_service.seed_demo_environment(db, user)
    print(result["message"])
    for item in result["businesses"]:
        print(f" - {item['business_name']} ({item['primary_domain']}) -> id={item['id']}")


if __name__ == "__main__":
    main()
