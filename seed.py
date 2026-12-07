"""Create four demo accounts; never overwrite existing users or their passwords."""
import getpass
import os
from db import db_cursor
from security import hash_password, validate_registration

DEMO_USERS = [
    ("Demo Admin", "demo.admin@secureevent.local", "admin"),
    ("Demo Organizer", "demo.organizer@secureevent.local", "organizer"),
    ("Demo Student One", "demo.student1@secureevent.local", "student"),
    ("Demo Student Two", "demo.student2@secureevent.local", "student"),
]


def seed_users(password):
    error = validate_registration("Demo User", DEMO_USERS[0][1], password)
    if error:
        raise ValueError(error)
    # Same bcrypt function as public signup, independent of SECURE_MODE.
    rows = [(name, email, hash_password(password), role) for name, email, role in DEMO_USERS]
    with db_cursor() as cur:
        for row in rows:
            cur.execute("""INSERT INTO users (name,email,password_hash,role)
                VALUES (%s,%s,%s,%s) ON CONFLICT (email) DO NOTHING""", row)


if __name__ == "__main__":
    seed_users(os.getenv("DEMO_PASSWORD") or getpass.getpass("Demo account password: "))
    print("Four demo accounts are available (existing accounts left unchanged).")
