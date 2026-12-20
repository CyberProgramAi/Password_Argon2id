
import sqlite3

from argon2 import PasswordHasher
from argon2.exceptions import (
    VerificationError,
    InvalidHashError
)

from database import get_user, insert_user, update_hash


# Configure Argon2id
ph = PasswordHasher(
    time_cost=3,
    memory_cost=65536,
    parallelism=4,
    hash_len=32,
    salt_len=16
)


def validate_username(username):

    username = username.strip()

    if not 3 <= len(username) <= 32:
        return False

    return username.replace("_", "").isalnum()


def validate_password(password):

    return 12 <= len(password) <= 128


# USER REGISTRATION
def register_user(username, password):

    username = username.strip()

    if not validate_username(username):
        return False, "Invalid username format."

    if not validate_password(password):
        return False, "Password must be 12-128 characters."

    try:

        # Argon2id automatically generates a unique salt
        password_hash = ph.hash(password)

        # Save username and hash in SQLite
        insert_user(username, password_hash)

        return True, "Registration successful!"

    except sqlite3.IntegrityError:

        return False, "Registration could not be completed."

    except (ValueError, RuntimeError):

        return False, "Registration service unavailable."


# USER LOGIN
def login_user(username, password):

    try:

        user = get_user(username.strip())

        if user is None:
            return False, "Invalid username or password."

        stored_hash = user["password_hash"]

        # Verify submitted password
        ph.verify(stored_hash, password)

        # Upgrade hash if security parameters changed
        if ph.check_needs_rehash(stored_hash):

            new_hash = ph.hash(password)

            update_hash(username, new_hash)

        return True, "Login successful!"

    except (VerificationError, InvalidHashError, ValueError):

        return False, "Invalid username or password."

    except (sqlite3.Error, RuntimeError):

        return False, "Authentication service unavailable."
