"""Secure login demo with salted password hashes and timed account lockout.

This is an educational, single-process example. Lockout state is held in memory;
use a shared persistent store and rate limiting for a multi-process deployment.
"""
from __future__ import annotations

import getpass
import hashlib
import hmac
import json
import math
import secrets
import sys
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

DEFAULT_ITERATIONS = 300_000
DEFAULT_LOCK_SECONDS = 5 * 60
DEFAULT_MAX_ATTEMPTS = 3
GENERIC_FAILURE_MESSAGE = "Invalid username or password."


@dataclass(frozen=True)
class UserRecord:
    salt: bytes
    password_hash: bytes


@dataclass
class AccountState:
    failed_attempts: int = 0
    locked_until: float | None = None


def _derive(password: str, salt: bytes, iterations: int) -> bytes:
    return hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, iterations
    )


class LoginSystem:
    """In-memory user registry with JSONL audit logging."""

    def __init__(
        self,
        log_path: str | Path = "logs/login_attempts.jsonl",
        *,
        max_attempts: int = DEFAULT_MAX_ATTEMPTS,
        lock_seconds: int = DEFAULT_LOCK_SECONDS,
        iterations: int = DEFAULT_ITERATIONS,
        clock: Callable[[], float] | None = None,
    ) -> None:
        if max_attempts < 1 or lock_seconds < 1 or iterations < 1:
            raise ValueError("attempts, lock duration, and iterations must be positive")
        self.max_attempts = max_attempts
        self.lock_seconds = lock_seconds
        self.iterations = iterations
        self.clock = clock or time.time
        self.log_path = Path(log_path)
        self.users: dict[str, UserRecord] = {}
        self.states: dict[str, AccountState] = {}
        self._dummy_salt = secrets.token_bytes(16)
        self._dummy_hash = _derive("not-a-real-password", self._dummy_salt, iterations)

    def register_user(self, username: str, password: str) -> None:
        username = username.strip()
        if not username:
            raise ValueError("username cannot be empty")
        if not password:
            raise ValueError("password cannot be empty")
        if username in self.users:
            raise ValueError("username already exists")
        salt = secrets.token_bytes(16)
        self.users[username] = UserRecord(
            salt=salt,
            password_hash=_derive(password, salt, self.iterations),
        )
        self.states[username] = AccountState()

    def _log_attempt(self, username: str, success: bool) -> None:
        record = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "username": username,
            "result": "success" if success else "failure",
        }
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        with self.log_path.open("a", encoding="utf-8") as log_file:
            log_file.write(json.dumps(record, ensure_ascii=True) + "\n")

    def authenticate(self, username: str, password: str) -> tuple[bool, str]:
        """Return (authenticated, user-facing message)."""
        username = username.strip()
        user = self.users.get(username)
        state = self.states.setdefault(username, AccountState())
        now = self.clock()

        # Use the real user's salt when present and a dummy salt otherwise.
        # Both cases follow the same lockout and response path.
        salt = user.salt if user is not None else self._dummy_salt

        if state.locked_until is not None:
            remaining = state.locked_until - now
            if remaining > 0:
                self._log_attempt(username, False)
                seconds = max(1, math.ceil(remaining))
                return False, (
                    f"Account temporarily locked. Try again in {seconds} second(s)."
                )
            state.locked_until = None
            state.failed_attempts = 0

        candidate = _derive(password, salt, self.iterations)
        expected_hash = user.password_hash if user is not None else self._dummy_hash
        password_matches = hmac.compare_digest(candidate, expected_hash)
        authenticated = user is not None and password_matches

        if authenticated:
            state.failed_attempts = 0
            state.locked_until = None
            self._log_attempt(username, True)
            return True, "Login successful."

        state.failed_attempts += 1
        self._log_attempt(username, False)
        if state.failed_attempts >= self.max_attempts:
            state.locked_until = now + self.lock_seconds
            return False, (
                f"Too many failed attempts. Account locked for "
                f"{self.lock_seconds} seconds."
            )
        return False, GENERIC_FAILURE_MESSAGE


def main() -> int:
    system = LoginSystem()
    # Demo accounts are registered at startup. Their records are hashed in memory;
    # this program does not persist user credentials between runs.
    print("Create a demo account")
    username = input("New username: ").strip()
    password = getpass.getpass("New password: ")
    try:
        system.register_user(username, password)
    except ValueError as exc:
        print(f"Could not create account: {exc}")
        return 1

    print("\nSign in (the account locks after 3 incorrect attempts).")
    while True:
        entered_username = input("Username: ").strip()
        entered_password = getpass.getpass("Password: ")
        success, message = system.authenticate(entered_username, entered_password)
        print(message)
        if success:
            break
    print(f"Attempt log: {system.log_path.resolve()}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
