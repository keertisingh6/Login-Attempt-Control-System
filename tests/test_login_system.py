import json

import pytest

from login_system import (
    GENERIC_FAILURE_MESSAGE,
    LoginSystem,
)


class FakeClock:
    def __init__(self, start=1_000.0):
        self.now = start

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds


@pytest.fixture
def system(tmp_path):
    clock = FakeClock()
    login = LoginSystem(
        log_path=tmp_path / "logs" / "attempts.jsonl",
        iterations=1_000,  # Keep tests fast; production default is higher.
        clock=clock,
    )
    login.register_user("keerti", "Correct-Horse-42!")
    return login, clock


def test_three_wrong_attempts_lock_account(system):
    login, _ = system
    for _ in range(2):
        ok, message = login.authenticate("keerti", "wrong")
        assert not ok
        assert message == GENERIC_FAILURE_MESSAGE

    ok, message = login.authenticate("keerti", "wrong")
    assert not ok
    assert "locked for 300 seconds" in message


def test_correct_password_is_refused_during_lock(system):
    login, _ = system
    for _ in range(3):
        login.authenticate("keerti", "wrong")

    ok, message = login.authenticate("keerti", "Correct-Horse-42!")
    assert not ok
    assert "temporarily locked" in message


def test_login_works_after_lock_expires(system):
    login, clock = system
    for _ in range(3):
        login.authenticate("keerti", "wrong")

    clock.advance(301)
    ok, message = login.authenticate("keerti", "Correct-Horse-42!")
    assert ok
    assert message == "Login successful."


def test_success_resets_failed_attempt_counter(system):
    login, _ = system
    login.authenticate("keerti", "wrong")
    assert login.authenticate("keerti", "Correct-Horse-42!")[0]
    assert login.authenticate("keerti", "wrong")[1] == GENERIC_FAILURE_MESSAGE
    assert login.authenticate("keerti", "wrong")[1] == GENERIC_FAILURE_MESSAGE
    assert "locked for" in login.authenticate("keerti", "wrong")[1]


def test_unknown_username_and_wrong_password_share_message(system):
    login, _ = system
    unknown = login.authenticate("nobody", "wrong")[1]
    wrong_password = login.authenticate("keerti", "wrong")[1]
    assert unknown == wrong_password == GENERIC_FAILURE_MESSAGE


def test_password_is_stored_as_salted_hash_not_plaintext(system):
    login, _ = system
    record = login.users["keerti"]
    assert record.salt
    assert record.password_hash
    assert record.password_hash != b"Correct-Horse-42!"
    assert record.salt != b"Correct-Horse-42!"
    assert not hasattr(record, "password")


def test_attempt_log_records_time_username_and_result_without_password(system):
    login, _ = system
    login.authenticate("keerti", "wrong-secret")
    login.authenticate("keerti", "Correct-Horse-42!")

    lines = login.log_path.read_text(encoding="utf-8").splitlines()
    records = [json.loads(line) for line in lines]
    assert len(records) == 2
    assert records[0]["username"] == "keerti"
    assert records[0]["result"] == "failure"
    assert records[1]["result"] == "success"
    assert "timestamp" in records[0]
    assert "wrong-secret" not in login.log_path.read_text(encoding="utf-8")


def test_lock_remaining_time_decreases(system):
    login, clock = system
    for _ in range(3):
        login.authenticate("keerti", "wrong")
    clock.advance(4)
    ok, message = login.authenticate("keerti", "Correct-Horse-42!")
    assert not ok
    assert "296 second(s)" in message


def test_unknown_and_known_usernames_have_same_lockout_responses(system):
    login, clock = system
    known_messages = []
    unknown_messages = []

    for _ in range(3):
        known_messages.append(login.authenticate("keerti", "wrong")[1])
        unknown_messages.append(login.authenticate("nobody", "wrong")[1])

    assert known_messages == unknown_messages
    clock.advance(5)
    known_locked = login.authenticate("keerti", "Correct-Horse-42!")[1]
    unknown_locked = login.authenticate("nobody", "wrong")[1]
    assert known_locked == unknown_locked
