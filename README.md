# Login Attempt Control System

A Python command-line login demo that protects accounts from repeated password guessing. It uses salted PBKDF2-HMAC-SHA256 password hashes, constant-time hash comparison, a timed account lockout, generic credential errors, and a JSON Lines audit log.

## Security rules

- Passwords are never kept as plaintext in the user registry. Each account receives a cryptographically random 16-byte salt.
- Password hashes are derived with `hashlib.pbkdf2_hmac("sha256", ...)`. The default iteration count is 300,000.
- Password hashes are checked with `hmac.compare_digest`.
- Three consecutive incorrect passwords lock that account for 5 minutes (300 seconds).
- During lockout, even the correct password is refused. The message reports the remaining time in seconds.
- A successful login resets the failed-attempt counter.
- Unknown usernames and incorrect passwords return the same failure message and follow the same three-attempt lockout sequence, so the lockout response does not reveal whether the username is registered.
- Each attempt is written to `logs/login_attempts.jsonl` with a UTC timestamp, username, and success/failure result. Passwords and password hashes are not logged.
- Unknown usernames also trigger a dummy PBKDF2 calculation to reduce timing differences that could otherwise assist username discovery.

## Requirements

- Python 3.10 or later
- No third-party packages are required.

## Run

Clone the repository and enter the project directory:

```powershell
git clone https://github.com/keertisingh6/Login-Attempt-Control-System.git
cd Login-Attempt-Control-System
python login_system.py
```

Create a demo username and password when prompted. The program then asks for login credentials. Enter the password incorrectly three times to see the lockout. The audit log is written to `logs/login_attempts.jsonl`.

For this demonstration, the account registry and lockout state are held in memory and the demo account is created each time the program starts. The log is persisted locally. This makes the example suitable for demonstrating the assignment requirements, not for production authentication.

## Run tests

Install pytest:

```powershell
python -m pip install -r requirements.txt
python -m pytest -v
```

The tests use an injected fake clock, so the five-minute lock can be tested without waiting in real time. The production default remains 300 seconds.

## Test coverage

The automated tests verify:

| Test | Expected result |
|---|---|
| Three incorrect passwords | Account is locked for 300 seconds |
| Correct password during lock | Login is refused |
| Login after lock expires | Correct password is accepted |
| Successful login | Failed-attempt counter resets |
| Unknown username vs wrong password | Same generic error and same lockout responses |
| Password storage | Salted hash is stored, not plaintext |
| Audit log | Timestamp, username, and result are recorded; password is absent |
| Remaining lock time | Countdown reflects elapsed time |

## Limitations

This is a single-process educational example. User accounts and lockout counters are in memory, so they reset when the program exits. A production service needs persistent account and lockout storage shared across workers, carefully controlled log access and retention, HTTPS, secure session management, account recovery, and broader abuse protections (such as per-IP throttling). A production deployment should also avoid relying only on account lockouts, which can be abused to deny service to legitimate users.

## License

For educational use.
