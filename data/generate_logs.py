"""
generate_logs.py

Generates synthetic authentication log data with deliberately injected
anomalies for all 11 detectors in the Auth Anomaly Detector system.

Output: data/auth_logs.csv
Schema columns:
    timestamp   - datetime of the event
    username    - account that attempted login
    source_ip   - originating IP address
    country     - country resolved from IP
    status      - "success" | "fail"
    mfa_status  - "pass" | "fail" | "none"  (none = MFA not enrolled)
    role        - "user" | "admin" | "superuser"
    user_agent  - simplified browser/OS string

Injected anomalies:
    1. Brute Force          - many fails, one user, one IP, short window
    2. Impossible Travel    - same user, two countries, minutes apart
    3. Credential Stuffing  - one IP, many usernames, short window
    4. Off-Hours Login      - successful login 12 AM - 5 AM
    5. Password Spraying    - one IP, many usernames, 1 attempt each, slow rate
    6. MFA Bypass           - MFA fail followed immediately by success
    7. Privilege Escalation - first-ever admin login from new IP
    8. Account Takeover     - new IP + off-hours + immediate success
    9. Suspicious IP        - login from high-risk country
   10. Multiple Failed IPs  - same user fails from many different IPs
"""

import random
from datetime import datetime, timedelta
from pathlib import Path

import pandas as pd

random.seed(42)

# ── Schema constants ─────────────────────────────────────────────────────────
USERS = ["alice", "bob", "carol", "dave", "erin", "frank", "grace", "heidi"]
ADMIN_USERS = ["alice", "dave"]          # users who can have admin role
COUNTRIES = ["India", "USA", "Germany", "Russia", "Brazil", "Singapore"]
SUSPICIOUS_COUNTRIES = ["North Korea", "Iran", "Belarus"]  # threat intel list

USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14) Safari/17",
    "Mozilla/5.0 (X11; Linux x86_64) Firefox/121",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17) Mobile Safari/17",
    "python-requests/2.31.0",               # API / script access
    "curl/8.4.0",                           # command-line tool (suspicious)
]

START_DATE = datetime(2026, 1, 1)
TOTAL_MINUTES = 60 * 24 * 60   # 60 days of log history
TOTAL_DAYS    = TOTAL_MINUTES // (60 * 24)

# Resolve output path relative to this script file (not the cwd).
OUTPUT_PATH = Path(__file__).parent / "auth_logs.csv"


# ── Helper utilities ──────────────────────────────────────────────────────────

def random_ip() -> str:
    """Generate a random plausible IPv4 address."""
    return (
        f"{random.randint(1, 223)}."
        f"{random.randint(0, 255)}."
        f"{random.randint(0, 255)}."
        f"{random.randint(1, 254)}"
    )


def random_user_agent() -> str:
    return random.choice(USER_AGENTS)


def business_hours_timestamp() -> datetime:
    """
    Random timestamp heavily weighted toward business hours (8 AM–8 PM).
    Only 1% of events fall in true off-hours (12 AM–5 AM) so injected
    anomalies stand out clearly above the background noise.
    """
    day_offset = random.randint(0, TOTAL_DAYS - 1)
    roll = random.random()
    if roll < 0.94:
        hour = random.randint(8, 20)
    elif roll < 0.99:
        hour = random.choice([6, 7, 21, 22, 23])
    else:
        hour = random.randint(0, 5)
    return START_DATE + timedelta(
        days=day_offset,
        hours=hour,
        minutes=random.randint(0, 59),
        seconds=random.randint(0, 59),
    )


def make_row(ts, user, ip, country, status,
             mfa_status="none", role="user", user_agent=None) -> list:
    """Build a single log row with all schema columns."""
    return [ts, user, ip, country, status,
            mfa_status, role, user_agent or random_user_agent()]


# ── Normal baseline traffic ───────────────────────────────────────────────────

def generate_normal_logs(n: int = 2500) -> list:
    """
    Baseline "normal" traffic.

    Key design decisions:
    - Off-country logins: 0.1% (not 1%) — prevents random impossible-travel
      false positives from clustering within the 60-minute detection window.
    - MFA pass rate: 92% of successful logins have MFA.
    - Admin logins: ~5% of alice/dave's sessions use admin role.
    """
    logs = []
    user_home_ip      = {u: random_ip() for u in USERS}
    user_home_country = {u: random.choice(COUNTRIES) for u in USERS}

    for _ in range(n):
        ts   = business_hours_timestamp()
        user = random.choice(USERS)

        if random.random() < 0.999:        # 99.9% home location
            ip      = user_home_ip[user]
            country = user_home_country[user]
        else:                               # 0.1% legitimate travel
            ip      = random_ip()
            country = random.choice([c for c in COUNTRIES if c != user_home_country[user]])

        status = random.choices(["success", "fail"], weights=[95, 5])[0]

        if status == "success":
            mfa_status = random.choices(["pass", "none"], weights=[92, 8])[0]
        else:
            mfa_status = random.choices(["fail", "none"], weights=[60, 40])[0]

        # Admin role: only for designated admin users, ~5% of their logins
        if user in ADMIN_USERS and random.random() < 0.05:
            role = "admin"
        else:
            role = "user"

        logs.append(make_row(ts, user, ip, country, status, mfa_status, role))

    return logs


# ── Attack injectors ──────────────────────────────────────────────────────────

def inject_brute_force(logs: list, num_campaigns: int = 3) -> list:
    """MITRE T1110 — Many fails for ONE user from ONE IP in a short window."""
    for _ in range(num_campaigns):
        user  = random.choice(USERS)
        ip    = random_ip()
        start = START_DATE + timedelta(minutes=random.randint(0, TOTAL_MINUTES))
        for i in range(random.randint(6, 12)):
            ts = start + timedelta(seconds=i * 20)
            logs.append(make_row(ts, user, ip, "Russia", "fail", "fail"))
    return logs


def inject_impossible_travel(logs: list, num_events: int = 2) -> list:
    """MITRE T1078 — Same user, two countries, minutes apart."""
    for _ in range(num_events):
        user  = random.choice(USERS)
        start = START_DATE + timedelta(minutes=random.randint(0, TOTAL_MINUTES))
        logs.append(make_row(start, user, random_ip(), "India", "success", "pass"))
        logs.append(make_row(
            start + timedelta(minutes=random.randint(5, 45)),
            user, random_ip(), "Russia", "success", "pass",
        ))
    return logs


def inject_credential_stuffing(logs: list, num_campaigns: int = 1) -> list:
    """MITRE T1110.004 — One IP, many usernames, many attempts each, short window."""
    guessed = ["admin","administrator","test","guest","root",
                "support","info","user1","manager","sysadmin"]
    for _ in range(num_campaigns):
        ip    = random_ip()
        start = START_DATE + timedelta(minutes=random.randint(0, TOTAL_MINUTES))
        pool  = USERS + guessed
        for i, user in enumerate(random.sample(pool, k=min(16, len(pool)))):
            ts = start + timedelta(seconds=i * 30)
            logs.append(make_row(ts, user, ip, "Brazil", "fail", "fail"))
    return logs


def inject_off_hours(logs: list, num_events: int = 12) -> list:
    """MITRE T1078 — Successful logins between 12 AM and 5 AM."""
    for _ in range(num_events):
        user = random.choice(USERS)
        ts   = START_DATE + timedelta(
            days=random.randint(0, TOTAL_DAYS - 1),
            hours=random.randint(0, 4),
            minutes=random.randint(0, 59),
        )
        logs.append(make_row(ts, user, random_ip(),
                             random.choice(COUNTRIES), "success", "pass"))
    return logs


def inject_password_spraying(logs: list, num_campaigns: int = 2) -> list:
    """
    MITRE T1110.003 — One IP tries ONE password against MANY accounts.

    Key difference from credential stuffing:
    - Spraying: exactly 1 attempt per username, slow rate (avoid lockout)
    - Stuffing: many attempts per username using a breach list

    Detected by: high distinct_users / total_attempts ratio + slow cadence.
    """
    pool = USERS + ["admin", "administrator", "root", "support", "helpdesk"]
    for _ in range(num_campaigns):
        ip    = random_ip()
        start = START_DATE + timedelta(minutes=random.randint(0, TOTAL_MINUTES))
        targets = random.sample(pool, k=random.randint(8, min(12, len(pool))))
        for i, user in enumerate(targets):
            # 90-second spacing mimics automated spray (slow to avoid lockout)
            ts = start + timedelta(seconds=i * 90)
            logs.append(make_row(ts, user, ip, "China", "fail", "fail"))
    return logs


def inject_mfa_bypass(logs: list, num_events: int = 3) -> list:
    """
    MITRE T1111 — MFA Bypass Indicators.

    Pattern: multiple MFA failures for a user, then sudden success
    from the same IP with mfa_status='none' (bypassed / not enforced).
    In real environments this can indicate SIM-swapping, MFA fatigue
    attacks, or token theft.
    """
    for _ in range(num_events):
        user  = random.choice(USERS)
        ip    = random_ip()
        start = START_DATE + timedelta(minutes=random.randint(0, TOTAL_MINUTES))
        country = random.choice(COUNTRIES)
        # 3-5 MFA failures
        for i in range(random.randint(3, 5)):
            ts = start + timedelta(seconds=i * 15)
            logs.append(make_row(ts, user, ip, country, "fail", "fail"))
        # Then success with MFA bypassed
        ts_success = start + timedelta(seconds=random.randint(60, 180))
        logs.append(make_row(ts_success, user, ip, country, "success", "none"))
    return logs


def inject_privilege_escalation(logs: list, num_events: int = 3) -> list:
    """
    MITRE T1078.003 — Privilege Escalation via Valid Accounts.

    Pattern: a regular user account logs in with 'admin' or 'superuser'
    role from a NEW IP address that has never been seen before for that user.
    This could indicate compromised admin credentials or role manipulation.
    """
    for _ in range(num_events):
        user    = random.choice(USERS)
        new_ip  = random_ip()   # deliberately fresh IP not in normal traffic
        start   = START_DATE + timedelta(minutes=random.randint(0, TOTAL_MINUTES))
        country = random.choice(COUNTRIES)
        role    = random.choice(["admin", "superuser"])
        logs.append(make_row(start, user, new_ip, country, "success", "pass", role))
    return logs


def inject_account_takeover(logs: list, num_events: int = 2) -> list:
    """
    MITRE T1078 — Account Takeover composite signal.

    Pattern: new IP + off-hours + immediate success (no prior fails).
    Real ATOs often show a clean first success from an unknown location
    because the attacker already has valid credentials from a breach.
    """
    for _ in range(num_events):
        user    = random.choice(USERS)
        new_ip  = random_ip()
        country = random.choice(COUNTRIES)
        ts = START_DATE + timedelta(
            days=random.randint(0, TOTAL_DAYS - 1),
            hours=random.randint(1, 4),        # off-hours
            minutes=random.randint(0, 59),
        )
        # Single clean success — no prior failure bursts
        logs.append(make_row(ts, user, new_ip, country, "success", "none"))
    return logs


def inject_suspicious_ip(logs: list, num_events: int = 5) -> list:
    """
    MITRE T1078 — Login from a high-risk / sanctioned country.

    Uses the SUSPICIOUS_COUNTRIES list (configurable in config.yaml).
    In a real system this would check against threat-intel IP feeds
    (e.g., AbuseIPDB, Shodan, VirusTotal).
    """
    for _ in range(num_events):
        user    = random.choice(USERS)
        ip      = random_ip()
        country = random.choice(SUSPICIOUS_COUNTRIES)
        ts      = business_hours_timestamp()
        status  = random.choices(["success", "fail"], weights=[40, 60])[0]
        mfa     = "pass" if status == "success" else "fail"
        logs.append(make_row(ts, user, ip, country, status, mfa))
    return logs


def inject_multiple_failed_ips(logs: list, num_events: int = 3) -> list:
    """
    MITRE T1110 — Distributed brute force / credential attack.

    Pattern: same user receives failed logins from MULTIPLE different
    source IPs in a short window (suggests a botnet or distributed attack,
    where each bot uses a different IP to evade per-IP rate limiting).
    """
    for _ in range(num_events):
        user  = random.choice(USERS)
        start = START_DATE + timedelta(minutes=random.randint(0, TOTAL_MINUTES))
        num_ips = random.randint(4, 7)
        for i in range(num_ips):
            ip = random_ip()   # different IP each time
            ts = start + timedelta(minutes=i * 3)
            logs.append(make_row(ts, user, ip, random.choice(COUNTRIES), "fail", "fail"))
    return logs


# ── Entry point ───────────────────────────────────────────────────────────────

def main() -> None:
    logs = generate_normal_logs(n=2500)
    logs = inject_brute_force(logs)
    logs = inject_impossible_travel(logs)
    logs = inject_credential_stuffing(logs)
    logs = inject_off_hours(logs)
    logs = inject_password_spraying(logs)
    logs = inject_mfa_bypass(logs)
    logs = inject_privilege_escalation(logs)
    logs = inject_account_takeover(logs)
    logs = inject_suspicious_ip(logs)
    logs = inject_multiple_failed_ips(logs)

    df = pd.DataFrame(logs, columns=[
        "timestamp", "username", "source_ip", "country",
        "status", "mfa_status", "role", "user_agent",
    ])
    df = df.sort_values("timestamp").reset_index(drop=True)
    df.to_csv(OUTPUT_PATH, index=False)
    print(f"Generated {len(df)} log entries -> {OUTPUT_PATH}")
    print(f"Schema columns: {list(df.columns)}")


if __name__ == "__main__":
    main()
