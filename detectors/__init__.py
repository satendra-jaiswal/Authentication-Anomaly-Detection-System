"""
detectors/__init__.py

Public API for the detectors package.

Importing from here (rather than individual modules) keeps the rest of
the codebase decoupled from file names — if you rename a file, only
this __init__.py needs to change, not every caller.
"""

from .brute_force           import detect_brute_force
from .impossible_travel     import detect_impossible_travel
from .credential_stuffing   import detect_credential_stuffing
from .off_hours             import detect_off_hours
from .new_device            import detect_new_device
from .password_spraying     import detect_password_spraying
from .mfa_bypass            import detect_mfa_bypass
from .privilege_escalation  import detect_privilege_escalation
from .account_takeover      import detect_account_takeover
from .suspicious_ip         import detect_suspicious_ip
from .multiple_failed_logins import detect_multiple_failed_logins

__all__ = [
    "detect_brute_force",
    "detect_impossible_travel",
    "detect_credential_stuffing",
    "detect_off_hours",
    "detect_new_device",
    "detect_password_spraying",
    "detect_mfa_bypass",
    "detect_privilege_escalation",
    "detect_account_takeover",
    "detect_suspicious_ip",
    "detect_multiple_failed_logins",
]
