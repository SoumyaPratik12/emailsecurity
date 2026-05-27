"""
Domain Age Checker
===================
Looks up the registration date of a sender domain via WHOIS and returns
the domain's age in days.  Young domains (< 30 days) are a strong phishing
signal — most malicious campaigns register fresh domains.

Requires: python-whois  (pip install python-whois)
Falls back gracefully if the library is not installed or the lookup fails.
"""

import logging
import datetime
from typing import Optional, Tuple

logger = logging.getLogger("DOMAIN-AGE")

# Cache to avoid hammering WHOIS for the same domain in one cycle
_cache: dict = {}

try:
    import whois as _whois_lib
    _WHOIS_AVAILABLE = True
except ImportError:
    _WHOIS_AVAILABLE = False
    logger.info("DOMAIN-AGE: python-whois not installed — domain age checks disabled")


def _parse_creation_date(raw) -> Optional[datetime.datetime]:
    """Normalise whois creation_date which can be a datetime, list, or None."""
    if raw is None:
        return None
    if isinstance(raw, list):
        raw = raw[0]
    if isinstance(raw, datetime.datetime):
        return raw
    # Some registrars return naive strings
    try:
        import dateutil.parser
        return dateutil.parser.parse(str(raw))
    except Exception:
        pass
    return None


def check_domain_age(domain: str) -> Tuple[Optional[int], str]:
    """
    Returns (age_in_days, reason_string).
    age_in_days is None when the lookup is unavailable or fails.
    """
    if not _WHOIS_AVAILABLE:
        return None, "python-whois not installed"

    # Strip port / path if present
    domain = domain.split(":")[0].split("/")[0].lower().strip()

    # Skip well-known giants — they're always fine and WHOIS is slow
    _SKIP = {
        "gmail.com", "yahoo.com", "outlook.com", "hotmail.com",
        "protonmail.com", "icloud.com", "aol.com", "msn.com",
        "googlemail.com", "live.com",
    }
    if domain in _SKIP:
        return 9999, "Known email provider — skipped"

    if domain in _cache:
        return _cache[domain]

    try:
        info = _whois_lib.whois(domain)
        created = _parse_creation_date(info.creation_date)

        if created is None:
            result = (None, "Creation date not available")
        else:
            if created.tzinfo is not None:
                now = datetime.datetime.now(datetime.timezone.utc)
            else:
                now = datetime.datetime.utcnow()
                created = created.replace(tzinfo=None)

            age_days = (now.replace(tzinfo=None) - created.replace(tzinfo=None)).days
            reason = f"Domain registered {age_days} days ago"
            if age_days < 14:
                reason += " ⚠️ VERY NEW"
            elif age_days < 30:
                reason += " ⚠️ NEW"

            result = (age_days, reason)

    except Exception as exc:
        logger.debug(f"DOMAIN-AGE: WHOIS lookup failed for {domain}: {exc}")
        result = (None, f"WHOIS lookup failed: {type(exc).__name__}")

    _cache[domain] = result
    return result


def get_domain_risk_score(age_days: Optional[int]) -> int:
    """Returns a risk score increment based on domain age."""
    if age_days is None:
        return 0
    if age_days < 7:
        return 35
    if age_days < 14:
        return 25
    if age_days < 30:
        return 15
    if age_days < 90:
        return 5
    return 0
