"""Pure retry policy for the Sentinel sync (no I/O, so it can be unit-tested). Defensive-only; stdlib only."""
import random

MAX_ATTEMPTS = 3
BASE_SECONDS = 2.0
CAP_SECONDS = 20.0


def should_retry(status=None, network_error=False):
    """Retry network errors, 429 and 5xx. Never retry other 4xx (401 = bad signature/skew, 400/403/404 = our bug)."""
    if network_error:
        return True
    if status is None:
        return False
    return status == 429 or 500 <= status <= 599


def delay_seconds(attempt, retry_after=None, rng=random.random):
    """Exponential backoff with jitter; honours Retry-After (seconds) but never beyond CAP_SECONDS. attempt is 1-based."""
    if retry_after is not None:
        try:
            return min(CAP_SECONDS, max(0.0, float(retry_after)))
        except (TypeError, ValueError):
            pass
    return min(CAP_SECONDS, BASE_SECONDS * (2 ** (attempt - 1)) + rng())
