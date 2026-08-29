"""Offline classification: syntax, role/free/disposable flags, SMTP reply mapping."""

import re
from functools import cache
from importlib import resources

EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+\-']+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$")


def normalize(value):
    """Lowercase and strip an address; empty string if falsy."""
    return (value or "").strip().lower()


def domain_of(email):
    return email.rsplit("@", 1)[1] if "@" in email else ""


def local_of(email):
    return email.split("@", 1)[0] if "@" in email else ""


def _parse_lines(text):
    return {ln.strip().lower() for ln in text.splitlines()
            if ln.strip() and not ln.startswith(("#", "//"))}


def load_domain_set(path):
    """Read a newline-delimited list; '#' and '//' start comment lines."""
    with open(path, encoding="utf-8") as f:
        return _parse_lines(f.read())


def _bundled(name):
    text = (resources.files("listwash") / "data" / name).read_text(encoding="utf-8")
    return _parse_lines(text)


@cache
def disposable_domains():
    return frozenset(_bundled("disposable_domains.txt"))


@cache
def free_providers():
    return frozenset(_bundled("free_providers.txt"))


@cache
def role_prefixes():
    return frozenset(_bundled("role_prefixes.txt"))


def classify_address(email, disposable=None):
    """Tiers 1 and 3 (no network): syntax check plus role/free/disposable flags."""
    email = normalize(email)
    domain = domain_of(email)
    if disposable is None:
        disposable = disposable_domains()
    return {
        "email": email,
        "domain": domain,
        "syntax_ok": bool(EMAIL_RE.match(email)),
        "is_role": local_of(email) in role_prefixes(),
        "is_free": domain in free_providers(),
        "is_disposable": domain in disposable,
    }


def flags_str(attrs):
    return ",".join(k for k, on in (("role", attrs["is_role"]),
                                    ("disposable", attrs["is_disposable"]),
                                    ("free", attrs["is_free"])) if on)


# --- SMTP reply classification (tier 4) -------------------------------------

# Tokens that mean "this specific mailbox does not exist" (safe to call invalid).
_NOT_FOUND = (
    "user unknown", "no such user", "does not exist", "doesn't exist",
    "mailbox unavailable", "mailbox not found", "no such mailbox", "no mailbox",
    "recipient not found", "unknown recipient", "user not found", "invalid mailbox",
    "invalid recipient", "invalid address", "address unknown", "not a valid",
    "recipient rejected", "no such recipient",
    "account that you tried to reach does not exist",
)
# Tokens that mean "our probing IP/policy was refused" -- says nothing about the
# mailbox, so these must never be called invalid.
_BLOCKED = (
    "access denied", "blocked", "block list", "blacklist", "policy", "spam",
    "reputation", "banned", "not permitted", "not allowed", "relay", "denied",
    "rejected due", "authentication", "unauthenticated", "greylist", "grey list",
    "try again", "temporarily", "rate limit", "too many", "429", "refused",
)


def classify_code(code, text):
    """Map an SMTP (code, text) RCPT reply to valid | invalid | blocked | unknown.

    'blocked' means our IP or the probe itself was refused: the reply is
    indeterminate for the mailbox and callers must report it as unknown,
    never invalid.
    """
    t = (text or "").lower()
    if code in (250, 251, 252):
        return "valid"
    if code in (450, 451, 452, 421):
        return "blocked"  # temp failure / greylist
    if code in (550, 551, 553, 554):
        # A strong "user unknown" wins even if generic policy words also appear.
        if "5.1.1" in t or any(tok in t for tok in _NOT_FOUND):
            return "invalid"
        if any(tok in t for tok in _BLOCKED) or "5.7." in t:
            return "blocked"
        return "unknown"  # ambiguous hard reject
    return "unknown"
