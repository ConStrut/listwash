"""SMTP mailbox probing (tier 4).

Connects to a domain's MX on port 25 and issues RCPT TO WITHOUT ever sending
DATA, so no mail is delivered. A random control address probed first detects
catch-all/accept-all domains and servers that refuse the probing IP outright,
before any real-address answer is trusted.
"""

import random
import smtplib
import string
import time

from .classify import classify_code

CONNECT_TIMEOUT = 12.0  # seconds per MX connection
PROBE_PAUSE = 0.4       # polite delay between RCPTs to the same server


def _rand_local(n=16):
    return "".join(random.choice(string.ascii_lowercase + string.digits) for _ in range(n))


def _clip(msg):
    return (msg or "").replace("\n", " ")[:160]


def probe_domain(domain, emails, *, helo, mail_from, hosts,
                 connect_timeout=CONNECT_TIMEOUT, pause=PROBE_PAUSE):
    """SMTP-probe every address at one domain over a shared connection.

    hosts is the domain's MX host list (from mx.mx_hosts); must be non-empty.
    Returns (catch_all, {email: (verdict, code, detail)}) where catch_all is
    True/False, or None when the domain could not be assessed at all.
    """
    server = None
    last_err = ""
    for host in hosts[:3]:
        try:
            server = smtplib.SMTP(local_hostname=helo, timeout=connect_timeout)
            server.connect(host, 25)
            server.ehlo_or_helo_if_needed()
            break
        except Exception as ex:  # blocked / refused / timeout
            last_err = f"{type(ex).__name__}: {ex}"
            server = None
    if server is None:
        return None, {e: ("unknown", "", f"connect failed: {last_err}") for e in emails}

    def rcpt(addr):
        """One MAIL FROM/RCPT TO round; reconnect once if the session dropped.
        Returns (code, text)."""
        nonlocal server
        for attempt in (1, 2):
            try:
                server.mail(mail_from)
                code, msg = server.rcpt(addr)
                server.rset()
                return code, msg.decode(errors="replace") if isinstance(msg, bytes) else str(msg)
            except (OSError, smtplib.SMTPServerDisconnected,
                    smtplib.SMTPResponseException) as ex:
                if attempt == 2:
                    return None, f"{type(ex).__name__}: {ex}"
                try:
                    server = smtplib.SMTP(local_hostname=helo, timeout=connect_timeout)
                    server.connect(hosts[0], 25)
                    server.ehlo_or_helo_if_needed()
                except Exception as ex2:
                    return None, f"reconnect failed: {ex2}"
        return None, "unreachable"

    try:
        # Control probe: a random address that cannot exist. Its result tells us
        # what KIND of domain this is before we trust any real-address answer.
        ca_code, ca_msg = rcpt(f"{_rand_local()}@{domain}")
        ca_state = classify_code(ca_code, ca_msg)
        time.sleep(pause)

        # Domain rejects even the probe by policy, or is greylisting: nothing
        # can be determined for ANY address here. Don't guess.
        if ca_state == "blocked":
            reason = f"server refused probe ({ca_code}) {_clip(ca_msg)}".strip()
            return None, {e: ("unknown", ca_code or "", reason) for e in emails}
        # Random address accepted: catch-all, so acceptance is meaningless.
        if ca_state == "valid":
            return True, {e: ("catch-all", ca_code, "accepts all recipients") for e in emails}
        # Otherwise the server distinguished the fake address (invalid/unknown):
        # it answers honestly, so per-address probing is trustworthy.

        results = {}
        for e in emails:
            code, msg = rcpt(e)
            state = classify_code(code, msg)
            detail = _clip(msg)
            if state == "valid":
                results[e] = ("valid", code, detail)
            elif state == "invalid":
                results[e] = ("invalid", code, detail or "mailbox not found")
            elif state == "blocked":
                results[e] = ("unknown", code or "", detail or "greylisted / blocked")
            else:
                results[e] = ("unknown", code or "", detail or "ambiguous")
            time.sleep(pause)
    finally:
        try:
            server.quit()
        except Exception:
            pass

    return False, results
