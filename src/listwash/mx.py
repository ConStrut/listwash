"""MX resolution (tier 2)."""

import dns.exception
import dns.resolver

# Authoritative "this name / record does not exist" answers. Only these may
# contribute to an 'invalid' verdict.
_NEGATIVE = (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer)


class DNSUnavailable(Exception):
    """DNS lookup failed for reasons that say nothing about the domain
    (timeout, SERVFAIL, no reachable nameservers). A domain must never be
    called dead on the strength of one of these."""


def make_resolver(nameservers=None, timeout=6.0):
    """Build a resolver. Uses the system DNS configuration by default; pass
    nameservers (e.g. ["1.1.1.1", "8.8.8.8"]) when the local gateway resolver
    mishandles or drops MX queries -- some consumer routers do."""
    if nameservers:
        resolver = dns.resolver.Resolver(configure=False)
        resolver.nameservers = list(nameservers)
    else:
        resolver = dns.resolver.Resolver()
    resolver.timeout = resolver.lifetime = timeout
    return resolver


def mx_hosts(domain, resolver):
    """Return MX hosts sorted by preference; fall back to the domain's A record
    (RFC 5321 implicit MX) if there are no MX records but the host resolves.

    Returns [] only when DNS answered authoritatively that nothing exists.
    Raises DNSUnavailable when the lookup itself failed, so callers report
    'unknown' instead of wrongly pruning a live domain.
    """
    try:
        answers = resolver.resolve(domain, "MX")
        hosts = sorted((r.preference, str(r.exchange).rstrip(".")) for r in answers)
        return [h for _, h in hosts if h]
    except _NEGATIVE:
        pass
    except dns.exception.DNSException as ex:
        raise DNSUnavailable(type(ex).__name__) from ex
    try:
        if resolver.resolve(domain, "A"):
            return [domain]  # implicit MX -- rare, treat as low-confidence
    except _NEGATIVE:
        pass
    except dns.exception.DNSException as ex:
        raise DNSUnavailable(type(ex).__name__) from ex
    return []
