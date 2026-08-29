import types

import dns.exception
import dns.resolver
import pytest

from listwash.mx import DNSUnavailable, mx_hosts


class StubResolver:
    """resolve() plays back {(rdtype): answers-or-exception}."""

    def __init__(self, script):
        self.script = script

    def resolve(self, domain, rdtype):
        result = self.script[rdtype]
        if isinstance(result, Exception):
            raise result
        return result


def mx_record(pref, host):
    return types.SimpleNamespace(preference=pref, exchange=host)


def test_mx_sorted_by_preference():
    r = StubResolver({"MX": [mx_record(20, "backup.example."), mx_record(10, "primary.example.")]})
    assert mx_hosts("corp.example", r) == ["primary.example", "backup.example"]


def test_nxdomain_is_dead():
    r = StubResolver({"MX": dns.resolver.NXDOMAIN(), "A": dns.resolver.NXDOMAIN()})
    assert mx_hosts("dead.example", r) == []


def test_no_mx_falls_back_to_implicit_a():
    r = StubResolver({"MX": dns.resolver.NoAnswer(), "A": ["93.184.216.34"]})
    assert mx_hosts("web-only.example", r) == ["web-only.example"]


def test_timeout_raises_instead_of_declaring_dead():
    # A gateway that drops MX queries must not turn live domains into "dead".
    r = StubResolver({"MX": dns.exception.Timeout()})
    with pytest.raises(DNSUnavailable):
        mx_hosts("gmail.com", r)


def test_servfail_on_fallback_raises():
    r = StubResolver({"MX": dns.resolver.NoAnswer(),
                      "A": dns.resolver.NoNameservers()})
    with pytest.raises(DNSUnavailable):
        mx_hosts("flaky.example", r)
