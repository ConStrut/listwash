import pytest

from listwash import core
from listwash.mx import DNSUnavailable


def fake_mx(alive_domains):
    def mx_hosts(domain, resolver):
        return ["mx." + domain] if domain in alive_domains else []
    return mx_hosts


def test_smtp_requires_helo():
    with pytest.raises(ValueError, match="helo"):
        core.verify(["a@example.com"], smtp=True)


def test_passive_tiers(monkeypatch):
    monkeypatch.setattr(core, "mx_hosts", fake_mx({"alive.example"}))
    res = core.verify(
        ["ok@alive.example", "gone@dead.example", "not-an-email",
         "trash@throwaway.example", "  OK@Alive.Example "],
        smtp=False, disposable={"throwaway.example"})

    assert res["ok@alive.example"]["verdict"] == "unknown"
    assert "SMTP not probed" in res["ok@alive.example"]["detail"]
    assert res["gone@dead.example"]["verdict"] == "invalid"
    assert res["not-an-email"]["verdict"] == "invalid"
    assert res["not-an-email"]["detail"] == "bad syntax"
    assert res["trash@throwaway.example"]["verdict"] == "do_not_mail"
    assert len(res) == 4  # duplicate normalized away


def test_dns_failure_is_unknown_not_invalid(monkeypatch, tmp_path):
    def broken_mx(domain, resolver):
        raise DNSUnavailable("Timeout")

    monkeypatch.setattr(core, "mx_hosts", broken_mx)

    res = core.verify(["a@gmail.com"], smtp=False)
    assert res["a@gmail.com"]["verdict"] == "unknown"
    assert "DNS lookup failed" in res["a@gmail.com"]["detail"]

    res = core.verify(["a@gmail.com"], helo="probe.example",
                      cache_path=str(tmp_path / "c.json"), fresh=True)
    assert res["a@gmail.com"]["verdict"] == "unknown"
    assert "DNS lookup failed" in res["a@gmail.com"]["detail"]


def test_smtp_tier_with_cache(monkeypatch, tmp_path):
    monkeypatch.setattr(core, "mx_hosts", fake_mx({"corp.example"}))

    def fake_probe(domain, emails, **kw):
        return False, {e: ("valid", 250, "2.1.5 OK") for e in emails}

    monkeypatch.setattr(core, "probe_domain", fake_probe)
    cache_file = str(tmp_path / "cache.json")

    res = core.verify(["a@corp.example"], helo="probe.example", cache_path=cache_file)
    assert res["a@corp.example"]["verdict"] == "valid"

    # Second run must be served from cache: a probe would now blow up.
    def boom(*a, **kw):
        raise AssertionError("probe called despite cache")

    monkeypatch.setattr(core, "probe_domain", boom)
    res2 = core.verify(["a@corp.example"], helo="probe.example", cache_path=cache_file)
    assert res2["a@corp.example"]["verdict"] == "valid"

    # --fresh bypasses the cache and probes again.
    calls = []

    def counting(domain, emails, **kw):
        calls.append(domain)
        return False, {e: ("valid", 250, "ok") for e in emails}

    monkeypatch.setattr(core, "probe_domain", counting)
    core.verify(["a@corp.example"], helo="probe.example", cache_path=cache_file, fresh=True)
    assert calls == ["corp.example"]


def test_mail_from_defaults_to_helo(monkeypatch, tmp_path):
    monkeypatch.setattr(core, "mx_hosts", fake_mx({"corp.example"}))
    seen = {}

    def fake_probe(domain, emails, *, helo, mail_from, **kw):
        seen["helo"], seen["mail_from"] = helo, mail_from
        return False, {e: ("valid", 250, "ok") for e in emails}

    monkeypatch.setattr(core, "probe_domain", fake_probe)
    core.verify(["a@corp.example"], helo="probe.example",
                cache_path=str(tmp_path / "c.json"), fresh=True)
    assert seen == {"helo": "probe.example", "mail_from": "verify@probe.example"}
