from typing import ClassVar

from listwash import probe
from listwash.probe import probe_domain

HELO = "probe.example"
FROM = "verify@probe.example"


class FakeSMTP:
    """Stands in for smtplib.SMTP. Class attributes configure behavior:
    responses maps address -> (code, bytes); default covers everything else."""

    responses: ClassVar[dict] = {}
    default = (550, b"5.1.1 user unknown")
    fail_connect = False

    def __init__(self, local_hostname=None, timeout=None):
        self.local_hostname = local_hostname

    def connect(self, host, port):
        assert port == 25
        if self.fail_connect:
            raise ConnectionRefusedError("blocked by ISP")
        return 220, b"ok"

    def ehlo_or_helo_if_needed(self):
        pass

    def mail(self, addr):
        return 250, b"ok"

    def rcpt(self, addr):
        return self.responses.get(addr, self.default)

    def rset(self):
        pass

    def quit(self):
        pass


def use_fake(monkeypatch, **attrs):
    fake = type("Fake", (FakeSMTP,), {"responses": {}, **attrs})
    monkeypatch.setattr(probe.smtplib, "SMTP", fake)
    return fake


def run(domain, emails):
    return probe_domain(domain, emails, helo=HELO, mail_from=FROM,
                        hosts=["mx.fake"], pause=0)


def test_honest_server_per_address_verdicts(monkeypatch):
    fake = use_fake(monkeypatch)
    fake.responses["real@corp.example"] = (250, b"2.1.5 OK")
    # control (random) address and dead@ both hit the 550 default
    catch_all, res = run("corp.example", ["real@corp.example", "dead@corp.example"])
    assert catch_all is False
    assert res["real@corp.example"][0] == "valid"
    assert res["dead@corp.example"][0] == "invalid"


def test_catch_all_domain(monkeypatch):
    use_fake(monkeypatch, default=(250, b"2.1.5 OK"))
    catch_all, res = run("all.example", ["a@all.example", "b@all.example"])
    assert catch_all is True
    assert all(v[0] == "catch-all" for v in res.values())


def test_greylisting_control_gives_unknown_for_all(monkeypatch):
    use_fake(monkeypatch, default=(450, b"4.2.0 greylisted, try again"))
    catch_all, res = run("grey.example", ["a@grey.example"])
    assert catch_all is None
    assert res["a@grey.example"][0] == "unknown"


def test_policy_block_control_gives_unknown_for_all(monkeypatch):
    use_fake(monkeypatch, default=(550, b"5.7.606 Access denied, banned sending IP"))
    catch_all, res = run("m365.example", ["a@m365.example", "b@m365.example"])
    assert catch_all is None
    assert all(v[0] == "unknown" for v in res.values())


def test_connect_failure_gives_unknown(monkeypatch):
    use_fake(monkeypatch, fail_connect=True)
    catch_all, res = run("closed.example", ["a@closed.example"])
    assert catch_all is None
    verdict, _, detail = res["a@closed.example"]
    assert verdict == "unknown"
    assert "connect failed" in detail
