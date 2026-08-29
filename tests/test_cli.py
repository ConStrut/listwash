import csv

import pytest

from listwash import core
from listwash.cli import main


def fake_mx(alive_domains):
    def mx_hosts(domain, resolver):
        return ["mx." + domain] if domain in alive_domains else []
    return mx_hosts


def write_csv(path, header, rows):
    with open(path, "w", newline="", encoding="utf-8-sig") as f:
        w = csv.writer(f)
        w.writerow(header)
        w.writerows(rows)


def read_csv(path):
    with open(path, newline="", encoding="utf-8-sig") as f:
        return list(csv.reader(f))


def test_verify_no_smtp(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(core, "mx_hosts", fake_mx({"alive.example"}))
    src = str(tmp_path / "leads.csv")
    out = str(tmp_path / "out.csv")
    write_csv(src, ["Company", "Contact Email"], [
        ["Acme", "buyer@alive.example"],
        ["Duplicate", "Buyer@ALIVE.example"],
        ["Ghost", "x@dead.example"],
        ["Typo", "not-an-email"],
        ["Empty", ""],
    ])

    assert main(["verify", src, "--no-smtp", "--out", out]) == 0

    rows = read_csv(out)
    assert rows[0] == ["Company", "Contact Email", "verdict", "smtp_code",
                       "detail", "flags", "mx_domain"]
    by_company = {r[0]: r for r in rows[1:]}
    assert by_company["Acme"][2] == "unknown"          # MX ok, SMTP not probed
    assert by_company["Duplicate"][2] == "unknown"     # same address, same verdict
    assert by_company["Ghost"][2] == "invalid"
    assert by_company["Typo"][2] == "invalid"
    assert by_company["Empty"][2] == ""                # blank cell, blank verdict
    assert "verdict breakdown" in capsys.readouterr().out


def test_email_column_autodetect_by_content(monkeypatch, tmp_path):
    monkeypatch.setattr(core, "mx_hosts", fake_mx({"alive.example"}))
    src = str(tmp_path / "odd.csv")
    out = str(tmp_path / "out.csv")
    write_csv(src, ["name", "primary_contact"], [
        ["A", "a@alive.example"],
        ["B", "b@alive.example"],
    ])
    assert main(["verify", src, "--no-smtp", "--out", out]) == 0
    assert all(r[2] == "unknown" for r in read_csv(out)[1:])


def test_smtp_requires_helo(tmp_path, capsys):
    src = str(tmp_path / "x.csv")
    write_csv(src, ["email"], [["a@b.co"]])
    with pytest.raises(SystemExit):
        main(["verify", src])
    assert "--helo" in capsys.readouterr().err


def test_check_command(monkeypatch, capsys):
    monkeypatch.setattr(core, "mx_hosts", fake_mx(set()))
    assert main(["check", "ghost@dead.example", "--no-smtp"]) == 0
    out = capsys.readouterr().out
    assert "ghost@dead.example" in out and "invalid" in out
