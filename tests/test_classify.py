from listwash.classify import (
    classify_address,
    classify_code,
    disposable_domains,
    flags_str,
    free_providers,
    normalize,
    role_prefixes,
)


def test_normalize():
    assert normalize("  Bob@Example.COM ") == "bob@example.com"
    assert normalize(None) == ""
    assert normalize("") == ""


def test_syntax():
    assert classify_address("jane.doe+tag@example.co.uk")["syntax_ok"]
    assert classify_address("o'brien@example.ie")["syntax_ok"]
    assert not classify_address("no-at-sign")["syntax_ok"]
    assert not classify_address("two@@example.com")["syntax_ok"]
    assert not classify_address("user@no-tld")["syntax_ok"]
    assert not classify_address("")["syntax_ok"]


def test_flags():
    a = classify_address("info@gmail.com")
    assert a["is_role"] and a["is_free"]
    assert flags_str(a) == "role,free"

    b = classify_address("jane@example.com", disposable={"example.com"})
    assert b["is_disposable"] and not b["is_role"] and not b["is_free"]
    assert flags_str(b) == "disposable"

    c = classify_address("jane@corp.example")
    assert flags_str(c) == ""


def test_bundled_lists_load():
    assert len(disposable_domains()) > 5000
    assert "gmail.com" in free_providers()
    assert "info" in role_prefixes()
    assert "postmaster" in role_prefixes()


def test_classify_code_accept():
    assert classify_code(250, "2.1.5 OK") == "valid"
    assert classify_code(251, "forwarded") == "valid"


def test_classify_code_temp_failures_are_blocked():
    assert classify_code(450, "4.2.0 greylisted, try again later") == "blocked"
    assert classify_code(451, "temporary local problem") == "blocked"
    assert classify_code(421, "too many connections") == "blocked"


def test_classify_code_user_unknown_is_invalid():
    assert classify_code(550, "5.1.1 The email account that you tried to reach "
                              "does not exist") == "invalid"
    assert classify_code(550, "user unknown") == "invalid"
    assert classify_code(551, "no such mailbox") == "invalid"


def test_classify_code_policy_rejects_are_blocked_not_invalid():
    # The Microsoft 365 trap: "access denied" says nothing about the mailbox.
    assert classify_code(550, "5.4.1 Recipient address rejected: Access denied") == "blocked"
    assert classify_code(554, "5.7.1 blocked by reputation") == "blocked"
    assert classify_code(550, "listed on a blacklist") == "blocked"


def test_classify_code_user_unknown_beats_policy_words():
    # A strong not-found token wins even when generic policy words also appear.
    assert classify_code(550, "5.1.1 user unknown; rejected due to policy") == "invalid"


def test_classify_code_ambiguous():
    assert classify_code(550, "no thanks") == "unknown"
    assert classify_code(None, "connection lost") == "unknown"
    assert classify_code(999, "?") == "unknown"
