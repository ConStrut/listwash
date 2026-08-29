from listwash.cache import fresh_enough, load, save


def test_roundtrip(tmp_path):
    path = str(tmp_path / "sub" / "cache.json")
    save(path, {"a@b.c": {"verdict": "valid", "checked": "2026-01-01"}})
    assert load(path)["a@b.c"]["verdict"] == "valid"
    assert load(str(tmp_path / "missing.json")) == {}


def test_definitive_verdicts_honor_max_age():
    entry = {"verdict": "valid", "checked": "2026-08-20"}
    assert fresh_enough(entry, "2026-08-27", 7)
    assert not fresh_enough(entry, "2026-08-28", 7)


def test_unknown_only_counts_same_day():
    entry = {"verdict": "unknown", "checked": "2026-08-27"}
    assert fresh_enough(entry, "2026-08-27", 7)
    assert not fresh_enough(entry, "2026-08-28", 7)


def test_garbage_entry_is_stale():
    assert not fresh_enough({}, "2026-08-27", 7)
    assert not fresh_enough({"verdict": "valid", "checked": "yesterday"}, "2026-08-27", 7)
