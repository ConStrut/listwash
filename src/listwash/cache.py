"""Per-address SMTP verdict cache: a plain JSON file with atomic writes."""

import json
import os
from datetime import date


def default_cache_path():
    if os.name == "nt":
        base = os.environ.get("LOCALAPPDATA", os.path.expanduser("~"))
    else:
        base = os.environ.get("XDG_CACHE_HOME", os.path.expanduser("~/.cache"))
    return os.path.join(base, "listwash", "smtp_cache.json")


def load(path):
    if os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    return {}


def save(path, obj):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(obj, f, ensure_ascii=False, indent=1)
    os.replace(tmp, path)


def fresh_enough(entry, today, max_age_days):
    """True if a cache entry may be served instead of re-probing.

    'unknown' verdicts only count same-day: greylists and blocks are meant to
    be retried on a later run. Definitive verdicts honor max_age_days.
    """
    try:
        age = (date.fromisoformat(today) - date.fromisoformat(entry.get("checked", ""))).days
    except ValueError:
        return False
    if entry.get("verdict") == "unknown":
        return age == 0
    return 0 <= age <= max_age_days
