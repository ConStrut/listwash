"""Verification pipeline: ties the syntax, MX, disposable, and SMTP tiers together."""

from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import date

from . import cache as cachemod
from .classify import classify_address, disposable_domains, flags_str, normalize
from .mx import DNSUnavailable, make_resolver, mx_hosts
from .probe import CONNECT_TIMEOUT, PROBE_PAUSE, probe_domain

VERDICTS = ("valid", "invalid", "catch-all", "unknown", "do_not_mail")


def verify(emails, *, smtp=True, helo=None, mail_from=None, workers=8,
           resolver=None, nameservers=None, disposable=None,
           cache_path=None, cache_days=7, fresh=False,
           connect_timeout=CONNECT_TIMEOUT, pause=PROBE_PAUSE, progress=None):
    """Verify addresses. Returns {normalized_email: result_dict}.

    Each result dict has: email, verdict, smtp_code, detail, flags, domain.
    Verdicts: valid | invalid | catch-all | unknown | do_not_mail.

    smtp=True (the default) probes mailboxes over port 25 and requires helo=
    your domain; mail_from defaults to verify@<helo>. smtp=False runs the
    passive tiers only (syntax / MX / disposable).

    progress, if given, is called as progress(done_domains, total_domains);
    it is called once with done=0 before probing starts.
    """
    if smtp:
        if not helo:
            raise ValueError(
                "SMTP probing must identify itself: pass helo='yourdomain.com' "
                "(mail_from defaults to verify@<helo>), or set smtp=False."
            )
        mail_from = mail_from or f"verify@{helo}"

    if resolver is None:
        resolver = make_resolver(nameservers)
    if disposable is None:
        disposable = disposable_domains()

    uniq = list(dict.fromkeys(n for n in (normalize(e) for e in emails) if n))
    attrs = {e: classify_address(e, disposable) for e in uniq}
    results = {}

    def finish(email, verdict, code="", detail=""):
        a = attrs[email]
        results[email] = {"email": email, "verdict": verdict,
                          "smtp_code": str(code or ""), "detail": detail,
                          "flags": flags_str(a), "domain": a["domain"]}

    by_domain = {}
    for e in uniq:
        a = attrs[e]
        if not a["syntax_ok"]:
            finish(e, "invalid", detail="bad syntax")
        elif a["is_disposable"]:
            # Send-suppress regardless of what the server would accept.
            finish(e, "do_not_mail", detail="disposable domain")
        else:
            by_domain.setdefault(a["domain"], []).append(e)

    if not smtp:
        for d, es in by_domain.items():
            try:
                alive = bool(mx_hosts(d, resolver))
            except DNSUnavailable as ex:
                for e in es:
                    finish(e, "unknown", detail=f"DNS lookup failed ({ex})")
                continue
            for e in es:
                if alive:
                    finish(e, "unknown", detail="MX ok; SMTP not probed")
                else:
                    finish(e, "invalid", detail="no MX / dead domain")
        return results

    path = cache_path or cachemod.default_cache_path()
    store = {} if fresh else cachemod.load(path)
    today = date.today().isoformat()

    pending = {}
    for d, es in by_domain.items():
        for e in es:
            entry = store.get(e)
            if entry and cachemod.fresh_enough(entry, today, cache_days):
                finish(e, entry["verdict"], entry.get("code", ""), entry.get("detail", ""))
            else:
                pending.setdefault(d, []).append(e)

    total = len(pending)
    if progress:
        progress(0, total)

    def work(domain):
        try:
            hosts = mx_hosts(domain, resolver)
        except DNSUnavailable as ex:
            return {e: ("unknown", "", f"DNS lookup failed ({ex})") for e in pending[domain]}
        if not hosts:
            return {e: ("invalid", "", "no MX / dead domain") for e in pending[domain]}
        _, res = probe_domain(domain, pending[domain], helo=helo, mail_from=mail_from,
                              hosts=hosts, connect_timeout=connect_timeout, pause=pause)
        return res

    done = 0
    with ThreadPoolExecutor(max_workers=workers) as ex:
        futures = {ex.submit(work, d): d for d in pending}
        for fut in as_completed(futures):
            d = futures[fut]
            try:
                res = fut.result()
            except Exception as exn:
                res = {e: ("unknown", "", f"probe error: {exn}") for e in pending[d]}
            for e, (v, c, det) in res.items():
                finish(e, v, c, det)
                store[e] = {"verdict": v, "code": str(c or ""), "detail": det,
                            "checked": today}
            done += 1
            if progress:
                progress(done, total)
            if done % 25 == 0:
                cachemod.save(path, store)
    if total:
        cachemod.save(path, store)
    return results
