"""Command-line interface: `listwash verify LIST.csv` and `listwash check ADDR...`."""

import argparse
import csv
import os
import sys
from collections import Counter

from . import __version__, core
from .classify import load_domain_set, normalize


def _shared_options(parser):
    parser.add_argument("--no-smtp", action="store_true",
                        help="passive tiers only (syntax / MX / disposable); no port 25")
    parser.add_argument("--helo", metavar="DOMAIN",
                        help="HELO name for the SMTP probe -- a domain you control; "
                             "required unless --no-smtp")
    parser.add_argument("--mail-from", metavar="ADDR",
                        help="MAIL FROM for the probe (default: verify@<helo>)")
    parser.add_argument("--workers", type=int, default=8, metavar="N",
                        help="domains probed in parallel (default 8)")
    parser.add_argument("--fresh", action="store_true", help="ignore the verdict cache")
    parser.add_argument("--cache-days", type=int, default=7, metavar="N",
                        help="serve cached definitive verdicts up to N days old (default 7); "
                             "'unknown' verdicts are always re-probed on a new day")
    parser.add_argument("--resolvers", metavar="IP[,IP]",
                        help="DNS servers for MX lookups (default: system resolver)")
    parser.add_argument("--disposable-file", metavar="PATH",
                        help="replace the bundled disposable-domain list")
    parser.add_argument("--timeout", type=float, default=12.0, metavar="SEC",
                        help="SMTP connect timeout per MX (default 12)")
    parser.add_argument("--pause", type=float, default=0.4, metavar="SEC",
                        help="delay between RCPTs to the same server (default 0.4)")


def _verify_kwargs(ap, args):
    smtp = not args.no_smtp
    if smtp and not args.helo:
        ap.error("SMTP probing sends RCPT TO from your IP and must identify itself.\n"
                 "Pass --helo yourdomain.com (MAIL FROM defaults to verify@<helo>),\n"
                 "or use --no-smtp to run only the passive tiers.")
    return {
        "smtp": smtp,
        "helo": args.helo,
        "mail_from": args.mail_from,
        "workers": args.workers,
        "fresh": args.fresh,
        "cache_days": args.cache_days,
        "nameservers": args.resolvers.split(",") if args.resolvers else None,
        "disposable": load_domain_set(args.disposable_file) if args.disposable_file else None,
        "connect_timeout": args.timeout,
        "pause": args.pause,
    }


def _read_csv(path):
    try:
        with open(path, newline="", encoding="utf-8-sig") as f:
            rows = list(csv.reader(f))
    except OSError as ex:
        sys.exit(f"cannot read {path}: {ex}")
    if not rows:
        sys.exit(f"{path} is empty")
    return rows[0], rows[1:]


def _detect_email_col(header, rows, override):
    if override:
        if override not in header:
            sys.exit(f"--email-col '{override}' not found. Columns: {header}")
        return header.index(override)
    for cand in ("email", "Email", "EMAIL", "email_address", "e-mail", "E-mail",
                 "Email Address"):
        if cand in header:
            return header.index(cand)
    for i in range(len(header)):  # first column that looks like email
        vals = [r[i] for r in rows if i < len(r) and r[i].strip()]
        if vals and sum("@" in v for v in vals) / len(vals) > 0.5:
            return i
    sys.exit(f"No email column found. Use --email-col. Columns: {header}")


def _progress(done, total):
    if total and done and (done % 25 == 0 or done == total):
        print(f"    {done}/{total} domains", flush=True)
    elif done == 0 and total:
        print(f"  probing {total} domains on port 25...", flush=True)


def _cmd_verify(ap, args):
    header, rows = _read_csv(args.input)
    idx = _detect_email_col(header, rows, args.email_col)
    cells = [row[idx] if idx < len(row) else "" for row in rows]
    uniq = list(dict.fromkeys(n for n in (normalize(c) for c in cells) if n))
    targets = uniq[:args.limit] if args.limit else uniq
    print(f"{len(rows)} rows, {len(uniq)} unique addresses, verifying {len(targets)}")

    results = core.verify(targets, progress=_progress, **_verify_kwargs(ap, args))

    out = args.out or (os.path.splitext(args.input)[0] + "_verified.csv")
    verdicts, flag_counts = [], Counter()
    with open(out, "w", newline="", encoding="utf-8-sig") as f:
        w = csv.writer(f)
        w.writerow([*header, "verdict", "smtp_code", "detail", "flags", "mx_domain"])
        for row, cell in zip(rows, cells):
            r = results.get(normalize(cell))
            if not normalize(cell):
                extra = ["", "", "no address", "", ""]
            elif r is None:
                extra = ["unknown", "", "not checked (--limit)", "", ""]
            else:
                extra = [r["verdict"], r["smtp_code"], r["detail"], r["flags"], r["domain"]]
                verdicts.append(r["verdict"])
                if r["flags"]:
                    flag_counts[r["flags"]] += 1
            w.writerow(row + [""] * (len(header) - len(row)) + extra)

    print(f"\n-> {out}\n\nverdict breakdown:")
    counts = Counter(verdicts)
    for v, n in counts.most_common():
        print(f"  {v:<12} {n}")
    mailable = counts["valid"] + counts["catch-all"]
    print(f"\nmailable (valid + catch-all): {mailable} / {len(rows)}")
    if flag_counts:
        print("\nflags:")
        for fl, n in flag_counts.most_common():
            print(f"  {fl:<22} {n}")
    return 0


def _cmd_check(ap, args):
    results = core.verify(args.emails, progress=None, **_verify_kwargs(ap, args))
    width = max(len(e) for e in results) if results else 0
    for e, r in results.items():
        flags = f"  [{r['flags']}]" if r["flags"] else ""
        code = f" {r['smtp_code']}" if r["smtp_code"] else ""
        print(f"{e:<{width}}  {r['verdict']:<11}{code}  {r['detail']}{flags}")
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="listwash",
        description="Self-hosted email list verifier: syntax, MX, disposable, "
                    "and polite SMTP mailbox probing with catch-all detection.")
    ap.add_argument("--version", action="version", version=f"listwash {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)

    v = sub.add_parser("verify", help="verify every address in a CSV file")
    v.add_argument("input", help="CSV file with an email column")
    v.add_argument("--out", metavar="PATH", help="output CSV (default: <input>_verified.csv)")
    v.add_argument("--email-col", metavar="NAME",
                   help="name of the email column (auto-detected otherwise)")
    v.add_argument("--limit", type=int, default=0, metavar="N",
                   help="only verify the first N unique addresses")
    _shared_options(v)

    c = sub.add_parser("check", help="check one or more addresses")
    c.add_argument("emails", nargs="+", metavar="EMAIL")
    _shared_options(c)

    args = ap.parse_args(argv)
    if args.cmd == "verify":
        return _cmd_verify(ap, args)
    return _cmd_check(ap, args)


if __name__ == "__main__":
    raise SystemExit(main())
