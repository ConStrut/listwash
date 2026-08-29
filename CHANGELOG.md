# Changelog

## 0.1.0

Initial release.

- Four verification tiers: syntax, MX/DNS, disposable/role/free detection,
  SMTP RCPT probing with catch-all detection.
- `listwash verify LIST.csv` for CSV workflows, `listwash check ADDR...` for
  ad-hoc checks, and a `listwash.verify()` library API.
- Conservative SMTP reply classification: policy blocks, greylisting, and
  ambiguous hard rejects are reported as `unknown`, never `invalid`.
- Per-address verdict cache with same-day retry semantics for `unknown`.
- Single runtime dependency (dnspython).
