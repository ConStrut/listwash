"""listwash -- self-hosted email list verification.

Four tiers, all run from your own machine: syntax, MX/DNS, disposable/role
detection, and a polite SMTP RCPT probe with catch-all detection. No mail is
ever sent and no address ever leaves your network except in the probe itself.
"""

from .core import verify

__version__ = "0.1.0"
__all__ = ["__version__", "verify"]
