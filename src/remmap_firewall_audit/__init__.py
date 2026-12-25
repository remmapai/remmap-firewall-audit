"""Zero-dependency firewall and cloud security-group auditor."""

__version__ = "0.1.0"

from .engine import audit_file, audit_text  # noqa: E402,F401
from .rules import RULES, Finding  # noqa: E402,F401
