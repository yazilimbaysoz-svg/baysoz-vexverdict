"""Version and attribution constants for baysoz-vexverdict.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

__version__ = "0.1.0"

TOOL_NAME = "baysoz-vexverdict"
AUTHOR = "Baysöz Labs"
AUTHOR_EMAIL = "baysozlabs@proton.me"
PROJECT_URL = "https://github.com/yazilimbaysoz-svg/baysoz-vexverdict"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"


def version_string() -> str:
    """Return the canonical version banner including Baysöz Labs attribution."""
    return f"{TOOL_NAME} {__version__} ({AUTHOR} <{AUTHOR_EMAIL}>)"
