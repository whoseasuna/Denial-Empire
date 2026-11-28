"""Print the instagrapi method signatures this app relies on at runtime.

Usage: ``python check_signatures.py`` (after installing requirements.txt).
Exits with status 1 if the installed instagrapi version is incompatible.
"""

from __future__ import annotations

import json
import sys

from instagram import verify_installed_signatures


def main() -> int:
    """Report verified signatures; nonzero exit means an incompatible library."""
    report = verify_installed_signatures()
    print(json.dumps(report, indent=2, sort_keys=True))
    return 1 if report["problems"] else 0


if __name__ == "__main__":
    sys.exit(main())
