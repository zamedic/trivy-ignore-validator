"""Parser for .trivyignore file format."""

import re
from typing import List


def parse_trivyignore(content: str) -> List[str]:
    """
    Parse a .trivyignore file and return a list of vulnerability IDs.

    Handles:
    - Lines starting with '#' (comments)
    - Empty lines
    - Lines with only whitespace
    - CVE IDs: CVE-YYYY-NNNNN
    - Vendor-specific IDs (queried as-is)
    """
    ids = []
    for line in content.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        # Remove inline comments
        if " #" in stripped:
            stripped = stripped.split(" #", 1)[0].strip()
        if stripped:
            ids.append(stripped)
    return ids
