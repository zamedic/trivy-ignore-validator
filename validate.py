#!/usr/bin/env python3
"""
validate.py — Validate .trivyignore entries against the OSV.dev vulnerability database.

Usage:
    python validate.py --file .trivyignore
    python validate.py --file .trivyignore --json
    python validate.py --file .trivyignore --workers 20
"""

import argparse
import json
import sys
from pathlib import Path

from trivyignore import parse_trivyignore
from osv_client import check_vulnerabilities
from azuredevops import format_azure_devops_markdown, format_azure_devops_annotations


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Validate .trivyignore entries against OSV.dev for available fixes."
    )
    parser.add_argument(
        "--file", "-f",
        required=True,
        type=Path,
        help="Path to the .trivyignore file to validate",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Output results as JSON instead of human-readable text",
    )
    parser.add_argument(
        "--workers",
        type=int,
        default=10,
        help="Number of parallel OSV API requests (default: 10)",
    )
    parser.add_argument(
        "--azure-devops",
        action="store_true",
        help="Include Azure Pipelines Markdown summary in output",
    )
    args = parser.parse_args()

    if not args.file.exists():
        print(f"Error: file not found: {args.file}", file=sys.stderr)
        return 2

    content = args.file.read_text()
    vuln_ids = parse_trivyignore(content)

    if not vuln_ids:
        print("No vulnerability IDs found in trivyignore file.")
        return 0

    results = check_vulnerabilities(vuln_ids, max_workers=args.workers)

    invalid = [(vid, fix) for vid, fix in results if fix is not None]
    valid = [(vid, fix) for vid, fix in results if fix is None]

    if args.json:
        output = {
            "total": len(results),
            "valid_ignores": valid,
            "invalid_ignores": [{"id": vid, "fixed_version": fix} for vid, fix in invalid],
        }
        print(json.dumps(output, indent=2))
        return 1 if invalid else 0

    # Text output
    if invalid:
        print("❌ Invalid ignores (fix available):")
        for vid, fix in invalid:
            print(f"  ❌ {vid}: fixed in {fix}")

    if valid:
        print("✅ Valid ignores (no fix known):")
        for vid, _ in valid:
            print(f"  ✅ {vid}: no fix known")

    summary = f"\n{len(invalid)} invalid, {len(valid)} valid out of {len(results)} total"
    print(summary)

    if args.azure_devops:
        print("\n" + format_azure_devops_markdown(results))

    return 1 if invalid else 0


if __name__ == "__main__":
    sys.exit(main())
