"""Azure Pipelines output formatter."""

import json
from typing import List, Optional


def format_azure_devops_markdown(results: List[tuple[str, Optional[str]]]) -> str:
    """
    Format results as Azure Pipelines Markdown summary annotations.

    Produces a table-compatible markdown string for use in Azure Pipelines build summaries.
    """
    lines = [
        "## Trivy Ignore Validation Results\n",
        "| Vulnerability ID | Status | Fixed Version |",
        "|---|---|---|",
    ]
    for vuln_id, fixed in results:
        if fixed:
            status = "❌ Invalid ignore"
            fixed_ver = fixed
        else:
            status = "✅ Valid ignore"
            fixed_ver = "—"
        lines.append(f"| `{vuln_id}` | {status} | `{fixed_ver}` |")

    return "\n".join(lines)


def format_azure_devops_annotations(results: List[tuple[str, Optional[str]]]) -> List[dict]:
    """
    Produce a list of Azure Pipeline log annotations for invalid ignores.

    Each annotation is a dict suitable for the Azure Pipelines API.
    """
    annotations = []
    for vuln_id, fixed in results:
        if fixed:
            annotations.append({
                "type": "error",
                "message": f"Trivy ignore for {vuln_id} is invalid: a fix is available in version {fixed}",
                "category": "TrivyIgnoreValidation",
            })
    return annotations
