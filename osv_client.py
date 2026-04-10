"""OSV.dev API client."""

import urllib.request
import json
from typing import Optional, Dict, Any
from concurrent.futures import ThreadPoolExecutor, as_completed

OSV_API_BASE = "https://api.osv.dev/v1/vulns"


def query_osv(vuln_id: str) -> Optional[Dict[str, Any]]:
    """
    Query OSV.dev for a vulnerability ID.

    Returns the full response dict if found, None if 404 or error.
    A fix exists if any affected range has a 'fixed' event.
    """
    url = f"{OSV_API_BASE}/{vuln_id}"
    try:
        req = urllib.request.Request(url, headers={"Accept": "application/json"})
        with urllib.request.urlopen(req, timeout=30) as resp:
            if resp.status == 200:
                return json.loads(resp.read().decode())
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return None
    except Exception:
        pass
    return None


def get_fixed_version(response: Dict[str, Any]) -> Optional[str]:
    """
    Extract the first fixed version from an OSV response.

    Fixed versions appear in affected[].ranges[].events[].fixed.
    Returns the version string or None if no fix is recorded.
    """
    affected = response.get("affected", [])
    for entry in affected:
        ranges = entry.get("ranges", [])
        for r in ranges:
            events = r.get("events", [])
            for ev in events:
                if "fixed" in ev:
                    return ev["fixed"]
    return None


def check_vulnerability(vuln_id: str) -> tuple[str, Optional[str]]:
    """
    Check a single vulnerability ID against OSV.

    Returns (vuln_id, fixed_version) where fixed_version is None if no fix known.
    """
    resp = query_osv(vuln_id)
    if resp is None:
        # 404 or error → treat as unknown → assume no fix
        return (vuln_id, None)
    fixed = get_fixed_version(resp)
    return (vuln_id, fixed)


def check_vulnerabilities(vuln_ids: list[str], max_workers: int = 10) -> list[tuple[str, Optional[str]]]:
    """
    Check multiple vulnerability IDs in parallel.

    Returns a list of (vuln_id, fixed_version) tuples.
    """
    results = []
    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        futures = {executor.submit(check_vulnerability, vid): vid for vid in vuln_ids}
        for future in as_completed(futures):
            results.append(future.result())
    return results
