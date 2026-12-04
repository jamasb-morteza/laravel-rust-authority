#!/usr/bin/env python3
"""Check exact public registry packages from committed lockfiles.

OSV querybatch (https://google.github.io/osv.dev/post-v1-querybatch/).
Only registry names and versions are transmitted. No workspace names,
private packages, source code, environment or credentials are submitted.
Any unknown source, missing checksum, API failure or match fails the gate.
This is advisory matching, not reachability, licensing or independent review.
"""
import json
from pathlib import Path
import re
import sys
import tomllib
import urllib.request

ROOT = Path(__file__).resolve().parent.parent
LOCKS = [ROOT / "Cargo.lock", ROOT / "examples/reference-app/Cargo.lock", ROOT / "fuzz/Cargo.lock"]
SOURCE = "registry+https://github.com/rust-lang/crates.io-index"
URL = "https://api.osv.dev/v1/querybatch"


def inventory():
    packages = {}
    checksums = {}
    for path in LOCKS:
        entries = tomllib.loads(path.read_text())["package"]
        count = 0
        for item in entries:
            if "source" not in item:
                continue  # Local workspace/path packages.
            name, version = item["name"], item["version"]
            checksum = item.get("checksum", "")
            if item["source"] != SOURCE or not re.fullmatch(r"[a-f0-9]{64}", checksum):
                raise ValueError(f"Unverified dependency source/checksum: {name} {version}")
            key = (name, version)
            if key in checksums and checksums[key] != checksum:
                raise ValueError(f"Conflicting checksums: {name} {version}")
            checksums[key] = checksum
            packages.setdefault(key, set()).add(str(path.relative_to(ROOT)))
            count += 1
        print(f"LOCKFILE {path.relative_to(ROOT)}: {count} registry entries", flush=True)
    if not packages:
        raise ValueError("Empty dependency inventory")
    return packages


def batch(queries):
    request = urllib.request.Request(
        URL, data=json.dumps({"queries": queries}).encode(),
        headers={"Content-Type": "application/json", "User-Agent": "authority-release-audit/1"},
    )
    with urllib.request.urlopen(request, timeout=30) as response:
        payload = json.load(response)
    results = payload["results"]
    if not isinstance(results, list) or len(results) != len(queries):
        raise ValueError("OSV returned an incomplete batch")
    return results


def main():
    packages = inventory()
    keys = sorted(packages)
    matches = set()
    for start in range(0, len(keys), 100):
        pending = [
            {"package": {"ecosystem": "crates.io", "name": name}, "version": version}
            for name, version in keys[start:start + 100]
        ]
        for _ in range(32):
            if not pending:
                break
            follow = []
            for query, result in zip(pending, batch(pending), strict=True):
                if (not isinstance(result, dict)
                        or not set(result).issubset({"vulns", "next_page_token"})
                        or not isinstance(result.get("vulns", []), list)):
                    raise ValueError("OSV returned a malformed result")
                for vulnerability in result.get("vulns", []):
                    advisory = vulnerability["id"]
                    if not isinstance(advisory, str) or not advisory:
                        raise ValueError("OSV returned an invalid advisory identifier")
                    matches.add((query["package"]["name"], query["version"], advisory))
                if token := result.get("next_page_token"):
                    follow.append({**query, "page_token": token})
            pending = follow
        if pending:
            raise ValueError("OSV pagination exceeded safety bound")
    for name, version, advisory in sorted(matches):
        print(f"ADVISORY {name} {version} {advisory} [{', '.join(sorted(packages[(name,version)]))}]")
    print(f"OSV_COMPLETE packages={len(keys)} matches={len(matches)}")
    return 1 if matches else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, KeyError, TypeError) as error:
        print(f"OSV_INCOMPLETE: {error}", file=sys.stderr)
        sys.exit(2)
