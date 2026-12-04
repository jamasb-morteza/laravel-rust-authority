#!/usr/bin/env python3
"""Verify cached crates against Cargo.lock; inventory declared licensing.

No automatic license approval or network download. The exact locked archive
is hashed before reading its embedded manifest or notice names. Unavailable
archives fail the strict gate; selected Linux-only scans may use --available.
"""
import argparse
import collections
import hashlib
import json
import os
from pathlib import Path
import tarfile
import tomllib

import importlib.util
import sys
sys.dont_write_bytecode = True

# Use the same exact lockfile/source/checksum policy as the advisory gate.
spec = importlib.util.spec_from_file_location("dependency_audit", Path(__file__).with_name("audit-dependencies.py"))
audit = importlib.util.module_from_spec(spec)
spec.loader.exec_module(audit)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--available", action="store_true", help="Report missing archives without failing for absence only")
    parser.add_argument("--output", type=Path, help="Write machine-readable inventory")
    args = parser.parse_args()
    packages = audit.inventory()
    expected = {}
    for lock in audit.LOCKS:
        for item in tomllib.loads(lock.read_text())["package"]:
            if "source" in item:
                expected[item["name"], item["version"]] = item["checksum"]
    cargo = Path(os.environ.get("CARGO_HOME", Path.home() / ".cargo"))
    registry = cargo / "registry" / "cache"
    records = []
    errors = 0
    for name, version in sorted(packages):
        key = name, version
        archives = sorted(registry.glob(f"*/{name}-{version}.crate"))
        record = {"name": name, "version": version, "sha256": expected[key],
                  "lockfiles": sorted(packages[key]), "status": "missing"}
        if archives:
            try:
                # Check all cached copies, not just the first one.
                for archive in archives:
                    with archive.open("rb") as stream:
                        if hashlib.file_digest(stream, "sha256").hexdigest() != expected[key]:
                            raise ValueError("archive checksum mismatch")
                prefix = f"{name}-{version}/"
                with tarfile.open(archives[0], "r:gz") as tar:
                    member = tar.getmember(prefix + "Cargo.toml")
                    if not member.isfile() or member.size > 2_097_152:
                        raise ValueError("invalid manifest member")
                    stream = tar.extractfile(member)
                    if stream is None:
                        raise ValueError("missing manifest")
                    pkg = tomllib.loads(stream.read().decode("utf-8"))["package"]
                    if pkg["name"] != name or pkg["version"] != version:
                        raise ValueError("manifest identity mismatch")
                    license_id = pkg.get("license")
                    license_file = pkg.get("license-file")
                    # REUSE-style LICENSES/MIT.txt and similar directories
                    # are legal notices even though the basename is not LICENSE.
                    notice_names = sorted(m.name.removeprefix(prefix) for m in tar
                                          if m.isfile() and m.name.startswith(prefix)
                                          and (Path(m.name).name.upper().startswith(("LICENSE", "LICENCE", "COPYING", "NOTICE", "COPYRIGHT"))
                                               or any(part.upper() in ("LICENSES", "LICENCES") for part in Path(m.name.removeprefix(prefix)).parts[:-1])))
                    if not license_id and not license_file:
                        raise ValueError("missing declared license")
                    if license_file:
                        # License-file is metadata, but the file must exist in the archive.
                        target = prefix + license_file.removeprefix("./")
                        if not tar.getmember(target).isfile():
                            raise ValueError("declared license file absent")
                    record.update(status="verified", license=license_id, license_file=license_file, notices=notice_names,
                                  rust_version=pkg.get("rust-version"))
            except (OSError, ValueError, KeyError, tarfile.TarError) as exc:
                record.update(status="error", error=str(exc))
                errors += 1
        records.append(record)
    counts = collections.Counter(r["status"] for r in records)
    licenses = collections.Counter(r.get("license") or "<license-file>" for r in records if r["status"] == "verified")
    print("ARCHIVES", json.dumps(dict(counts), sort_keys=True))
    print("LICENSES", json.dumps(dict(sorted(licenses.items())), sort_keys=True))
    for r in records:
        if r["status"] != "verified":
            print(r["status"].upper(), r["name"], r["version"], r.get("error", ""))
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps({"packages": records, "status_counts": counts, "declared_license_counts": licenses}, indent=2, sort_keys=True) + "\n")
    return 1 if errors or (counts["missing"] and not args.available) else 0


if __name__ == "__main__":
    raise SystemExit(main())
