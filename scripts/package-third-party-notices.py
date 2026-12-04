#!/usr/bin/env python3
"""Assemble exact locked-archive notice files for review, not legal clearance."""
import gzip
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import subprocess
import sys
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "target/release-bundles"
MAX_NOTICE_BYTES = 2_097_152
MAX_TOTAL_BYTES = 64 * 1024 * 1024


def add_bytes(tar, name, data):
    info = tarfile.TarInfo(name)
    info.size = len(data)
    info.mode = 0o644
    info.mtime = 0
    tar.addfile(info, io.BytesIO(data))


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    cache = Path(os.environ.get("CARGO_HOME", Path.home() / ".cargo")) / "registry/cache"
    with tempfile.TemporaryDirectory(dir=OUT, prefix=".notice-build-") as directory:
        tmp = Path(directory)
        inventory = tmp / "inventory.json"
        subprocess.run([sys.executable, str(ROOT / "scripts/check-dependency-archives.py"),
                        "--output", str(inventory)], check=True)
        records = json.loads(inventory.read_text())["packages"]
        if not records or any(r["status"] != "verified" for r in records):
            raise ValueError("Incomplete strict dependency inventory")
        missing, count, size = [], 0, 0
        artifact = tmp / "third-party-notices.tar.gz"
        with artifact.open("wb") as file, gzip.GzipFile(filename="", mode="wb", fileobj=file, mtime=0) as zipped, tarfile.open(fileobj=zipped, mode="w") as out:
            add_bytes(out, "inventory.json", inventory.read_bytes())
            for row in records:
                name, version = row["name"], row["version"]
                prefix = f"{name}-{version}/"
                archive = sorted(cache.glob(f"*/{name}-{version}.crate"))[0]
                paths = set(row["notices"])
                if row["license_file"]:
                    paths.add(row["license_file"].removeprefix("./"))
                if not paths:
                    missing.append({"name": name, "version": version, "license": row["license"]})
                # Verify and read the same opened archive, no filesystem extraction.
                with archive.open("rb") as stream:
                    if hashlib.file_digest(stream, "sha256").hexdigest() != row["sha256"]:
                        raise ValueError("Archive changed after inventory")
                    stream.seek(0)
                    with tarfile.open(fileobj=stream, mode="r:gz") as source:
                        for path in sorted(paths):
                            relative = PurePosixPath(path)
                            if relative.is_absolute() or ".." in relative.parts or relative.as_posix() != path:
                                raise ValueError("Invalid notice member path")
                            member = source.getmember(prefix + path)
                            if not member.isfile() or not 0 <= member.size <= MAX_NOTICE_BYTES:
                                raise ValueError("Unsupported notice member")
                            data = source.extractfile(member).read()
                            if len(data) != member.size:
                                raise ValueError("Truncated notice member")
                            size += len(data)
                            if size > MAX_TOTAL_BYTES:
                                raise ValueError("Notice size exceeds bounded inventory budget")
                            add_bytes(out, "crates/" + prefix + path, data)
                            count += 1
            report = {"verified_archives": len(records), "collected_notice_files": count,
                      "notice_bytes": size, "no_notice_member": missing,
                      "legal_clearance": False,
                      "scope": "exact public locked registry archives, including target-specific/dev dependencies"}
            add_bytes(out, "REVIEW-REQUIRED.json", (json.dumps(report, indent=2, sort_keys=True) + "\n").encode())
        checksum = hashlib.sha256(artifact.read_bytes()).hexdigest()
        # Output is an unsigned review artifact, not release authorization.
        final = OUT / artifact.name
        os.replace(artifact, final)
        (OUT / (artifact.name + ".sha256")).write_text(f"{checksum}  {artifact.name}\n")
        print(f"NOTICE_BUNDLE archives={len(records)} files={count} missing={len(missing)} bytes={size}")
        print(f"NOTICE_BUNDLE_SHA256={checksum}")
        print("LEGAL_CLEARANCE=NOT_ASSERTED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
