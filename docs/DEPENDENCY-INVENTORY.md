# Locked dependency archive and license inventory

```sh
scripts/check-dependency-archives.py --output target/release-bundles/dependency-inventory.json
scripts/audit-dependencies.py
```

The archive checker reads all three tracked lockfiles, verifies exact
public registry source and consistent SHA-256 metadata, hashes each
cached .crate archive, compares embedded package name/version, and
records declared license expression, license-file metadata, candidate
notice paths and declared Rust version. It reads tar members without
extracting arbitrary archive paths. Every cached copy must match.
The strict command fails if an archive is absent, checksum/manifest
invalid or licensing metadata missing. CI's --available mode permits
missing platform-specific caches only and still fails corrupt archives.
It does not approve any license. The separate OSV advisory gate checks
exact locked public versions; a match or incomplete response fails.

Recorded on 2026-12-04: 407/407 unique locked registry archives verified,
no missing archives, checksum mismatch or missing license declaration.
A separate local sparse registry cache probe matched all 407 exact
versions/checksums and found zero yanked entries in that cached snapshot.
This is not a fresh remote registry/yank check.
Dominant declarations are MIT OR Apache-2.0 (189), MIT (86),
Apache-2.0 OR MIT (32), Unicode-3.0 (22). Other expressions include
BSD, ISC, Zlib, BSL, 0BSD, Unlicense and LLVM exceptions.
r-efi 5.3.0 and 6.0.0 declare MIT OR Apache-2.0 OR LGPL-2.1-or-later;
webpki-roots and webpki-root-certs 1.0.12 declare CDLA-Permissive-2.0.
These are declared alternatives/terms, not a legal conclusion.
Fourteen archives have no matching conventional notice filename:
crc-catalog, encodify, jni, jni-macros, jni-sys-macros, mail-builder,
objc2-core-foundation, objc2-system-configuration, both r-efi versions,
rustls-platform-verifier-android, valuable and two winapi target crates.
This heuristic is not proof of missing legal notices; inspect embedded
source headers, upstream license terms and distribution obligations.
The JSON inventory lists exact names, versions, checksums and paths.

Remaining: independent license/notice and chosen-expression review,
upstream publisher/signature provenance, yanked/maintenance warnings,
build-script and native/system dependency review, supported target/MSRV
validation and repeat advisory scan at release. Archive checksum matching
proves correspondence to committed lock metadata, not trusted upstream
provenance or absence of malicious code. No legal clearance claimed.
