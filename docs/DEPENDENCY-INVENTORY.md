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
The previous filename-only heuristic missed REUSE-style LICENSES
directories. Updated inventory includes their text files: crc-catalog,
encodify and mail-builder each include MIT/Apache texts there.
Eleven archives still have no recognized notice member:
jni, jni-macros, jni-sys-macros, objc2-core-foundation,
objc2-system-configuration, both r-efi versions,
rustls-platform-verifier-android, valuable and two winapi target crates.
A local source/README header probe found licensing indicators in jni,
jni-macros, valuable and the two winapi archives; the others require
upstream/embedded-source examination. This is not a legal determination.
The JSON inventory lists exact names, versions, checksums and paths.

```sh
scripts/package-third-party-notices.py
(cd target/release-bundles && sha256sum -c third-party-notices.tar.gz.sha256)
```

The strict notice packager re-verifies 407 exact archive checksums and
copies actual recognized regular-file license/notice members, including
declared license-file and LICENSES directory entries, into a deterministic
tar.gz without extracting arbitrary crate contents. Includes exact
inventory and REVIEW-REQUIRED.json. The 2026-12-04 bundle contains 739
notice files (3,549,851 bytes), with 11 unresolved archives; checksum
verified. It includes target-specific and development dependencies
rather than claiming all are distributed runtime code. Review artifact
only; LEGAL_CLEARANCE=NOT_ASSERTED.

Remaining: independent license/notice and chosen-expression review,
upstream publisher/signature provenance, yanked/maintenance warnings,
build-script and native/system dependency review, supported target/MSRV
validation and repeat advisory scan at release. Archive checksum matching
proves correspondence to committed lock metadata, not trusted upstream
provenance or absence of malicious code. No legal clearance claimed.


Fresh final candidate review (2026-12-04): live public sparse index
matched all 407 checksums, zero yanked/unavailable after four transport
retries. Locked x86_64 Linux normal+build feature graphs (dev excluded)
contain 1 core-only, 318 default, 328 all-feature external versions,
none of the 11 unresolved notice-member archives. This narrows the
Linux review scope, not legal clearance or all-target support.
All-feature selected graph contains 39 custom-build targets and
ring 0.17.14 native links. Upstream provenance, actual source/build
script review, license choices and other targets remain open.
