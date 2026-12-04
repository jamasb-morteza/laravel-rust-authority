# ADR 0035 — Physical recovery diagnostics and isolated qualification

Keep the existing exact recovery fingerprint (including sequence state)
as the strict offline admission check. Physical WAL replay can reserve
sequence values ahead while all security rows match. Add a distinct
data-only diagnostic marker format and never accept it in the strict
verify path. Test native physical backup, WAL archiving, named PITR
and planned local streaming switchover, with matching security rows
and nondecreasing allocation floors for every configured ascending,
noncycling fixture sequence. Do not silently reset sequences or
automatically admit a differing fingerprint. Host reviews recovery
timeline, actual sequence/domain state, independent current evidence,
external identity and cache/consumer reconciliation before admission.

Move the unchanged benchmark workload into a dedicated integration
target sharing fixture definitions with the native regression suite.
Record actual default release-profile workload measurements separately
from compilation. CI records explicit supported-version evidence
through isolated official PostgreSQL major containers and the declared
Rust minimum. Local network/download blockers do not establish support.
Independent review, legal/provenance and actual multi-host fencing
remain manual release gates. See QUALIFICATION.md.
