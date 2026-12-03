# ADR 0002: Restricted initial slice

Historical design record: tenant-only storage/API details are superseded by ADR 0011.
Start with bigint identities, bool/i64 fields, bounded boolean AST, mandatory
tenant constraint. No nullable attributes or arbitrary SQL. Broader IDs,
dynamic schemas, graphs, grants, revision stores and cache are future gates.
Choose framework 0.1.5 from installed source, with default features disabled.

Provisional package license MIT, matching the framework. Maintainer approval
needed before publication; transitive license audit remains open.
