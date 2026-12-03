# Architecture
Facade -> Laravel adapter -> relational plan -> core. Core has no dependencies.
Relational crate owns the context-bound predicate. Laravel adapter lowers into
native db::Condition; no administrator SQL. Later add authoritative PostgreSQL
repositories for role/relationship/grant facts and revision transactions.
Never expose an unrestricted query as an authorized proof. Start a fresh query
from a trusted table mapping; do not attach policy to arbitrary unions or joins.

The initial native read wrapper exposes contains, count and bounded keyset ID
pagination. Underlying builder is private; writer connection is selected.
No field data or mutation API exposed. Trust still depends on the application's
membership resolution, policy freshness, schema mapping and connection configuration.
