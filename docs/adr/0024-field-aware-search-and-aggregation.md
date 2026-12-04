# ADR 0024 — Field-aware query operations

Accept a closed bounded search request against trusted configured static
projection fields or current dynamic logical fields. Use the existing
row scope and independently AND every filter/sort field read guard.
No hidden-to-NULL masking for predicates; field-hidden rows cannot
influence a result through those fields. Count includes sort guards.
Use native bound comparisons/literal substring, explicit null tests,
deterministic ID tie-break, bounded offset pages. Reuse shared field
projection for one-statement sorted/redacted page. Integer aggregation
adds its independent field guard and computes one native statement;
return numeric SUM/AVG as decimal strings, counts and native min/max.
Keep all writer revision/context/lifecycle/object fences. No generic
query builder, raw input expressions, additional dependency or table.

Host chooses the trusted field/ability configuration. Visibility itself
is observable; result-based hidden-value inference protection is not
statistical privacy or timing resistance. No OR/global, arbitrary
grouped reports, sorted keyset cursor or external index claim yet.
See FIELD-AWARE-SEARCH.md.
