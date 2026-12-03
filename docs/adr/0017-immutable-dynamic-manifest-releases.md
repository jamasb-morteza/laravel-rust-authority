# ADR 0017 — Immutable dynamic manifest releases

Accepted initial execution slice. Use optional dynamic-policy Cargo feature
for a bounded UTF-8 manifest parser and native persistence. Reuse typed
backing Resource and DynamicResource stable ability slots. Parse to the
existing structured dynamic AST and validate every rule through shared IR.
No second interpreter, arbitrary SQL, runtime DDL or new dependency.

Store original bounded source, exact deterministic host backing contract,
resource/object and global policy version in one immutable registry. Prepare
against trusted configuration, then publish the complete desired dynamic
snapshot in the existing root writer revision/audit transaction with
expected-version compare. Omitted objects fail closed; restore historical
source only under a new release. Static publication and dynamic publication
share version advancement and delegated grant invalidation. Do not retain
an unpersisted native dynamic policy route. Host owns publication authority,
actual physical data migration and stable slot semantics.

Load only the active writer snapshot, validate the contract, reparse and
recompile, bind the native policy to the exact boundary. Existing revision
and context fences remain authoritative; audit copies metadata only.
No dynamic object-wide permission facts or mutation until correct logical
namespace and field/target contracts are implemented. Grammar evolution,
rich diagnostics and fuzz/benchmark/independent review remain open.
