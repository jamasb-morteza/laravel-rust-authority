# Native Laravel integration

Verified installed laravel-rust 0.1.5 source: ServiceProvider::register,
Registrar::instance and migrations().add(db::migrations!(...)), async
#[policy] returning Access, native db::connection(name), AnyConnection
transaction/query/table, use_write_connection, native bound UUID/Timestamp,
correlated EXISTS, db::all/any, native count/pluck/order/limit.

Construct Authority(registry, connection_name) at trusted startup, register
AuthorityServiceProvider::new(authority), run migrations on that named
connection and provision boundary/catalog through authorized admin workflow.
Host provides actor verification and optional tenancy adapter; resolve current
verified tenant through Authority::boundary. The package does not choose
tenant or connection from request input. Native named connection is used in
all stores, nested query lowering and revision transactions, independent of
ambient default. Framework migration command remains host-controlled and
must target the configured connection.

Resolve Authority and host-defined immutable VersionedPolicy instances from
container as needed. Native policy checks scope.contains(ResourceId).
For list reads use count/ids_after/check_many. Core-only feature omits
Laravel integration. Separate provider/topology adapters, native cache/events/
queues/scheduler, field/mutation integration, commands and full developer
experience remain planned; audit real framework APIs before adopting them.


Native event::dispatch and Dispatcher::listen were verified in installed
Laravel Rust 0.1.5 source and tested with the native EventFake and listener.
AuditStore::dispatch_after replays committed revision envelopes outside
transactions; listeners receive AuthorizationRevisionChanged. Host worker
and checkpoint/retry remain explicit. Native queues/scheduler pending.
