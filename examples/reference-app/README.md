# Laravel Authority reference application

An independent Cargo consumer with five executable backend scenarios.
Read [the integration guide](../../docs/REFERENCE-APPLICATIONS.md)
before adapting the examples to an application.

From the repository root, on Linux with PostgreSQL tools and a
Redis-compatible server/client installed:

```bash
CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=2 scripts/test-references.sh
```

Omit CARGO_NET_OFFLINE if dependencies need downloading. The runner
compiles the separate locked manifest, boots Laravel, creates
disposable PostgreSQL and Redis instances, migrates, seeds synthetic
data and executes the five scenarios. It cleans up the fixture services.
The runtime source uses the fixture's private PostgreSQL socket,
not a real application database URL. Do not copy fixture credentials,
role provisioning or synthetic authentication into production.

No HTTP server, browser, Telegram account or RoxiFile/RoxiRM installation
is required. Each scenario is a separate module and authorization
application namespace, not a separate deployable product.
