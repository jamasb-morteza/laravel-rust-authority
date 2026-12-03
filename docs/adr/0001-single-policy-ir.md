# ADR 0001: One validated policy representation

Historical design record: tenant-only storage/API details are superseded by ADR 0011.
Accepted for initial slice. Warrant motivates relational filtering; Cedar motivates
default deny and deny precedence; OpenFGA motivates future relationship tuples.
Use our restricted IR for both evaluators; do not embed a separate policy server.
Native Laravel conditions avoid handwritten SQL and bind parameters. PostgreSQL
RLS is later defense in depth, not a substitute for application policies.
References: https://laravel-warrant.dev/ (detailed review pending),
https://docs.cedarpolicy.com/auth/authorization.html, https://openfga.dev/docs,
https://www.postgresql.org/docs/18/ddl-rowsecurity.html.
