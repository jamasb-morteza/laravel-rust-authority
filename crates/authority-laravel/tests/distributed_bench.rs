//! Independent benchmark binary: no monolithic integration test code.
use authority_core::*;
use authority_laravel::{AuthorityServiceProvider, GrantTerms, RelationshipSubject};
use laravel::{
    Application,
    config::{Env, database::ConnectionConfig},
    db,
    testing::MakesConsoleRequests,
};
mod support;
use support::*;
#[path = "stress/mod.rs"]
mod stress;
