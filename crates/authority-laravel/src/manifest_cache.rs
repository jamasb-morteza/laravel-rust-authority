//! Optional shared cache of immutable manifest source, not decisions.
//! PostgreSQL must provide the current release and digest before every load.
use laravel::{abort_with, cache::Repository};
use sha2::{Digest, Sha256};
use std::time::Duration;
use tokio::time::{sleep, timeout};

/// Trusted configuration of a named native Laravel cache store. For
/// shared caching use a Redis store and dedicated deployment namespace.
/// Cache is an optimization, never authoritative for policy content.
#[derive(Clone, Debug)]
pub struct ManifestCacheConfig {
    store: String,
    namespace: String,
    ttl: Duration,
    timeout: Duration,
}
impl ManifestCacheConfig {
    pub fn new(
        store: &str,
        namespace: &str,
        ttl_seconds: u32,
        timeout_ms: u32,
    ) -> laravel::Result<Self> {
        fn valid(s: &str, max: usize) -> bool {
            !s.is_empty()
                && s.len() <= max
                && s.bytes()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))
        }
        if !valid(store, 128)
            || !valid(namespace, 63)
            || !(1..=86400).contains(&ttl_seconds)
            || !(1..=1000).contains(&timeout_ms)
        {
            return Err(abort_with(422, "Invalid manifest cache configuration"));
        }
        Ok(Self {
            store: store.into(),
            namespace: namespace.into(),
            ttl: Duration::from_secs(ttl_seconds.into()),
            timeout: Duration::from_millis(timeout_ms.into()),
        })
    }
    pub(crate) fn key(
        &self,
        boundary: &str,
        resource: &str,
        object: &str,
        version: i64,
        digest: &str,
    ) -> String {
        format!(
            "authority:manifest:v1:{}:{boundary}:{resource}:{object}:{version}:{digest}",
            self.namespace
        )
    }

    /// Cache read/lock/write failures and contention fall back to the
    /// authoritative loader. The bounded wait and expiring lock are
    /// only stampede reduction, not a correctness or availability gate.
    pub(crate) async fn read_through<F>(
        &self,
        key: &str,
        digest: &str,
        load: F,
    ) -> laravel::Result<String>
    where
        F: AsyncFnOnce() -> laravel::Result<String>,
    {
        let Ok(cache) = laravel::cache::store(&self.store) else {
            return load().await;
        };
        if let Some(value) = self.read(&cache, key, digest).await {
            return Ok(value);
        }
        let lock = cache.lock(&format!("{key}:fill"), Duration::from_secs(5));
        match timeout(self.timeout, lock.acquire()).await {
            Ok(Ok(true)) => {
                let result = if let Some(value) = self.read(&cache, key, digest).await {
                    Ok(value)
                } else {
                    let result = load().await;
                    if let Ok(value) = &result {
                        // Only an authoritative, digest-matching source
                        // can be written. Late fills of identical immutable
                        // content are harmless even after lease expiry.
                        if matches_digest(value, digest) {
                            let _ = timeout(self.timeout, cache.put(key, value, self.ttl)).await;
                        }
                    }
                    result
                };
                let _ = timeout(self.timeout, lock.release()).await;
                result
            }
            Ok(Ok(false)) => {
                // Give a concurrent worker a bounded chance to populate.
                sleep(self.timeout.min(Duration::from_millis(20))).await;
                if let Some(value) = self.read(&cache, key, digest).await {
                    Ok(value)
                } else {
                    load().await
                }
            }
            _ => load().await,
        }
    }

    async fn read(&self, cache: &Repository, key: &str, digest: &str) -> Option<String> {
        match timeout(self.timeout, cache.get::<String>(key)).await {
            Ok(Ok(Some(value))) if matches_digest(&value, digest) => Some(value),
            _ => None,
        }
    }
}

pub(crate) fn matches_digest(source: &str, digest: &str) -> bool {
    !source.is_empty()
        && source.len() <= 65536
        && digest.len() == 64
        && Sha256::digest(source.as_bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
            == digest
}
