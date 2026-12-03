use crate::{Error, Resource};
use std::marker::PhantomData;

fn valid_resource_key(value: &str) -> bool {
    if value.is_empty() || value.len() > 63 {
        return false;
    }
    let mut bytes = value.bytes();
    bytes
        .next()
        .is_some_and(|first| first.is_ascii_lowercase() || first == b'_')
        && bytes.all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
}

pub(crate) fn valid_relation_key(value: &str) -> bool {
    if value.is_empty() || value.len() > 63 {
        return false;
    }
    let mut bytes = value.bytes();
    bytes.next().is_some_and(|first| first.is_ascii_lowercase())
        && bytes.all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_' || byte == b'-'
        })
}

fn valid_permission_key(value: &str) -> bool {
    if value.is_empty() || value.len() > 128 {
        return false;
    }
    value.split('.').all(|segment| {
        let mut bytes = segment.bytes();
        bytes.next().is_some_and(|first| first.is_ascii_lowercase())
            && bytes.all(|byte| {
                byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_' || byte == b'-'
            })
    })
}

/// A stable, application-defined permission key mapped to a resource ability.
/// Never reuse a key for different semantics after assigning it to users/roles.
pub struct Permission<R: Resource> {
    ability: R::Ability,
    key: &'static str,
    relation_key: Option<&'static str>,
    grants: bool,
    delegation: bool,
}
impl<R: Resource> Copy for Permission<R> {}
impl<R: Resource> Clone for Permission<R> {
    fn clone(&self) -> Self {
        *self
    }
}
impl<R: Resource> Permission<R> {
    pub const fn new(ability: R::Ability, key: &'static str) -> Self {
        Self {
            ability,
            key,
            relation_key: None,
            grants: false,
            delegation: false,
        }
    }

    /// Also allow subjects that hold this relationship on the resource.
    /// The relation name is static trusted policy configuration, never request input.
    pub const fn with_relation(mut self, relation_key: &'static str) -> Self {
        self.relation_key = Some(relation_key);
        self
    }

    /// Enable object-specific Allow/Deny grants for this ability.
    pub const fn with_grants(mut self) -> Self {
        self.grants = true;
        self
    }

    /// Enable bounded delegation for this ability (also enables grants).
    /// Mandatory and Deny predicates must be principal-independent so they
    /// apply identically to every ancestor of a delegated grant.
    pub const fn with_delegation(mut self) -> Self {
        self.grants = true;
        self.delegation = true;
        self
    }

    pub const fn grants_enabled(&self) -> bool {
        self.grants
    }

    pub fn relation_key(&self) -> Option<&'static str> {
        self.relation_key
    }

    pub fn ability(&self) -> R::Ability {
        self.ability
    }
    pub fn key(&self) -> &'static str {
        self.key
    }
}

/// Validated immutable mapping between a resource's abilities and stable
/// permission keys. Each ability and key may occur only once.
pub struct PermissionCatalog<R: Resource> {
    entries: Vec<Permission<R>>,
    _resource: PhantomData<fn() -> R>,
}
impl<R: Resource> Clone for PermissionCatalog<R> {
    fn clone(&self) -> Self {
        Self {
            entries: self.entries.clone(),
            _resource: PhantomData,
        }
    }
}
impl<R: Resource> PermissionCatalog<R> {
    pub fn new(entries: Vec<Permission<R>>) -> Result<Self, Error> {
        if entries.len() > 256 || !valid_resource_key(R::AUTHORITY_KEY) {
            return Err(Error::InvalidSchema);
        }
        for (index, entry) in entries.iter().enumerate() {
            if !valid_permission_key(entry.key)
                || entry
                    .relation_key
                    .is_some_and(|relation| !valid_relation_key(relation))
                || entries[..index]
                    .iter()
                    .any(|previous| previous.key == entry.key || previous.ability == entry.ability)
            {
                return Err(Error::InvalidExpression);
            }
        }
        Ok(Self {
            entries,
            _resource: PhantomData,
        })
    }
    pub fn resource_key(&self) -> &'static str {
        R::AUTHORITY_KEY
    }
    pub fn entries(&self) -> &[Permission<R>] {
        &self.entries
    }
    pub fn key_for(&self, ability: R::Ability) -> Option<&'static str> {
        self.entries
            .iter()
            .find(|entry| entry.ability == ability)
            .map(|entry| entry.key)
    }
    pub fn grants_for(&self, ability: R::Ability) -> bool {
        self.entries
            .iter()
            .any(|entry| entry.ability == ability && entry.grants)
    }
    pub fn delegation_for(&self, ability: R::Ability) -> bool {
        self.entries
            .iter()
            .any(|entry| entry.ability == ability && entry.delegation)
    }
    pub fn relation_for(&self, ability: R::Ability) -> Option<&'static str> {
        self.entries
            .iter()
            .find(|entry| entry.ability == ability)
            .and_then(|entry| entry.relation_key)
    }
}
