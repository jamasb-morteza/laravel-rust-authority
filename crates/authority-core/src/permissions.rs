use crate::{Error, Resource};
use std::{borrow::Cow, marker::PhantomData};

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
    key: Cow<'static, str>,
    relation_key: Option<Cow<'static, str>>,
    grants: bool,
    delegation: bool,
}
impl<R: Resource> Clone for Permission<R> {
    fn clone(&self) -> Self {
        Self {
            ability: self.ability,
            key: self.key.clone(),
            relation_key: self.relation_key.clone(),
            grants: self.grants,
            delegation: self.delegation,
        }
    }
}
impl<R: Resource> Permission<R> {
    pub const fn new(ability: R::Ability, key: &'static str) -> Self {
        Self {
            ability,
            key: Cow::Borrowed(key),
            relation_key: None,
            grants: false,
            delegation: false,
        }
    }

    /// Also allow subjects that hold this relationship on the resource.
    /// The relation name is static trusted policy configuration, never request input.
    pub fn with_relation(mut self, relation_key: &'static str) -> Self {
        self.relation_key = Some(Cow::Borrowed(relation_key));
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

    pub fn relation_key(&self) -> Option<&str> {
        self.relation_key.as_deref()
    }

    pub fn ability(&self) -> R::Ability {
        self.ability
    }
    pub fn key(&self) -> &str {
        self.key.as_ref()
    }
}

#[derive(Clone)]
struct DynamicScope {
    version: i64,
    field: &'static str,
    object: std::sync::Arc<str>,
}
/// Validated immutable mapping between a resource's abilities and stable
/// permission keys. Each ability and key may occur only once.
pub struct PermissionCatalog<R: Resource> {
    entries: Vec<Permission<R>>,
    dynamic_scope: Option<DynamicScope>,
    _resource: PhantomData<fn() -> R>,
}
impl<R: Resource> Clone for PermissionCatalog<R> {
    fn clone(&self) -> Self {
        Self {
            entries: self.entries.clone(),
            dynamic_scope: self.dynamic_scope.clone(),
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
            if !valid_permission_key(&entry.key)
                || entry.key.starts_with("dynamic.")
                || entry.relation_key.as_deref().is_some_and(|relation| {
                    !valid_relation_key(relation) || relation.starts_with("dynamic-")
                })
                || entries[..index]
                    .iter()
                    .any(|previous| previous.key == entry.key || previous.ability == entry.ability)
            {
                return Err(Error::InvalidExpression);
            }
        }
        Ok(Self {
            entries,
            dynamic_scope: None,
            _resource: PhantomData,
        })
    }
    /// Internal adapter contract for a published logical object/ability.
    /// No implicit delegation. The native registry must also enforce the
    /// exact discriminator and release; this catalog is not authorization.
    #[cfg(feature = "dynamic-policy")]
    #[doc(hidden)]
    pub fn for_dynamic_object(
        ability: R::Ability,
        version: i64,
        object: &str,
        logical_ability: &str,
        relationship_id: Option<i64>,
        grants: bool,
    ) -> Result<Self, Error>
    where
        R: crate::DynamicResource,
    {
        let key = dynamic_permission_key(version, object, logical_ability)?;
        if relationship_id.is_some_and(|id| id <= 0) || !valid_resource_key(R::AUTHORITY_KEY) {
            return Err(Error::InvalidExpression);
        }
        let field = R::OBJECT_DISCRIMINATOR;
        let schema = crate::schema::<R>()?;
        if schema.get(field) != Some(&crate::Kind::Text)
            || field == R::ID_FIELD
            || Some(field) == R::TENANT_FIELD
        {
            return Err(Error::InvalidSchema);
        }
        Ok(Self {
            dynamic_scope: Some(DynamicScope {
                version,
                field,
                object: object.into(),
            }),
            entries: vec![Permission {
                ability,
                key: Cow::Owned(key),
                relation_key: relationship_id.map(|id| Cow::Owned(format!("dynamic-{id}"))),
                grants,
                delegation: false,
            }],
            _resource: PhantomData,
        })
    }
    pub fn dynamic_version(&self) -> Option<i64> {
        self.dynamic_scope.as_ref().map(|s| s.version)
    }
    pub(crate) fn object_scope(&self) -> Option<(&'static str, std::sync::Arc<str>)> {
        self.dynamic_scope
            .as_ref()
            .map(|s| (s.field, s.object.clone()))
    }
    pub fn resource_key(&self) -> &'static str {
        R::AUTHORITY_KEY
    }
    pub fn entries(&self) -> &[Permission<R>] {
        &self.entries
    }
    pub fn key_for(&self, ability: R::Ability) -> Option<&str> {
        self.entries
            .iter()
            .find(|entry| entry.ability == ability)
            .map(|entry| entry.key.as_ref())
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
    pub fn relation_for(&self, ability: R::Ability) -> Option<&str> {
        self.entries
            .iter()
            .find(|entry| entry.ability == ability)
            .and_then(|entry| entry.relation_key.as_deref())
    }
}

/// Release-qualified dynamic key; reserved from ordinary static catalogs.
#[cfg(feature = "dynamic-policy")]
pub fn dynamic_permission_key(version: i64, object: &str, ability: &str) -> Result<String, Error> {
    fn name(s: &str) -> bool {
        s.len() <= 63
            && s.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
            && s.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    }
    if version <= 0 || !name(object) || !name(ability) {
        return Err(Error::InvalidExpression);
    }
    Ok(format!("dynamic.v{version}.{object}.{ability}"))
}
