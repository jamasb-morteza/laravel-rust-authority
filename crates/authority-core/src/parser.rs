//! Optional bounded policy manifest language. Never executes host code or SQL.
use crate::{
    Compare, DynamicExpr, DynamicField, DynamicOperand, DynamicRule, DynamicSchema, DynamicValue,
    Effect, Error, IdentityRegistry, Kind, Resource, Rule, Uuid,
};

pub const MAX_MANIFEST_BYTES: usize = 65_536;

/// Stable host-owned ability slot mapping, not a request-defined enum.
pub trait DynamicResource: Resource {
    /// Bump when host ability-slot semantics or backing storage contract
    /// change, and publish a new authorization release.
    const CONTRACT_VERSION: u32;
    /// Immutable host-declared discriminator for every logical object.
    const OBJECT_DISCRIMINATOR: &'static str;

    fn ability_slot(name: &str) -> Option<Self::Ability>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyDiagnostic {
    SourceTooLarge,
    ComplexityLimit,
    ExpectedIdentifier,
    ExpectedToken,
    ExpectedOperand,
    InvalidLiteral,
    InvalidKind,
    UnexpectedDeclaration,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParseDiagnostic {
    pub code: PolicyDiagnostic,
    pub byte_offset: usize,
    pub line: usize,
    pub column: usize,
}
impl std::fmt::Display for ParseDiagnostic {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?} at {}:{}", self.code, self.line, self.column)
    }
}
impl std::error::Error for ParseDiagnostic {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ManifestDiagnostic {
    InvalidAbilitySlot,
    InvalidSchema(Error),
    InvalidPolicy(Error),
}
impl std::fmt::Display for ManifestDiagnostic {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for ManifestDiagnostic {}

/// Explicit opt-in to a release/object/ability-specific permission catalog.
#[derive(Debug, Clone)]
pub struct DynamicPermissionSpec {
    pub ability: String,
    pub relationships: bool,
    pub grants: bool,
}

/// Independent field rule mode; never creates row access.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum FieldAccessMode {
    Read,
    Write,
}
struct ManifestFieldRule {
    field: String,
    mode: FieldAccessMode,
    rule: DynamicRule,
}
/// Compiled logical field authorization for a selected ability.
pub struct CompiledFieldRules<R: Resource> {
    pub name: String,
    pub column: &'static str,
    pub kind: Kind,
    pub read: Vec<Rule<R>>,
    pub write: Vec<Rule<R>>,
}

/// Parsed logical definition, intentionally not an executable policy.
/// Construct only via bounded parser. Physical mapping and every rule are
/// validated against the host resource/registry before execution.
pub struct DynamicManifest {
    object: String,
    discriminator: String,
    fields: Vec<DynamicField>,
    abilities: Vec<(String, String)>,
    rules: Vec<DynamicRule>,
    permissions: Vec<DynamicPermissionSpec>,
    field_rules: Vec<ManifestFieldRule>,
}
impl DynamicManifest {
    pub fn parse(source: &str) -> Result<Self, ParseDiagnostic> {
        Parser::new(source)?.manifest()
    }
    pub fn object_key(&self) -> &str {
        &self.object
    }

    pub fn discriminator(&self) -> &str {
        &self.discriminator
    }
    pub fn permissions(&self) -> &[DynamicPermissionSpec] {
        &self.permissions
    }

    fn build_schema<R: DynamicResource>(
        &self,
        version: i64,
        registry: &IdentityRegistry,
    ) -> Result<DynamicSchema<R>, ManifestDiagnostic> {
        let mode_matches = match registry.config().mode() {
            crate::BoundaryMode::Standalone => {
                R::TENANT_FIELD.is_none() && R::TENANT_KIND.is_none()
            }
            crate::BoundaryMode::Tenant(crate::IdKind::BigInt) => {
                R::TENANT_KIND == Some(Kind::Integer)
            }
            crate::BoundaryMode::Tenant(crate::IdKind::Uuid) => R::TENANT_KIND == Some(Kind::Uuid),
        };
        if !mode_matches || R::CONTRACT_VERSION == 0 {
            return Err(ManifestDiagnostic::InvalidSchema(Error::BoundaryMismatch));
        }
        if self.discriminator != R::OBJECT_DISCRIMINATOR {
            return Err(ManifestDiagnostic::InvalidSchema(Error::InvalidSchema));
        }
        let abilities = self
            .abilities
            .iter()
            .map(|(alias, slot)| {
                R::ability_slot(slot)
                    .map(|a| (alias.clone(), a))
                    .ok_or(ManifestDiagnostic::InvalidAbilitySlot)
            })
            .collect::<Result<Vec<_>, _>>()?;
        let mut seen = std::collections::BTreeSet::new();
        if self.permissions.iter().any(|p| {
            !seen.insert(p.ability.as_str())
                || !self.abilities.iter().any(|(name, _)| name == &p.ability)
        }) {
            return Err(ManifestDiagnostic::InvalidPolicy(Error::InvalidExpression));
        }
        let schema = DynamicSchema::<R>::new(
            version,
            &self.object,
            &self.discriminator,
            self.fields.clone(),
            abilities,
        )
        .map_err(ManifestDiagnostic::InvalidSchema)?;
        Ok(schema)
    }

    /// Validate all field rules, including inactive abilities and modes.
    /// Undeclared access is represented by an empty (deny-all) rule set.
    pub fn compile_fields<R: DynamicResource>(
        &self,
        version: i64,
        registry: &IdentityRegistry,
        ability: &str,
    ) -> Result<Vec<CompiledFieldRules<R>>, ManifestDiagnostic> {
        let schema = self.build_schema::<R>(version, registry)?;
        self.compile_fields_on(&schema, registry, ability)
    }

    fn compile_fields_on<R: DynamicResource>(
        &self,
        schema: &DynamicSchema<R>,
        registry: &IdentityRegistry,
        ability: &str,
    ) -> Result<Vec<CompiledFieldRules<R>>, ManifestDiagnostic> {
        use std::collections::BTreeMap;
        let err = ManifestDiagnostic::InvalidPolicy;
        if !self.abilities.iter().any(|(name, _)| name == ability) {
            return Err(err(Error::InvalidExpression));
        }
        let mut groups: BTreeMap<(&str, &str, FieldAccessMode), Vec<DynamicRule>> = BTreeMap::new();
        for field in &self.field_rules {
            schema.field(&field.field).map_err(err)?;
            groups
                .entry((&field.rule.ability, &field.field, field.mode))
                .or_default()
                .push(field.rule.clone());
        }
        let mut result = BTreeMap::new();
        for ((slot, field, mode), rules) in groups {
            let (_, compiled) = schema.compile(registry, slot, &rules).map_err(err)?;
            if slot == ability {
                result.insert((field, mode), compiled);
            }
        }
        // Expose only logical fields declared in the manifest, not native
        // backing slots. Unspecified read/write rules always deny.
        self.fields
            .iter()
            .map(|field| {
                let name = field.name();
                let column = schema.field(name).map_err(err)?;
                Ok(CompiledFieldRules {
                    name: name.to_owned(),
                    column,
                    kind: field.kind(),
                    read: result
                        .remove(&(name, FieldAccessMode::Read))
                        .unwrap_or_default(),
                    write: result
                        .remove(&(name, FieldAccessMode::Write))
                        .unwrap_or_default(),
                })
            })
            .collect()
    }

    /// Validate the complete manifest against a trusted resource. No
    /// executable policy or source text is returned on validation failure.
    pub fn schema<R: DynamicResource>(
        &self,
        version: i64,
        registry: &IdentityRegistry,
    ) -> Result<DynamicSchema<R>, ManifestDiagnostic> {
        let schema = self.build_schema::<R>(version, registry)?;
        // Construction rejects empty ability lists; compilation validates
        // all rules, including those for abilities not requested here.
        schema
            .compile(registry, &self.abilities[0].0, &self.rules)
            .map_err(ManifestDiagnostic::InvalidPolicy)?;
        self.compile_fields_on(&schema, registry, &self.abilities[0].0)?;
        Ok(schema)
    }
    pub fn compile<R: DynamicResource>(
        &self,
        version: i64,
        registry: &IdentityRegistry,
        ability: &str,
    ) -> Result<(R::Ability, Vec<Rule<R>>), ManifestDiagnostic> {
        let schema = self.build_schema::<R>(version, registry)?;
        self.compile_fields_on(&schema, registry, ability)?;
        schema
            .compile(registry, ability, &self.rules)
            .map_err(ManifestDiagnostic::InvalidPolicy)
    }
}

struct Parser<'a> {
    source: &'a str,
    pos: usize,
    nodes: usize,
}
impl<'a> Parser<'a> {
    fn new(source: &'a str) -> Result<Self, ParseDiagnostic> {
        let p = Self {
            source,
            pos: 0,
            nodes: 0,
        };
        if source.len() > MAX_MANIFEST_BYTES {
            return Err(p.error(PolicyDiagnostic::SourceTooLarge));
        }
        Ok(p)
    }
    fn error(&self, code: PolicyDiagnostic) -> ParseDiagnostic {
        let prefix = &self.source[..self.pos];
        ParseDiagnostic {
            code,
            byte_offset: self.pos,
            line: prefix.bytes().filter(|b| *b == b'\n').count() + 1,
            column: prefix.rsplit('\n').next().unwrap_or("").chars().count() + 1,
        }
    }
    fn ws(&mut self) {
        while self
            .source
            .as_bytes()
            .get(self.pos)
            .is_some_and(u8::is_ascii_whitespace)
        {
            self.pos += 1;
        }
    }
    fn rest(&self) -> &'a str {
        &self.source[self.pos..]
    }
    fn ident_byte(b: u8) -> bool {
        b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_'
    }
    fn word(&mut self, word: &str) -> bool {
        self.ws();
        if self.rest().starts_with(word)
            && !self
                .rest()
                .as_bytes()
                .get(word.len())
                .is_some_and(|b| Self::ident_byte(*b))
        {
            self.pos += word.len();
            true
        } else {
            false
        }
    }
    fn expect_word(&mut self, word: &str) -> Result<(), ParseDiagnostic> {
        if self.word(word) {
            Ok(())
        } else {
            Err(self.error(PolicyDiagnostic::ExpectedToken))
        }
    }
    fn symbol(&mut self, symbol: &str) -> bool {
        self.ws();
        if self.rest().starts_with(symbol) {
            self.pos += symbol.len();
            true
        } else {
            false
        }
    }
    fn expect(&mut self, symbol: &str) -> Result<(), ParseDiagnostic> {
        if self.symbol(symbol) {
            Ok(())
        } else {
            Err(self.error(PolicyDiagnostic::ExpectedToken))
        }
    }
    fn ident(&mut self) -> Result<String, ParseDiagnostic> {
        self.ws();
        let start = self.pos;
        if !self
            .rest()
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_lowercase)
        {
            return Err(self.error(PolicyDiagnostic::ExpectedIdentifier));
        }
        while self
            .rest()
            .as_bytes()
            .first()
            .is_some_and(|b| Self::ident_byte(*b))
        {
            self.pos += 1;
        }
        if self.pos - start > 63 {
            return Err(self.error(PolicyDiagnostic::ExpectedIdentifier));
        }
        Ok(self.source[start..self.pos].to_owned())
    }
    fn kind(&mut self) -> Result<Kind, ParseDiagnostic> {
        let name = self.ident()?;
        match name.as_str() {
            "integer" => Ok(Kind::Integer),
            "boolean" => Ok(Kind::Boolean),
            "text" => Ok(Kind::Text),
            "uuid" => Ok(Kind::Uuid),
            _ => Err(self.error(PolicyDiagnostic::InvalidKind)),
        }
    }
    fn manifest(mut self) -> Result<DynamicManifest, ParseDiagnostic> {
        self.expect_word("object")?;
        let object = self.ident()?;
        self.expect_word("discriminator")?;
        let discriminator = self.ident()?;
        self.expect(";")?;
        let (mut fields, mut abilities, mut rules) = (Vec::new(), Vec::new(), Vec::new());
        let mut permissions = Vec::new();
        let mut field_rules = Vec::new();
        loop {
            self.ws();
            if self.rest().is_empty() {
                break;
            }
            if self.word("field") {
                if fields.len() >= 256 {
                    return Err(self.error(PolicyDiagnostic::ComplexityLimit));
                }
                let name = self.ident()?;
                let kind = self.kind()?;
                let column = self.ident()?;
                fields.push(DynamicField::new(name, column, kind));
            } else if self.word("ability") {
                if abilities.len() >= 64 {
                    return Err(self.error(PolicyDiagnostic::ComplexityLimit));
                }
                abilities.push((self.ident()?, self.ident()?));
            } else if self.word("permission") {
                if permissions.len() >= 64 {
                    return Err(self.error(PolicyDiagnostic::ComplexityLimit));
                }
                let ability = self.ident()?;
                let relationships = self.word("relationships");
                let grants = self.word("grants");
                permissions.push(DynamicPermissionSpec {
                    ability,
                    relationships,
                    grants,
                });
            } else if let Some(mode) = if self.word("read_field") {
                Some(FieldAccessMode::Read)
            } else if self.word("write_field") {
                Some(FieldAccessMode::Write)
            } else {
                None
            } {
                if field_rules.len() + rules.len() >= 256 {
                    return Err(self.error(PolicyDiagnostic::ComplexityLimit));
                }
                let ability = self.ident()?;
                let field = self.ident()?;
                let effect = if self.word("allow") {
                    Effect::Allow
                } else if self.word("deny") {
                    Effect::Deny
                } else if self.word("require") {
                    Effect::Require
                } else {
                    return Err(self.error(PolicyDiagnostic::ExpectedToken));
                };
                self.expect_word("when")?;
                let when = self.expression(0)?;
                field_rules.push(ManifestFieldRule {
                    field,
                    mode,
                    rule: DynamicRule {
                        ability,
                        effect,
                        when,
                    },
                });
            } else {
                let effect = if self.word("allow") {
                    Effect::Allow
                } else if self.word("deny") {
                    Effect::Deny
                } else if self.word("require") {
                    Effect::Require
                } else {
                    return Err(self.error(PolicyDiagnostic::UnexpectedDeclaration));
                };
                if rules.len() + field_rules.len() >= 256 {
                    return Err(self.error(PolicyDiagnostic::ComplexityLimit));
                }
                let ability = self.ident()?;
                self.expect_word("when")?;
                rules.push(DynamicRule {
                    ability,
                    effect,
                    when: self.expression(0)?,
                });
            }
            self.expect(";")?;
        }
        Ok(DynamicManifest {
            object,
            discriminator,
            fields,
            abilities,
            rules,
            permissions,
            field_rules,
        })
    }
    fn node(&mut self, depth: usize) -> Result<(), ParseDiagnostic> {
        self.nodes += 1;
        if depth > 28 || self.nodes > 1024 {
            return Err(self.error(PolicyDiagnostic::ComplexityLimit));
        }
        Ok(())
    }
    fn expression(&mut self, depth: usize) -> Result<DynamicExpr, ParseDiagnostic> {
        self.node(depth)?;
        let first = self.conjunction(depth + 1)?;
        let mut children = vec![first];
        while self.word("or") {
            children.push(self.conjunction(depth + 1)?);
        }
        Ok(if children.len() == 1 {
            children.pop().unwrap()
        } else {
            DynamicExpr::Any(children)
        })
    }
    fn conjunction(&mut self, depth: usize) -> Result<DynamicExpr, ParseDiagnostic> {
        self.node(depth)?;
        let mut children = vec![self.atom(depth + 1)?];
        while self.word("and") {
            children.push(self.atom(depth + 1)?);
        }
        Ok(if children.len() == 1 {
            children.pop().unwrap()
        } else {
            DynamicExpr::All(children)
        })
    }
    fn atom(&mut self, depth: usize) -> Result<DynamicExpr, ParseDiagnostic> {
        self.node(depth)?;
        if self.word("not") {
            return Ok(DynamicExpr::Not(Box::new(self.atom(depth + 1)?)));
        }
        if self.symbol("(") {
            let value = self.expression(depth + 1)?;
            self.expect(")")?;
            return Ok(value);
        }
        if self.word("true") {
            return Ok(DynamicExpr::Constant(true));
        }
        if self.word("false") {
            return Ok(DynamicExpr::Constant(false));
        }
        if self.word("identity_principal") {
            self.expect("(")?;
            let entity_type_field = self.ident()?;
            self.expect(",")?;
            let bigint_id_field = self.ident()?;
            self.expect(",")?;
            let uuid_id_field = self.ident()?;
            self.expect(")")?;
            return Ok(DynamicExpr::IdentityPrincipal {
                entity_type_field,
                bigint_id_field,
                uuid_id_field,
            });
        }
        if self.word("morph_principal") {
            self.expect("(")?;
            let entity_type_field = self.ident()?;
            self.expect(",")?;
            let id_field = self.ident()?;
            self.expect(",")?;
            let id_kind = self.kind()?;
            self.expect(")")?;
            return Ok(DynamicExpr::MorphPrincipal {
                entity_type_field,
                id_field,
                id_kind,
            });
        }
        let field = self.ident()?;
        let op = if self.symbol("==") {
            Compare::Eq
        } else if self.symbol("!=") {
            Compare::Ne
        } else if self.symbol(">=") {
            Compare::Ge
        } else if self.symbol("<=") {
            Compare::Le
        } else if self.symbol(">") {
            Compare::Gt
        } else if self.symbol("<") {
            Compare::Lt
        } else {
            return Err(self.error(PolicyDiagnostic::ExpectedToken));
        };
        Ok(DynamicExpr::Compare {
            field,
            op,
            operand: self.operand()?,
        })
    }
    fn operand(&mut self) -> Result<DynamicOperand, ParseDiagnostic> {
        if self.word("true") {
            return Ok(DynamicOperand::Literal(DynamicValue::Boolean(true)));
        }
        if self.word("false") {
            return Ok(DynamicOperand::Literal(DynamicValue::Boolean(false)));
        }
        if self.word("tenant") {
            return Ok(DynamicOperand::Tenant);
        }
        if self.word("field") {
            self.expect("(")?;
            let name = self.ident()?;
            self.expect(")")?;
            return Ok(DynamicOperand::Field(name));
        }
        if self.word("principal") {
            self.expect("(")?;
            let name = self.ident()?;
            self.expect(")")?;
            return Ok(DynamicOperand::PrincipalOf(name));
        }
        if self.word("uuid") {
            self.expect("(")?;
            let value = self.string()?;
            self.expect(")")?;
            let uuid = Uuid::parse_str(&value)
                .map_err(|_| self.error(PolicyDiagnostic::InvalidLiteral))?;
            return Ok(DynamicOperand::Literal(DynamicValue::Uuid(uuid)));
        }
        self.ws();
        if self.rest().starts_with('"') {
            return Ok(DynamicOperand::Literal(DynamicValue::Text(self.string()?)));
        }
        let start = self.pos;
        if self.rest().starts_with('-') {
            self.pos += 1;
        }
        let digits = self.pos;
        while self
            .rest()
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_digit)
        {
            self.pos += 1;
        }
        if self.pos == digits {
            return Err(self.error(PolicyDiagnostic::ExpectedOperand));
        }
        let value = self.source[start..self.pos]
            .parse::<i64>()
            .map_err(|_| self.error(PolicyDiagnostic::InvalidLiteral))?;
        Ok(DynamicOperand::Literal(DynamicValue::Integer(value)))
    }
    fn string(&mut self) -> Result<String, ParseDiagnostic> {
        self.expect("\"")?;
        let mut value = String::new();
        loop {
            let ch = self
                .rest()
                .chars()
                .next()
                .ok_or_else(|| self.error(PolicyDiagnostic::InvalidLiteral))?;
            self.pos += ch.len_utf8();
            match ch {
                '"' => return Ok(value),
                '\\' => {
                    let escape = self
                        .rest()
                        .chars()
                        .next()
                        .ok_or_else(|| self.error(PolicyDiagnostic::InvalidLiteral))?;
                    self.pos += escape.len_utf8();
                    value.push(match escape {
                        '"' => '"',
                        '\\' => '\\',
                        'n' => '\n',
                        'r' => '\r',
                        't' => '\t',
                        _ => return Err(self.error(PolicyDiagnostic::InvalidLiteral)),
                    });
                }
                ch if ch.is_control() => return Err(self.error(PolicyDiagnostic::InvalidLiteral)),
                ch => value.push(ch),
            }
            if value.len() > 4096 {
                return Err(self.error(PolicyDiagnostic::ComplexityLimit));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn parser_rejects_bad_syntax_with_location() {
        let bad = "object invoices discriminator kind;\nallow read when amount >= ;";
        let error = DynamicManifest::parse(bad).err().unwrap();
        assert_eq!(error.line, 2);
        assert_eq!(error.code, PolicyDiagnostic::ExpectedOperand);
    }
    #[test]
    fn parser_bounds_and_literal_validation() {
        assert_eq!(
            DynamicManifest::parse(&" ".repeat(MAX_MANIFEST_BYTES + 1))
                .err()
                .unwrap()
                .code,
            PolicyDiagnostic::SourceTooLarge
        );
        let deep = format!(
            "object x discriminator k; allow read when {}true;",
            "not ".repeat(100)
        );
        assert_eq!(
            DynamicManifest::parse(&deep).err().unwrap().code,
            PolicyDiagnostic::ComplexityLimit
        );
        for bad in [
            "x == 9223372036854775808",
            "x == uuid(\"bad\")",
            "x == \"unterminated",
            "x == 1; select * from users",
            "x == \"bad\\q\"",
        ] {
            assert!(
                DynamicManifest::parse(&format!(
                    "object x discriminator k; allow read when {bad};"
                ))
                .is_err()
            );
        }
    }
}

#[cfg(test)]
mod semantic_tests {
    use super::*;
    use crate::{
        BoundaryConfig, BoundaryMode, EntityEligibility, EntityType, Field, IdKind, Row, Value,
        compile,
    };

    struct Object;
    #[derive(Copy, Clone, PartialEq, Eq)]
    enum Ability {
        Read,
        Write,
    }
    impl Resource for Object {
        type Ability = Ability;
        type Id = i64;
        const TABLE: &'static str = "objects";
        const FIELDS: &'static [Field] = &[
            Field {
                name: "id",
                kind: Kind::Integer,
            },
            Field {
                name: "kind",
                kind: Kind::Text,
            },
            Field {
                name: "amount",
                kind: Kind::Integer,
            },
            Field {
                name: "owner_id",
                kind: Kind::Integer,
            },
            Field {
                name: "status",
                kind: Kind::Text,
            },
            Field {
                name: "locked",
                kind: Kind::Boolean,
            },
            Field {
                name: "guid",
                kind: Kind::Uuid,
            },
        ];
    }
    impl DynamicResource for Object {
        const CONTRACT_VERSION: u32 = 1;
        const OBJECT_DISCRIMINATOR: &'static str = "kind";
        fn ability_slot(name: &str) -> Option<Ability> {
            match name {
                "view" => Some(Ability::Read),
                "edit" => Some(Ability::Write),
                _ => None,
            }
        }
    }
    fn registry() -> IdentityRegistry {
        IdentityRegistry::new(
            BoundaryConfig::new("parser_test", "primary", BoundaryMode::Standalone).unwrap(),
            vec![EntityType {
                alias: "user",
                id_kind: IdKind::BigInt,
                eligibility: EntityEligibility {
                    principal: true,
                    actor: true,
                    ..Default::default()
                },
            }],
        )
        .unwrap()
    }
    const DECLARATIONS: &str = "object invoices discriminator kind;
        field total integer amount; field owner integer owner_id;
        field state text status; field closed boolean locked; field key uuid guid;
        ability read view; ability write edit;";
    #[test]
    fn parsed_policy_preserves_precedence_and_owned_literals() {
        let registry = registry();
        let boundary = registry.config().resolve(None).unwrap();
        let identity = registry.resolve(boundary, "user", 7_i64.into()).unwrap();
        let context = registry.from_verified_direct_actor(identity).unwrap();
        let source = format!(
            r#"{DECLARATIONS}
            allow read when total >= -1 and owner == principal(user) or state == "ready \"آماده\"";
            deny read when closed == true;
            require read when not (key != uuid("00000000-0000-0000-0000-00000000002a"));"#
        );
        let manifest = DynamicManifest::parse(&source).unwrap();
        let (ability, rules) = manifest.compile::<Object>(1, &registry, "read").unwrap();
        let plan = compile(&context, ability, &rules).unwrap();
        let mut row = Row::from([
            ("id", Value::Integer(1)),
            ("kind", Value::Text("invoices")),
            ("amount", Value::Integer(-2)),
            ("owner_id", Value::Integer(8)),
            ("status", Value::Text("ready \"آماده\"")),
            ("locked", Value::Boolean(false)),
            ("guid", Value::Uuid(Uuid::from_u128(42))),
        ]);
        assert!(plan.check(&row).allowed());
        row.insert("status", Value::Text("other"));
        assert!(!plan.check(&row).allowed());
        row.insert("amount", Value::Integer(1));
        row.insert("owner_id", Value::Integer(7));
        assert!(plan.check(&row).allowed());
        row.insert("locked", Value::Boolean(true));
        assert!(!plan.check(&row).allowed());
    }
    #[test]
    fn invalid_inactive_ability_and_unknown_storage_are_rejected() {
        let registry = registry();
        for tail in [
            "allow write when unknown == true;",
            "allow write when total == \"text\";",
            "allow read when owner == principal(unregistered);",
            "allow read when owner == tenant;",
            "ability another view;",
            "field private text secret_column;",
            "allow missing when true;",
        ] {
            let manifest = DynamicManifest::parse(&format!("{DECLARATIONS} {tail}")).unwrap();
            assert!(
                manifest.compile::<Object>(1, &registry, "read").is_err(),
                "{tail}"
            );
        }
        let manifest = DynamicManifest::parse("object invoices discriminator kind;").unwrap();
        assert!(manifest.schema::<Object>(1, &registry).is_err());
    }
    #[test]
    fn published_permission_paths_are_scoped_and_validate_all_declarations() {
        use crate::{Decision, Permission, PermissionCatalog, Rule, TypedExpr, ValidatedPolicy};
        let registry = registry();
        let boundary = registry.config().resolve(None).unwrap();
        let identity = registry.resolve(boundary, "user", 7_i64.into()).unwrap();
        let context = registry.from_verified_direct_actor(identity).unwrap();
        let source =
            format!("{DECLARATIONS} permission read relationships grants; permission write;");
        let manifest = DynamicManifest::parse(&source).unwrap();
        assert_eq!(manifest.permissions().len(), 2);
        assert!(manifest.permissions()[0].relationships && manifest.permissions()[0].grants);
        assert!(manifest.compile::<Object>(2, &registry, "read").is_ok());
        let catalog = PermissionCatalog::<Object>::for_dynamic_object(
            Ability::Read,
            2,
            "invoices",
            "read",
            Some(13),
            true,
        )
        .unwrap();
        assert_eq!(
            catalog.key_for(Ability::Read),
            Some("dynamic.v2.invoices.read")
        );
        assert_eq!(catalog.relation_for(Ability::Read), Some("dynamic-13"));
        assert!(!catalog.delegation_for(Ability::Read));
        let policy = ValidatedPolicy::new(vec![Rule::allow(
            Ability::Read,
            TypedExpr::<Object>::always(),
        )])
        .unwrap();
        let plan = policy
            .bind_with_permissions(&context, Ability::Read, &catalog)
            .unwrap();
        assert!(plan.requires_permission_state());
        let matching = Row::from([("kind", Value::Text("invoices"))]);
        let foreign = Row::from([("kind", Value::Text("tickets"))]);
        assert_eq!(plan.check(&matching), Decision::Indeterminate);
        assert!(!plan.check(&foreign).allowed());
        assert!(
            PermissionCatalog::<Object>::new(vec![Permission::new(
                Ability::Read,
                "dynamic.v2.invoices.read"
            )])
            .is_err()
        );
        for tail in [
            "permission missing;",
            "permission read; permission read grants;",
        ] {
            let invalid = DynamicManifest::parse(&format!("{DECLARATIONS} {tail}")).unwrap();
            assert!(invalid.schema::<Object>(1, &registry).is_err());
        }
        let wrong = DynamicManifest::parse(
            "object invoices discriminator status; ability read view; permission read;",
        )
        .unwrap();
        assert!(wrong.schema::<Object>(1, &registry).is_err());
    }
    #[test]
    fn field_rules_are_independent_and_validate_inactive_modes() {
        let registry = registry();
        let source = format!(
            "{DECLARATIONS} read_field read total allow when true;
            write_field write total allow when total <= 100;
            read_field read state deny when closed == true;"
        );
        let manifest = DynamicManifest::parse(&source).unwrap();
        let read = manifest
            .compile_fields::<Object>(1, &registry, "read")
            .unwrap();
        let total = read.iter().find(|f| f.name == "total").unwrap();
        assert_eq!(total.column, "amount");
        assert!(!total.read.is_empty() && total.write.is_empty());
        let write = manifest
            .compile_fields::<Object>(1, &registry, "write")
            .unwrap();
        let total = write.iter().find(|f| f.name == "total").unwrap();
        assert!(total.read.is_empty() && !total.write.is_empty());
        for tail in [
            "write_field write missing allow when true;",
            "read_field missing total allow when true;",
            "write_field write total allow when total == true;",
        ] {
            let manifest = DynamicManifest::parse(&format!("{DECLARATIONS} {tail}")).unwrap();
            assert!(manifest.compile::<Object>(1, &registry, "read").is_err());
        }
    }
}
