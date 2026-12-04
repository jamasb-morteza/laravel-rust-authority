//! Reproducible, dependency-free generated cases at public authorization seams.
use authority_core::*;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Ability {
    Read,
    Edit,
}
struct File;
impl Resource for File {
    type Ability = Ability;
    type Id = i64;
    const TABLE: &'static str = "files";
    const TENANT_FIELD: Option<&'static str> = Some("tenant_id");
    const TENANT_KIND: Option<Kind> = Some(Kind::Integer);
    const FIELDS: &'static [Field] = &[
        Field {
            name: "id",
            kind: Kind::Integer,
        },
        Field {
            name: "tenant_id",
            kind: Kind::Integer,
        },
        Field {
            name: "owner",
            kind: Kind::Integer,
        },
        Field {
            name: "amount",
            kind: Kind::Integer,
        },
        Field {
            name: "locked",
            kind: Kind::Boolean,
        },
        Field {
            name: "kind",
            kind: Kind::Text,
        },
    ];
}

fn registry() -> IdentityRegistry {
    IdentityRegistry::new(
        BoundaryConfig::new("generated", "primary", BoundaryMode::Tenant(IdKind::BigInt)).unwrap(),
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
fn context(registry: &IdentityRegistry, tenant: i64, actor: i64) -> AuthorizationContext {
    let identity = registry
        .resolve(
            registry.config().resolve(Some(tenant.into())).unwrap(),
            "user",
            actor.into(),
        )
        .unwrap();
    registry.from_verified_direct_actor(identity).unwrap()
}

// SplitMix64, fixed seed and wrapping arithmetic for exact replay on any host.
// No cryptographic or production randomness is implied.
struct Generator(u64);
impl Generator {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e3779b97f4a7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d049bb133111eb);
        z ^ (z >> 31)
    }
    fn pick(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

#[test]
fn generated_policy_oracle_and_metamorphic_invariants() {
    let registry = registry();
    let mut rng = Generator(0x1234_5678_aabb_ccdd);
    const OWNER: TypedField<File, i64> = TypedField::new("owner");
    const AMOUNT: TypedField<File, i64> = TypedField::new("amount");
    const LOCKED: TypedField<File, bool> = TypedField::new("locked");
    for case in 0..512 {
        let tenant = 1 + rng.pick(3) as i64;
        let actor = 1 + rng.pick(4) as i64;
        let context = context(&registry, tenant, actor);
        let floor = rng.pick(11) as i64 - 5;
        let ceiling = floor + 1 + rng.pick(8) as i64;
        let special = rng.pick(5) as i64;
        let rules = vec![
            Rule::allow(Ability::Read, OWNER.eq(actor).or(AMOUNT.eq(special))),
            Rule::deny(Ability::Read, LOCKED.eq(true)),
            Rule::require(Ability::Read, AMOUNT.ge(floor).and(AMOUNT.le(ceiling))),
            Rule::allow(Ability::Edit, TypedExpr::always()),
        ];
        let p = compile(&context, Ability::Read, &rules).unwrap();
        let mut reversed = rules.clone();
        reversed.reverse();
        let reordered = compile(&context, Ability::Read, &reversed).unwrap();
        let mut stricter = rules.clone();
        stricter.push(Rule::deny(Ability::Read, AMOUNT.eq(special)));
        let stricter = compile(&context, Ability::Read, &stricter).unwrap();
        for row_case in 0..32 {
            let t = 1 + rng.pick(3) as i64;
            let owner = rng.pick(5) as i64;
            let amount = rng.pick(21) as i64 - 10;
            let locked = rng.pick(2) == 0;
            let row = Row::from([
                ("id", Value::Integer(1)),
                ("tenant_id", Value::Integer(t)),
                ("owner", Value::Integer(owner)),
                ("amount", Value::Integer(amount)),
                ("locked", Value::Boolean(locked)),
            ]);
            let expected = t == tenant
                && (owner == actor || amount == special)
                && !locked
                && amount >= floor
                && amount <= ceiling;
            assert_eq!(
                p.check(&row).allowed(),
                expected,
                "case={case} row={row_case}"
            );
            assert_eq!(
                p.check(&row),
                reordered.check(&row),
                "case={case} rule order"
            );
            assert!(
                !stricter.check(&row).allowed() || expected,
                "case={case} added deny"
            );
            for (name, wrong) in [
                ("tenant_id", Value::Boolean(true)),
                ("owner", Value::Boolean(false)),
                ("amount", Value::Text("bad")),
                ("locked", Value::Integer(0)),
            ] {
                let mut missing = row.clone();
                missing.remove(name);
                assert!(!p.check(&missing).allowed(), "case={case} missing {name}");
                missing.insert(name, wrong);
                assert!(
                    !p.check(&missing).allowed(),
                    "case={case} wrong kind {name}"
                );
            }
        }
    }
}

#[cfg(feature = "dynamic-policy")]
impl DynamicResource for File {
    const CONTRACT_VERSION: u32 = 1;
    const OBJECT_DISCRIMINATOR: &'static str = "kind";
    fn ability_slot(name: &str) -> Option<Ability> {
        match name {
            "view" => Some(Ability::Read),
            "edit" => Some(Ability::Edit),
            _ => None,
        }
    }
}
#[cfg(feature = "dynamic-policy")]
const BASE: &str = "object invoices discriminator kind; field total integer amount; field owner integer owner; field closed boolean locked; ability read view; allow read when total >= -1 and owner == principal(user); deny read when closed == true;";
#[cfg(feature = "dynamic-policy")]
#[test]
fn generated_dynamic_manifest_oracle() {
    let registry = registry();
    let ctx = context(&registry, 1, 7);
    let mut rng = Generator(0x6bb2_8dc3_1498_03ae);
    for case in 0..256 {
        let floor = rng.pick(17) as i64 - 8;
        let source = format!(
            "object invoices discriminator kind; field total integer amount; field owner integer owner; field closed boolean locked; ability read view; allow read when total >= {floor} and owner == principal(user); deny read when closed == true;"
        );
        let manifest = DynamicManifest::parse(&source).unwrap();
        let (ability, rules) = manifest.compile::<File>(1, &registry, "read").unwrap();
        let plan = compile(&ctx, ability, &rules).unwrap();
        for _ in 0..32 {
            let t = 1 + rng.pick(2) as i64;
            let owner = 7 + rng.pick(2) as i64;
            let amount = rng.pick(21) as i64 - 10;
            let closed = rng.pick(2) == 0;
            let object = if rng.pick(2) == 0 {
                "invoices"
            } else {
                "contacts"
            };
            let row = Row::from([
                ("id", Value::Integer(1)),
                ("tenant_id", Value::Integer(t)),
                ("owner", Value::Integer(owner)),
                ("amount", Value::Integer(amount)),
                ("locked", Value::Boolean(closed)),
                ("kind", Value::Text(object)),
            ]);
            assert_eq!(
                plan.check(&row).allowed(),
                t == 1 && owner == 7 && amount >= floor && !closed && object == "invoices",
                "case={case}"
            );
        }
    }
}

#[cfg(feature = "dynamic-policy")]
fn probe(input: &str, registry: &IdentityRegistry, ctx: &AuthorizationContext, case: usize) {
    match DynamicManifest::parse(input) {
        Ok(manifest) => {
            let _ = manifest.schema::<File>(1, registry);
            if let Ok((ability, rules)) = manifest.compile::<File>(1, registry, "read")
                && let Ok(plan) = compile(ctx, ability, &rules)
            {
                // Irrespective of policy text, missing mandatory tenant and
                // object guards or a foreign tenant must not authorize.
                let mut row = Row::from([
                    ("id", Value::Integer(1)),
                    ("tenant_id", Value::Integer(2)),
                    ("owner", Value::Integer(7)),
                    ("amount", Value::Integer(9)),
                    ("locked", Value::Boolean(false)),
                    ("kind", Value::Text("invoices")),
                ]);
                assert!(
                    !plan.check(&row).allowed(),
                    "fuzz case={case} foreign tenant"
                );
                row.remove("tenant_id");
                assert!(
                    !plan.check(&row).allowed(),
                    "fuzz case={case} missing tenant"
                );
                row.insert("tenant_id", Value::Integer(1));
                row.remove("kind");
                assert!(
                    !plan.check(&row).allowed(),
                    "fuzz case={case} missing discriminator"
                );
            }
        }
        Err(e) => {
            assert!(
                e.byte_offset <= input.len() && input.is_char_boundary(e.byte_offset),
                "fuzz case={case} invalid offset"
            );
            let prefix = &input[..e.byte_offset];
            assert_eq!(
                e.line,
                prefix.bytes().filter(|b| *b == b'\n').count() + 1,
                "fuzz case={case}"
            );
            assert_eq!(
                e.column,
                prefix.rsplit('\n').next().unwrap().chars().count() + 1,
                "fuzz case={case}"
            );
        }
    }
}

// Bounded mutation fuzzing. A failure reports a deterministic case index;
// set AUTHORITY_FUZZ_CASES to expand the same fixed-seed campaign.
#[cfg(feature = "dynamic-policy")]
#[test]
fn manifest_mutation_fuzz() {
    let registry = registry();
    let ctx = context(&registry, 1, 7);
    let mut rng = Generator(0xbadc_0ffe_ee11_2026);
    let count = std::env::var("AUTHORITY_FUZZ_CASES")
        .ok()
        .map(|s| s.parse::<usize>().expect("positive fuzz case count"))
        .unwrap_or(20_000);
    assert!((1..=1_000_000).contains(&count));
    let seeds = [
        BASE,
        "",
        "object x discriminator kind;",
        "object x discriminator kind; ability read view; allow read when true;",
        "object x discriminator kind; field total integer amount; ability read view; allow read when total == -9223372036854775808;",
        "object x discriminator kind; ability read view; allow read when not (true or false);",
        "object x discriminator kind; field state text kind; ability read view; allow read when state == \"آماده\";",
    ];
    let tokens = [
        "\0",
        "\n",
        "💥",
        "آ",
        "\u{10ffff}",
        "\\",
        "\"",
        ";",
        "(",
        ")",
        "not ",
        "true",
        "false",
        "9223372036854775808",
        " == ",
        "and ",
        "or ",
        "uuid(\"bad\")",
        "permission read relationships grants;",
        "read_field read total allow when true;",
        "_",
        "\r\n",
    ];
    for (i, seed) in seeds.iter().enumerate() {
        probe(seed, &registry, &ctx, i);
    }
    probe(
        &" ".repeat(MAX_MANIFEST_BYTES + 1),
        &registry,
        &ctx,
        usize::MAX,
    );
    probe(
        &format!(
            "object x discriminator kind; ability read view; allow read when {}true;",
            "not ".repeat(1000)
        ),
        &registry,
        &ctx,
        usize::MAX - 1,
    );
    for case in 0..count {
        let mut input = seeds[rng.pick(seeds.len())].chars().collect::<Vec<_>>();
        let edits = 1 + rng.pick(12);
        for _ in 0..edits {
            let at = rng.pick(input.len() + 1);
            match rng.pick(4) {
                0 => {
                    input.splice(at..at, tokens[rng.pick(tokens.len())].chars());
                }
                1 if at < input.len() => {
                    let end = (at + 1 + rng.pick(12)).min(input.len());
                    input.drain(at..end);
                }
                2 if at < input.len() => {
                    input[at] = char::from_u32(rng.pick(0x110000) as u32).unwrap_or('\u{fffd}');
                }
                _ => {
                    let at2 = rng.pick(input.len() + 1);
                    let (a, b) = (at.min(at2), at.max(at2));
                    let piece = input[a..b].to_vec();
                    if input.len() + piece.len() <= 4096 {
                        input.splice(at..at, piece);
                    }
                }
            }
        }
        let input: String = input.into_iter().collect();
        probe(&input, &registry, &ctx, case);
    }
    println!("FUZZ_CASES={count} seed=badc0ffeee112026");
}
