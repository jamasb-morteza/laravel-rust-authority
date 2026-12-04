//! LLVM libFuzzer entry point; this crate is never a runtime dependency.
use authority_core::*;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Ability {
    Read,
    Write,
}
struct Object;
impl Resource for Object {
    type Ability = Ability;
    type Id = i64;
    const TABLE: &'static str = "objects";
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
            name: "closed",
            kind: Kind::Boolean,
        },
        Field {
            name: "label",
            kind: Kind::Text,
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
fn fixture() -> (IdentityRegistry, AuthorizationContext) {
    let config =
        BoundaryConfig::new("fuzz", "primary", BoundaryMode::Tenant(IdKind::BigInt)).unwrap();
    let registry = IdentityRegistry::new(
        config,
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
    .unwrap();
    let identity = registry
        .resolve(
            config.resolve(Some(1_i64.into())).unwrap(),
            "user",
            7_i64.into(),
        )
        .unwrap();
    let ctx = registry.from_verified_direct_actor(identity).unwrap();
    (registry, ctx)
}

fn exercise(input: &str) {
    let (registry, ctx) = fixture();
    match DynamicManifest::parse(input) {
        Ok(manifest) => {
            let _ = manifest.schema::<Object>(1, &registry);
            for name in ["read", "write"] {
                let _ = manifest.compile_fields::<Object>(1, &registry, name);
                if let Ok((ability, rules)) = manifest.compile::<Object>(1, &registry, name)
                    && let Ok(plan) = compile(&ctx, ability, &rules)
                {
                    let mut row = Row::from([
                        ("id", Value::Integer(1)),
                        ("tenant_id", Value::Integer(2)),
                        ("kind", Value::Text("invoices")),
                        ("owner_id", Value::Integer(7)),
                        ("amount", Value::Integer(100)),
                        ("closed", Value::Boolean(false)),
                        ("label", Value::Text("ready")),
                        ("guid", Value::Uuid(Uuid::from_u128(42))),
                    ]);
                    assert!(!plan.check(&row).allowed(), "foreign tenant");
                    row.remove("tenant_id");
                    assert!(!plan.check(&row).allowed(), "missing tenant");
                    row.insert("tenant_id", Value::Integer(1));
                    row.remove("kind");
                    assert!(!plan.check(&row).allowed(), "missing discriminator");
                }
            }
        }
        Err(e) => {
            assert!(e.byte_offset <= input.len() && input.is_char_boundary(e.byte_offset));
            let prefix = &input[..e.byte_offset];
            assert_eq!(e.line, prefix.bytes().filter(|b| *b == b'\n').count() + 1);
            assert_eq!(
                e.column,
                prefix.rsplit('\n').next().unwrap().chars().count() + 1
            );
        }
    }
}

/// # Safety
/// libFuzzer supplies a readable byte buffer for the duration of this call.
/// No pointer is retained or passed to production code. The empty input
/// case does not dereference a potentially null pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn LLVMFuzzerTestOneInput(data: *const u8, size: usize) -> i32 {
    if size > MAX_MANIFEST_BYTES + 1 {
        return 0;
    }
    let bytes = if size == 0 {
        &[]
    } else {
        // SAFETY: libFuzzer's callback buffer contract; bounded by the cap.
        unsafe { std::slice::from_raw_parts(data, size) }
    };
    exercise(&String::from_utf8_lossy(bytes));
    0
}
