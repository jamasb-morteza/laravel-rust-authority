#![forbid(unsafe_code)]
//! Deliberately small derive layer; emits the public traits, no policy logic.
use proc_macro::TokenStream;
use proc_macro2::{Span, TokenStream as Tokens};
use quote::{format_ident, quote};
use syn::{
    Attribute, Data, DeriveInput, ExprPath, Fields, Ident, LitStr, Path, Type, parse_macro_input,
    spanned::Spanned,
};

fn fail<T>(span: Span, message: &str) -> syn::Result<T> {
    Err(syn::Error::new(span, message))
}
fn set<T>(slot: &mut Option<T>, value: T, span: Span) -> syn::Result<()> {
    if slot.replace(value).is_some() {
        return fail(span, "duplicate authority option");
    }
    Ok(())
}
fn ident_name(s: &LitStr) -> syn::Result<()> {
    let value = s.value();
    let mut bytes = value.bytes();
    if value.len() > 63
        || !bytes
            .next()
            .is_some_and(|b| b.is_ascii_lowercase() || b == b'_')
        || !bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    {
        return fail(s.span(), "expected lowercase SQL identifier (1..63 bytes)");
    }
    Ok(())
}
fn plain(input: &DeriveInput) -> syn::Result<()> {
    if !input.generics.params.is_empty() || input.generics.where_clause.is_some() {
        return fail(
            input.generics.span(),
            "generic authority descriptors are not supported",
        );
    }
    if !matches!(input.data, Data::Struct(_)) {
        return fail(input.span(), "authority derives require a struct");
    }
    Ok(())
}
fn attrs(attributes: &[Attribute]) -> impl Iterator<Item = &Attribute> {
    attributes.iter().filter(|a| a.path().is_ident("authority"))
}
fn default_path() -> Path {
    syn::parse_quote!(::laravel_authority)
}

#[derive(Default)]
struct Config {
    table: Option<LitStr>,
    key: Option<LitStr>,
    ability: Option<Path>,
    crate_path: Option<Path>,
}
#[derive(Default)]
struct Column {
    name: Option<LitStr>,
    id: bool,
    tenant: bool,
    skip: bool,
}
fn column(attributes: &[Attribute]) -> syn::Result<Column> {
    let mut result = Column::default();
    for a in attrs(attributes) {
        a.parse_nested_meta(|meta| {
            let span = meta.path.span();
            if meta.path.is_ident("column") {
                set(&mut result.name, meta.value()?.parse()?, span)
            } else {
                let flag = if meta.path.is_ident("id") {
                    &mut result.id
                } else if meta.path.is_ident("tenant") {
                    &mut result.tenant
                } else if meta.path.is_ident("skip") {
                    &mut result.skip
                } else {
                    return Err(meta.error("expected column, id, tenant or skip"));
                };
                if *flag {
                    return Err(meta.error("duplicate authority field flag"));
                }
                *flag = true;
                Ok(())
            }
        })?;
    }
    Ok(result)
}
fn leaf(ty: &Type) -> Option<&syn::PathSegment> {
    if let Type::Path(p) = ty
        && p.qself.is_none()
    {
        p.path.segments.last()
    } else {
        None
    }
}
fn field_type(ty: &Type) -> syn::Result<(Type, bool, Type)> {
    // Option is schema nullability only, never a new authorization value type.
    let mut nullable = false;
    let mut base = ty;
    if let Some(seg) = leaf(ty)
        && seg.ident == "Option"
    {
        let syn::PathArguments::AngleBracketed(args) = &seg.arguments else {
            return fail(ty.span(), "Option requires one supported field type");
        };
        if args.args.len() != 1 {
            return fail(ty.span(), "Option requires one supported field type");
        }
        let Some(syn::GenericArgument::Type(inner)) = args.args.first() else {
            return fail(ty.span(), "invalid Option field type");
        };
        nullable = true;
        base = inner;
    }
    if matches!(
        leaf(base).map(|p| p.ident.to_string()).as_deref(),
        Some("String")
    ) {
        let storage = if nullable {
            syn::parse_quote!(::std::option::Option<::std::string::String>)
        } else {
            syn::parse_quote!(::std::string::String)
        };
        return Ok((syn::parse_quote!(&'static str), nullable, storage));
    }
    if matches!(
        leaf(base).map(|p| p.ident.to_string()).as_deref(),
        Some("i64" | "bool" | "Uuid")
    ) || matches!(base,Type::Reference(r) if r.lifetime.as_ref().is_some_and(|l|l.ident=="static") && r.mutability.is_none() && leaf(&r.elem).is_some_and(|p|p.ident=="str"))
    {
        let storage = if nullable {
            syn::parse_quote!(::std::option::Option<#base>)
        } else {
            base.clone()
        };
        return Ok((base.clone(), nullable, storage));
    }
    fail(
        ty.span(),
        "unsupported authority field; use i64, bool, Uuid, String, &'static str, Option of these, or #[authority(skip)]",
    )
}
fn resource(input: DeriveInput) -> syn::Result<Tokens> {
    plain(&input)?;
    let mut cfg = Config::default();
    for a in attrs(&input.attrs) {
        a.parse_nested_meta(|m| {
            let span = m.path.span();
            if m.path.is_ident("table") {
                set(&mut cfg.table, m.value()?.parse()?, span)
            } else if m.path.is_ident("key") {
                set(&mut cfg.key, m.value()?.parse()?, span)
            } else if m.path.is_ident("ability") {
                set(&mut cfg.ability, m.value()?.parse()?, span)
            } else if m.path.is_ident("crate_path") {
                set(&mut cfg.crate_path, m.value()?.parse()?, span)
            } else {
                Err(m.error("expected table, key, ability or crate_path"))
            }
        })?;
    }
    let table = cfg
        .table
        .ok_or_else(|| syn::Error::new(input.span(), "missing authority table"))?;
    let key = cfg.key.unwrap_or_else(|| table.clone());
    ident_name(&table)?;
    ident_name(&key)?;
    let ability = cfg
        .ability
        .ok_or_else(|| syn::Error::new(input.span(), "missing authority ability enum"))?;
    let path = cfg.crate_path.unwrap_or_else(default_path);
    let name = &input.ident;
    let Data::Struct(data) = &input.data else {
        unreachable!()
    };
    let Fields::Named(fields) = &data.fields else {
        return fail(input.span(), "AuthorityResource requires named fields");
    };
    let mut id = None;
    let mut tenant = None;
    let mut columns = Vec::new();
    let mut constants = Vec::new();
    let mut storage_checks = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut seen_constants = std::collections::HashSet::new();
    for f in &fields.named {
        let c = column(&f.attrs)?;
        if c.skip {
            if c.id || c.tenant || c.name.is_some() {
                return fail(
                    f.span(),
                    "skip cannot be combined with a column, id or tenant",
                );
            }
            continue;
        }
        let field = f.ident.as_ref().unwrap();
        let col = c.name.unwrap_or_else(|| {
            LitStr::new(field.to_string().trim_start_matches("r#"), field.span())
        });
        ident_name(&col)?;
        if !seen.insert(col.value()) {
            return fail(col.span(), "duplicate authority column");
        }
        let (ty, nullable, storage) = field_type(&f.ty)?;
        // A type merely named String or Option must not be mistaken for
        // the actual native storage type. Type-check against std types.
        storage_checks.push(quote::quote_spanned!(f.span()=>
            const _:fn(&#name)->&#storage=|row| &row.#field;
        ));
        if c.id || c.tenant {
            if c.id && c.tenant
                || nullable
                || !matches!(
                    leaf(&ty).map(|s| s.ident.to_string()).as_deref(),
                    Some("i64" | "Uuid")
                )
            {
                return fail(
                    f.span(),
                    "id and tenant must be distinct, non-null i64 or Uuid fields",
                );
            }
            if c.id {
                set(&mut id, (col.clone(), ty.clone()), f.span())?;
            } else {
                set(&mut tenant, (col.clone(), ty.clone()), f.span())?;
            }
        }
        let constant = format_ident!(
            "FIELD_{}",
            field
                .to_string()
                .trim_start_matches("r#")
                .to_ascii_uppercase()
        );
        if !seen_constants.insert(constant.to_string()) {
            return fail(f.span(), "duplicate generated field constant");
        }
        columns.push(quote!(#path::Field{name:#col,kind:<#ty as #path::Attribute>::KIND}));
        constants.push(
            quote!(pub const #constant:#path::TypedField<Self,#ty>=#path::TypedField::new(#col);),
        );
    }
    if columns.len() > 256 {
        return fail(input.span(), "at most 256 authority fields");
    }
    let (id_col, id_ty) =
        id.ok_or_else(|| syn::Error::new(input.span(), "mark exactly one field #[authority(id)]"))?;
    let tenant_constants = tenant.map(|(col, ty)| {
        quote!(
            const TENANT_FIELD: ::core::option::Option<&'static str>=::core::option::Option::Some(#col);
            const TENANT_KIND: ::core::option::Option<#path::Kind>=::core::option::Option::Some(<#ty as #path::Identifier>::KIND);
        )
    });
    Ok(quote!(
        impl #path::Resource for #name{
            type Id=#id_ty;type Ability=#ability;
            const TABLE:&'static str=#table;const AUTHORITY_KEY:&'static str=#key;
            const ID_FIELD:&'static str=#id_col;
            #tenant_constants
            const FIELDS:&'static [#path::Field]=&[#(#columns),*];
        }
        impl #name{#(#constants)*}
        #(#storage_checks)*
    ))
}
fn entity(input: DeriveInput) -> syn::Result<Tokens> {
    plain(&input)?;
    let (mut alias, mut id, mut path): (Option<LitStr>, Option<Type>, Option<Path>) =
        (None, None, None);
    for a in attrs(&input.attrs) {
        a.parse_nested_meta(|m| {
            let span = m.path.span();
            if m.path.is_ident("alias") {
                set(&mut alias, m.value()?.parse()?, span)
            } else if m.path.is_ident("id") {
                set(&mut id, m.value()?.parse()?, span)
            } else if m.path.is_ident("crate_path") {
                set(&mut path, m.value()?.parse()?, span)
            } else {
                Err(m.error("expected alias, id or crate_path"))
            }
        })?;
    }
    let alias = alias.ok_or_else(|| syn::Error::new(input.span(), "missing entity alias"))?;
    ident_name(&alias)?;
    if alias.value().starts_with('_') {
        return fail(alias.span(), "entity alias must begin with a letter");
    }
    let id = id.ok_or_else(|| syn::Error::new(input.span(), "missing native entity id type"))?;
    let path = path.unwrap_or_else(default_path);
    let name = input.ident;
    Ok(quote!(impl #path::EntityModel for #name{type Id=#id;const ALIAS:&'static str=#alias;}))
}
fn marker(input: DeriveInput) -> syn::Result<Tokens> {
    plain(&input)?;
    let (mut resource, mut ability, mut path): (Option<Path>, Option<ExprPath>, Option<Path>) =
        (None, None, None);
    for a in attrs(&input.attrs) {
        a.parse_nested_meta(|m| {
            let span = m.path.span();
            if m.path.is_ident("resource") {
                set(&mut resource, m.value()?.parse()?, span)
            } else if m.path.is_ident("ability") {
                set(&mut ability, m.value()?.parse()?, span)
            } else if m.path.is_ident("crate_path") {
                set(&mut path, m.value()?.parse()?, span)
            } else {
                Err(m.error("expected resource, ability or crate_path"))
            }
        })?;
    }
    let resource =
        resource.ok_or_else(|| syn::Error::new(input.span(), "missing marker resource"))?;
    let ability = ability.ok_or_else(|| syn::Error::new(input.span(), "missing marker ability"))?;
    let path = path.unwrap_or_else(default_path);
    let name: Ident = input.ident;
    Ok(quote!(impl #path::AbilityMarker<#resource> for #name{
        const ABILITY:<#resource as #path::Resource>::Ability=#ability;
    }))
}
fn emit(result: syn::Result<Tokens>) -> TokenStream {
    result.unwrap_or_else(|e| e.into_compile_error()).into()
}

#[proc_macro_derive(AuthorityResource, attributes(authority))]
pub fn derive_resource(input: TokenStream) -> TokenStream {
    emit(resource(parse_macro_input!(input as DeriveInput)))
}
#[proc_macro_derive(AuthorityEntity, attributes(authority))]
pub fn derive_entity(input: TokenStream) -> TokenStream {
    emit(entity(parse_macro_input!(input as DeriveInput)))
}
#[proc_macro_derive(AuthorityAbility, attributes(authority))]
pub fn derive_ability(input: TokenStream) -> TokenStream {
    emit(marker(parse_macro_input!(input as DeriveInput)))
}
