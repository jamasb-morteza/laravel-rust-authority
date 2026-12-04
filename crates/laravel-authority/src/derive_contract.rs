//! Derive diagnostics and the generated type contract.
//!
//! A renamed facade is explicit and still goes through the same engine:
//!
//! ```
//! use laravel_authority as auth;
//! #[derive(Clone, Copy, PartialEq, Eq)]
//! enum Ability { View }
//! #[derive(auth::AuthorityResource)]
//! #[authority(crate_path = auth, table="files", ability=Ability)]
//! struct File { #[authority(id)] id:i64, locked:bool }
//! assert_eq!(File::FIELD_LOCKED.name(),"locked");
//! ```
//!
//! Missing explicit identity column:
//! ```compile_fail
//! use laravel_authority::*;
//! #[derive(Clone, Copy, PartialEq, Eq)] enum Ability { View }
//! #[derive(AuthorityResource)]
//! #[authority(table="files", ability=Ability)]
//! struct File { id:i64 }
//! ```
//!
//! Nullable identity cannot masquerade as a native ID:
//! ```compile_fail
//! use laravel_authority::*;
//! #[derive(Clone, Copy, PartialEq, Eq)] enum Ability { View }
//! #[derive(AuthorityResource)]
//! #[authority(table="files", ability=Ability)]
//! struct File { #[authority(id)] id:Option<i64> }
//! ```
//!
//! Duplicate physical column:
//! ```compile_fail
//! use laravel_authority::*;
//! #[derive(Clone, Copy, PartialEq, Eq)] enum Ability { View }
//! #[derive(AuthorityResource)]
//! #[authority(table="files", ability=Ability)]
//! struct File { #[authority(id)] id:i64, #[authority(column="id")] other:i64 }
//! ```
//!
//! Invalid SQL identifier:
//! ```compile_fail
//! use laravel_authority::*;
//! #[derive(Clone, Copy, PartialEq, Eq)] enum Ability { View }
//! #[derive(AuthorityResource)]
//! #[authority(table="bad.table", ability=Ability)]
//! struct File { #[authority(id)] id:i64 }
//! ```
//!
//! Unsupported storage type is never silently included:
//! ```compile_fail
//! use laravel_authority::*;
//! #[derive(Clone, Copy, PartialEq, Eq)] enum Ability { View }
//! #[derive(AuthorityResource)]
//! #[authority(table="files", ability=Ability)]
//! struct File { #[authority(id)] id:i64, bytes:Vec<u8> }
//! ```
//!
//! Generated fields retain compile-time value checking:
//! ```compile_fail
//! use laravel_authority::*;
//! #[derive(Clone, Copy, PartialEq, Eq)] enum Ability { View }
//! #[derive(AuthorityResource)]
//! #[authority(table="files", ability=Ability)]
//! struct File { #[authority(id)] id:i64, locked:bool }
//! let _ = File::FIELD_LOCKED.eq(1_i64);
//! ```
//!
//! Entity IDs still use the sealed native identifier trait:
//! ```compile_fail
//! use laravel_authority::*;
//! #[derive(AuthorityEntity)]
//! #[authority(alias="user",id=String)]
//! struct User;
//! ```

//!
//! A shadowed String type cannot be silently mapped as SQL text:
//! ```compile_fail
//! use laravel_authority::*;
//! struct String;
//! #[derive(Clone, Copy, PartialEq, Eq)] enum Ability { View }
//! #[derive(AuthorityResource)]
//! #[authority(table="files", ability=Ability)]
//! struct File { #[authority(id)] id:i64, name:String }
//! ```
//!
//! A shadowed Option type cannot be silently mapped as a nullable column:
//! ```compile_fail
//! use laravel_authority::*;
//! struct Option<T>(T);
//! #[derive(Clone, Copy, PartialEq, Eq)] enum Ability { View }
//! #[derive(AuthorityResource)]
//! #[authority(table="files", ability=Ability)]
//! struct File { #[authority(id)] id:i64, locked:Option<bool> }
//! ```
