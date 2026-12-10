//! Parsing of `#[asn1(...)]` attributes.

use proc_macro2::TokenStream;
use quote::quote;
use syn::spanned::Spanned;
use syn::{Attribute, Expr, Ident, LitInt, LitStr, Path, Result, Token, Type};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Tolerance {
    EncodedDefault,
    UnsortedSetOf,
}

/// The class of an `explicit` or `implicit` tag.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TagClass {
    Application,
    ContextSpecific,
    Private,
}

impl TagClass {
    /// The `CLASS` argument of `ExplicitTagged` and `ImplicitTagged`.
    fn code(self) -> TokenStream {
        let lib = crate::library();
        let class = match self {
            TagClass::Application => quote!(Application),
            TagClass::ContextSpecific => quote!(ContextSpecific),
            TagClass::Private => quote!(Private),
        };
        quote!({ #lib::Class::#class.code() })
    }
}

/// A field's or variant's tagging: the tag number and its class.
#[derive(Clone)]
pub enum Tagging {
    None,
    Explicit(LitInt, TagClass),
    Implicit(LitInt, TagClass),
}

impl Tagging {
    /// The wrapper type around `ty`; `None` when untagged.
    pub fn wrapper(&self, ty: &TokenStream) -> Option<TokenStream> {
        let lib = crate::library();
        Some(match self {
            Tagging::None => return None,
            Tagging::Explicit(n, TagClass::ContextSpecific) => quote!(#lib::Explicit<#n, #ty>),
            Tagging::Implicit(n, TagClass::ContextSpecific) => quote!(#lib::Implicit<#n, #ty>),
            Tagging::Explicit(n, class) => {
                let class = class.code();
                quote!(#lib::ExplicitTagged<#class, #n, #ty>)
            }
            Tagging::Implicit(n, class) => {
                let class = class.code();
                quote!(#lib::ImplicitTagged<#class, #n, #ty>)
            }
        })
    }

    /// The type that is read from and written to the wire for a value of type `ty`.
    pub fn wire(&self, ty: &TokenStream) -> TokenStream {
        self.wrapper(ty).unwrap_or_else(|| ty.clone())
    }
}

#[derive(Default)]
pub struct ContainerAttrs {
    pub set: bool,
    pub transparent: bool,
    pub extensible: bool,
    pub constraints: Vec<LitStr>,
    pub validate: Option<Path>,
    pub check: Option<Path>,
    /// Tolerances every field that can carry them gets, with the attribute's span.
    pub tolerate: Option<(proc_macro2::Span, Vec<Tolerance>)>,
}

pub struct FieldAttrs {
    pub tagging: Tagging,
    pub default: Option<Expr>,
    pub constraints: Vec<LitStr>,
    pub validate: Option<Path>,
    pub check: Option<Path>,
    pub der: bool,
    pub tolerate: Vec<Tolerance>,
    /// `tolerate(none)`: the container's tolerances don't apply to this field.
    pub tolerate_none: bool,
    pub defined_by: Option<(LitStr, Type)>,
}

impl Default for FieldAttrs {
    fn default() -> Self {
        FieldAttrs {
            tagging: Tagging::None,
            default: None,
            constraints: Vec::new(),
            validate: None,
            check: None,
            der: false,
            tolerate: Vec::new(),
            tolerate_none: false,
            defined_by: None,
        }
    }
}

/// Parses the list in `tolerate(...)`; `none` is accepted only where `allow_none` is set, and
/// only on its own.
fn tolerances(
    meta: &syn::meta::ParseNestedMeta<'_>,
    allow_none: bool,
) -> Result<(Vec<Tolerance>, bool)> {
    let (mut list, mut none) = (Vec::new(), false);
    meta.parse_nested_meta(|inner| {
        if inner.path.is_ident("encoded_default") {
            list.push(Tolerance::EncodedDefault);
        } else if inner.path.is_ident("unsorted_set_of") {
            list.push(Tolerance::UnsortedSetOf);
        } else if allow_none && inner.path.is_ident("none") {
            none = true;
        } else if allow_none {
            return Err(inner.error("expected `encoded_default`, `unsorted_set_of` or `none`"));
        } else {
            return Err(inner.error("expected `encoded_default` or `unsorted_set_of`"));
        }
        Ok(())
    })?;
    if none && !list.is_empty() {
        return Err(meta.error("`tolerate(none)` can't be combined with other tolerances"));
    }
    Ok((list, none))
}

fn each_meta(
    attrs: &[Attribute],
    mut f: impl FnMut(&Ident, syn::meta::ParseNestedMeta<'_>) -> Result<()>,
) -> Result<()> {
    for attr in attrs.iter().filter(|a| a.path().is_ident("asn1")) {
        attr.parse_nested_meta(|meta| {
            let name = meta
                .path
                .get_ident()
                .cloned()
                .ok_or_else(|| meta.error("expected a simple attribute name"))?;
            f(&name, meta)
        })?;
    }
    Ok(())
}

pub fn container(attrs: &[Attribute]) -> Result<ContainerAttrs> {
    let mut out = ContainerAttrs::default();
    each_meta(attrs, |name, meta| {
        match name.to_string().as_str() {
            "set" => out.set = true,
            "transparent" => out.transparent = true,
            "extensible" => out.extensible = true,
            "constraint" => out.constraints.push(meta.value()?.parse()?),
            "validate" => out.validate = Some(meta.value()?.parse()?),
            "check" => out.check = Some(meta.value()?.parse()?),
            "tolerate" => {
                let span = meta.path.span();
                let (list, _) = tolerances(&meta, false)?;
                out.tolerate.get_or_insert((span, Vec::new())).1.extend(list);
            }
            other => {
                return Err(meta.error(format!("unknown container attribute `{other}`")));
            }
        }
        Ok(())
    })?;
    Ok(out)
}

pub fn field(attrs: &[Attribute]) -> Result<FieldAttrs> {
    let mut out = FieldAttrs::default();
    let mut defined_by: Option<LitStr> = None;
    let mut set: Option<Type> = None;
    let mut class: Option<(Ident, TagClass)> = None;
    each_meta(attrs, |name, meta| {
        match name.to_string().as_str() {
            "explicit" => {
                out.tagging = Tagging::Explicit(meta.value()?.parse()?, TagClass::ContextSpecific)
            }
            "implicit" => {
                out.tagging = Tagging::Implicit(meta.value()?.parse()?, TagClass::ContextSpecific)
            }
            "class" => {
                let value: Ident = meta.value()?.parse()?;
                let tag_class = match value.to_string().as_str() {
                    "application" => TagClass::Application,
                    "private" => TagClass::Private,
                    _ => {
                        return Err(syn::Error::new_spanned(
                            &value,
                            "expected `application` or `private` (context-specific is the default)",
                        ));
                    }
                };
                class = Some((value, tag_class));
            }
            "default" => out.default = Some(meta.value()?.parse()?),
            "constraint" => out.constraints.push(meta.value()?.parse()?),
            "validate" => out.validate = Some(meta.value()?.parse()?),
            "check" => out.check = Some(meta.value()?.parse()?),
            "der" => out.der = true,
            "tolerate" => {
                let (list, none) = tolerances(&meta, true)?;
                out.tolerate.extend(list);
                out.tolerate_none |= none;
            }
            "defined_by" => defined_by = Some(meta.value()?.parse()?),
            "set" if meta.input.peek(Token![=]) => set = Some(meta.value()?.parse()?),
            other => return Err(meta.error(format!("unknown field attribute `{other}`"))),
        }
        Ok(())
    })?;
    if let Some((ident, tag_class)) = class {
        out.tagging = match out.tagging {
            Tagging::Explicit(n, _) => Tagging::Explicit(n, tag_class),
            Tagging::Implicit(n, _) => Tagging::Implicit(n, tag_class),
            Tagging::None => {
                return Err(syn::Error::new_spanned(
                    ident,
                    "`class` needs `explicit = N` or `implicit = N`",
                ));
            }
        };
    }
    match (defined_by, set) {
        (Some(field), Some(set)) => out.defined_by = Some((field, set)),
        (None, None) => {}
        (Some(f), None) => {
            return Err(syn::Error::new(f.span(), "`defined_by` needs `set = Type`"));
        }
        (None, Some(t)) => {
            return Err(syn::Error::new_spanned(t, "`set = Type` needs `defined_by = \"field\"`"));
        }
    }
    Ok(out)
}

/// The inner type of `Option<T>`, if `ty` is one.
pub fn option_inner(ty: &Type) -> Option<&Type> {
    let Type::Path(p) = ty else { return None };
    let seg = p.path.segments.last()?;
    if seg.ident != "Option" {
        return None;
    }
    let syn::PathArguments::AngleBracketed(args) = &seg.arguments else { return None };
    match args.args.first()? {
        syn::GenericArgument::Type(t) => Some(t),
        _ => None,
    }
}

pub fn last_segment_is(ty: &Type, name: &str) -> bool {
    matches!(ty, Type::Path(p) if p.path.segments.last().is_some_and(|s| s.ident == name))
}
