//! C data types the user defines for a target (struct, union, enum, typedef), stored with the
//! target's other annotations, and the layout view that places one at an address and reads its
//! fields from the binary.

use super::native_common::{ev, hex, image, select_document, spec};
use crate::target::TargetKind;
use crate::tool::{Ctx, Effects, Requires, ToolOutput, ToolSpec, Toolset, parse_params, schema_of};
use craft_anything_evidence::{Confidence, Limitation, Location, ToolError};
use craft_anything_formats::c_decl::{self, Config, Kind, TypeSet};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// Most bytes of declaration text kept for one target.
pub const MAX_STORED_BYTES: usize = 256 * 1024;

pub fn specs() -> Vec<ToolSpec> {
    let edit = Effects::MUTATES_TARGET.union(Effects::MUTATES_SESSION).union(Effects::MAY_DISCARD_DATA);
    vec![
        spec(
            "native_c_types_define",
            "Define C data types",
            "Store C declarations (struct, union, enum and typedef, up to 64 KiB of text) with the open target, saved with the project. All or nothing: if any declaration has a syntax error, repeats a name that is already defined, or uses a type that is not declared (by value), nothing is stored. Types may refer to ones stored earlier. No preprocessor, functions, variables or sizeof. View a stored type at an address with native_data_show and its type argument.",
            "Teach the app the layout of a data structure so it can show it in the program.",
            Toolset::Native,
            edit,
            Requires::Target,
            schema_of::<DefineParams>,
            native_c_types_define,
        ),
        spec(
            "native_c_types_list",
            "List C data types",
            "List the C types stored for the open target with their kind, size and alignment under this program's data model, member count and source text. Optionally only names containing a given text. Paged.",
            "See which data structures have been defined for this program.",
            Toolset::Native,
            Effects::READ_ONLY,
            Requires::Target,
            schema_of::<ListParams>,
            native_c_types_list,
        ),
    ]
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DefineParams {
    /// Open target (document) to use; the active one when omitted.
    #[serde(default)]
    pub document: Option<String>,
    /// C declarations, for example `struct hdr { uint32_t magic; uint16_t count; char name[8]; };`.
    pub declarations: String,
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ListParams {
    #[serde(default)]
    pub document: Option<String>,
    /// Only types whose name contains this text.
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub offset: usize,
    /// Rows per page (1..=1000, default 100).
    #[serde(default = "d_limit")]
    pub limit: usize,
}

fn d_limit() -> usize {
    100
}

fn config_for(ctx: &mut Ctx<'_>) -> Result<Config, ToolError> {
    let ptr = image(ctx)?.0.pointer_size();
    let windows = ctx.session.active()?.target.kind == TargetKind::Pe;
    // Windows keeps `long` at 32 bits on 64-bit machines; other systems follow the pointer.
    Ok(Config { pointer_bytes: ptr, long_bytes: if windows || ptr < 8 { 4 } else { 8 } })
}

fn parse_err(e: c_decl::ParseError) -> ToolError {
    ToolError::invalid(format!("Couldn't read the C declarations: {e}")).with_remediation("Fix the declaration and call again; nothing was stored.")
}

fn stored_set(sources: &[String]) -> Result<TypeSet, ToolError> {
    let refs: Vec<&str> = sources.iter().map(String::as_str).collect();
    c_decl::parse_all(&refs).map_err(|e| ToolError::internal(format!("the stored types no longer parse: {e}")))
}

fn native_c_types_define(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: DefineParams = parse_params(params)?;
    select_document(ctx, &p.document)?;
    let stored: Vec<String> = ctx.session.active()?.annotations.c_types.clone();
    let old = stored_set(&stored)?;
    let mut sources: Vec<&str> = stored.iter().map(String::as_str).collect();
    sources.push(&p.declarations);
    let all = c_decl::parse_all(&sources).map_err(parse_err)?;
    let old_keys: std::collections::BTreeSet<String> = old.decls.iter().map(|d| d.key()).collect();
    let fresh: Vec<&c_decl::Decl> = all.decls.iter().filter(|d| !old_keys.contains(&d.key())).collect();
    if fresh.is_empty() {
        return Err(
            ToolError::invalid("the text declares no struct, union, enum or typedef").with_remediation("Write at least one declaration; nothing was stored.")
        );
    }
    let mut statements: Vec<String> = Vec::new();
    for d in &fresh {
        if !statements.contains(&d.source) {
            statements.push(d.source.clone());
        }
    }
    let total: usize = stored.iter().chain(statements.iter()).map(String::len).sum();
    if total > MAX_STORED_BYTES {
        return Err(ToolError::invalid(format!("the stored declarations would reach {total} bytes; the limit is {MAX_STORED_BYTES}")));
    }
    // A type that cannot be laid out (it contains itself, say) is refused too.
    let cfg = config_for(ctx)?;
    for d in &fresh {
        if d.kind != Kind::Typedef || d.target.is_some() {
            all.size_of(d, cfg).map_err(|m| ToolError::invalid(format!("{} cannot be laid out: {m}", d.key())).with_remediation("Nothing was stored."))?;
        }
    }
    let keys: Vec<String> = fresh.iter().map(|d| d.key()).collect();
    let t = ctx.session.active_mut()?;
    t.annotations.c_types.extend(statements);
    ctx.session.save_annotations()?;
    Ok(ToolOutput::Value(json!({"defined": keys, "stored_types": old.decls.len() + fresh.len(), "persisted": ctx.session.project.is_some()})))
}

fn native_c_types_list(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: ListParams = parse_params(params)?;
    if !(1..=1000).contains(&p.limit) {
        return Err(ToolError::invalid("limit must be 1..=1000"));
    }
    select_document(ctx, &p.document)?;
    let stored: Vec<String> = ctx.session.active()?.annotations.c_types.clone();
    let set = stored_set(&stored)?;
    let cfg = config_for(ctx)?;
    let rows: Vec<Value> = set
        .decls
        .iter()
        .filter(|d| p.name.as_deref().is_none_or(|n| d.name.contains(n)))
        .map(|d| {
            let layout = set.size_of(d, cfg);
            json!({"type": d.key(), "kind": d.kind, "name": d.name,
                "size": layout.as_ref().ok().map(|l| l.0), "alignment": layout.as_ref().ok().map(|l| l.1), "layout_error": layout.err(),
                "members": d.members.len(), "enumerators": d.enumerators.len(), "packed": d.packed, "source": d.source})
        })
        .collect();
    let total = rows.len();
    let page: Vec<Value> = rows.into_iter().skip(p.offset).take(p.limit).collect();
    Ok(ToolOutput::Value(json!({"total": total, "offset": p.offset, "pointer_bytes": cfg.pointer_bytes, "long_bytes": cfg.long_bytes, "types": page})))
}

/// Show the bytes at `a` as the stored C type named by `ty`, or `None` when no stored type has
/// that name (so the caller can report an unknown type).
pub(super) fn typed_view(ctx: &mut Ctx<'_>, op: &str, params: Value, a: u64, ty: &str) -> Result<Option<ToolOutput>, ToolError> {
    let stored: Vec<String> = ctx.session.active()?.annotations.c_types.clone();
    if stored.is_empty() {
        return Ok(None);
    }
    let set = stored_set(&stored)?;
    let Some(decl) = set.lookup(ty) else { return Ok(None) };
    let cfg = config_for(ctx)?;
    let img = image(ctx)?.0.clone();
    let (size, align) = set.size_of(decl, cfg).map_err(|m| ToolError::invalid(format!("{} cannot be laid out: {m}", decl.key())))?;
    let read = |o: u64, n: usize| -> Option<Vec<u8>> { img.read(a.checked_add(o)?, n).filter(|b| b.len() == n).map(<[u8]>::to_vec) };
    let (root, cut) =
        c_decl::view_decl(&set, decl, cfg, img.bin.little_endian, &read).map_err(|m| ToolError::invalid(format!("{} cannot be shown: {m}", decl.key())))?;
    let backed = read(0, usize::try_from(size).unwrap_or(usize::MAX)).is_some();
    let mut lims = vec![
        Limitation::new(
            "layout_assumptions",
            format!(
                "Fields are placed by natural alignment with pointers of {} bytes and `long` of {} bytes; compiler-specific packing, #pragma pack and bit-field rules other than the common System V one are not modelled. The type is as you declared it, not recovered from the program.",
                cfg.pointer_bytes, cfg.long_bytes
            ),
        ),
        Limitation::new(
            "values_from_file",
            "Values are the bytes the file holds at that address; memory a running program fills in (zero-initialised or runtime data) is not in the file.",
        ),
    ];
    if !backed {
        lims.push(Limitation::new(
            "not_fully_backed",
            format!("Not all {size} bytes of the type are backed by the file at {a:#x}; fields without bytes show a null value."),
        ));
    }
    if cut {
        lims.push(Limitation::new("view_capped", "The view stopped at its size cap; some fields and array elements are not shown."));
    }
    let e = ev(ctx, op, params)?
        .result(json!({"address": hex(a), "type": decl.key(), "size": size, "alignment": align, "layout": root}))
        .summary(format!("{a:#x} as {}: {size} byte(s), {} top-level field(s).", decl.key(), root.fields.len()))
        .confidence(Confidence::Derived)
        .limitations(lims)
        .location(Location::address(a))
        .build()?;
    Ok(Some(ToolOutput::evidence(e)))
}

#[cfg(test)]
mod tests {
    use super::super::native_common::test_support::{call, call_err, engine_with};
    use super::super::pe_macho_static_tools::tests::pe_x64;
    use serde_json::json;

    #[test]
    fn defining_types_is_all_or_nothing_and_refuses_duplicates() {
        let e = engine_with("a.exe", &pe_x64(&[], &[]));
        let r = call_ok(&e, "struct hdr { unsigned int magic; unsigned short count; char name[6]; };");
        assert_eq!(r["defined"], json!(["struct hdr"]));
        // One good and one bad declaration: neither is stored.
        let bad = "struct ok_one { int a; };\nstruct two { missing_t b; };";
        assert!(call_err(&e, "native_c_types_define", json!({"declarations": bad})).message.contains("missing_t"));
        // A repeated name is refused, and so is a batch that repeats within itself.
        assert!(call_err(&e, "native_c_types_define", json!({"declarations": "struct hdr { int x; };"})).message.contains("already declared"));
        assert!(
            call_err(&e, "native_c_types_define", json!({"declarations": "struct n { int x; }; struct n { int y; };"})).message.contains("already declared")
        );
        let list = call_value(&e, "native_c_types_list", json!({}));
        assert_eq!(list["total"], 1, "nothing from the refused calls was stored");
        // Later definitions may use earlier ones.
        call_ok(&e, "struct file { struct hdr h; unsigned long long id; };");
        let list = call_value(&e, "native_c_types_list", json!({"name": "file"}));
        let t = &list["types"][0];
        assert!(t["size"].as_u64().unwrap() > 14, "the nested header counts toward the size");
        assert!(!call_err(&e, "native_c_types_define", json!({"declarations": "// nothing here"})).message.is_empty());
    }

    fn call_value(e: &crate::Engine, id: &str, params: serde_json::Value) -> serde_json::Value {
        match e.call(id, params, crate::CallOptions::new(crate::Caller::Mcp)).unwrap() {
            crate::tool::ToolOutput::Value(v) => v,
            _ => panic!("expected a plain value"),
        }
    }

    fn call_ok(e: &crate::Engine, decl: &str) -> serde_json::Value {
        call_value(e, "native_c_types_define", json!({"declarations": decl}))
    }

    #[test]
    fn stored_type_is_laid_out_at_an_address_with_values_from_the_binary() {
        // The helper PE has a chained unwind header at rva 0x1110: flags byte 0x21, prolog 4, two
        // codes, then (after the code slots) the parent's begin rva 0x1000 at offset 8.
        let data = pe_x64(&[], &[]);
        let e = engine_with("a.exe", &data);
        call_ok(
            &e,
            "struct hdr { unsigned char ver_flags; unsigned char prolog; unsigned char codes; unsigned char frame; unsigned int slots; unsigned int parent_begin; };",
        );
        let r = call(&e, "native_data_show", json!({"address": "0x140001110", "type": "struct hdr"}));
        let layout = &r["result"]["layout"];
        let fields = layout["fields"].as_array().unwrap();
        let f = |n: &str| fields.iter().find(|x| x["name"] == n).unwrap().clone();
        assert_eq!(f("ver_flags")["value"], 0x21);
        assert_eq!(f("codes")["value"], 2);
        assert_eq!(f("parent_begin")["value"], 0x1000);
        // Field offsets are in order, inside the structure.
        let offs: Vec<u64> = fields.iter().map(|x| x["offset"].as_u64().unwrap()).collect();
        assert!(offs.windows(2).all(|w| w[0] < w[1]));
        assert!(offs.last().unwrap() + 4 <= r["result"]["size"].as_u64().unwrap());
        // A bare name also finds it, and an unknown type is still refused.
        let again = call(&e, "native_data_show", json!({"address": "0x140001110", "type": "hdr"}));
        assert_eq!(again["result"]["type"], r["result"]["type"]);
        assert!(call_err(&e, "native_data_show", json!({"address": "0x140001110", "type": "nonesuch"})).message.contains("unknown type"));
    }
}
