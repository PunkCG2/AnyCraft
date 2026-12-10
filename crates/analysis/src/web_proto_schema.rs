//! Protobuf schemas for reading recorded bodies by field name and type.
//!
//! A schema comes from `.proto` text (proto2 and proto3: messages, enums, nested types, imports
//! between the files given, `oneof`, `map<,>`, `repeated`, services) or from a `FileDescriptorSet`
//! (the binary `protoc --descriptor_set_out` writes). Both are read from the public language guide
//! and `descriptor.proto` field numbers; nothing else is consulted.
//!
//! Reading a body against a schema reports field names and typed values. A field the schema does
//! not know is reported by number, and a field whose wire type disagrees with its declared type is
//! listed with the reason instead of being coerced. Groups, extensions, custom options and
//! `required` checks are not handled.

use crate::web_har::replace_needles_with;
use crate::web_proto::{ProtoOptions, text_value};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

const MAX_DEPTH: usize = 24;
const MAX_TAGS: usize = 20_000;
const MAX_VALUES: usize = 20;
const MAX_NESTED: usize = 5;
const MAX_DECLS: usize = 100_000;
const MAX_SCHEMA_DEPTH: usize = 32;

// ---------------------------------------------------------------------------------------------
// Model

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scalar {
    Double,
    Float,
    Int64,
    UInt64,
    Int32,
    Fixed64,
    Fixed32,
    Bool,
    String,
    Bytes,
    UInt32,
    SFixed32,
    SFixed64,
    SInt32,
    SInt64,
}

impl Scalar {
    fn parse(s: &str) -> Option<Scalar> {
        Some(match s {
            "double" => Scalar::Double,
            "float" => Scalar::Float,
            "int64" => Scalar::Int64,
            "uint64" => Scalar::UInt64,
            "int32" => Scalar::Int32,
            "fixed64" => Scalar::Fixed64,
            "fixed32" => Scalar::Fixed32,
            "bool" => Scalar::Bool,
            "string" => Scalar::String,
            "bytes" => Scalar::Bytes,
            "uint32" => Scalar::UInt32,
            "sfixed32" => Scalar::SFixed32,
            "sfixed64" => Scalar::SFixed64,
            "sint32" => Scalar::SInt32,
            "sint64" => Scalar::SInt64,
            _ => return None,
        })
    }

    pub fn name(self) -> &'static str {
        match self {
            Scalar::Double => "double",
            Scalar::Float => "float",
            Scalar::Int64 => "int64",
            Scalar::UInt64 => "uint64",
            Scalar::Int32 => "int32",
            Scalar::Fixed64 => "fixed64",
            Scalar::Fixed32 => "fixed32",
            Scalar::Bool => "bool",
            Scalar::String => "string",
            Scalar::Bytes => "bytes",
            Scalar::UInt32 => "uint32",
            Scalar::SFixed32 => "sfixed32",
            Scalar::SFixed64 => "sfixed64",
            Scalar::SInt32 => "sint32",
            Scalar::SInt64 => "sint64",
        }
    }

    /// The wire type a single value of this type uses.
    fn wire(self) -> u8 {
        match self {
            Scalar::Double | Scalar::Fixed64 | Scalar::SFixed64 => 1,
            Scalar::Float | Scalar::Fixed32 | Scalar::SFixed32 => 5,
            Scalar::String | Scalar::Bytes => 2,
            _ => 0,
        }
    }
}

/// A field's type. `Named` is a reference not yet resolved (see [`Schema::finish`]).
#[derive(Debug, Clone, PartialEq)]
pub enum Ty {
    Scalar(Scalar),
    Named {
        raw: String,
        scope: String,
    },
    Message(String),
    Enum(String),
    /// A `group` (wire types 3 and 4): declared, not read.
    Group,
    /// A named type no given file defines.
    Unresolved(String),
}

#[derive(Debug, Clone, PartialEq)]
pub enum Kind {
    Single(Ty),
    Map(Scalar, Ty),
}

#[derive(Debug, Clone)]
pub struct FieldDef {
    pub name: String,
    pub repeated: bool,
    pub kind: Kind,
    pub oneof: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct MsgDef {
    pub fields: BTreeMap<u32, FieldDef>,
    pub map_entry: bool,
}

#[derive(Debug, Clone, Default)]
pub struct EnumDef {
    pub values: BTreeMap<i32, String>,
}

#[derive(Debug, Clone)]
pub struct Method {
    pub name: String,
    pub input: Ty,
    pub output: Ty,
    pub client_streaming: bool,
    pub server_streaming: bool,
}

/// All messages, enums and services of the files given. Names are fully qualified without a
/// leading dot (`example.user.v1.GetUserRequest`).
#[derive(Debug, Clone, Default)]
pub struct Schema {
    pub messages: BTreeMap<String, MsgDef>,
    pub enums: BTreeMap<String, EnumDef>,
    pub services: BTreeMap<String, Vec<Method>>,
    /// Facts the reader should know: imports no given file satisfies, unresolved types.
    pub notes: Vec<String>,
    files: usize,
    pending_imports: Vec<(String, String)>,
    file_names: Vec<String>,
}

fn join(scope: &str, name: &str) -> String {
    if scope.is_empty() { name.to_string() } else { format!("{scope}.{name}") }
}

impl Schema {
    pub fn file_count(&self) -> usize {
        self.files
    }

    fn declared(&self) -> usize {
        self.messages.len() + self.enums.len()
    }

    /// Read one `.proto` file into this schema. `name` is the path it was given as (used to match
    /// imports of the other files).
    pub fn add_proto(&mut self, name: &str, text: &str) -> Result<(), String> {
        let toks = lex(text)?;
        let mut p = Pp { t: toks, i: 0, schema: self, package: String::new(), imports: Vec::new() };
        p.file()?;
        let imports = std::mem::take(&mut p.imports);
        self.pending_imports.extend(imports.into_iter().map(|i| (name.to_string(), i)));
        self.file_names.push(name.replace('\\', "/"));
        self.files += 1;
        Ok(())
    }

    /// Read a `FileDescriptorSet` (binary).
    pub fn add_descriptor_set(&mut self, bytes: &[u8]) -> Result<(), String> {
        let top = wire_fields(bytes).map_err(|e| format!("not a FileDescriptorSet: {e}"))?;
        let mut files = 0usize;
        for (num, v) in top {
            if num != 1 {
                continue;
            }
            let Wire::Bytes(f) = v else { return Err("not a FileDescriptorSet: field 1 is not a file message".into()) };
            self.add_file_descriptor(f)?;
            files += 1;
        }
        if files == 0 {
            return Err("the descriptor set holds no files".into());
        }
        self.files += files;
        Ok(())
    }

    fn add_file_descriptor(&mut self, f: &[u8]) -> Result<(), String> {
        let fields = wire_fields(f)?;
        let mut package = String::new();
        let mut name = String::new();
        for (n, v) in &fields {
            match (n, v) {
                (1, Wire::Bytes(b)) => name = String::from_utf8_lossy(b).into_owned(),
                (2, Wire::Bytes(b)) => package = String::from_utf8_lossy(b).into_owned(),
                _ => {}
            }
        }
        self.file_names.push(name);
        for (n, v) in &fields {
            let Wire::Bytes(b) = v else { continue };
            match n {
                4 => self.add_message_descriptor(&package, b, 0)?,
                5 => self.add_enum_descriptor(&package, b)?,
                6 => self.add_service_descriptor(&package, b)?,
                _ => {}
            }
        }
        Ok(())
    }

    fn add_message_descriptor(&mut self, scope: &str, b: &[u8], depth: usize) -> Result<(), String> {
        if depth > MAX_SCHEMA_DEPTH || self.declared() > MAX_DECLS {
            return Err("the descriptor set nests or declares too much".into());
        }
        let parts = wire_fields(b)?;
        let name = parts.iter().find_map(|(n, v)| match (n, v) {
            (1, Wire::Bytes(b)) => Some(String::from_utf8_lossy(b).into_owned()),
            _ => None,
        });
        let name = name.ok_or("a message descriptor has no name")?;
        let full = join(scope, &name);
        let mut oneofs: Vec<String> = Vec::new();
        for (n, v) in &parts {
            if let (8, Wire::Bytes(o)) = (n, v) {
                let on = wire_fields(o)?.into_iter().find_map(|(n, v)| match (n, v) {
                    (1, Wire::Bytes(b)) => Some(String::from_utf8_lossy(b).into_owned()),
                    _ => None,
                });
                oneofs.push(on.unwrap_or_default());
            }
        }
        let mut def = MsgDef::default();
        for (n, v) in &parts {
            let Wire::Bytes(b) = v else { continue };
            match n {
                2 => {
                    let (num, f) = field_descriptor(b, &oneofs)?;
                    def.fields.insert(num, f);
                }
                3 => self.add_message_descriptor(&full, b, depth + 1)?,
                4 => self.add_enum_descriptor(&full, b)?,
                7 => {
                    // MessageOptions: map_entry = 7
                    def.map_entry = wire_fields(b)?.iter().any(|(n, v)| *n == 7 && matches!(v, Wire::Varint(1)));
                }
                _ => {}
            }
        }
        self.messages.insert(full, def);
        Ok(())
    }

    fn add_enum_descriptor(&mut self, scope: &str, b: &[u8]) -> Result<(), String> {
        let parts = wire_fields(b)?;
        let name = parts.iter().find_map(|(n, v)| match (n, v) {
            (1, Wire::Bytes(b)) => Some(String::from_utf8_lossy(b).into_owned()),
            _ => None,
        });
        let name = name.ok_or("an enum descriptor has no name")?;
        let mut def = EnumDef::default();
        for (n, v) in &parts {
            if let (2, Wire::Bytes(vb)) = (n, v) {
                let vp = wire_fields(vb)?;
                let vname = vp.iter().find_map(|(n, v)| match (n, v) {
                    (1, Wire::Bytes(b)) => Some(String::from_utf8_lossy(b).into_owned()),
                    _ => None,
                });
                let num = vp.iter().find_map(|(n, v)| match (n, v) {
                    (2, Wire::Varint(x)) => Some(*x as i64 as i32),
                    _ => None,
                });
                if let (Some(vname), Some(num)) = (vname, num) {
                    def.values.entry(num).or_insert(vname);
                }
            }
        }
        self.enums.insert(join(scope, &name), def);
        Ok(())
    }

    fn add_service_descriptor(&mut self, scope: &str, b: &[u8]) -> Result<(), String> {
        let parts = wire_fields(b)?;
        let name = parts.iter().find_map(|(n, v)| match (n, v) {
            (1, Wire::Bytes(b)) => Some(String::from_utf8_lossy(b).into_owned()),
            _ => None,
        });
        let name = name.ok_or("a service descriptor has no name")?;
        let mut methods = Vec::new();
        for (n, v) in &parts {
            if let (2, Wire::Bytes(mb)) = (n, v) {
                let mp = wire_fields(mb)?;
                let text = |k: u32| {
                    mp.iter().find_map(|(n, v)| match (n, v) {
                        (x, Wire::Bytes(b)) if *x == k => Some(String::from_utf8_lossy(b).into_owned()),
                        _ => None,
                    })
                };
                let flag = |k: u32| mp.iter().any(|(n, v)| *n == k && matches!(v, Wire::Varint(1)));
                methods.push(Method {
                    name: text(1).unwrap_or_default(),
                    input: Ty::Named { raw: text(2).unwrap_or_default(), scope: String::new() },
                    output: Ty::Named { raw: text(3).unwrap_or_default(), scope: String::new() },
                    client_streaming: flag(5),
                    server_streaming: flag(6),
                });
            }
        }
        self.services.insert(join(scope, &name), methods);
        Ok(())
    }

    /// Resolve type names, turn map-entry messages into maps, add the well-known types that were
    /// imported but not given, and note imports no given file satisfies. Call once, after the last
    /// file was added.
    pub fn finish(&mut self) {
        self.add_well_known();
        let unmet: Vec<String> = self
            .pending_imports
            .iter()
            .filter(|(_, imp)| !imp.starts_with("google/protobuf/"))
            .filter(|(_, imp)| {
                let imp = imp.replace('\\', "/");
                !self
                    .file_names
                    .iter()
                    .any(|f| f == &imp || f.ends_with(&format!("/{imp}")) || imp.ends_with(&format!("/{f}")) || file_stem(f) == file_stem(&imp))
            })
            .map(|(from, imp)| format!("{from} imports {imp}, which is not among the files given; types defined only there are reported as unresolved"))
            .collect();
        self.notes.extend(unmet);
        let messages: BTreeSet<String> = self.messages.keys().cloned().collect();
        let enums: BTreeSet<String> = self.enums.keys().cloned().collect();
        let mut unresolved: BTreeSet<String> = BTreeSet::new();
        let resolve = |ty: &mut Ty, unresolved: &mut BTreeSet<String>| {
            if let Ty::Named { raw, scope } = ty {
                let found = resolve_name(raw, scope, &messages, &enums);
                *ty = match found {
                    Some((n, true)) => Ty::Message(n),
                    Some((n, false)) => Ty::Enum(n),
                    None => {
                        unresolved.insert(raw.trim_start_matches('.').to_string());
                        Ty::Unresolved(raw.trim_start_matches('.').to_string())
                    }
                };
            }
        };
        for m in self.messages.values_mut() {
            for f in m.fields.values_mut() {
                match &mut f.kind {
                    Kind::Single(t) => resolve(t, &mut unresolved),
                    Kind::Map(_, t) => resolve(t, &mut unresolved),
                }
            }
        }
        for methods in self.services.values_mut() {
            for m in methods {
                resolve(&mut m.input, &mut unresolved);
                resolve(&mut m.output, &mut unresolved);
            }
        }
        // Map entries written as repeated entry messages (descriptor sets) become maps.
        let entries: BTreeMap<String, (Scalar, Ty)> = self
            .messages
            .iter()
            .filter(|(_, d)| d.map_entry)
            .filter_map(|(n, d)| match (d.fields.get(&1).map(|f| &f.kind), d.fields.get(&2).map(|f| &f.kind)) {
                (Some(Kind::Single(Ty::Scalar(k))), Some(Kind::Single(v))) => Some((n.clone(), (*k, v.clone()))),
                _ => None,
            })
            .collect();
        for m in self.messages.values_mut() {
            for f in m.fields.values_mut() {
                if f.repeated
                    && let Kind::Single(Ty::Message(n)) = &f.kind
                    && let Some((k, v)) = entries.get(n)
                {
                    f.kind = Kind::Map(*k, v.clone());
                    f.repeated = false;
                }
            }
        }
        if !unresolved.is_empty() {
            let list: Vec<String> = unresolved.into_iter().take(10).collect();
            self.notes.push(format!("Types no given file defines, whose fields are reported as unread: {}.", list.join(", ")));
        }
    }

    fn add_well_known(&mut self) {
        const WELL_KNOWN: &str = r#"
            syntax = "proto3";
            package google.protobuf;
            message Timestamp { int64 seconds = 1; int32 nanos = 2; }
            message Duration { int64 seconds = 1; int32 nanos = 2; }
            message Empty {}
            message Any { string type_url = 1; bytes value = 2; }
            message DoubleValue { double value = 1; }
            message FloatValue { float value = 1; }
            message Int64Value { int64 value = 1; }
            message UInt64Value { uint64 value = 1; }
            message Int32Value { int32 value = 1; }
            message UInt32Value { uint32 value = 1; }
            message BoolValue { bool value = 1; }
            message StringValue { string value = 1; }
            message BytesValue { bytes value = 1; }
        "#;
        let mut wk = Schema::default();
        if wk.add_proto("google/protobuf/well_known.proto", WELL_KNOWN).is_ok() {
            for (n, d) in wk.messages {
                self.messages.entry(n).or_insert(d);
            }
        }
    }

    /// The message a name asks for: exact, or the one message whose name ends with it.
    pub fn find_message(&self, name: &str) -> Result<String, String> {
        let n = name.trim().trim_start_matches('.');
        if self.messages.contains_key(n) {
            return Ok(n.to_string());
        }
        let suffix = format!(".{n}");
        let hits: Vec<&String> = self.messages.keys().filter(|k| k.ends_with(&suffix)).collect();
        match hits.as_slice() {
            [one] => Ok((*one).clone()),
            [] => Err(format!("the schema defines no message {n:?}")),
            many => Err(format!(
                "{n:?} matches {} messages ({}...); give the fully qualified name",
                many.len(),
                many.iter().take(3).map(|s| s.as_str()).collect::<Vec<_>>().join(", ")
            )),
        }
    }

    /// The method a gRPC request path names: `/package.Service/Method`, possibly with a prefix.
    pub fn method_for_path(&self, path: &str) -> Option<(String, &Method)> {
        let path = path.split(['?', '#']).next().unwrap_or("");
        let segs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
        let (svc, method) = match segs.as_slice() {
            [.., s, m] => (*s, *m),
            _ => return None,
        };
        let key = self.services.keys().find(|k| k.as_str() == svc).or_else(|| {
            let suffix = format!(".{svc}");
            let mut it = self.services.keys().filter(|k| k.ends_with(&suffix));
            let first = it.next()?;
            it.next().is_none().then_some(first)
        })?;
        let m = self.services.get(key)?.iter().find(|m| m.name == method)?;
        Some((key.clone(), m))
    }
}

fn file_stem(p: &str) -> &str {
    p.rsplit('/').next().unwrap_or(p)
}

/// Protobuf scoping: look the name up from the innermost scope outward. `true` = message.
fn resolve_name(raw: &str, scope: &str, messages: &BTreeSet<String>, enums: &BTreeSet<String>) -> Option<(String, bool)> {
    let check = |n: &str| -> Option<(String, bool)> {
        if messages.contains(n) {
            Some((n.to_string(), true))
        } else if enums.contains(n) {
            Some((n.to_string(), false))
        } else {
            None
        }
    };
    if let Some(abs) = raw.strip_prefix('.') {
        return check(abs);
    }
    let mut s = scope.to_string();
    loop {
        let cand = join(&s, raw);
        if let Some(r) = check(&cand) {
            return Some(r);
        }
        match s.rfind('.') {
            Some(i) => s.truncate(i),
            None if s.is_empty() => return None,
            None => s.clear(),
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Descriptor set reading

enum Wire<'a> {
    Varint(u64),
    Bytes(&'a [u8]),
    Fixed,
}

fn read_varint(b: &[u8], mut pos: usize) -> Option<(u64, usize)> {
    let mut v = 0u64;
    for i in 0..10 {
        let byte = *b.get(pos)?;
        pos += 1;
        v |= u64::from(byte & 0x7f).checked_shl(7 * i as u32).unwrap_or(0);
        if byte & 0x80 == 0 {
            return Some((v, pos));
        }
    }
    None
}

fn wire_fields(b: &[u8]) -> Result<Vec<(u32, Wire<'_>)>, String> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < b.len() {
        let (tag, p) = read_varint(b, pos).ok_or("a tag is cut off")?;
        pos = p;
        let num = u32::try_from(tag >> 3).map_err(|_| "a field number is too large")?;
        match tag & 7 {
            0 => {
                let (v, p) = read_varint(b, pos).ok_or("a varint is cut off")?;
                pos = p;
                out.push((num, Wire::Varint(v)));
            }
            1 => {
                b.get(pos..pos + 8).ok_or("a fixed64 is cut off")?;
                pos += 8;
                out.push((num, Wire::Fixed));
            }
            5 => {
                b.get(pos..pos + 4).ok_or("a fixed32 is cut off")?;
                pos += 4;
                out.push((num, Wire::Fixed));
            }
            2 => {
                let (len, p) = read_varint(b, pos).ok_or("a length is cut off")?;
                let len = usize::try_from(len).map_err(|_| "a length is too large")?;
                let end = p.checked_add(len).ok_or("a length is too large")?;
                out.push((num, Wire::Bytes(b.get(p..end).ok_or("a length-delimited field is cut off")?)));
                pos = end;
            }
            other => return Err(format!("wire type {other} is not valid in a descriptor")),
        }
        if out.len() > MAX_TAGS * 10 {
            return Err("too many fields".into());
        }
    }
    Ok(out)
}

/// FieldDescriptorProto: name=1, number=3, label=4, type=5, type_name=6, oneof_index=9, proto3_optional=17.
fn field_descriptor(b: &[u8], oneofs: &[String]) -> Result<(u32, FieldDef), String> {
    let parts = wire_fields(b)?;
    let (mut name, mut number, mut label, mut ty, mut type_name, mut oneof_index, mut proto3_optional) =
        (String::new(), 0u32, 1u64, 0u64, String::new(), None, false);
    for (n, v) in &parts {
        match (n, v) {
            (1, Wire::Bytes(b)) => name = String::from_utf8_lossy(b).into_owned(),
            (3, Wire::Varint(x)) => number = *x as u32,
            (4, Wire::Varint(x)) => label = *x,
            (5, Wire::Varint(x)) => ty = *x,
            (6, Wire::Bytes(b)) => type_name = String::from_utf8_lossy(b).into_owned(),
            (9, Wire::Varint(x)) => oneof_index = Some(*x as usize),
            (17, Wire::Varint(x)) => proto3_optional = *x != 0,
            _ => {}
        }
    }
    if number == 0 {
        return Err(format!("field {name:?} has no number"));
    }
    let ty = match ty {
        1 => Ty::Scalar(Scalar::Double),
        2 => Ty::Scalar(Scalar::Float),
        3 => Ty::Scalar(Scalar::Int64),
        4 => Ty::Scalar(Scalar::UInt64),
        5 => Ty::Scalar(Scalar::Int32),
        6 => Ty::Scalar(Scalar::Fixed64),
        7 => Ty::Scalar(Scalar::Fixed32),
        8 => Ty::Scalar(Scalar::Bool),
        9 => Ty::Scalar(Scalar::String),
        10 => Ty::Group,
        11 | 14 => Ty::Named { raw: type_name, scope: String::new() },
        12 => Ty::Scalar(Scalar::Bytes),
        13 => Ty::Scalar(Scalar::UInt32),
        15 => Ty::Scalar(Scalar::SFixed32),
        16 => Ty::Scalar(Scalar::SFixed64),
        17 => Ty::Scalar(Scalar::SInt32),
        18 => Ty::Scalar(Scalar::SInt64),
        other => return Err(format!("field {name:?} has the unknown type code {other}")),
    };
    let oneof = if proto3_optional { None } else { oneof_index.and_then(|i| oneofs.get(i).cloned()) };
    Ok((number, FieldDef { name, repeated: label == 3, kind: Kind::Single(ty), oneof }))
}

// ---------------------------------------------------------------------------------------------
// .proto text

#[derive(Debug, Clone, PartialEq)]
enum Tok {
    Id(String),
    Int(i64),
    Str(String),
    Sym(char),
}

fn lex(src: &str) -> Result<Vec<Tok>, String> {
    let b: Vec<char> = src.chars().collect();
    let mut i = 0usize;
    let mut out = Vec::new();
    while i < b.len() {
        let c = b[i];
        if c.is_whitespace() || c == '\u{feff}' {
            i += 1;
        } else if c == '/' && b.get(i + 1) == Some(&'/') {
            while i < b.len() && b[i] != '\n' {
                i += 1;
            }
        } else if c == '/' && b.get(i + 1) == Some(&'*') {
            i += 2;
            loop {
                match (b.get(i), b.get(i + 1)) {
                    (Some('*'), Some('/')) => {
                        i += 2;
                        break;
                    }
                    (Some(_), _) => i += 1,
                    (None, _) => return Err("a comment never ends".into()),
                }
            }
        } else if c == '"' || c == '\'' {
            let mut s = String::new();
            i += 1;
            loop {
                match b.get(i) {
                    None | Some('\n') => return Err("a string never ends".into()),
                    Some('\\') => {
                        if let Some(n) = b.get(i + 1) {
                            s.push(*n);
                        }
                        i += 2;
                    }
                    Some(q) if *q == c => {
                        i += 1;
                        break;
                    }
                    Some(x) => {
                        s.push(*x);
                        i += 1;
                    }
                }
            }
            out.push(Tok::Str(s));
        } else if c.is_ascii_digit() {
            let s = i;
            while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == '_' || b[i] == '.') {
                i += 1;
            }
            let text: String = b[s..i].iter().collect();
            let n = if let Some(h) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
                i64::from_str_radix(h, 16).ok()
            } else {
                text.parse::<i64>().ok()
            };
            // Non-integers (floats in option values) become 0: only skipped option values hold them.
            out.push(Tok::Int(n.unwrap_or(0)));
        } else if c.is_alphabetic() || c == '_' {
            let s = i;
            while i < b.len() && (b[i].is_alphanumeric() || b[i] == '_') {
                i += 1;
            }
            out.push(Tok::Id(b[s..i].iter().collect()));
        } else {
            out.push(Tok::Sym(c));
            i += 1;
        }
    }
    Ok(out)
}

struct Pp<'a> {
    t: Vec<Tok>,
    i: usize,
    schema: &'a mut Schema,
    package: String,
    imports: Vec<String>,
}

impl Pp<'_> {
    fn peek(&self) -> Option<&Tok> {
        self.t.get(self.i)
    }

    fn err<T>(&self, what: &str) -> Result<T, String> {
        Err(format!("proto parse error near token {}: {what}", self.i))
    }

    fn sym(&mut self, c: char) -> bool {
        if self.peek() == Some(&Tok::Sym(c)) {
            self.i += 1;
            true
        } else {
            false
        }
    }

    fn expect(&mut self, c: char) -> Result<(), String> {
        if self.sym(c) { Ok(()) } else { self.err(&format!("expected '{c}'")) }
    }

    fn kw(&mut self, k: &str) -> bool {
        if matches!(self.peek(), Some(Tok::Id(n)) if n == k) {
            self.i += 1;
            true
        } else {
            false
        }
    }

    fn ident(&mut self) -> Result<String, String> {
        match self.peek() {
            Some(Tok::Id(n)) => {
                let n = n.clone();
                self.i += 1;
                Ok(n)
            }
            _ => self.err("expected a name"),
        }
    }

    /// `.a.b.C` or `a.b.C`
    fn full_ident(&mut self) -> Result<String, String> {
        let mut s = String::new();
        if self.sym('.') {
            s.push('.');
        }
        s.push_str(&self.ident()?);
        while self.peek() == Some(&Tok::Sym('.')) {
            self.i += 1;
            s.push('.');
            s.push_str(&self.ident()?);
        }
        Ok(s)
    }

    fn int(&mut self) -> Result<i64, String> {
        let neg = self.sym('-');
        match self.peek() {
            Some(Tok::Int(n)) => {
                let n = *n;
                self.i += 1;
                Ok(if neg { -n } else { n })
            }
            _ => self.err("expected a number"),
        }
    }

    /// Skip to the end of a statement: through the next `;` at depth 0, or through a balanced `{ }`.
    fn skip_statement(&mut self) -> Result<(), String> {
        let mut depth = 0usize;
        while let Some(t) = self.peek().cloned() {
            self.i += 1;
            match t {
                Tok::Sym('{') | Tok::Sym('[') | Tok::Sym('(') => depth += 1,
                Tok::Sym('}') | Tok::Sym(']') | Tok::Sym(')') => depth = depth.saturating_sub(1),
                Tok::Sym(';') if depth == 0 => return Ok(()),
                _ => {}
            }
            if depth == 0 && matches!(self.t.get(self.i - 1), Some(Tok::Sym('}'))) {
                self.sym(';');
                return Ok(());
            }
        }
        self.err("a statement never ends")
    }

    fn skip_block(&mut self) -> Result<(), String> {
        self.expect('{')?;
        let mut depth = 1usize;
        while depth > 0 {
            match self.peek() {
                None => return self.err("a block never closes"),
                Some(Tok::Sym('{')) => depth += 1,
                Some(Tok::Sym('}')) => depth -= 1,
                _ => {}
            }
            self.i += 1;
        }
        Ok(())
    }

    fn file(&mut self) -> Result<(), String> {
        while let Some(t) = self.peek().cloned() {
            match t {
                Tok::Sym(';') => self.i += 1,
                Tok::Id(k) => match k.as_str() {
                    "syntax" | "edition" | "option" => self.skip_statement()?,
                    "package" => {
                        self.i += 1;
                        self.package = self.full_ident()?;
                        self.expect(';')?;
                    }
                    "import" => {
                        self.i += 1;
                        let _ = self.kw("public") || self.kw("weak");
                        match self.peek().cloned() {
                            Some(Tok::Str(s)) => {
                                self.i += 1;
                                self.imports.push(s);
                            }
                            _ => return self.err("expected an import path"),
                        }
                        self.expect(';')?;
                    }
                    "message" => {
                        self.i += 1;
                        let pkg = self.package.clone();
                        self.message(&pkg, 0)?;
                    }
                    "enum" => {
                        self.i += 1;
                        let pkg = self.package.clone();
                        self.enumeration(&pkg)?;
                    }
                    "service" => {
                        self.i += 1;
                        self.service()?;
                    }
                    "extend" => {
                        self.i += 1;
                        self.full_ident()?;
                        self.skip_block()?;
                    }
                    other => return self.err(&format!("unexpected word {other:?} at the top level")),
                },
                _ => return self.err("unexpected token at the top level"),
            }
        }
        Ok(())
    }

    fn message(&mut self, scope: &str, depth: usize) -> Result<(), String> {
        if depth > MAX_SCHEMA_DEPTH || self.schema.declared() > MAX_DECLS {
            return self.err("messages nest or number too much");
        }
        let name = self.ident()?;
        let full = join(scope, &name);
        self.expect('{')?;
        let mut def = MsgDef::default();
        self.message_body(&full, &mut def, depth, None)?;
        self.schema.messages.insert(full, def);
        Ok(())
    }

    fn message_body(&mut self, full: &str, def: &mut MsgDef, depth: usize, oneof: Option<&str>) -> Result<(), String> {
        loop {
            let Some(t) = self.peek().cloned() else { return self.err("a message never closes") };
            match t {
                Tok::Sym('}') => {
                    self.i += 1;
                    return Ok(());
                }
                Tok::Sym(';') => self.i += 1,
                Tok::Id(k) => match k.as_str() {
                    "message" if oneof.is_none() => {
                        self.i += 1;
                        self.message(full, depth + 1)?;
                    }
                    "enum" if oneof.is_none() => {
                        self.i += 1;
                        self.enumeration(full)?;
                    }
                    "extend" if oneof.is_none() => {
                        self.i += 1;
                        self.full_ident()?;
                        self.skip_block()?;
                    }
                    "option" | "reserved" | "extensions" => self.skip_statement()?,
                    "oneof" if oneof.is_none() => {
                        self.i += 1;
                        let on = self.ident()?;
                        self.expect('{')?;
                        self.message_body(full, def, depth, Some(&on))?;
                    }
                    "map" if self.t.get(self.i + 1) == Some(&Tok::Sym('<')) => {
                        self.i += 2;
                        let k = self.full_ident()?;
                        self.expect(',')?;
                        let v = self.full_ident()?;
                        self.expect('>')?;
                        let fname = self.ident()?;
                        self.expect('=')?;
                        let num = self.int()?;
                        self.field_options_and_end()?;
                        let Some(key) = Scalar::parse(&k) else { return self.err("a map key must be a scalar type") };
                        let vty = Scalar::parse(&v).map_or(Ty::Named { raw: v, scope: full.to_string() }, Ty::Scalar);
                        self.add_field(def, num, FieldDef { name: fname, repeated: false, kind: Kind::Map(key, vty), oneof: oneof.map(str::to_string) })?;
                    }
                    _ => {
                        let mut repeated = false;
                        if self.kw("repeated") {
                            repeated = true;
                        } else {
                            let _ = self.kw("optional") || self.kw("required");
                        }
                        if self.kw("group") {
                            let gname = self.ident()?;
                            self.expect('=')?;
                            let num = self.int()?;
                            if self.peek() == Some(&Tok::Sym('[')) {
                                self.skip_statement_until_brace()?;
                            }
                            self.expect('{')?;
                            let gfull = join(full, &gname);
                            let mut gdef = MsgDef::default();
                            self.message_body(&gfull, &mut gdef, depth + 1, None)?;
                            self.schema.messages.insert(gfull, gdef);
                            self.add_field(
                                def,
                                num,
                                FieldDef { name: gname.to_ascii_lowercase(), repeated, kind: Kind::Single(Ty::Group), oneof: oneof.map(str::to_string) },
                            )?;
                            continue;
                        }
                        let tname = self.full_ident()?;
                        let fname = self.ident()?;
                        self.expect('=')?;
                        let num = self.int()?;
                        self.field_options_and_end()?;
                        let ty = Scalar::parse(&tname).map_or(Ty::Named { raw: tname, scope: full.to_string() }, Ty::Scalar);
                        self.add_field(def, num, FieldDef { name: fname, repeated, kind: Kind::Single(ty), oneof: oneof.map(str::to_string) })?;
                    }
                },
                _ => return self.err("unexpected token in a message"),
            }
        }
    }

    fn skip_statement_until_brace(&mut self) -> Result<(), String> {
        // `[ ... ]` option list before a group body.
        let mut depth = 0usize;
        while let Some(t) = self.peek().cloned() {
            match t {
                Tok::Sym('[') => depth += 1,
                Tok::Sym(']') => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        self.i += 1;
                        return Ok(());
                    }
                }
                _ => {}
            }
            self.i += 1;
        }
        self.err("an option list never closes")
    }

    fn field_options_and_end(&mut self) -> Result<(), String> {
        if self.peek() == Some(&Tok::Sym('[')) {
            self.skip_statement_until_brace()?;
        }
        self.expect(';')
    }

    fn add_field(&mut self, def: &mut MsgDef, num: i64, f: FieldDef) -> Result<(), String> {
        let n = u32::try_from(num).ok().filter(|n| (1..=536_870_911).contains(n));
        let Some(n) = n else { return self.err(&format!("field number {num} is out of range")) };
        def.fields.insert(n, f);
        Ok(())
    }

    fn enumeration(&mut self, scope: &str) -> Result<(), String> {
        let name = self.ident()?;
        self.expect('{')?;
        let mut def = EnumDef::default();
        loop {
            let Some(t) = self.peek().cloned() else { return self.err("an enum never closes") };
            match t {
                Tok::Sym('}') => {
                    self.i += 1;
                    break;
                }
                Tok::Sym(';') => self.i += 1,
                Tok::Id(k) if k == "option" || k == "reserved" => self.skip_statement()?,
                Tok::Id(vname) => {
                    self.i += 1;
                    self.expect('=')?;
                    let n = self.int()?;
                    self.field_options_and_end()?;
                    if let Ok(n) = i32::try_from(n) {
                        def.values.entry(n).or_insert(vname);
                    }
                }
                _ => return self.err("unexpected token in an enum"),
            }
        }
        self.schema.enums.insert(join(scope, &name), def);
        Ok(())
    }

    fn service(&mut self) -> Result<(), String> {
        let name = self.ident()?;
        self.expect('{')?;
        let mut methods = Vec::new();
        loop {
            let Some(t) = self.peek().cloned() else { return self.err("a service never closes") };
            match t {
                Tok::Sym('}') => {
                    self.i += 1;
                    break;
                }
                Tok::Sym(';') => self.i += 1,
                Tok::Id(k) if k == "option" => self.skip_statement()?,
                Tok::Id(k) if k == "rpc" => {
                    self.i += 1;
                    let mname = self.ident()?;
                    self.expect('(')?;
                    let cs = self.kw("stream");
                    let input = self.full_ident()?;
                    self.expect(')')?;
                    if !self.kw("returns") {
                        return self.err("expected 'returns'");
                    }
                    self.expect('(')?;
                    let ss = self.kw("stream");
                    let output = self.full_ident()?;
                    self.expect(')')?;
                    if self.peek() == Some(&Tok::Sym('{')) {
                        self.skip_block()?;
                    } else {
                        self.expect(';')?;
                    }
                    let scope = self.package.clone();
                    methods.push(Method {
                        name: mname,
                        input: Ty::Named { raw: input, scope: scope.clone() },
                        output: Ty::Named { raw: output, scope },
                        client_streaming: cs,
                        server_streaming: ss,
                    });
                }
                _ => return self.err("unexpected token in a service"),
            }
        }
        let pkg = self.package.clone();
        self.schema.services.insert(join(&pkg, &name), methods);
        Ok(())
    }
}

// ---------------------------------------------------------------------------------------------
// Reading a body against a schema

enum Payload<'a> {
    Varint(u64),
    F64([u8; 8]),
    F32([u8; 4]),
    Len(&'a [u8]),
}

impl Payload<'_> {
    fn wire(&self) -> u8 {
        match self {
            Payload::Varint(_) => 0,
            Payload::F64(_) => 1,
            Payload::Len(_) => 2,
            Payload::F32(_) => 5,
        }
    }
}

enum ReadErr {
    /// This field's bytes disagree with its declared type; the rest of the message still reads.
    Mismatch(String),
    /// The bytes cannot be this message at all.
    Bad(String),
}

struct Single {
    value: Value,
    nested: Option<Value>,
}

struct Reader<'a> {
    schema: &'a Schema,
    o: &'a ProtoOptions,
}

#[derive(Default)]
struct Acc {
    count: u32,
    values: Vec<Value>,
    nested: Vec<Value>,
    entries: Vec<Value>,
    cut: bool,
}

fn type_label(k: &Kind) -> String {
    let t = |t: &Ty| match t {
        Ty::Scalar(s) => s.name().to_string(),
        Ty::Message(n) => format!("message {n}"),
        Ty::Enum(n) => format!("enum {n}"),
        Ty::Group => "group".into(),
        Ty::Unresolved(n) => format!("unresolved {n}"),
        Ty::Named { raw, .. } => raw.clone(),
    };
    match k {
        Kind::Single(x) => t(x),
        Kind::Map(k, v) => format!("map<{}, {}>", k.name(), t(v)),
    }
}

/// Read `bytes` as message `msg` of `schema`. `Err` says why the bytes cannot be that message.
pub fn decode_typed(schema: &Schema, msg: &str, bytes: &[u8], o: &ProtoOptions) -> Result<Value, String> {
    let r = Reader { schema, o };
    r.message(msg, bytes, 0).map_err(|e| match e {
        ReadErr::Mismatch(s) | ReadErr::Bad(s) => s,
    })
}

impl Reader<'_> {
    fn hide(&self, s: &str) -> String {
        replace_needles_with(s, &self.o.hidden_values, "[hidden]").0
    }

    fn message(&self, name: &str, b: &[u8], depth: usize) -> Result<Value, ReadErr> {
        if depth > MAX_DEPTH {
            return Err(ReadErr::Bad("messages nest too deeply".into()));
        }
        let def = self.schema.messages.get(name).ok_or_else(|| ReadErr::Bad(format!("the schema has no message {name}")))?;
        let mut acc: BTreeMap<u32, Acc> = BTreeMap::new();
        let mut unknown: BTreeMap<u32, (u8, u32, Option<String>)> = BTreeMap::new();
        let mut pos = 0usize;
        let mut seen = 0usize;
        while pos < b.len() {
            seen += 1;
            if seen > MAX_TAGS {
                return Err(ReadErr::Bad("too many fields".into()));
            }
            let (tag, p) = read_varint(b, pos).ok_or_else(|| ReadErr::Bad("a tag is cut off".into()))?;
            pos = p;
            let (num, wire) = (tag >> 3, (tag & 7) as u8);
            if num == 0 || num > 536_870_911 {
                return Err(ReadErr::Bad("a field number is out of range".into()));
            }
            let num = num as u32;
            let payload = match wire {
                0 => {
                    let (v, p) = read_varint(b, pos).ok_or_else(|| ReadErr::Bad("a varint is cut off".into()))?;
                    pos = p;
                    Payload::Varint(v)
                }
                1 => {
                    let raw: [u8; 8] = b.get(pos..pos + 8).and_then(|s| s.try_into().ok()).ok_or_else(|| ReadErr::Bad("a fixed64 is cut off".into()))?;
                    pos += 8;
                    Payload::F64(raw)
                }
                5 => {
                    let raw: [u8; 4] = b.get(pos..pos + 4).and_then(|s| s.try_into().ok()).ok_or_else(|| ReadErr::Bad("a fixed32 is cut off".into()))?;
                    pos += 4;
                    Payload::F32(raw)
                }
                2 => {
                    let (len, p) = read_varint(b, pos).ok_or_else(|| ReadErr::Bad("a length is cut off".into()))?;
                    let len = usize::try_from(len).map_err(|_| ReadErr::Bad("a length is too large".into()))?;
                    let end = p.checked_add(len).ok_or_else(|| ReadErr::Bad("a length is too large".into()))?;
                    let s = b.get(p..end).ok_or_else(|| ReadErr::Bad("a length-delimited field is cut off".into()))?;
                    pos = end;
                    Payload::Len(s)
                }
                _ => return Err(ReadErr::Bad("a group (wire type 3 or 4) is not read".into())),
            };
            let Some(f) = def.fields.get(&num) else {
                let e = unknown.entry(num).or_insert((wire, 0, None));
                e.1 += 1;
                continue;
            };
            let a = acc.entry(num).or_default();
            match self.apply(f, &payload, a, depth) {
                Ok(()) => {}
                Err(ReadErr::Mismatch(why)) => {
                    let e = unknown.entry(num).or_insert((wire, 0, Some(why.clone())));
                    e.1 += 1;
                    e.2 = Some(why);
                    if a.count == 0 {
                        acc.remove(&num);
                    }
                }
                Err(bad) => return Err(bad),
            }
        }
        let mut fields = Vec::new();
        for (num, a) in acc {
            let Some(f) = def.fields.get(&num) else { continue };
            let mut j = json!({
                "name": self.hide(&f.name),
                "number": num,
                "type": self.hide(&type_label(&f.kind)),
                "occurrences": a.count,
            });
            if let Value::Object(m) = &mut j {
                if matches!(f.kind, Kind::Map(..)) {
                    m.insert("label".into(), json!("map"));
                } else if f.repeated {
                    m.insert("label".into(), json!("repeated"));
                }
                if let Some(o) = &f.oneof {
                    m.insert("oneof".into(), json!(self.hide(o)));
                }
                if self.o.include_values {
                    if !a.values.is_empty() {
                        m.insert("values".into(), Value::Array(a.values));
                    }
                    if !a.entries.is_empty() {
                        m.insert("entries".into(), Value::Array(a.entries));
                    }
                    if a.cut {
                        m.insert("values_truncated".into(), json!(true));
                    }
                }
                if !a.nested.is_empty() {
                    m.insert("messages".into(), Value::Array(a.nested));
                }
            }
            fields.push(j);
        }
        let unknown: Vec<Value> = unknown
            .into_iter()
            .map(|(n, (w, c, why))| {
                let mut j = json!({"number": n, "wire_type": w, "occurrences": c});
                if let (Value::Object(m), Some(why)) = (&mut j, why) {
                    m.insert("declared_as".into(), json!(def.fields.get(&n).map(|f| self.hide(&f.name))));
                    m.insert("reason".into(), json!(self.hide(&why)));
                }
                j
            })
            .collect();
        Ok(json!({"type": self.hide(name), "fields": fields, "unknown_fields": unknown, "bytes": b.len()}))
    }

    fn apply(&self, f: &FieldDef, p: &Payload<'_>, a: &mut Acc, depth: usize) -> Result<(), ReadErr> {
        match &f.kind {
            Kind::Map(k, vty) => {
                let Payload::Len(entry) = p else { return Err(ReadErr::Mismatch(format!("a map entry is length-delimited, got wire type {}", p.wire()))) };
                let (mut key, mut val, mut nested) = (None, None, None);
                let mut pos = 0usize;
                while pos < entry.len() {
                    let (tag, np) = read_varint(entry, pos).ok_or_else(|| ReadErr::Bad("a map entry is cut off".into()))?;
                    pos = np;
                    let payload = match tag & 7 {
                        0 => {
                            let (v, np) = read_varint(entry, pos).ok_or_else(|| ReadErr::Bad("a map entry is cut off".into()))?;
                            pos = np;
                            Payload::Varint(v)
                        }
                        1 => {
                            let raw: [u8; 8] =
                                entry.get(pos..pos + 8).and_then(|s| s.try_into().ok()).ok_or_else(|| ReadErr::Bad("a map entry is cut off".into()))?;
                            pos += 8;
                            Payload::F64(raw)
                        }
                        5 => {
                            let raw: [u8; 4] =
                                entry.get(pos..pos + 4).and_then(|s| s.try_into().ok()).ok_or_else(|| ReadErr::Bad("a map entry is cut off".into()))?;
                            pos += 4;
                            Payload::F32(raw)
                        }
                        2 => {
                            let (len, np) = read_varint(entry, pos).ok_or_else(|| ReadErr::Bad("a map entry is cut off".into()))?;
                            let end = usize::try_from(len).ok().and_then(|l| np.checked_add(l)).ok_or_else(|| ReadErr::Bad("a map entry is cut off".into()))?;
                            let s = entry.get(np..end).ok_or_else(|| ReadErr::Bad("a map entry is cut off".into()))?;
                            pos = end;
                            Payload::Len(s)
                        }
                        _ => return Err(ReadErr::Bad("a map entry holds a group".into())),
                    };
                    match tag >> 3 {
                        1 => key = Some(self.single(&Ty::Scalar(*k), &payload, depth)?.value),
                        2 => {
                            let s = self.single(vty, &payload, depth)?;
                            val = Some(s.value);
                            nested = s.nested;
                        }
                        _ => {}
                    }
                }
                a.count += 1;
                if let Some(n) = nested
                    && a.nested.len() < MAX_NESTED
                {
                    a.nested.push(n);
                }
                if a.entries.len() < MAX_VALUES {
                    a.entries.push(json!({"key": key, "value": val}));
                } else {
                    a.cut = true;
                }
                Ok(())
            }
            Kind::Single(ty) => {
                // Packed repeated numbers arrive as one length-delimited run; both forms are accepted.
                if f.repeated
                    && let Payload::Len(run) = p
                    && let Some(w) = packed_wire(ty, self.schema)
                {
                    let mut items = Vec::new();
                    let mut pos = 0usize;
                    while pos < run.len() {
                        let item = match w {
                            0 => {
                                let (v, np) = read_varint(run, pos).ok_or_else(|| ReadErr::Mismatch("a packed run is cut off".into()))?;
                                pos = np;
                                Payload::Varint(v)
                            }
                            1 => {
                                let raw: [u8; 8] =
                                    run.get(pos..pos + 8).and_then(|s| s.try_into().ok()).ok_or_else(|| ReadErr::Mismatch("a packed run is cut off".into()))?;
                                pos += 8;
                                Payload::F64(raw)
                            }
                            _ => {
                                let raw: [u8; 4] =
                                    run.get(pos..pos + 4).and_then(|s| s.try_into().ok()).ok_or_else(|| ReadErr::Mismatch("a packed run is cut off".into()))?;
                                pos += 4;
                                Payload::F32(raw)
                            }
                        };
                        items.push(self.single(ty, &item, depth)?);
                        if items.len() > MAX_TAGS {
                            return Err(ReadErr::Bad("too many packed values".into()));
                        }
                    }
                    for s in items {
                        self.push(a, s);
                    }
                    return Ok(());
                }
                let s = self.single(ty, p, depth)?;
                self.push(a, s);
                Ok(())
            }
        }
    }

    fn push(&self, a: &mut Acc, s: Single) {
        a.count += 1;
        if let Some(n) = s.nested {
            if a.nested.len() < MAX_NESTED {
                a.nested.push(n);
            }
        } else if a.values.len() < MAX_VALUES {
            a.values.push(s.value);
        } else {
            a.cut = true;
        }
    }

    fn single(&self, ty: &Ty, p: &Payload<'_>, depth: usize) -> Result<Single, ReadErr> {
        let mis = |want: &str| ReadErr::Mismatch(format!("declared as {want} but the wire type is {}", p.wire()));
        let plain = |v: Value| Single { value: v, nested: None };
        match ty {
            Ty::Scalar(s) => {
                if s.wire() != p.wire() {
                    return Err(mis(s.name()));
                }
                Ok(plain(match (s, p) {
                    (Scalar::Int32, Payload::Varint(v)) => json!(*v as i32),
                    (Scalar::Int64, Payload::Varint(v)) => json!(*v as i64),
                    (Scalar::UInt32, Payload::Varint(v)) => json!(*v as u32),
                    (Scalar::UInt64, Payload::Varint(v)) => json!(v),
                    (Scalar::SInt32, Payload::Varint(v)) => json!(zigzag(*v) as i32),
                    (Scalar::SInt64, Payload::Varint(v)) => json!(zigzag(*v)),
                    (Scalar::Bool, Payload::Varint(v)) => json!(*v != 0),
                    (Scalar::Fixed64, Payload::F64(r)) => json!(u64::from_le_bytes(*r)),
                    (Scalar::SFixed64, Payload::F64(r)) => json!(i64::from_le_bytes(*r)),
                    (Scalar::Double, Payload::F64(r)) => finite(f64::from_le_bytes(*r)),
                    (Scalar::Fixed32, Payload::F32(r)) => json!(u32::from_le_bytes(*r)),
                    (Scalar::SFixed32, Payload::F32(r)) => json!(i32::from_le_bytes(*r)),
                    (Scalar::Float, Payload::F32(r)) => finite(f64::from(f32::from_le_bytes(*r))),
                    (Scalar::String, Payload::Len(b)) => match std::str::from_utf8(b) {
                        Ok(t) => json!(text_value(t, self.o)),
                        Err(_) => return Err(ReadErr::Mismatch("declared as string but the bytes are not valid UTF-8".into())),
                    },
                    (Scalar::Bytes, Payload::Len(b)) => self.bytes_value(b),
                    _ => return Err(mis(s.name())),
                }))
            }
            Ty::Enum(name) => {
                let Payload::Varint(v) = p else { return Err(mis("an enum")) };
                let n = *v as i64 as i32;
                let label = self.schema.enums.get(name).and_then(|e| e.values.get(&n)).cloned();
                Ok(plain(match label {
                    Some(l) => json!({"name": self.hide(&l), "number": n}),
                    None => json!({"number": n, "name": null}),
                }))
            }
            Ty::Message(name) => {
                let Payload::Len(b) = p else { return Err(mis("a message")) };
                let nested = self.message(name, b, depth + 1)?;
                Ok(Single { value: Value::Null, nested: Some(nested) })
            }
            Ty::Group => Err(ReadErr::Mismatch("a group field is not read".into())),
            Ty::Unresolved(n) => Err(ReadErr::Mismatch(format!("its type {n} is defined in no given file"))),
            Ty::Named { raw, .. } => Err(ReadErr::Mismatch(format!("its type {raw} was never resolved"))),
        }
    }

    fn bytes_value(&self, b: &[u8]) -> Value {
        let lossy = String::from_utf8_lossy(b);
        if self.o.hidden_values.iter().any(|h| !h.is_empty() && lossy.contains(h.as_str())) {
            return json!({"length": b.len(), "hex_prefix": "[hidden]"});
        }
        let hex: String = b.iter().take(16).map(|x| format!("{x:02x}")).collect();
        json!({"length": b.len(), "hex_prefix": hex})
    }
}

fn zigzag(v: u64) -> i64 {
    ((v >> 1) as i64) ^ -((v & 1) as i64)
}

fn finite(x: f64) -> Value {
    serde_json::Number::from_f64(x).map_or_else(|| json!(x.to_string()), Value::Number)
}

/// The element wire type of a packable repeated type (numbers, bools, enums); `None` for others.
fn packed_wire(ty: &Ty, schema: &Schema) -> Option<u8> {
    match ty {
        Ty::Scalar(s) if s.wire() != 2 => Some(s.wire()),
        Ty::Enum(n) if schema.enums.contains_key(n) => Some(0),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn varint(mut v: u64) -> Vec<u8> {
        let mut out = Vec::new();
        loop {
            let b = (v & 0x7f) as u8;
            v >>= 7;
            if v == 0 {
                out.push(b);
                return out;
            }
            out.push(b | 0x80);
        }
    }
    fn f_varint(n: u64, v: u64) -> Vec<u8> {
        [varint(n << 3), varint(v)].concat()
    }
    fn f_len(n: u64, p: &[u8]) -> Vec<u8> {
        [varint(n << 3 | 2), varint(p.len() as u64), p.to_vec()].concat()
    }

    const USER_PROTO: &str = r#"
        syntax = "proto3";
        package shop.v1;
        import "common.proto";
        // A user
        message User {
          enum Role { ROLE_UNSPECIFIED = 0; ADMIN = 1; MEMBER = 2; }
          int64 id = 1;
          string name = 2;
          Role role = 3;
          repeated int32 scores = 4;
          map<string, Address> places = 5;
          oneof contact { string email = 6; string phone = 7; }
          shop.common.Stamp seen = 8 [deprecated = true];
          sint32 delta = 9;
          bool active = 10;
          Address home = 11;
          message Address { string city = 1; }
          bytes blob = 12;
        }
        message Address { string city = 1; }
        message GetUserRequest { int64 id = 1; }
        service UserService { rpc GetUser (GetUserRequest) returns (User); rpc Watch (stream GetUserRequest) returns (stream User) {} }
    "#;
    const COMMON_PROTO: &str = "syntax = \"proto3\"; package shop.common; message Stamp { int64 at = 1; }";

    fn schema() -> Schema {
        let mut s = Schema::default();
        s.add_proto("dir/user.proto", USER_PROTO).unwrap();
        s.add_proto("dir/common.proto", COMMON_PROTO).unwrap();
        s.finish();
        s
    }

    fn sample_user() -> Vec<u8> {
        let place = f_len(1, b"Oslo");
        let entry = [f_len(1, b"work"), f_len(2, &place)].concat();
        [
            f_varint(1, 42),
            f_len(2, b"Ada"),
            f_varint(3, 2),
            f_len(4, &[varint(5), varint(300)].concat()),
            f_len(5, &entry),
            f_len(7, b"555-0100"),
            f_len(8, &f_varint(1, 1700)),
            f_varint(9, 3),
            f_varint(10, 1),
            f_len(11, &f_len(1, b"Bergen")),
            f_varint(99, 7),
            f_len(12, &[0xde, 0xad]),
        ]
        .concat()
    }

    fn opts(values: bool) -> ProtoOptions {
        ProtoOptions { include_values: values, ..ProtoOptions::default() }
    }

    static NULL: Value = Value::Null;

    fn field<'a>(v: &'a Value, name: &str) -> &'a Value {
        v["fields"].as_array().and_then(|a| a.iter().find(|f| f["name"] == name)).unwrap_or(&NULL)
    }

    #[test]
    fn proto_text_gives_names_types_and_values() {
        let s = schema();
        let r = decode_typed(&s, "shop.v1.User", &sample_user(), &opts(true)).unwrap();
        assert_eq!(field(&r, "id")["values"][0], 42);
        assert_eq!(field(&r, "name")["values"][0], "Ada");
        assert_eq!(field(&r, "role")["values"][0]["name"], "MEMBER");
        assert_eq!(field(&r, "scores")["values"], json!([5, 300]), "packed run is read element by element");
        assert_eq!(field(&r, "places")["entries"][0]["key"], "work");
        assert_eq!(field(&r, "places")["messages"][0]["fields"][0]["values"][0], "Oslo");
        assert_eq!(field(&r, "phone")["oneof"], "contact");
        assert_eq!(field(&r, "seen")["messages"][0]["fields"][0]["name"], "at", "types resolve across imported files");
        assert_eq!(field(&r, "delta")["values"][0], -2, "sint32 is zigzag decoded");
        assert_eq!(field(&r, "home")["messages"][0]["fields"][0]["values"][0], "Bergen");
        assert_eq!(field(&r, "blob")["values"][0]["length"], 2);
        assert!(r["unknown_fields"].as_array().is_some_and(|u| u.iter().any(|f| f["number"] == 99)));
    }

    #[test]
    fn values_stay_out_unless_asked_and_secrets_are_redacted() {
        let s = schema();
        let shape = decode_typed(&s, "shop.v1.User", &sample_user(), &opts(false)).unwrap().to_string();
        assert!(shape.contains("\"name\"") && !shape.contains("Ada") && !shape.contains("555-0100"), "{shape}");
        let o = ProtoOptions { include_values: true, hidden_values: vec!["555-0100".into(), "Oslo".into()], ..ProtoOptions::default() };
        let text = decode_typed(&s, "shop.v1.User", &sample_user(), &o).unwrap().to_string();
        assert!(text.contains("Ada") && !text.contains("555-0100") && !text.contains("Oslo"), "{text}");
    }

    #[test]
    fn wire_type_mismatch_is_reported_not_coerced() {
        let s = schema();
        // id is int64 but arrives length-delimited; name is a string but arrives as a varint.
        let body = [f_len(1, b"x"), f_varint(2, 5), f_varint(1, 9)].concat();
        let r = decode_typed(&s, "shop.v1.User", &body, &opts(true)).unwrap();
        assert_eq!(field(&r, "id")["values"][0], 9);
        assert!(field(&r, "name").is_null());
        let bad = r["unknown_fields"].as_array().unwrap();
        assert!(bad.iter().any(|f| f["number"] == 2 && f["reason"].as_str().is_some_and(|w| w.contains("wire type"))));
        // Truncated bytes cannot be the message at all.
        assert!(decode_typed(&s, "shop.v1.User", &[0x0a, 0x09, 1], &opts(false)).is_err());
    }

    #[test]
    fn services_and_message_lookup_follow_the_schema() {
        let s = schema();
        let (svc, m) = s.method_for_path("/api/shop.v1.UserService/GetUser?x=1").unwrap();
        assert_eq!(svc, "shop.v1.UserService");
        assert_eq!(m.input, Ty::Message("shop.v1.GetUserRequest".into()));
        assert_eq!(m.output, Ty::Message("shop.v1.User".into()));
        assert!(m.name == "GetUser" && !m.server_streaming);
        let watch = s.services["shop.v1.UserService"].iter().find(|m| m.name == "Watch").unwrap();
        assert!(watch.client_streaming && watch.server_streaming);
        assert!(s.method_for_path("/shop.v1.UserService/Nope").is_none());
        assert_eq!(s.find_message("GetUserRequest").unwrap(), "shop.v1.GetUserRequest");
        assert!(s.find_message("Address").is_err(), "two messages end in Address");
        assert!(s.find_message("shop.v1.User.Address").is_ok());
    }

    /// FileDescriptorSet bytes built by hand from descriptor.proto's field numbers.
    fn descriptor_set() -> Vec<u8> {
        let field = |name: &str, number: u64, label: u64, ty: u64, type_name: Option<&str>, oneof: Option<u64>| {
            let mut b = [f_len(1, name.as_bytes()), f_varint(3, number), f_varint(4, label), f_varint(5, ty)].concat();
            if let Some(t) = type_name {
                b.extend(f_len(6, t.as_bytes()));
            }
            if let Some(o) = oneof {
                b.extend(f_varint(9, o));
            }
            f_len(2, &b)
        };
        let entry = [f_len(1, b"TagsEntry"), field("key", 1, 1, 9, None, None), field("value", 2, 1, 5, None, None), f_len(7, &f_varint(7, 1))].concat();
        let msg = [
            f_len(1, b"Thing"),
            field("id", 1, 1, 3, None, None),
            field("kind", 2, 1, 14, Some(".pkg.Kind"), None),
            field("tags", 3, 3, 11, Some(".pkg.Thing.TagsEntry"), None),
            field("a", 4, 1, 9, None, Some(0)),
            field("b", 5, 1, 9, None, Some(0)),
            f_len(3, &entry),
            f_len(8, &f_len(1, b"pick")),
        ]
        .concat();
        let en = [f_len(1, b"Kind"), f_len(2, &[f_len(1, b"BIG"), f_varint(2, 7)].concat())].concat();
        let req = [f_len(1, b"Req"), field("q", 1, 1, 9, None, None)].concat();
        let method = [f_len(1, b"Find"), f_len(2, b".pkg.Req"), f_len(3, b".pkg.Thing")].concat();
        let svc = [f_len(1, b"Things"), f_len(2, &method)].concat();
        let file = [f_len(1, b"pkg.proto"), f_len(2, b"pkg"), f_len(4, &msg), f_len(4, &req), f_len(5, &en), f_len(6, &svc)].concat();
        f_len(1, &file)
    }

    #[test]
    fn descriptor_sets_give_the_same_reading_as_proto_text() {
        let mut s = Schema::default();
        s.add_descriptor_set(&descriptor_set()).unwrap();
        s.finish();
        let tags = [f_len(1, b"k"), f_varint(2, 3)].concat();
        let body = [f_varint(1, 5), f_varint(2, 7), f_len(3, &tags), f_len(5, b"z")].concat();
        let r = decode_typed(&s, "pkg.Thing", &body, &opts(true)).unwrap();
        assert_eq!(field(&r, "kind")["values"][0]["name"], "BIG");
        assert_eq!(field(&r, "tags")["label"], "map", "a map-entry message becomes a map");
        assert_eq!(field(&r, "tags")["entries"][0], json!({"key": "k", "value": 3}));
        assert_eq!(field(&r, "b")["oneof"], "pick");
        let (_, m) = s.method_for_path("/pkg.Things/Find").unwrap();
        assert_eq!(m.output, Ty::Message("pkg.Thing".into()));
        assert!(Schema::default().add_descriptor_set(&[0xff, 0xff]).is_err());
    }

    #[test]
    fn hostile_schemas_and_bodies_fail_cleanly() {
        for bad in ["message A {", "message A { int32 x = ; }", "message { }", "/* open", "message A { map<A, int32> m = 1; }", "stuff"] {
            let mut s = Schema::default();
            assert!(s.add_proto("x.proto", bad).is_err(), "{bad:?}");
        }
        let s = schema();
        let good = sample_user();
        for cut in 0..good.len() {
            let _ = decode_typed(&s, "shop.v1.User", &good[..cut], &opts(true));
        }
        let mut deep = String::new();
        for i in 0..200 {
            deep.push_str(&format!("message M{i} {{ "));
        }
        let mut s2 = Schema::default();
        assert!(s2.add_proto("deep.proto", &deep).is_err());
    }

    #[test]
    fn missing_imports_and_types_are_said_not_hidden() {
        let mut s = Schema::default();
        s.add_proto("a.proto", "syntax = \"proto3\"; package a; import \"gone.proto\"; message M { gone.T t = 1; google.protobuf.Timestamp when = 2; }")
            .unwrap();
        s.finish();
        assert!(s.notes.iter().any(|n| n.contains("gone.proto")));
        let body = [f_len(1, b"x"), f_len(2, &f_varint(1, 1_700_000_000))].concat();
        let r = decode_typed(&s, "a.M", &body, &opts(true)).unwrap();
        assert!(r["unknown_fields"].as_array().is_some_and(|u| u.iter().any(|f| f["number"] == 1)));
        assert_eq!(field(&r, "when")["messages"][0]["fields"][0]["values"][0], 1_700_000_000);
    }
}
