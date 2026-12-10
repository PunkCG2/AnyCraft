//! Static reading of API contracts on disk: OpenAPI documents in JSON or YAML (3.0, 3.1 and 3.2,
//! plus 2.0 labelled as such), GraphQL SDL (optionally mixed with operation and fragment
//! documents) and GraphQL introspection results (JSON). Nothing is fetched. References stay
//! references: they are listed with whether the target exists in the same document, never
//! expanded. GraphQL is parsed, not validated, and fragments are not expanded. YAML is read with
//! the core scalar rules and `<<` merge keys, first document only, with bounded size, depth and
//! alias expansion. Protobuf descriptors are not read here.

use crate::FormatError;
use serde::Serialize;
use serde_json::Value;
use std::collections::BTreeMap;

const MAX_REFS: usize = 200_000;
const MAX_DEPTH: usize = 64;
const METHODS: [&str; 9] = ["get", "put", "post", "delete", "options", "head", "patch", "trace", "query"];

#[derive(Debug, Clone, Serialize)]
pub struct Parameter {
    pub name: Option<String>,
    pub location: Option<String>,
    pub required: bool,
    /// Set when the parameter is a `$ref` (its details are in the target).
    pub reference: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Operation {
    pub method: String,
    pub path: String,
    pub operation_id: Option<String>,
    pub summary: Option<String>,
    pub tags: Vec<String>,
    pub parameters: Vec<Parameter>,
    pub request_content_types: Vec<String>,
    pub request_body_reference: Option<String>,
    pub response_codes: Vec<String>,
    pub deprecated: bool,
    /// JSON pointer into the document.
    pub pointer: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Reference {
    /// Pointer of the object holding the `$ref`.
    pub from: String,
    pub target: String,
    /// `local` (starts with `#`), or `external` (another file or URL, never opened).
    pub scope: &'static str,
    /// For a local reference: whether the pointer resolves inside this document. `None` for external.
    pub resolves: Option<bool>,
}

#[derive(Debug, Clone, Serialize)]
pub struct OpenApi {
    pub dialect: String,
    pub version: String,
    pub title: Option<String>,
    pub api_version: Option<String>,
    pub servers: Vec<String>,
    pub operations: Vec<Operation>,
    pub references: Vec<Reference>,
    pub components: BTreeMap<String, usize>,
    pub security_schemes: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Argument {
    pub name: String,
    pub type_: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Field {
    pub name: String,
    pub arguments: Vec<Argument>,
    pub type_: String,
    pub deprecated: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct TypeDef {
    pub kind: &'static str,
    pub name: String,
    pub extension: bool,
    pub implements: Vec<String>,
    pub fields: Vec<Field>,
    /// Enum values, union members, or a directive's locations.
    pub values: Vec<String>,
    pub line: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct Selection {
    pub path: String,
    pub name: String,
    pub alias: Option<String>,
    pub owner: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Spread {
    pub fragment: String,
    pub owner: String,
    /// Whether a fragment of that name is defined in this document. Fragments elsewhere are unknown.
    pub defined_here: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct GqlOperation {
    pub kind: String,
    pub name: Option<String>,
    pub variables: Vec<Argument>,
    pub line: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct GraphQl {
    pub types: Vec<TypeDef>,
    pub root_operations: Vec<(String, String)>,
    pub operations: Vec<GqlOperation>,
    pub fragments: Vec<(String, String)>,
    pub selections: Vec<Selection>,
    pub spreads: Vec<Spread>,
    /// `sdl` (text) or `introspection` (a JSON introspection result).
    pub source: &'static str,
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "format", rename_all = "snake_case")]
pub enum Contract {
    Openapi(Box<OpenApi>),
    Graphql(Box<GraphQl>),
}

fn pointer_escape(s: &str) -> String {
    s.replace('~', "~0").replace('/', "~1")
}

fn resolves(doc: &Value, target: &str) -> bool {
    let Some(p) = target.strip_prefix('#') else { return false };
    if p.is_empty() {
        return true;
    }
    doc.pointer(p).is_some()
}

fn collect_refs(doc: &Value, v: &Value, at: &mut String, out: &mut Vec<Reference>, depth: usize) {
    if depth > MAX_DEPTH || out.len() >= MAX_REFS {
        return;
    }
    match v {
        Value::Object(m) => {
            if let Some(t) = m.get("$ref").and_then(Value::as_str) {
                let local = t.starts_with('#');
                out.push(Reference {
                    from: at.clone(),
                    target: t.to_string(),
                    scope: if local { "local" } else { "external" },
                    resolves: local.then(|| resolves(doc, t)),
                });
            }
            for (k, c) in m {
                let n = at.len();
                at.push('/');
                at.push_str(&pointer_escape(k));
                collect_refs(doc, c, at, out, depth + 1);
                at.truncate(n);
            }
        }
        Value::Array(a) => {
            for (i, c) in a.iter().enumerate() {
                let n = at.len();
                at.push('/');
                at.push_str(&i.to_string());
                collect_refs(doc, c, at, out, depth + 1);
                at.truncate(n);
            }
        }
        _ => {}
    }
}

fn strings(v: Option<&Value>) -> Vec<String> {
    v.and_then(Value::as_array).map(|a| a.iter().filter_map(Value::as_str).map(str::to_string).collect()).unwrap_or_default()
}

fn str_of(v: &Value, k: &str) -> Option<String> {
    v.get(k).and_then(Value::as_str).map(str::to_string)
}

pub fn parse_openapi(doc: &Value) -> Result<OpenApi, FormatError> {
    let (dialect, version) = match (doc.get("openapi").and_then(Value::as_str), doc.get("swagger").and_then(Value::as_str)) {
        (Some(v), _) if v.starts_with("3.0") || v.starts_with("3.1") || v.starts_with("3.2") => ("openapi", v.to_string()),
        (Some(v), _) => return Err(FormatError::Unsupported(format!("OpenAPI version {v}; 3.0, 3.1 and 3.2 are read"))),
        (None, Some(v)) if v.starts_with("2.") => ("swagger", v.to_string()),
        _ => return Err(FormatError::Unsupported("the document has no openapi or swagger version field".into())),
    };
    let mut operations = Vec::new();
    if let Some(paths) = doc.get("paths").and_then(Value::as_object) {
        for (path, item) in paths {
            let Some(item) = item.as_object() else { continue };
            let shared: Vec<Parameter> = item.get("parameters").map(parameters).unwrap_or_default();
            for (method, op) in item {
                let lower = method.to_ascii_lowercase();
                if !METHODS.contains(&lower.as_str()) || !op.is_object() {
                    continue;
                }
                let mut params = shared.clone();
                params.extend(op.get("parameters").map(parameters).unwrap_or_default());
                let body = op.get("requestBody");
                operations.push(Operation {
                    method: lower,
                    path: path.clone(),
                    operation_id: str_of(op, "operationId"),
                    summary: str_of(op, "summary"),
                    tags: strings(op.get("tags")),
                    parameters: params,
                    request_content_types: body
                        .and_then(|b| b.get("content"))
                        .and_then(Value::as_object)
                        .map(|c| c.keys().cloned().collect())
                        .unwrap_or_default(),
                    request_body_reference: body.and_then(|b| str_of(b, "$ref")),
                    response_codes: op.get("responses").and_then(Value::as_object).map(|r| r.keys().cloned().collect()).unwrap_or_default(),
                    deprecated: op.get("deprecated").and_then(Value::as_bool).unwrap_or(false),
                    pointer: format!("/paths/{}/{}", pointer_escape(path), pointer_escape(method)),
                });
            }
        }
    }
    let mut references = Vec::new();
    collect_refs(doc, doc, &mut String::new(), &mut references, 0);
    let comps = doc.get("components").or_else(|| doc.get("definitions"));
    let mut components = BTreeMap::new();
    if let Some(m) = doc.get("components").and_then(Value::as_object) {
        for (k, v) in m {
            components.insert(k.clone(), v.as_object().map_or(0, |o| o.len()));
        }
    } else if let Some(m) = comps.and_then(Value::as_object) {
        components.insert("definitions".into(), m.len());
    }
    let security_schemes = doc
        .get("components")
        .and_then(|c| c.get("securitySchemes"))
        .or_else(|| doc.get("securityDefinitions"))
        .and_then(Value::as_object)
        .map(|o| o.keys().cloned().collect())
        .unwrap_or_default();
    let servers = doc
        .get("servers")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(|s| str_of(s, "url")).collect())
        .unwrap_or_else(|| doc.get("host").and_then(Value::as_str).map(|h| vec![h.to_string()]).unwrap_or_default());
    Ok(OpenApi {
        dialect: dialect.into(),
        version,
        title: doc.get("info").and_then(|i| str_of(i, "title")),
        api_version: doc.get("info").and_then(|i| str_of(i, "version")),
        servers,
        operations,
        references,
        components,
        security_schemes,
    })
}

fn parameters(v: &Value) -> Vec<Parameter> {
    v.as_array()
        .map(|a| {
            a.iter()
                .map(|p| Parameter {
                    name: str_of(p, "name"),
                    location: str_of(p, "in"),
                    required: p.get("required").and_then(Value::as_bool).unwrap_or(false),
                    reference: str_of(p, "$ref"),
                })
                .collect()
        })
        .unwrap_or_default()
}

// ---- GraphQL -----------------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
enum Tok {
    Name(String),
    Num(String),
    Str(String),
    P(char),
    Spread,
}

fn lex(src: &str) -> Result<Vec<(Tok, usize)>, FormatError> {
    let b = src.as_bytes();
    let mut i = 0usize;
    let mut line = 1usize;
    let mut out = Vec::new();
    let bad = |what: &str, line: usize| FormatError::Malformed(format!("GraphQL line {line}: {what}"));
    while i < b.len() {
        let c = b[i];
        match c {
            b'\n' => {
                line += 1;
                i += 1;
            }
            b' ' | b'\t' | b'\r' | b',' => i += 1,
            0xef if b.get(i..i + 3) == Some(&[0xef, 0xbb, 0xbf]) => i += 3,
            b'#' => {
                while i < b.len() && b[i] != b'\n' {
                    i += 1;
                }
            }
            b'"' => {
                let start_line = line;
                if b.get(i..i + 3) == Some(b"\"\"\"") {
                    let mut j = i + 3;
                    loop {
                        match b.get(j) {
                            None => return Err(bad("a block string never ends", start_line)),
                            Some(b'\\') if b.get(j + 1..j + 4) == Some(b"\"\"\"") => j += 4,
                            Some(b'"') if b.get(j..j + 3) == Some(b"\"\"\"") => break,
                            Some(b'\n') => {
                                line += 1;
                                j += 1;
                            }
                            Some(_) => j += 1,
                        }
                    }
                    out.push((Tok::Str(src.get(i + 3..j).unwrap_or("").to_string()), start_line));
                    i = j + 3;
                } else {
                    let mut j = i + 1;
                    loop {
                        match b.get(j) {
                            None | Some(b'\n') => return Err(bad("a string never ends", line)),
                            Some(b'\\') => j += 2,
                            Some(b'"') => break,
                            Some(_) => j += 1,
                        }
                    }
                    out.push((Tok::Str(src.get(i + 1..j).unwrap_or("").to_string()), line));
                    i = j + 1;
                }
            }
            b'.' => {
                if b.get(i..i + 3) == Some(b"...") {
                    out.push((Tok::Spread, line));
                    i += 3;
                } else {
                    return Err(bad("a stray '.'", line));
                }
            }
            b'!' | b'$' | b'&' | b'(' | b')' | b':' | b'=' | b'@' | b'[' | b']' | b'{' | b'|' | b'}' => {
                out.push((Tok::P(c as char), line));
                i += 1;
            }
            b'-' | b'0'..=b'9' => {
                let s = i;
                while i < b.len() && (b[i].is_ascii_alphanumeric() || matches!(b[i], b'-' | b'+' | b'.')) {
                    i += 1;
                }
                out.push((Tok::Num(src.get(s..i).unwrap_or("").to_string()), line));
            }
            _ if c.is_ascii_alphabetic() || c == b'_' => {
                let s = i;
                while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
                    i += 1;
                }
                out.push((Tok::Name(src.get(s..i).unwrap_or("").to_string()), line));
            }
            _ => return Err(bad(&format!("unexpected byte {c:#04x}"), line)),
        }
    }
    Ok(out)
}

struct P {
    t: Vec<(Tok, usize)>,
    i: usize,
    out: GraphQl,
    anon: usize,
}

type R<T> = Result<T, FormatError>;

impl P {
    fn peek(&self) -> Option<&Tok> {
        self.t.get(self.i).map(|(t, _)| t)
    }

    fn line(&self) -> usize {
        self.t.get(self.i).or_else(|| self.t.last()).map_or(0, |(_, l)| *l)
    }

    fn err<T>(&self, what: &str) -> R<T> {
        Err(FormatError::Malformed(format!("GraphQL line {}: {what}", self.line())))
    }

    fn eat(&mut self, c: char) -> bool {
        if self.peek() == Some(&Tok::P(c)) {
            self.i += 1;
            true
        } else {
            false
        }
    }

    fn expect(&mut self, c: char) -> R<()> {
        if self.eat(c) { Ok(()) } else { self.err(&format!("expected '{c}'")) }
    }

    fn name(&mut self) -> R<String> {
        match self.peek() {
            Some(Tok::Name(n)) => {
                let n = n.clone();
                self.i += 1;
                Ok(n)
            }
            _ => self.err("expected a name"),
        }
    }

    fn skip_description(&mut self) {
        if matches!(self.peek(), Some(Tok::Str(_))) {
            self.i += 1;
        }
    }

    fn ty(&mut self) -> R<String> {
        let mut s = String::new();
        if self.eat('[') {
            s.push('[');
            s.push_str(&self.ty()?);
            self.expect(']')?;
            s.push(']');
        } else {
            s.push_str(&self.name()?);
        }
        if self.eat('!') {
            s.push('!');
        }
        Ok(s)
    }

    fn skip_group(&mut self, open: char, close: char) -> R<()> {
        self.expect(open)?;
        let mut depth = 1usize;
        while depth > 0 {
            match self.peek() {
                None => return self.err("a group never closes"),
                Some(Tok::P(c)) if *c == open => depth += 1,
                Some(Tok::P(c)) if *c == close => depth -= 1,
                _ => {}
            }
            self.i += 1;
        }
        Ok(())
    }

    fn skip_value(&mut self) -> R<()> {
        match self.peek() {
            Some(Tok::P('[')) => self.skip_group('[', ']'),
            Some(Tok::P('{')) => self.skip_group('{', '}'),
            Some(Tok::P('$')) => {
                self.i += 1;
                self.name().map(|_| ())
            }
            Some(_) => {
                self.i += 1;
                Ok(())
            }
            None => self.err("a value is missing"),
        }
    }

    fn directives(&mut self) -> R<Vec<String>> {
        let mut out = Vec::new();
        while self.eat('@') {
            out.push(self.name()?);
            if self.peek() == Some(&Tok::P('(')) {
                self.skip_group('(', ')')?;
            }
        }
        Ok(out)
    }

    fn arg_defs(&mut self) -> R<Vec<Argument>> {
        let mut out = Vec::new();
        self.expect('(')?;
        while !self.eat(')') {
            self.skip_description();
            self.eat('$');
            let name = self.name()?;
            self.expect(':')?;
            let type_ = self.ty()?;
            if self.eat('=') {
                self.skip_value()?;
            }
            self.directives()?;
            out.push(Argument { name, type_ });
        }
        Ok(out)
    }

    fn fields(&mut self) -> R<Vec<Field>> {
        let mut out = Vec::new();
        self.expect('{')?;
        while !self.eat('}') {
            self.skip_description();
            let name = self.name()?;
            let arguments = if self.peek() == Some(&Tok::P('(')) { self.arg_defs()? } else { Vec::new() };
            self.expect(':')?;
            let type_ = self.ty()?;
            if self.eat('=') {
                self.skip_value()?;
            }
            let dirs = self.directives()?;
            out.push(Field { name, arguments, type_, deprecated: dirs.iter().any(|d| d == "deprecated") });
        }
        Ok(out)
    }

    fn selection(&mut self, owner: &str, path: &str, depth: usize) -> R<()> {
        if depth > MAX_DEPTH {
            return Err(FormatError::TooLarge("GraphQL selections nest too deeply".into()));
        }
        self.expect('{')?;
        while !self.eat('}') {
            if self.peek() == Some(&Tok::Spread) {
                self.i += 1;
                match self.peek() {
                    Some(Tok::Name(n)) if n != "on" => {
                        let n = n.clone();
                        self.i += 1;
                        self.directives()?;
                        self.out.spreads.push(Spread { fragment: n, owner: owner.into(), defined_here: false });
                    }
                    _ => {
                        if matches!(self.peek(), Some(Tok::Name(n)) if n == "on") {
                            self.i += 1;
                            self.name()?;
                        }
                        self.directives()?;
                        self.selection(owner, path, depth + 1)?;
                    }
                }
                continue;
            }
            let first = self.name()?;
            let (alias, name) = if self.eat(':') { (Some(first), self.name()?) } else { (None, first) };
            if self.peek() == Some(&Tok::P('(')) {
                self.skip_group('(', ')')?;
            }
            self.directives()?;
            let here = format!("{path}/{}", alias.as_deref().unwrap_or(&name));
            self.out.selections.push(Selection { path: here.clone(), name, alias, owner: owner.into() });
            if self.peek() == Some(&Tok::P('{')) {
                self.selection(owner, &here, depth + 1)?;
            }
        }
        Ok(())
    }

    fn definition(&mut self) -> R<()> {
        self.skip_description();
        let line = self.line();
        let mut kw = self.name()?;
        let mut extension = false;
        if kw == "extend" {
            extension = true;
            kw = self.name()?;
        }
        match kw.as_str() {
            "schema" => {
                self.directives()?;
                self.expect('{')?;
                while !self.eat('}') {
                    let op = self.name()?;
                    self.expect(':')?;
                    let ty = self.name()?;
                    self.out.root_operations.push((op, ty));
                }
            }
            "scalar" => {
                let name = self.name()?;
                self.directives()?;
                self.out.types.push(TypeDef { kind: "scalar", name, extension, implements: vec![], fields: vec![], values: vec![], line });
            }
            "type" | "interface" | "input" => {
                let name = self.name()?;
                let mut implements = Vec::new();
                if matches!(self.peek(), Some(Tok::Name(n)) if n == "implements") {
                    self.i += 1;
                    self.eat('&');
                    loop {
                        implements.push(self.name()?);
                        if !self.eat('&') {
                            break;
                        }
                    }
                }
                self.directives()?;
                let fields = if self.peek() == Some(&Tok::P('{')) { self.fields()? } else { Vec::new() };
                let kind = match kw.as_str() {
                    "type" => "object",
                    "interface" => "interface",
                    _ => "input",
                };
                self.out.types.push(TypeDef { kind, name, extension, implements, fields, values: vec![], line });
            }
            "union" => {
                let name = self.name()?;
                self.directives()?;
                let mut values = Vec::new();
                if self.eat('=') {
                    self.eat('|');
                    loop {
                        values.push(self.name()?);
                        if !self.eat('|') {
                            break;
                        }
                    }
                }
                self.out.types.push(TypeDef { kind: "union", name, extension, implements: vec![], fields: vec![], values, line });
            }
            "enum" => {
                let name = self.name()?;
                self.directives()?;
                let mut values = Vec::new();
                if self.eat('{') {
                    while !self.eat('}') {
                        self.skip_description();
                        values.push(self.name()?);
                        self.directives()?;
                    }
                }
                self.out.types.push(TypeDef { kind: "enum", name, extension, implements: vec![], fields: vec![], values, line });
            }
            "directive" => {
                self.expect('@')?;
                let name = self.name()?;
                let args = if self.peek() == Some(&Tok::P('(')) { self.arg_defs()? } else { Vec::new() };
                if matches!(self.peek(), Some(Tok::Name(n)) if n == "repeatable") {
                    self.i += 1;
                }
                let on = self.name()?;
                if on != "on" {
                    return self.err("expected 'on' in a directive definition");
                }
                self.eat('|');
                let mut values = Vec::new();
                loop {
                    values.push(self.name()?);
                    if !self.eat('|') {
                        break;
                    }
                }
                let fields = args.into_iter().map(|a| Field { name: a.name, arguments: vec![], type_: a.type_, deprecated: false }).collect();
                self.out.types.push(TypeDef { kind: "directive", name, extension, implements: vec![], fields, values, line });
            }
            "query" | "mutation" | "subscription" => {
                let name = if matches!(self.peek(), Some(Tok::Name(_))) { Some(self.name()?) } else { None };
                let variables = if self.peek() == Some(&Tok::P('(')) { self.arg_defs()? } else { Vec::new() };
                self.directives()?;
                let owner = name.clone().unwrap_or_else(|| {
                    self.anon += 1;
                    format!("(anonymous {kw} {})", self.anon)
                });
                self.out.operations.push(GqlOperation { kind: kw.clone(), name, variables, line });
                self.selection(&owner, "", 0)?;
            }
            "fragment" => {
                let name = self.name()?;
                let on = self.name()?;
                if on != "on" {
                    return self.err("expected 'on' in a fragment");
                }
                let ty = self.name()?;
                self.directives()?;
                self.out.fragments.push((name.clone(), ty));
                self.selection(&name, "", 0)?;
            }
            other => return self.err(&format!("unexpected word {other:?} at the start of a definition")),
        }
        Ok(())
    }
}

pub fn parse_graphql(src: &str) -> Result<GraphQl, FormatError> {
    let toks = lex(src)?;
    let mut p = P {
        t: toks,
        i: 0,
        out: GraphQl { types: vec![], root_operations: vec![], operations: vec![], fragments: vec![], selections: vec![], spreads: vec![], source: "sdl" },
        anon: 0,
    };
    while p.i < p.t.len() {
        // A bare selection set is an anonymous query.
        if p.peek() == Some(&Tok::P('{')) {
            p.anon += 1;
            let owner = format!("(anonymous query {})", p.anon);
            p.out.operations.push(GqlOperation { kind: "query".into(), name: None, variables: vec![], line: p.line() });
            p.selection(&owner, "", 0)?;
            continue;
        }
        p.definition()?;
    }
    let defined: Vec<String> = p.out.fragments.iter().map(|(n, _)| n.clone()).collect();
    for s in &mut p.out.spreads {
        s.defined_here = defined.contains(&s.fragment);
    }
    if p.out.types.is_empty() && p.out.operations.is_empty() && p.out.fragments.is_empty() && p.out.root_operations.is_empty() {
        return Err(FormatError::Unsupported("the text holds no GraphQL definitions".into()));
    }
    Ok(p.out)
}

// ---- YAML --------------------------------------------------------------------------------------

/// Most YAML text read (bytes).
pub const MAX_YAML_BYTES: usize = 16 << 20;
/// Most nodes a YAML document may expand to once aliases are followed, and deepest nesting.
const MAX_YAML_NODES: u64 = 2_000_000;
const MAX_YAML_DEPTH: usize = 128;

enum YNode {
    /// `plain` scalars may be numbers, booleans or null; quoted ones are text.
    Scalar {
        text: String,
        plain: bool,
    },
    Seq(Vec<usize>),
    Map(Vec<(usize, usize)>),
}

#[derive(Default)]
struct YBuilder {
    nodes: Vec<YNode>,
    anchors: BTreeMap<usize, usize>,
    /// Open collections: (node index, pending map key).
    stack: Vec<(usize, Option<usize>)>,
    root: Option<usize>,
    docs: usize,
    error: Option<String>,
}

impl YBuilder {
    fn add(&mut self, n: YNode, anchor: usize) -> usize {
        if self.nodes.len() >= 4_000_000 {
            self.error.get_or_insert_with(|| "the YAML document holds too many nodes".into());
            return 0;
        }
        self.nodes.push(n);
        let i = self.nodes.len() - 1;
        if anchor != 0 {
            self.anchors.insert(anchor, i);
        }
        i
    }

    fn attach(&mut self, child: usize) {
        let Some((parent, pending)) = self.stack.last_mut() else {
            self.root.get_or_insert(child);
            return;
        };
        let parent = *parent;
        match self.nodes.get_mut(parent) {
            Some(YNode::Seq(v)) => v.push(child),
            Some(YNode::Map(m)) => match pending.take() {
                Some(k) => m.push((k, child)),
                None => *pending = Some(child),
            },
            _ => {}
        }
    }
}

impl yaml_rust2::parser::MarkedEventReceiver for YBuilder {
    fn on_event(&mut self, ev: yaml_rust2::parser::Event, _mark: yaml_rust2::scanner::Marker) {
        use yaml_rust2::parser::Event;
        use yaml_rust2::scanner::TScalarStyle;
        if self.error.is_some() {
            return;
        }
        match ev {
            Event::DocumentStart => self.docs += 1,
            Event::Scalar(text, style, anchor, _) => {
                let i = self.add(YNode::Scalar { text, plain: style == TScalarStyle::Plain }, anchor);
                self.attach(i);
            }
            Event::SequenceStart(anchor, _) => {
                let i = self.add(YNode::Seq(Vec::new()), anchor);
                self.attach(i);
                self.stack.push((i, None));
            }
            Event::MappingStart(anchor, _) => {
                let i = self.add(YNode::Map(Vec::new()), anchor);
                self.attach(i);
                self.stack.push((i, None));
            }
            Event::SequenceEnd | Event::MappingEnd => {
                self.stack.pop();
            }
            Event::Alias(id) => match self.anchors.get(&id).copied() {
                Some(target) => self.attach(target),
                None => self.error = Some("an alias names an anchor that is not defined before it".into()),
            },
            _ => {}
        }
        if self.stack.len() > MAX_YAML_DEPTH {
            self.error = Some("the YAML document nests too deeply".into());
        }
    }
}

/// Size of a node once aliases are followed; `None` past the caps (also a cyclic alias).
fn yaml_size(nodes: &[YNode], i: usize, memo: &mut BTreeMap<usize, u64>, depth: usize, on_path: &mut Vec<usize>) -> Option<u64> {
    if depth > MAX_YAML_DEPTH || on_path.contains(&i) {
        return None;
    }
    if let Some(s) = memo.get(&i) {
        return Some(*s);
    }
    on_path.push(i);
    let mut total = 1u64;
    let kids: Vec<usize> = match nodes.get(i)? {
        YNode::Scalar { .. } => Vec::new(),
        YNode::Seq(v) => v.clone(),
        YNode::Map(m) => m.iter().flat_map(|(k, v)| [*k, *v]).collect(),
    };
    for k in kids {
        total = total.saturating_add(yaml_size(nodes, k, memo, depth + 1, on_path)?);
        if total > MAX_YAML_NODES {
            return None;
        }
    }
    on_path.pop();
    memo.insert(i, total);
    Some(total)
}

fn yaml_scalar(text: &str, plain: bool) -> Value {
    if !plain {
        return Value::String(text.to_string());
    }
    match text {
        "" | "~" | "null" | "Null" | "NULL" => return Value::Null,
        "true" | "True" | "TRUE" => return Value::Bool(true),
        "false" | "False" | "FALSE" => return Value::Bool(false),
        _ => {}
    }
    let digits = text.strip_prefix(['-', '+']).unwrap_or(text);
    if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) && !(digits.len() > 1 && digits.starts_with('0') && text.len() == digits.len()) {
        if let Ok(n) = text.trim_start_matches('+').parse::<i64>() {
            return Value::from(n);
        }
        if let Ok(n) = text.trim_start_matches('+').parse::<u64>() {
            return Value::from(n);
        }
    }
    if let Some(h) = text.strip_prefix("0x")
        && let Ok(n) = i64::from_str_radix(h, 16)
    {
        return Value::from(n);
    }
    let looks_float = text.bytes().any(|b| b.is_ascii_digit()) && text.bytes().all(|b| b.is_ascii_digit() || matches!(b, b'.' | b'e' | b'E' | b'-' | b'+'));
    if looks_float
        && let Ok(f) = text.parse::<f64>()
        && let Some(n) = serde_json::Number::from_f64(f)
    {
        return Value::Number(n);
    }
    Value::String(text.to_string())
}

fn yaml_key(nodes: &[YNode], i: usize) -> String {
    match nodes.get(i) {
        Some(YNode::Scalar { text, .. }) => text.clone(),
        _ => "(complex key)".to_string(),
    }
}

fn yaml_value(nodes: &[YNode], i: usize) -> Value {
    match nodes.get(i) {
        None => Value::Null,
        Some(YNode::Scalar { text, plain }) => yaml_scalar(text, *plain),
        Some(YNode::Seq(v)) => Value::Array(v.iter().map(|c| yaml_value(nodes, *c)).collect()),
        Some(YNode::Map(m)) => {
            let mut obj = serde_json::Map::new();
            let mut merges: Vec<Value> = Vec::new();
            for (k, v) in m {
                let is_merge = matches!(nodes.get(*k), Some(YNode::Scalar { text, plain: true }) if text == "<<");
                if is_merge {
                    merges.push(yaml_value(nodes, *v));
                } else {
                    obj.insert(yaml_key(nodes, *k), yaml_value(nodes, *v));
                }
            }
            // `<<: *base` merges (YAML 1.1) fill keys the mapping does not set itself.
            for mv in merges {
                let list = match mv {
                    Value::Array(a) => a,
                    other => vec![other],
                };
                for item in list {
                    if let Value::Object(o) = item {
                        for (k, v) in o {
                            obj.entry(k).or_insert(v);
                        }
                    }
                }
            }
            Value::Object(obj)
        }
    }
}

/// Read YAML text (first document) into the JSON value the JSON path would give for the same data.
/// Mapping keys become text; plain scalars are typed by the YAML 1.2 core rules (plus `<<` merge
/// keys); quoted scalars stay text. Bounded: text over [`MAX_YAML_BYTES`], nesting over 128, and a
/// document that aliases expand past two million nodes are refused before anything is built.
pub fn yaml_to_json(text: &str) -> Result<Value, FormatError> {
    if text.len() > MAX_YAML_BYTES {
        return Err(FormatError::TooLarge(format!("the YAML text is over {MAX_YAML_BYTES} bytes")));
    }
    let mut b = YBuilder::default();
    let mut parser = yaml_rust2::parser::Parser::new_from_str(text);
    parser.load(&mut b, false).map_err(|e| FormatError::Malformed(format!("YAML: {e}")))?;
    if let Some(e) = b.error {
        return Err(FormatError::TooLarge(e));
    }
    let root = b.root.ok_or_else(|| FormatError::Malformed("the YAML text holds no document".into()))?;
    let mut memo = BTreeMap::new();
    if yaml_size(&b.nodes, root, &mut memo, 0, &mut Vec::new()).is_none() {
        return Err(FormatError::TooLarge("the YAML aliases expand to more than two million nodes or nest too deeply (or loop)".into()));
    }
    Ok(yaml_value(&b.nodes, root))
}

/// JSON or YAML text into one JSON value: text starting with `{` or `[` is JSON, anything else YAML.
pub fn read_document(data: &[u8]) -> Result<Value, FormatError> {
    let text = std::str::from_utf8(data).map_err(|_| FormatError::Malformed("the file isn't UTF-8 text".into()))?;
    let t = text.trim_start_matches('\u{feff}').trim_start();
    if t.starts_with('{') || t.starts_with('[') { serde_json::from_str(t).map_err(|e| FormatError::Malformed(format!("JSON: {e}"))) } else { yaml_to_json(t) }
}

/// True when YAML text declares an `openapi:` or `swagger:` key at the top level.
fn looks_like_yaml_api(t: &str) -> bool {
    t.lines().take(5_000).any(|l| {
        let l = l.trim_end();
        ["openapi", "swagger", "\"openapi\"", "\"swagger\"", "'openapi'", "'swagger'"]
            .iter()
            .any(|k| l.strip_prefix(k).is_some_and(|r| r.trim_start().starts_with(':')))
    })
}

// ---- GraphQL introspection ---------------------------------------------------------------------

fn type_ref(v: &Value, depth: usize) -> String {
    if depth > 16 {
        return "?".into();
    }
    let inner = || v.get("ofType").map_or_else(|| "?".to_string(), |t| type_ref(t, depth + 1));
    match v.get("kind").and_then(Value::as_str) {
        Some("NON_NULL") => format!("{}!", inner()),
        Some("LIST") => format!("[{}]", inner()),
        _ => v.get("name").and_then(Value::as_str).unwrap_or("?").to_string(),
    }
}

fn named(v: &Value) -> Option<String> {
    v.get("name").and_then(Value::as_str).map(str::to_string)
}

fn introspection_arguments(v: Option<&Value>) -> Vec<Argument> {
    v.and_then(Value::as_array)
        .map(|a| a.iter().filter_map(|x| Some(Argument { name: named(x)?, type_: x.get("type").map_or_else(|| "?".into(), |t| type_ref(t, 0)) })).collect())
        .unwrap_or_default()
}

fn introspection_fields(v: Option<&Value>, with_args: bool) -> Vec<Field> {
    v.and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|f| {
                    Some(Field {
                        name: named(f)?,
                        arguments: if with_args { introspection_arguments(f.get("args")) } else { Vec::new() },
                        type_: f.get("type").map_or_else(|| "?".into(), |t| type_ref(t, 0)),
                        deprecated: f.get("isDeprecated").and_then(Value::as_bool).unwrap_or(false),
                    })
                })
                .collect()
        })
        .unwrap_or_default()
}

/// Read a GraphQL introspection result (`{"data":{"__schema":…}}`, `{"__schema":…}` or the bare
/// schema object) into the same summary the SDL gives. The built-in scalars, the `__` introspection
/// types and the built-in directives are left out, as an SDL file does not declare them.
pub fn parse_introspection(doc: &Value) -> Result<GraphQl, FormatError> {
    let schema = doc
        .pointer("/data/__schema")
        .or_else(|| doc.get("__schema"))
        .or_else(|| doc.get("types").map(|_| doc))
        .ok_or_else(|| FormatError::Unsupported("no __schema in the JSON".into()))?;
    let types = schema.get("types").and_then(Value::as_array).ok_or_else(|| FormatError::Malformed("the introspection result has no types list".into()))?;
    const BUILTIN_SCALARS: [&str; 5] = ["String", "Int", "Float", "Boolean", "ID"];
    const BUILTIN_DIRECTIVES: [&str; 5] = ["skip", "include", "deprecated", "specifiedBy", "oneOf"];
    let mut out =
        GraphQl { types: vec![], root_operations: vec![], operations: vec![], fragments: vec![], selections: vec![], spreads: vec![], source: "introspection" };
    for (op, key) in [("query", "queryType"), ("mutation", "mutationType"), ("subscription", "subscriptionType")] {
        if let Some(n) = schema.get(key).and_then(named) {
            out.root_operations.push((op.to_string(), n));
        }
    }
    for t in types {
        let Some(name) = named(t) else { continue };
        if name.starts_with("__") {
            continue;
        }
        let kind = t.get("kind").and_then(Value::as_str).unwrap_or("");
        let mut def = TypeDef { kind: "object", name: name.clone(), extension: false, implements: vec![], fields: vec![], values: vec![], line: 0 };
        match kind {
            "SCALAR" => {
                if BUILTIN_SCALARS.contains(&name.as_str()) {
                    continue;
                }
                def.kind = "scalar";
            }
            "OBJECT" | "INTERFACE" => {
                def.kind = if kind == "OBJECT" { "object" } else { "interface" };
                def.implements = t.get("interfaces").and_then(Value::as_array).map(|a| a.iter().filter_map(named).collect()).unwrap_or_default();
                def.fields = introspection_fields(t.get("fields"), true);
            }
            "INPUT_OBJECT" => {
                def.kind = "input";
                def.fields = introspection_fields(t.get("inputFields"), false);
            }
            "UNION" => {
                def.kind = "union";
                def.values = t.get("possibleTypes").and_then(Value::as_array).map(|a| a.iter().filter_map(named).collect()).unwrap_or_default();
            }
            "ENUM" => {
                def.kind = "enum";
                def.values = t.get("enumValues").and_then(Value::as_array).map(|a| a.iter().filter_map(named).collect()).unwrap_or_default();
            }
            other => return Err(FormatError::Malformed(format!("type {name} has the unknown kind {other:?}"))),
        }
        out.types.push(def);
    }
    for d in schema.get("directives").and_then(Value::as_array).into_iter().flatten() {
        let Some(name) = named(d) else { continue };
        if BUILTIN_DIRECTIVES.contains(&name.as_str()) {
            continue;
        }
        let fields =
            introspection_arguments(d.get("args")).into_iter().map(|a| Field { name: a.name, arguments: vec![], type_: a.type_, deprecated: false }).collect();
        let values = d.get("locations").and_then(Value::as_array).map(|a| a.iter().filter_map(Value::as_str).map(str::to_string).collect()).unwrap_or_default();
        out.types.push(TypeDef { kind: "directive", name, extension: false, implements: vec![], fields, values, line: 0 });
    }
    if out.types.is_empty() && out.root_operations.is_empty() {
        return Err(FormatError::Unsupported("the introspection result declares no types".into()));
    }
    Ok(out)
}

/// Classify by content and read: OpenAPI/Swagger as JSON or YAML, GraphQL SDL, or a GraphQL
/// introspection result (JSON).
pub fn parse(data: &[u8]) -> Result<Contract, FormatError> {
    let text = std::str::from_utf8(data).map_err(|_| FormatError::Malformed("the file isn't UTF-8 text".into()))?;
    let t = text.trim_start_matches('\u{feff}').trim_start();
    if t.starts_with('{') {
        let v: Value = serde_json::from_str(t).map_err(|e| FormatError::Malformed(format!("JSON: {e}")))?;
        if v.get("openapi").is_some() || v.get("swagger").is_some() {
            return parse_openapi(&v).map(|o| Contract::Openapi(Box::new(o)));
        }
        if v.get("__schema").is_some() || v.pointer("/data/__schema").is_some() {
            return parse_introspection(&v).map(|g| Contract::Graphql(Box::new(g)));
        }
        return Err(FormatError::Unsupported("the JSON is neither an OpenAPI/Swagger document nor a GraphQL introspection result".into()));
    }
    if looks_like_yaml_api(t) {
        let mut v = yaml_to_json(t)?;
        // `openapi: 3.1` unquoted is a YAML number; the version field is text.
        if let Value::Object(m) = &mut v {
            for k in ["openapi", "swagger"] {
                if let Some(n) = m.get(k).filter(|x| x.is_number()).map(Value::to_string) {
                    m.insert(k.to_string(), Value::String(n));
                }
            }
        }
        return parse_openapi(&v).map(|o| Contract::Openapi(Box::new(o)));
    }
    parse_graphql(t).map(|g| Contract::Graphql(Box::new(g)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn openapi_operations_and_references() {
        let doc = serde_json::json!({"openapi":"3.1.0","info":{"title":"Pets","version":"1"},"servers":[{"url":"https://api.invalid"}],
            "paths":{"/pets/{id}":{"parameters":[{"name":"id","in":"path","required":true}],
                "get":{"operationId":"getPet","responses":{"200":{"content":{"application/json":{"schema":{"$ref":"#/components/schemas/Pet"}}}},"404":{"$ref":"#/components/responses/Missing"}}},
                "delete":{"deprecated":true,"responses":{"204":{}}}}},
            "components":{"schemas":{"Pet":{"type":"object","properties":{"o":{"$ref":"other.json#/Owner"}}}}}});
        let o = parse_openapi(&doc).unwrap();
        assert_eq!(o.operations.len(), 2);
        let get = o.operations.iter().find(|x| x.method == "get").unwrap();
        assert_eq!(get.pointer, "/paths/~1pets~1{id}/get");
        assert_eq!(get.parameters.len(), 1);
        assert!(o.operations.iter().any(|x| x.method == "delete" && x.deprecated));
        let local_ok = o.references.iter().find(|r| r.target == "#/components/schemas/Pet").unwrap();
        assert_eq!(local_ok.resolves, Some(true));
        assert_eq!(o.references.iter().find(|r| r.target.ends_with("Missing")).unwrap().resolves, Some(false));
        assert_eq!(o.references.iter().find(|r| r.scope == "external").unwrap().resolves, None);
        assert!(parse_openapi(&serde_json::json!({"openapi":"4.0.0"})).is_err());
    }

    #[test]
    fn graphql_schema_and_documents() {
        let src = r#"
            "A pet" type Pet implements Node & Named @key { id: ID! name(upper: Boolean = false): String @deprecated tags: [String!]! }
            enum Kind { DOG CAT }
            union Any = Pet | Kind
            input In { a: Int = 3 }
            directive @key(f: String) repeatable on OBJECT | INTERFACE
            extend type Query { pet(id: ID!): Pet }
            query GetPet($id: ID!) { p: pet(id: $id) { ...PetBits ...Missing id } }
            fragment PetBits on Pet { name ... on Pet { tags } }
        "#;
        let g = parse_graphql(src).unwrap();
        let pet = g.types.iter().find(|t| t.name == "Pet").unwrap();
        assert_eq!(pet.implements, vec!["Node", "Named"]);
        assert!(pet.fields[1].deprecated);
        assert_eq!(pet.fields[2].type_, "[String!]!");
        assert!(g.types.iter().any(|t| t.name == "Query" && t.extension));
        assert!(g.selections.iter().any(|s| s.alias.as_deref() == Some("p") && s.name == "pet"));
        let defined = g.spreads.iter().find(|s| s.fragment == "PetBits").unwrap();
        assert!(defined.defined_here && defined.owner == "GetPet");
        assert!(!g.spreads.iter().find(|s| s.fragment == "Missing").unwrap().defined_here);
    }

    const PETS_YAML: &str = r#"
# a comment
openapi: 3.1.0
info: {title: Pets, version: "1.0"}
servers:
  - url: https://api.invalid
x-defaults: &defaults
  deprecated: true
paths:
  /pets/{id}:
    parameters:
      - {name: id, in: path, required: true}
    get:
      operationId: getPet
      responses:
        200:
          content:
            application/json:
              schema: {$ref: '#/components/schemas/Pet'}
        "404": {description: missing}
    delete:
      <<: *defaults
      responses: {204: {description: gone}}
components:
  schemas:
    Pet: {type: object}
"#;

    #[test]
    fn yaml_openapi_reads_like_the_json_of_the_same_document() {
        let Contract::Openapi(y) = parse(PETS_YAML.as_bytes()).unwrap() else { panic!("not openapi") };
        let json = yaml_to_json(PETS_YAML).unwrap();
        let from_json = parse_openapi(&json).unwrap();
        assert_eq!(serde_json::to_value(&*y).unwrap(), serde_json::to_value(&from_json).unwrap());
        assert_eq!(y.operations.len(), 2);
        let get = y.operations.iter().find(|o| o.method == "get").unwrap();
        assert_eq!(get.response_codes, vec!["200", "404"], "numeric keys become text");
        assert!(y.operations.iter().any(|o| o.method == "delete" && o.deprecated), "merge keys apply");
        assert!(y.references.iter().all(|r| r.resolves == Some(true)));
        // The same data as JSON text gives the same contract.
        let as_json = serde_json::to_vec(&json).unwrap();
        let Contract::Openapi(j) = parse(&as_json).unwrap() else { panic!("not openapi") };
        assert_eq!(j.operations.len(), y.operations.len());
        // An unquoted version number is still a version.
        assert!(matches!(parse(b"openapi: 3.1\npaths: {}\n"), Ok(Contract::Openapi(o)) if o.version == "3.1"));
        // read_document gives the value for both spellings.
        assert_eq!(read_document(PETS_YAML.as_bytes()).unwrap(), read_document(&as_json).unwrap());
    }

    #[test]
    fn yaml_bounds_refuse_alias_bombs_and_junk() {
        let mut bomb = String::from("a0: &a0 [x, x, x, x, x, x, x, x, x, x]\n");
        for i in 1..12 {
            let prev = format!("*a{}", i - 1);
            bomb.push_str(&format!("a{i}: &a{i} [{}]\n", vec![prev; 10].join(", ")));
        }
        assert!(matches!(yaml_to_json(&bomb), Err(FormatError::TooLarge(_))), "10^12 nodes must be refused, not built");
        assert!(yaml_to_json("a: &x [*x]").is_err(), "a loop is refused");
        assert!(yaml_to_json("a: *missing").is_err());
        assert!(yaml_to_json(&format!("a: {}\n", "[".repeat(300))).is_err());
        assert!(yaml_to_json("a: [1, 2").is_err());
        assert!(matches!(yaml_to_json(&"x".repeat(MAX_YAML_BYTES + 1)), Err(FormatError::TooLarge(_))));
        assert!(parse(b"openapi: 3.0.0\n  bad: [").is_err());
        // Text that is neither YAML OpenAPI nor GraphQL says so.
        assert!(parse(b"just: some\nplain: yaml\n").is_err());
    }

    fn tref(kind: &str, name: Option<&str>, of: Option<Value>) -> Value {
        serde_json::json!({"kind": kind, "name": name, "ofType": of})
    }

    #[test]
    fn introspection_gives_the_same_summary_shape_as_the_sdl() {
        let string = tref("SCALAR", Some("String"), None);
        let list = tref("NON_NULL", None, Some(tref("LIST", None, Some(tref("NON_NULL", None, Some(string.clone()))))));
        let schema = serde_json::json!({"queryType": {"name": "Query"}, "mutationType": null, "types": [
            {"kind": "OBJECT", "name": "Pet", "interfaces": [{"kind": "INTERFACE", "name": "Node"}], "fields": [
                {"name": "id", "args": [], "type": tref("NON_NULL", None, Some(tref("SCALAR", Some("ID"), None))), "isDeprecated": false},
                {"name": "name", "args": [{"name": "upper", "type": tref("SCALAR", Some("Boolean"), None)}], "type": string, "isDeprecated": true},
                {"name": "tags", "args": [], "type": list, "isDeprecated": false}]},
            {"kind": "OBJECT", "name": "Query", "interfaces": [], "fields": [{"name": "pet", "args": [{"name": "id", "type": tref("NON_NULL", None, Some(tref("SCALAR", Some("ID"), None)))}], "type": tref("OBJECT", Some("Pet"), None), "isDeprecated": false}]},
            {"kind": "ENUM", "name": "Kind", "enumValues": [{"name": "DOG"}, {"name": "CAT"}]},
            {"kind": "UNION", "name": "Any", "possibleTypes": [{"name": "Pet"}, {"name": "Kind"}]},
            {"kind": "INPUT_OBJECT", "name": "In", "inputFields": [{"name": "a", "type": tref("SCALAR", Some("Int"), None)}]},
            {"kind": "SCALAR", "name": "String"}, {"kind": "SCALAR", "name": "Date"}, {"kind": "OBJECT", "name": "__Schema", "fields": []}],
            "directives": [{"name": "skip", "locations": ["FIELD"], "args": []}, {"name": "key", "locations": ["OBJECT"], "args": [{"name": "f", "type": tref("SCALAR", Some("String"), None)}]}]});
        for doc in [serde_json::json!({"data": {"__schema": schema}}), serde_json::json!({"__schema": schema})] {
            let Contract::Graphql(g) = parse(doc.to_string().as_bytes()).unwrap() else { panic!("not graphql") };
            assert_eq!(g.source, "introspection");
            assert_eq!(g.root_operations, vec![("query".to_string(), "Query".to_string())]);
            let names: Vec<&str> = g.types.iter().map(|t| t.name.as_str()).collect();
            assert!(names.contains(&"Pet") && names.contains(&"Date") && names.contains(&"key"));
            assert!(!names.contains(&"String") && !names.contains(&"__Schema") && !names.contains(&"skip"), "built-ins are left out as in SDL: {names:?}");
            let pet = g.types.iter().find(|t| t.name == "Pet").unwrap();
            assert_eq!(pet.implements, vec!["Node"]);
            assert_eq!(pet.fields[2].type_, "[String!]!");
            assert!(pet.fields[1].deprecated && pet.fields[1].arguments[0].name == "upper");
            assert_eq!(g.types.iter().find(|t| t.name == "Kind").unwrap().values, vec!["DOG", "CAT"]);
            assert_eq!(g.types.iter().find(|t| t.name == "Any").unwrap().values, vec!["Pet", "Kind"]);
        }
        // The same schema written as SDL has the same type names, kinds and field types.
        let sdl = "type Pet implements Node { id: ID! name(upper: Boolean): String @deprecated tags: [String!]! }\ntype Query { pet(id: ID!): Pet }\nenum Kind { DOG CAT }";
        let from_sdl = parse_graphql(sdl).unwrap();
        let Contract::Graphql(from_json) = parse(serde_json::json!({"data": {"__schema": schema}}).to_string().as_bytes()).unwrap() else { panic!() };
        for t in &from_sdl.types {
            let other = from_json.types.iter().find(|x| x.name == t.name).unwrap();
            assert_eq!(
                (t.kind, t.fields.iter().map(|f| (&f.name, &f.type_)).collect::<Vec<_>>(), &t.values),
                (other.kind, other.fields.iter().map(|f| (&f.name, &f.type_)).collect::<Vec<_>>(), &other.values)
            );
        }
        assert!(parse(b"{\"data\": {\"__schema\": {\"types\": []}}}").is_err());
        assert!(parse(b"{\"data\": {\"__schema\": {\"types\": [{\"kind\": \"WAT\", \"name\": \"A\"}]}}}").is_err());
    }

    #[test]
    fn broken_input_fails_cleanly() {
        for bad in ["type A { x: }", "type A {", "query { a(", "\"unterminated", "hello world", ""] {
            assert!(parse_graphql(bad).is_err(), "{bad:?}");
        }
        assert!(parse(b"{\"a\":1}").is_err());
        assert!(parse(&[0xff, 0xfe]).is_err());
    }
}
