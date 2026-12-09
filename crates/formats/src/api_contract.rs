//! Static reading of API contracts on disk: OpenAPI JSON documents (3.0, 3.1 and 3.2, plus 2.0
//! labelled as such) and GraphQL SDL, optionally mixed with operation and fragment documents.
//! Nothing is fetched. References stay references: they are listed with whether the target exists
//! in the same document, never expanded. GraphQL is parsed, not validated, and fragments are not
//! expanded. YAML documents and protobuf descriptors are not read.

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
        _ => return Err(FormatError::Unsupported("the JSON has no openapi or swagger version field".into())),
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
        out: GraphQl { types: vec![], root_operations: vec![], operations: vec![], fragments: vec![], selections: vec![], spreads: vec![] },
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

/// Classify by content and read.
pub fn parse(data: &[u8]) -> Result<Contract, FormatError> {
    let text = std::str::from_utf8(data).map_err(|_| FormatError::Malformed("the file isn't UTF-8 text".into()))?;
    let t = text.trim_start_matches('\u{feff}').trim_start();
    if t.starts_with('{') {
        let v: Value = serde_json::from_str(t).map_err(|e| FormatError::Malformed(format!("JSON: {e}")))?;
        if v.get("openapi").is_some() || v.get("swagger").is_some() {
            return parse_openapi(&v).map(|o| Contract::Openapi(Box::new(o)));
        }
        if v.get("__schema").is_some() || v.pointer("/data/__schema").is_some() {
            return Err(FormatError::Unsupported("a GraphQL introspection result (JSON) isn't read; pass the SDL".into()));
        }
        return Err(FormatError::Unsupported("the JSON is neither an OpenAPI/Swagger document nor GraphQL".into()));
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

    #[test]
    fn broken_input_fails_cleanly() {
        for bad in ["type A { x: }", "type A {", "query { a(", "\"unterminated", "hello world", ""] {
            assert!(parse_graphql(bad).is_err(), "{bad:?}");
        }
        assert!(parse(b"{\"a\":1}").is_err());
        assert!(parse(&[0xff, 0xfe]).is_err());
    }
}
