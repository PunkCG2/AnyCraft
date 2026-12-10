//! A small parser for C type declarations (struct, union, enum, typedef) and a layout engine that
//! places their fields and reads values out of bytes. Written from the C language rules and the
//! common System V and Windows data models; it is not a full C front end.
//!
//! Supported: base types and the fixed-width and pointer-sized typedef names, pointers, arrays
//! with constant sizes, bit-fields, nested and anonymous structs and unions, function-pointer
//! members (as pointers), enums with constant expressions and `__attribute__((packed))`; there is no
//! `#pragma pack`. Not supported: the preprocessor,
//! declarations of functions or variables, `sizeof`, flexible array sizes from macros, and
//! pointers to arrays.

use serde::Serialize;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

/// Most source bytes read.
pub const MAX_SOURCE_BYTES: usize = 64 * 1024;
const MAX_DECLS: usize = 2000;
const MAX_MEMBERS: usize = 4096;
const MAX_DEPTH: usize = 24;
const MAX_TYPE_SIZE: u64 = 1 << 26;
const MAX_VIEW_NODES: usize = 4096;
const MAX_ARRAY_SHOWN: u64 = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseError {
    pub message: String,
    pub line: usize,
}

impl std::fmt::Display for ParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "line {}: {}", self.line, self.message)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Struct,
    Union,
    Enum,
    Typedef,
}

impl Kind {
    pub fn word(self) -> &'static str {
        match self {
            Kind::Struct => "struct",
            Kind::Union => "union",
            Kind::Enum => "enum",
            Kind::Typedef => "typedef",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IntSize {
    Fixed(u8),
    /// `long`: 4 or 8 bytes by data model.
    Long,
    /// `size_t`, `intptr_t`, ...: the pointer size.
    Pointer,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Ty {
    Void,
    Bool,
    Int {
        size: IntSize,
        signed: bool,
        label: String,
    },
    Float(u8),
    /// The target of a function pointer.
    Func,
    Ptr(Box<Ty>),
    Array(Box<Ty>, u64),
    Named {
        kind: Kind,
        name: String,
    },
    /// An anonymous struct or union written in place.
    Anon(Box<Decl>),
}

#[derive(Debug, Clone, PartialEq)]
pub struct Member {
    pub name: Option<String>,
    pub ty: Ty,
    pub bits: Option<u32>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Decl {
    pub kind: Kind,
    /// Tag or typedef name; empty for an anonymous struct or union.
    pub name: String,
    pub packed: bool,
    pub members: Vec<Member>,
    pub enumerators: Vec<(String, i64)>,
    pub target: Option<Ty>,
    /// The statement this came from.
    pub source: String,
}

impl Decl {
    pub fn key(&self) -> String {
        format!("{} {}", self.kind.word(), self.name)
    }
}

/// The data model a layout assumes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Config {
    pub pointer_bytes: u64,
    pub long_bytes: u64,
}

// ---------------------------------------------------------------------------------------------
// Tokens

#[derive(Debug, Clone, PartialEq)]
enum Tok {
    Ident(String),
    Num(i64),
    Punct(&'static str),
}

const PUNCT: [&str; 22] = ["<<", ">>", "{", "}", "[", "]", "(", ")", ";", ",", "*", ":", "=", "+", "-", "/", "%", "|", "&", "^", "~", "."];

fn lex(src: &str) -> Result<Vec<(Tok, usize, usize)>, ParseError> {
    let b = src.as_bytes();
    let mut i = 0usize;
    let mut line = 1usize;
    let mut out = Vec::new();
    while i < b.len() {
        let c = b[i];
        if c == b'\n' {
            line += 1;
            i += 1;
        } else if c.is_ascii_whitespace() {
            i += 1;
        } else if c == b'/' && b.get(i + 1) == Some(&b'/') {
            while i < b.len() && b[i] != b'\n' {
                i += 1;
            }
        } else if c == b'/' && b.get(i + 1) == Some(&b'*') {
            i += 2;
            loop {
                match (b.get(i), b.get(i + 1)) {
                    (Some(b'*'), Some(b'/')) => {
                        i += 2;
                        break;
                    }
                    (Some(b'\n'), _) => {
                        line += 1;
                        i += 1;
                    }
                    (Some(_), _) => i += 1,
                    (None, _) => return Err(ParseError { message: "a comment is not closed".into(), line }),
                }
            }
        } else if c == b'#' {
            return Err(ParseError { message: "preprocessor lines are not supported; write the declarations without #define or #include".into(), line });
        } else if c.is_ascii_alphabetic() || c == b'_' {
            let s = i;
            while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
                i += 1;
            }
            out.push((Tok::Ident(src[s..i].to_string()), s, line));
        } else if c.is_ascii_digit() {
            let s = i;
            while i < b.len() && (b[i].is_ascii_alphanumeric()) {
                i += 1;
            }
            let t = src[s..i].trim_end_matches(['u', 'U', 'l', 'L']);
            let v = if let Some(h) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
                i64::from_str_radix(h, 16)
            } else if t.len() > 1 && t.starts_with('0') {
                i64::from_str_radix(&t[1..], 8)
            } else {
                t.parse::<i64>()
            };
            match v {
                Ok(v) => out.push((Tok::Num(v), s, line)),
                Err(_) => return Err(ParseError { message: format!("{:?} is not a valid integer", &src[s..i]), line }),
            }
        } else if c == b'\'' {
            let s = i;
            i += 1;
            let v = match (b.get(i), b.get(i + 1), b.get(i + 2)) {
                (Some(&ch), Some(b'\''), _) if ch != b'\\' => {
                    i += 2;
                    i64::from(ch)
                }
                _ => return Err(ParseError { message: "only simple character constants such as 'a' are supported".into(), line }),
            };
            out.push((Tok::Num(v), s, line));
        } else {
            let rest = &src[i..];
            match PUNCT.iter().find(|p| rest.starts_with(**p)) {
                Some(p) => {
                    out.push((Tok::Punct(p), i, line));
                    i += p.len();
                }
                None => return Err(ParseError { message: format!("unexpected character {:?}", rest.chars().next().unwrap_or('?')), line }),
            }
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------------------------
// Parser

struct Parser<'a> {
    toks: Vec<(Tok, usize, usize)>,
    pos: usize,
    src: &'a str,
    consts: BTreeMap<String, i64>,
    typedefs: BTreeSet<String>,
    out: Vec<Decl>,
    depth: usize,
}

fn builtin_typedef(name: &str) -> Option<Ty> {
    let (size, signed) = match name {
        "int8_t" => (IntSize::Fixed(1), true),
        "uint8_t" => (IntSize::Fixed(1), false),
        "int16_t" => (IntSize::Fixed(2), true),
        "uint16_t" => (IntSize::Fixed(2), false),
        "int32_t" => (IntSize::Fixed(4), true),
        "uint32_t" => (IntSize::Fixed(4), false),
        "int64_t" => (IntSize::Fixed(8), true),
        "uint64_t" => (IntSize::Fixed(8), false),
        "size_t" | "uintptr_t" => (IntSize::Pointer, false),
        "ssize_t" | "intptr_t" | "ptrdiff_t" => (IntSize::Pointer, true),
        "BYTE" | "UCHAR" => (IntSize::Fixed(1), false),
        "WORD" | "USHORT" | "WCHAR" => (IntSize::Fixed(2), false),
        "DWORD" | "UINT" | "ULONG" => (IntSize::Fixed(4), false),
        "QWORD" | "ULONGLONG" => (IntSize::Fixed(8), false),
        "bool" => return Some(Ty::Bool),
        _ => return None,
    };
    Some(Ty::Int { size, signed, label: name.to_string() })
}

impl Parser<'_> {
    fn line(&self) -> usize {
        self.toks.get(self.pos).or_else(|| self.toks.last()).map_or(1, |t| t.2)
    }

    fn err<T>(&self, m: impl Into<String>) -> Result<T, ParseError> {
        Err(ParseError { message: m.into(), line: self.line() })
    }

    fn peek(&self) -> Option<&Tok> {
        self.toks.get(self.pos).map(|t| &t.0)
    }

    fn is_punct(&self, p: &str) -> bool {
        matches!(self.peek(), Some(Tok::Punct(x)) if *x == p)
    }

    fn eat_punct(&mut self, p: &str) -> bool {
        if self.is_punct(p) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn expect(&mut self, p: &str) -> Result<(), ParseError> {
        if self.eat_punct(p) { Ok(()) } else { self.err(format!("expected `{p}`")) }
    }

    fn ident(&mut self) -> Option<String> {
        if let Some(Tok::Ident(s)) = self.peek() {
            let s = s.clone();
            self.pos += 1;
            Some(s)
        } else {
            None
        }
    }

    fn peek_ident(&self) -> Option<&str> {
        match self.peek() {
            Some(Tok::Ident(s)) => Some(s),
            _ => None,
        }
    }

    /// Skip `__attribute__((...))` and `__declspec(...)`; report whether `packed` appeared.
    fn attributes(&mut self) -> Result<bool, ParseError> {
        let mut packed = false;
        while matches!(self.peek_ident(), Some("__attribute__" | "__declspec" | "__attribute")) {
            self.pos += 1;
            self.expect("(")?;
            let mut depth = 1;
            while depth > 0 {
                match self.peek() {
                    Some(Tok::Punct("(")) => depth += 1,
                    Some(Tok::Punct(")")) => depth -= 1,
                    Some(Tok::Ident(s)) if s == "packed" || s == "__packed__" => packed = true,
                    Some(_) => {}
                    None => return self.err("an attribute is not closed"),
                }
                self.pos += 1;
            }
        }
        Ok(packed)
    }

    // Constant expressions: | ^ & shifts + - * / % unary - ~ and parentheses.
    fn expr(&mut self) -> Result<i64, ParseError> {
        self.bin(0)
    }

    fn binary_operator(&self) -> Option<(&'static str, u8)> {
        let Some(Tok::Punct(p)) = self.peek() else { return None };
        Some(match *p {
            "|" => ("|", 1),
            "^" => ("^", 2),
            "&" => ("&", 3),
            "<<" => ("<<", 4),
            ">>" => (">>", 4),
            "+" => ("+", 5),
            "-" => ("-", 5),
            "*" => ("*", 6),
            "/" => ("/", 6),
            "%" => ("%", 6),
            _ => return None,
        })
    }

    fn bin(&mut self, min: u8) -> Result<i64, ParseError> {
        let mut l = self.unary()?;
        while let Some((op, prec)) = self.binary_operator().filter(|(_, prec)| *prec >= min) {
            self.pos += 1;
            let r = self.bin(prec + 1)?;
            let v = match op {
                "|" => Some(l | r),
                "^" => Some(l ^ r),
                "&" => Some(l & r),
                "<<" => u32::try_from(r).ok().filter(|s| *s < 63).and_then(|s| l.checked_shl(s)),
                ">>" => u32::try_from(r).ok().filter(|s| *s < 63).map(|s| l >> s),
                "+" => l.checked_add(r),
                "-" => l.checked_sub(r),
                "*" => l.checked_mul(r),
                "/" => l.checked_div(r),
                _ => l.checked_rem(r),
            };
            l = match v {
                Some(v) => v,
                None => return self.err("a constant expression overflows or divides by zero"),
            };
        }
        Ok(l)
    }

    fn unary(&mut self) -> Result<i64, ParseError> {
        if self.eat_punct("-") {
            return self.unary().and_then(|v| v.checked_neg().ok_or(ParseError { message: "overflow".into(), line: self.line() }));
        }
        if self.eat_punct("+") {
            return self.unary();
        }
        if self.eat_punct("~") {
            return self.unary().map(|v| !v);
        }
        if self.eat_punct("(") {
            let v = self.expr()?;
            self.expect(")")?;
            return Ok(v);
        }
        match self.peek().cloned() {
            Some(Tok::Num(n)) => {
                self.pos += 1;
                Ok(n)
            }
            Some(Tok::Ident(s)) => {
                self.pos += 1;
                match self.consts.get(&s) {
                    Some(v) => Ok(*v),
                    None => self.err(format!("{s:?} is not a known constant; define its enum first")),
                }
            }
            _ => self.err("expected a constant"),
        }
    }

    /// `struct|union [attr] [tag] [{ members }] [attr]`; the current token is after the keyword.
    fn record(&mut self, kind: Kind) -> Result<Ty, ParseError> {
        let mut packed = self.attributes()?;
        let tag = self.ident().unwrap_or_default();
        if !self.is_punct("{") {
            if tag.is_empty() {
                return self.err("a struct or union needs a tag or a body");
            }
            return Ok(Ty::Named { kind, name: tag });
        }
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            return self.err("declarations are nested too deeply");
        }
        self.expect("{")?;
        let mut members = Vec::new();
        while !self.is_punct("}") {
            if self.peek().is_none() {
                return self.err("a struct body is not closed");
            }
            self.member_decl(&mut members)?;
            if members.len() > MAX_MEMBERS {
                return self.err(format!("more than {MAX_MEMBERS} members"));
            }
        }
        self.expect("}")?;
        self.depth -= 1;
        packed |= self.attributes()?;
        let d = Decl { kind, name: tag.clone(), packed, members, enumerators: Vec::new(), target: None, source: String::new() };
        if tag.is_empty() {
            Ok(Ty::Anon(Box::new(d)))
        } else {
            self.out.push(d);
            Ok(Ty::Named { kind, name: tag })
        }
    }

    fn enum_type(&mut self) -> Result<Ty, ParseError> {
        self.attributes()?;
        let tag = self.ident().unwrap_or_default();
        if !self.is_punct("{") {
            if tag.is_empty() {
                return self.err("an enum needs a tag or a body");
            }
            return Ok(Ty::Named { kind: Kind::Enum, name: tag });
        }
        self.expect("{")?;
        let mut vals = Vec::new();
        let mut next = 0i64;
        while !self.is_punct("}") {
            let Some(name) = self.ident() else { return self.err("expected an enumerator name") };
            if self.eat_punct("=") {
                next = self.expr()?;
            }
            if self.consts.insert(name.clone(), next).is_some() {
                return self.err(format!("the constant {name:?} is already defined"));
            }
            vals.push((name, next));
            next = next.saturating_add(1);
            if !self.eat_punct(",") {
                break;
            }
            if vals.len() > MAX_MEMBERS {
                return self.err("too many enumerators");
            }
        }
        self.expect("}")?;
        // An enum with no tag gets a name from the typedef that follows, or stays anonymous.
        let d = Decl { kind: Kind::Enum, name: tag.clone(), packed: false, members: Vec::new(), enumerators: vals, target: None, source: String::new() };
        if tag.is_empty() {
            return Ok(Ty::Anon(Box::new(d)));
        }
        self.out.push(d);
        Ok(Ty::Named { kind: Kind::Enum, name: tag })
    }

    /// The type specifier part of a declaration.
    fn specifiers(&mut self) -> Result<Ty, ParseError> {
        let (mut unsigned, mut signed, mut short, mut longs, mut chr, mut int, mut float, mut double, mut void, mut boolean) =
            (false, false, false, 0u8, false, false, false, false, false, false);
        let mut named: Option<Ty> = None;
        let mut any = false;
        while let Some(w) = self.peek_ident().map(str::to_string) {
            match w.as_str() {
                "const" | "volatile" | "restrict" | "static" | "extern" | "register" | "inline" | "__restrict" => {
                    self.pos += 1;
                    continue;
                }
                "__attribute__" | "__declspec" => {
                    self.attributes()?;
                    continue;
                }
                "unsigned" => unsigned = true,
                "signed" => signed = true,
                "short" => short = true,
                "long" => longs += 1,
                "char" => chr = true,
                "int" => int = true,
                "float" => float = true,
                "double" => double = true,
                "void" => void = true,
                "_Bool" => boolean = true,
                "struct" | "union" => {
                    if named.is_some() || any {
                        return self.err("two types in one declaration");
                    }
                    self.pos += 1;
                    named = Some(self.record(if w == "struct" { Kind::Struct } else { Kind::Union })?);
                    any = true;
                    continue;
                }
                "enum" => {
                    if named.is_some() || any {
                        return self.err("two types in one declaration");
                    }
                    self.pos += 1;
                    named = Some(self.enum_type()?);
                    any = true;
                    continue;
                }
                _ => {
                    if any || named.is_some() {
                        break;
                    }
                    if let Some(t) = builtin_typedef(&w) {
                        named = Some(t);
                    } else if self.typedefs.contains(&w) {
                        named = Some(Ty::Named { kind: Kind::Typedef, name: w.clone() });
                    } else {
                        return self.err(format!("{w:?} is not a known type; declare it first (typedef names must be defined before use)"));
                    }
                    self.pos += 1;
                    any = true;
                    continue;
                }
            }
            self.pos += 1;
            any = true;
        }
        if let Some(t) = named {
            return Ok(t);
        }
        if !any {
            return self.err("expected a type");
        }
        let int_ty = |size: IntSize, signed: bool, label: &str| Ty::Int { size, signed, label: label.to_string() };
        Ok(if void {
            Ty::Void
        } else if boolean {
            Ty::Bool
        } else if float {
            Ty::Float(4)
        } else if double {
            if longs > 0 { Ty::Float(16) } else { Ty::Float(8) }
        } else if chr {
            int_ty(
                IntSize::Fixed(1),
                !unsigned,
                if unsigned {
                    "unsigned char"
                } else if signed {
                    "signed char"
                } else {
                    "char"
                },
            )
        } else if short {
            int_ty(IntSize::Fixed(2), !unsigned, if unsigned { "unsigned short" } else { "short" })
        } else if longs >= 2 {
            int_ty(IntSize::Fixed(8), !unsigned, if unsigned { "unsigned long long" } else { "long long" })
        } else if longs == 1 {
            int_ty(IntSize::Long, !unsigned, if unsigned { "unsigned long" } else { "long" })
        } else {
            let _ = int;
            int_ty(IntSize::Fixed(4), !unsigned, if unsigned { "unsigned int" } else { "int" })
        })
    }

    /// One declarator: pointers, a name (maybe inside `(*name)` for function pointers) and array
    /// suffixes. Returns the full type and the name.
    fn declarator(&mut self, base: Ty) -> Result<(Ty, Option<String>), ParseError> {
        let mut ty = base;
        while self.eat_punct("*") {
            ty = Ty::Ptr(Box::new(ty));
            while matches!(self.peek_ident(), Some("const" | "volatile" | "restrict" | "__restrict")) {
                self.pos += 1;
            }
        }
        // Function pointer: `(*name)(...)`.
        if self.is_punct("(") && matches!(self.toks.get(self.pos + 1), Some((Tok::Punct("*"), _, _))) {
            self.pos += 2;
            while self.eat_punct("*") {}
            let name = self.ident();
            self.expect(")")?;
            self.expect("(")?;
            let mut depth = 1;
            while depth > 0 {
                match self.peek() {
                    Some(Tok::Punct("(")) => depth += 1,
                    Some(Tok::Punct(")")) => depth -= 1,
                    Some(_) => {}
                    None => return self.err("a parameter list is not closed"),
                }
                self.pos += 1;
            }
            return Ok((Ty::Ptr(Box::new(Ty::Func)), name));
        }
        let name = self.ident();
        let mut dims = Vec::new();
        while self.eat_punct("[") {
            let n = self.expr()?;
            self.expect("]")?;
            match u64::try_from(n) {
                Ok(n) if n <= MAX_TYPE_SIZE => dims.push(n),
                _ => return self.err(format!("the array size {n} is not between 0 and {MAX_TYPE_SIZE}")),
            }
        }
        for n in dims.into_iter().rev() {
            ty = Ty::Array(Box::new(ty), n);
        }
        if self.is_punct("(") {
            return self.err("function declarations are not supported; only function-pointer members are");
        }
        Ok((ty, name))
    }

    fn member_decl(&mut self, out: &mut Vec<Member>) -> Result<(), ParseError> {
        let base = self.specifiers()?;
        // A nested anonymous struct or union with no declarator is an anonymous member.
        if self.eat_punct(";") {
            if matches!(base, Ty::Anon(_)) {
                out.push(Member { name: None, ty: base, bits: None });
                return Ok(());
            }
            return self.err("a member declaration needs a name");
        }
        loop {
            let (ty, name) = self.declarator(base.clone())?;
            let bits = if self.eat_punct(":") {
                let w = self.expr()?;
                match u32::try_from(w) {
                    Ok(w) if w <= 64 => Some(w),
                    _ => return self.err(format!("the bit-field width {w} is not between 0 and 64")),
                }
            } else {
                None
            };
            if name.is_none() && bits.is_none() {
                return self.err("a member needs a name");
            }
            if let Some(b) = bits
                && !matches!(ty, Ty::Int { .. } | Ty::Bool | Ty::Named { .. })
            {
                let _ = b;
                return self.err("a bit-field must have an integer or enum type");
            }
            out.push(Member { name, ty, bits });
            if self.eat_punct(",") {
                continue;
            }
            self.expect(";")?;
            return Ok(());
        }
    }

    fn statement(&mut self) -> Result<(), ParseError> {
        let stmt_start = self.toks.get(self.pos).map_or(0, |t| t.1);
        let first = self.out.len();
        let is_typedef = if self.peek_ident() == Some("typedef") {
            self.pos += 1;
            true
        } else {
            false
        };
        let base = self.specifiers()?;
        if is_typedef {
            loop {
                let (ty, name) = self.declarator(base.clone())?;
                let Some(name) = name else { return self.err("a typedef needs a name") };
                let ty = match ty {
                    // `typedef struct { .. } name;` names the anonymous record after the typedef.
                    Ty::Anon(mut d) if d.name.is_empty() => {
                        d.name = name.clone();
                        let n = Ty::Named { kind: d.kind, name: name.clone() };
                        self.out.push(*d);
                        n
                    }
                    other => other,
                };
                self.typedefs.insert(name.clone());
                self.out.push(Decl {
                    kind: Kind::Typedef,
                    name,
                    packed: false,
                    members: Vec::new(),
                    enumerators: Vec::new(),
                    target: Some(ty),
                    source: String::new(),
                });
                if self.eat_punct(",") {
                    continue;
                }
                self.expect(";")?;
                break;
            }
        } else if !self.eat_punct(";") {
            return self.err("only struct, union, enum and typedef declarations are supported (not variables or functions)");
        }
        let end = self.toks.get(self.pos.saturating_sub(1)).map_or(self.src.len(), |t| t.1 + 1);
        let text = self.src.get(stmt_start..end).unwrap_or("").trim().to_string();
        for d in &mut self.out[first..] {
            d.source = text.clone();
        }
        Ok(())
    }
}

/// The parsed declarations of a set of sources.
#[derive(Debug, Clone, Default)]
pub struct TypeSet {
    pub decls: Vec<Decl>,
    by_key: BTreeMap<String, usize>,
    consts: BTreeMap<String, i64>,
}

/// Parse `sources` in order. They share constants and typedef names, so later sources may use
/// what earlier ones declare. Fails on the first syntax error, a name declared twice, or a type
/// that is used by value but never declared.
pub fn parse_all(sources: &[&str]) -> Result<TypeSet, ParseError> {
    let mut set = TypeSet::default();
    for src in sources {
        if src.len() > MAX_SOURCE_BYTES {
            return Err(ParseError { message: format!("the declarations are {} bytes; the limit is {MAX_SOURCE_BYTES}", src.len()), line: 1 });
        }
        let toks = lex(src)?;
        let typedefs: BTreeSet<String> = set.decls.iter().filter(|d| d.kind == Kind::Typedef).map(|d| d.name.clone()).collect();
        let mut p = Parser { toks, pos: 0, src, consts: std::mem::take(&mut set.consts), typedefs, out: Vec::new(), depth: 0 };
        while p.pos < p.toks.len() {
            p.statement()?;
        }
        set.consts = std::mem::take(&mut p.consts);
        for d in std::mem::take(&mut p.out) {
            if set.decls.len() >= MAX_DECLS {
                return Err(ParseError { message: format!("more than {MAX_DECLS} declarations"), line: 1 });
            }
            let key = d.key();
            if set.by_key.contains_key(&key) {
                return Err(ParseError { message: format!("{key} is already declared"), line: 1 });
            }
            set.by_key.insert(key, set.decls.len());
            set.decls.push(d);
        }
    }
    set.check_references()?;
    Ok(set)
}

/// Parse `src` in the context of `prior` (its typedef names and constants) and return what it
/// declares, without refusing names `prior` already has and without checking that every type it
/// uses is declared. For finding out what a replacement text would replace.
pub fn declared_in(prior: &TypeSet, src: &str) -> Result<Vec<Decl>, ParseError> {
    if src.len() > MAX_SOURCE_BYTES {
        return Err(ParseError { message: format!("the declarations are {} bytes; the limit is {MAX_SOURCE_BYTES}", src.len()), line: 1 });
    }
    let toks = lex(src)?;
    let typedefs: BTreeSet<String> = prior.decls.iter().filter(|d| d.kind == Kind::Typedef).map(|d| d.name.clone()).collect();
    let mut p = Parser { toks, pos: 0, src, consts: prior.consts.clone(), typedefs, out: Vec::new(), depth: 0 };
    while p.pos < p.toks.len() {
        p.statement()?;
    }
    Ok(p.out)
}

impl TypeSet {
    pub fn get(&self, kind: Kind, name: &str) -> Option<&Decl> {
        self.by_key.get(&format!("{} {name}", kind.word())).and_then(|i| self.decls.get(*i))
    }

    /// `struct foo`, `union foo`, `enum foo`, or a bare name (a typedef first, then a struct,
    /// union or enum tag).
    pub fn lookup(&self, text: &str) -> Option<&Decl> {
        let t = text.trim();
        for k in [Kind::Struct, Kind::Union, Kind::Enum, Kind::Typedef] {
            if let Some(rest) = t.strip_prefix(k.word())
                && rest.starts_with(char::is_whitespace)
            {
                return self.get(k, rest.trim());
            }
        }
        [Kind::Typedef, Kind::Struct, Kind::Union, Kind::Enum].into_iter().find_map(|k| self.get(k, t))
    }

    /// Keys of the declarations that depend on any of `keys`, directly or through other
    /// dependants (not including `keys` themselves), in declaration order. A struct, union or
    /// enum depends on another by value (a pointer to one stays opaque and does not count); a
    /// typedef name counts however it is used, since the name must exist to be written.
    /// Constants an enum defines for array sizes are not followed.
    pub fn dependants(&self, keys: &BTreeSet<String>) -> Vec<String> {
        fn uses(ty: &Ty, by_value: bool, hit: &dyn Fn(&str) -> bool) -> bool {
            match ty {
                Ty::Named { kind, name } => (by_value || *kind == Kind::Typedef) && hit(&format!("{} {name}", kind.word())),
                Ty::Ptr(inner) => uses(inner, false, hit),
                Ty::Array(inner, _) => uses(inner, by_value, hit),
                Ty::Anon(a) => a.members.iter().any(|m| uses(&m.ty, by_value, hit)),
                _ => false,
            }
        }
        let mut gone: BTreeSet<String> = keys.clone();
        let mut out: Vec<String> = Vec::new();
        loop {
            let mut grew = false;
            for d in &self.decls {
                let key = d.key();
                if gone.contains(&key) {
                    continue;
                }
                let hit = |k: &str| gone.contains(k);
                let depends = d.members.iter().any(|m| uses(&m.ty, true, &hit)) || d.target.iter().any(|t| uses(t, true, &hit));
                if depends {
                    gone.insert(key.clone());
                    out.push(key);
                    grew = true;
                }
            }
            if !grew {
                break;
            }
        }
        let order: BTreeMap<&String, usize> = self.by_key.iter().map(|(k, i)| (k, *i)).collect();
        out.sort_by_key(|k| order.get(k).copied().unwrap_or(usize::MAX));
        out
    }

    fn check_references(&self) -> Result<(), ParseError> {
        let bad = |m: String| ParseError { message: m, line: 1 };
        for d in &self.decls {
            let mut tys: Vec<&Ty> = d.members.iter().map(|m| &m.ty).collect();
            tys.extend(d.target.iter());
            while let Some(t) = tys.pop() {
                match t {
                    Ty::Named { kind, name } => {
                        // Pointers to undeclared records are opaque and allowed (see below); a
                        // by-value use must be declared.
                        if self.get(*kind, name).is_none() {
                            return Err(bad(format!("{} {name} is used by value in {} but is not declared", kind.word(), d.key())));
                        }
                    }
                    Ty::Array(inner, _) => tys.push(inner),
                    Ty::Anon(a) => tys.extend(a.members.iter().map(|m| &m.ty)),
                    Ty::Ptr(_) => {}
                    _ => {}
                }
            }
        }
        Ok(())
    }

    fn size_align(&self, ty: &Ty, cfg: Config, depth: usize) -> Result<(u64, u64), String> {
        if depth > MAX_DEPTH {
            return Err("the type contains itself or is nested too deeply".into());
        }
        let nat = |n: u64| (n, n.max(1));
        Ok(match ty {
            Ty::Void => return Err("void has no size".into()),
            Ty::Func => return Err("a function has no size".into()),
            Ty::Bool => nat(1),
            Ty::Int { size, .. } => nat(match size {
                IntSize::Fixed(n) => u64::from(*n),
                IntSize::Long => cfg.long_bytes,
                IntSize::Pointer => cfg.pointer_bytes,
            }),
            Ty::Float(n) => (u64::from(*n), u64::from((*n).min(8))),
            Ty::Ptr(_) => nat(cfg.pointer_bytes),
            Ty::Array(inner, n) => {
                let (s, a) = self.size_align(inner, cfg, depth + 1)?;
                let total = s.checked_mul(*n).filter(|t| *t <= MAX_TYPE_SIZE).ok_or("the array is larger than the size limit")?;
                (total, a)
            }
            Ty::Named { kind, name } => {
                let d = self.get(*kind, name).ok_or_else(|| format!("{} {name} is not declared", kind.word()))?;
                self.decl_size_align(d, cfg, depth + 1)?
            }
            Ty::Anon(d) => self.decl_size_align(d, cfg, depth + 1)?,
        })
    }

    fn decl_size_align(&self, d: &Decl, cfg: Config, depth: usize) -> Result<(u64, u64), String> {
        match d.kind {
            Kind::Typedef => match &d.target {
                Some(t) => self.size_align(t, cfg, depth),
                None => Err("a typedef with no target".into()),
            },
            Kind::Enum => Ok((4, 4)),
            Kind::Struct | Kind::Union => {
                let l = self.place(d, cfg, depth)?;
                Ok((l.size, l.align))
            }
        }
    }

    /// Place the members of a struct or union.
    pub fn place(&self, d: &Decl, cfg: Config, depth: usize) -> Result<Placed, String> {
        if depth > MAX_DEPTH {
            return Err("the type contains itself or is nested too deeply".into());
        }
        let union = d.kind == Kind::Union;
        let mut bit_pos = 0u64;
        let mut max_end = 0u64;
        let mut align = 1u64;
        let mut fields = Vec::new();
        for (i, m) in d.members.iter().enumerate() {
            let (size, a) = match &m.ty {
                Ty::Int { .. } | Ty::Bool | Ty::Named { .. } if m.bits.is_some() => self.size_align(&m.ty, cfg, depth + 1)?,
                t => self.size_align(t, cfg, depth + 1)?,
            };
            let a = if d.packed { 1 } else { a };
            if let Some(w) = m.bits {
                let unit_bits = size * 8;
                if u64::from(w) > unit_bits {
                    return Err(format!("the bit-field width {w} is wider than its {unit_bits}-bit type"));
                }
                if union {
                    bit_pos = 0;
                }
                if w == 0 {
                    if !union && !d.packed {
                        bit_pos = bit_pos.div_ceil(unit_bits) * unit_bits;
                    }
                    continue;
                }
                let w64 = u64::from(w);
                if !d.packed && !union {
                    let unit_start = bit_pos / unit_bits * unit_bits;
                    if bit_pos + w64 > unit_start + unit_bits {
                        bit_pos = unit_start + unit_bits;
                    }
                }
                let (offset, bit_offset) = if d.packed {
                    (bit_pos / 8, bit_pos % 8)
                } else {
                    let u = bit_pos / unit_bits * size;
                    (u, bit_pos - u * 8)
                };
                if bit_offset + w64 > size * 8 + if d.packed { 8 } else { 0 } && !d.packed {
                    return Err("a bit-field does not fit its storage unit".into());
                }
                fields.push(PlacedField { member: i, offset, size, bit: Some((bit_offset as u32, w)) });
                bit_pos += w64;
                max_end = max_end.max(bit_pos.div_ceil(8));
                if !d.packed {
                    align = align.max(a);
                }
                continue;
            }
            let offset = if union { 0 } else { bit_pos.div_ceil(8).div_ceil(a) * a };
            fields.push(PlacedField { member: i, offset, size, bit: None });
            let end = offset + size;
            max_end = max_end.max(end);
            bit_pos = if union { 0 } else { end * 8 };
            align = align.max(a);
        }
        let size = max_end.div_ceil(align) * align;
        if size > MAX_TYPE_SIZE {
            return Err(format!("the type is {size} bytes, larger than the {MAX_TYPE_SIZE}-byte limit"));
        }
        Ok(Placed { size, align, fields })
    }

    /// Size and alignment of a declared type.
    pub fn size_of(&self, d: &Decl, cfg: Config) -> Result<(u64, u64), String> {
        self.decl_size_align(d, cfg, 0)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlacedField {
    pub member: usize,
    /// Byte offset of the field, or of its storage unit for a bit-field.
    pub offset: u64,
    pub size: u64,
    /// `(bit offset in the unit, width)` for a bit-field.
    pub bit: Option<(u32, u32)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Placed {
    pub size: u64,
    pub align: u64,
    pub fields: Vec<PlacedField>,
}

// ---------------------------------------------------------------------------------------------
// Display and viewing

pub fn display(ty: &Ty) -> String {
    match ty {
        Ty::Void => "void".into(),
        Ty::Bool => "bool".into(),
        Ty::Int { label, .. } => label.clone(),
        Ty::Float(4) => "float".into(),
        Ty::Float(8) => "double".into(),
        Ty::Float(_) => "long double".into(),
        Ty::Func => "function".into(),
        Ty::Ptr(t) => format!("{}*", display(t)),
        Ty::Array(t, n) => format!("{}[{n}]", display(t)),
        Ty::Named { kind: Kind::Typedef, name } => name.clone(),
        Ty::Named { kind, name } => format!("{} {name}", kind.word()),
        Ty::Anon(d) => format!("{} {{...}}", d.kind.word()),
    }
}

/// One value placed in the viewed bytes.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Node {
    pub name: String,
    #[serde(rename = "type")]
    pub ty: String,
    /// Byte offset from the start of the viewed object.
    pub offset: u64,
    pub size: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bit_offset: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bit_size: Option<u32>,
    /// `int`, `enum`, `bool`, `float`, `pointer`, `struct`, `union`, `array`.
    pub kind: &'static str,
    /// The value read; null when the bytes are not available.
    pub value: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<Node>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub elements_total: Option<u64>,
}

struct Viewer<'a> {
    set: &'a TypeSet,
    cfg: Config,
    little: bool,
    read: &'a dyn Fn(u64, usize) -> Option<Vec<u8>>,
    nodes: usize,
    truncated: bool,
}

fn resolve<'a>(set: &'a TypeSet, ty: &'a Ty, depth: usize) -> Result<&'a Ty, String> {
    let mut cur = ty;
    for _ in 0..=depth.max(MAX_DEPTH) {
        match cur {
            Ty::Named { kind: Kind::Typedef, name } => {
                let d = set.get(Kind::Typedef, name).ok_or_else(|| format!("typedef {name} is not declared"))?;
                cur = d.target.as_ref().ok_or("a typedef with no target")?;
            }
            other => return Ok(other),
        }
    }
    Err("typedefs nest too deeply".into())
}

impl Viewer<'_> {
    fn int_from(&self, b: &[u8]) -> u64 {
        let mut v = 0u64;
        for (i, x) in b.iter().enumerate() {
            let sh = if self.little { i * 8 } else { (b.len() - 1 - i) * 8 };
            if sh < 64 {
                v |= u64::from(*x) << sh;
            }
        }
        v
    }

    fn view(&mut self, name: &str, ty: &Ty, offset: u64, bit: Option<(u32, u32)>) -> Result<Node, String> {
        self.nodes += 1;
        let shown_ty = display(ty);
        let (size, _) = self.set.size_align(ty, self.cfg, 0)?;
        let mut node = Node {
            name: name.to_string(),
            ty: shown_ty,
            offset,
            size,
            bit_offset: bit.map(|b| b.0),
            bit_size: bit.map(|b| b.1),
            kind: "int",
            value: Value::Null,
            text: None,
            fields: Vec::new(),
            elements_total: None,
        };
        if self.nodes > MAX_VIEW_NODES {
            self.truncated = true;
            return Ok(node);
        }
        let real = resolve(self.set, ty, 0)?.clone();
        match &real {
            Ty::Array(inner, n) => {
                node.kind = "array";
                let (es, _) = self.set.size_align(inner, self.cfg, 0)?;
                node.elements_total = Some(*n);
                let is_char = matches!(resolve(self.set, inner, 0)?, Ty::Int { size: IntSize::Fixed(1), .. });
                if is_char && let Some(b) = (self.read)(offset, size as usize) {
                    let end = b.iter().position(|c| *c == 0).unwrap_or(b.len());
                    node.text = Some(String::from_utf8_lossy(&b[..end]).into_owned());
                    node.value = json!(b.iter().take(32).map(|x| format!("{x:02x}")).collect::<String>());
                    return Ok(node);
                }
                for k in 0..(*n).min(MAX_ARRAY_SHOWN) {
                    node.fields.push(self.view(&format!("[{k}]"), inner, offset + k * es, None)?);
                }
            }
            Ty::Anon(d) if d.kind == Kind::Enum => {
                node.kind = "enum";
                if let Some(b) = (self.read)(offset, 4) {
                    let v = self.int_from(&b) as u32 as i32;
                    node.value = json!(v);
                    node.text = d.enumerators.iter().find(|(_, x)| *x == i64::from(v)).map(|(n, _)| n.clone());
                }
            }
            Ty::Named { kind: Kind::Struct | Kind::Union, .. } | Ty::Anon(_) => {
                let d: &Decl = match &real {
                    Ty::Named { kind, name } => self.set.get(*kind, name).ok_or_else(|| format!("{} {name} is not declared", kind.word()))?,
                    Ty::Anon(d) => d,
                    _ => return Err("unreachable".into()),
                };
                node.kind = if d.kind == Kind::Union { "union" } else { "struct" };
                let placed = self.set.place(d, self.cfg, 0)?;
                for f in &placed.fields {
                    let m = &d.members[f.member];
                    let fname = m.name.clone().unwrap_or_else(|| "(anonymous)".into());
                    if m.bits.is_some() {
                        node.fields.push(self.bitfield(&fname, &m.ty, offset + f.offset, f.size, f.bit)?);
                    } else {
                        node.fields.push(self.view(&fname, &m.ty, offset + f.offset, None)?);
                    }
                }
            }
            Ty::Named { kind: Kind::Enum, name } => {
                node.kind = "enum";
                let d = self.set.get(Kind::Enum, name).ok_or_else(|| format!("enum {name} is not declared"))?;
                if let Some(b) = (self.read)(offset, 4) {
                    let v = self.int_from(&b) as u32 as i32;
                    node.value = json!(v);
                    node.text = d.enumerators.iter().find(|(_, x)| *x == i64::from(v)).map(|(n, _)| n.clone());
                }
            }
            Ty::Named { kind: Kind::Typedef, .. } => return Err("a typedef was not resolved".into()),
            Ty::Ptr(_) => {
                node.kind = "pointer";
                if let Some(b) = (self.read)(offset, size as usize) {
                    node.value = json!(format!("{:#x}", self.int_from(&b)));
                }
            }
            Ty::Float(n) => {
                node.kind = "float";
                if let Some(b) = (self.read)(offset, size as usize) {
                    let raw = self.int_from(&b);
                    let v = match n {
                        4 => Some(f64::from(f32::from_bits(raw as u32))),
                        8 => Some(f64::from_bits(raw)),
                        _ => None,
                    };
                    node.value = v.map_or(Value::Null, |v| if v.is_finite() { json!(v) } else { json!(v.to_string()) });
                }
            }
            Ty::Bool => {
                node.kind = "bool";
                if let Some(b) = (self.read)(offset, 1) {
                    node.value = json!(b[0] != 0);
                }
            }
            Ty::Int { signed, .. } => {
                if let Some(b) = (self.read)(offset, size as usize) {
                    let raw = self.int_from(&b);
                    node.value = if *signed { json!(sign_extend(raw, size * 8)) } else { json!(raw) };
                }
            }
            Ty::Void | Ty::Func => return Err("void and functions have no value".into()),
        }
        Ok(node)
    }

    fn bitfield(&mut self, name: &str, ty: &Ty, unit_offset: u64, unit_size: u64, bit: Option<(u32, u32)>) -> Result<Node, String> {
        self.nodes += 1;
        let (bit_off, width) = bit.ok_or("a bit-field without bit placement")?;
        let real = resolve(self.set, ty, 0)?;
        let signed = matches!(real, Ty::Int { signed: true, .. });
        let mut node = Node {
            name: name.to_string(),
            ty: display(ty),
            offset: unit_offset,
            size: unit_size,
            bit_offset: Some(bit_off),
            bit_size: Some(width),
            kind: "int",
            value: Value::Null,
            text: None,
            fields: Vec::new(),
            elements_total: None,
        };
        if let Some(b) = (self.read)(unit_offset, unit_size as usize) {
            let raw = self.int_from(&b) >> bit_off;
            let masked = if width >= 64 { raw } else { raw & ((1u64 << width) - 1) };
            node.value = if signed { json!(sign_extend(masked, u64::from(width))) } else { json!(masked) };
        }
        Ok(node)
    }
}

fn sign_extend(v: u64, bits: u64) -> i64 {
    if bits == 0 || bits >= 64 {
        return v as i64;
    }
    let shift = 64 - bits;
    ((v << shift) as i64) >> shift
}

/// Lay a declared type out at offset 0 of the bytes `read` serves, and read each field.
/// `read(offset, len)` returns `None` where bytes are not available. The result says whether the
/// node budget cut the view short.
pub fn view_decl(set: &TypeSet, d: &Decl, cfg: Config, little_endian: bool, read: &dyn Fn(u64, usize) -> Option<Vec<u8>>) -> Result<(Node, bool), String> {
    let ty = match d.kind {
        Kind::Typedef => Ty::Named { kind: Kind::Typedef, name: d.name.clone() },
        k => Ty::Named { kind: k, name: d.name.clone() },
    };
    let mut v = Viewer { set, cfg, little: little_endian, read, nodes: 0, truncated: false };
    let n = v.view(&d.key(), &ty, 0, None)?;
    Ok((n, v.truncated))
}

#[cfg(test)]
mod tests {
    use super::*;

    const LP64: Config = Config { pointer_bytes: 8, long_bytes: 8 };
    const LLP64: Config = Config { pointer_bytes: 8, long_bytes: 4 };

    fn set(src: &str) -> TypeSet {
        parse_all(&[src]).unwrap_or_else(|e| panic!("{e}"))
    }

    fn flat<'a>(n: &'a Node, out: &mut Vec<&'a Node>) {
        out.push(n);
        for f in &n.fields {
            flat(f, out);
        }
    }

    #[test]
    fn struct_fields_are_aligned_and_the_size_is_a_multiple_of_the_alignment() {
        let s = set("struct hdr { char tag; int count; short flags; long total; char *name; };");
        let d = s.lookup("struct hdr").unwrap();
        let p = s.place(d, LP64, 0).unwrap();
        let offs: Vec<u64> = p.fields.iter().map(|f| f.offset).collect();
        assert_eq!(offs, vec![0, 4, 8, 16, 24]);
        assert_eq!(p.size % p.align, 0);
        // `long` follows the data model, so the same declaration is smaller on Windows.
        let p2 = s.place(d, LLP64, 0).unwrap();
        assert!(p2.size < p.size);
    }

    #[test]
    fn union_members_share_offset_zero_and_packed_removes_padding() {
        let s = set("union u { char c; long long q; short s[3]; }; struct __attribute__((packed)) pk { char a; int b; };");
        let u = s.place(s.lookup("union u").unwrap(), LP64, 0).unwrap();
        assert!(u.fields.iter().all(|f| f.offset == 0));
        assert_eq!(u.size, 8);
        let pk = s.place(s.lookup("struct pk").unwrap(), LP64, 0).unwrap();
        assert_eq!(pk.fields[1].offset, 1);
        assert_eq!(pk.size, 5);
    }

    #[test]
    fn enums_typedefs_and_constants_in_array_sizes_resolve() {
        let s = set("enum mode { A, B = 4, C }; typedef struct { enum mode m; unsigned char raw[B * 2]; } rec_t;");
        let rec = s.lookup("rec_t").unwrap();
        assert_eq!(rec.kind, Kind::Typedef);
        let (size, _) = s.size_of(rec, LP64).unwrap();
        assert_eq!(size, 12);
        let e = s.lookup("enum mode").unwrap();
        assert_eq!(e.enumerators, vec![("A".into(), 0), ("B".into(), 4), ("C".into(), 5)]);
    }

    #[test]
    fn view_reads_values_by_layout_including_bitfields_and_strings() {
        let s = set("struct pkt { unsigned int ver : 3; unsigned int kind : 5; unsigned short len; char name[4]; int tmp; };");
        let bytes: Vec<u8> = vec![0b1010_1101, 0, 0x34, 0x12, b'h', b'i', 0, 0, 0xfe, 0xff, 0xff, 0xff];
        let read = |o: u64, n: usize| bytes.get(o as usize..o as usize + n).map(<[u8]>::to_vec);
        let (root, _) = view_decl(&s, s.lookup("struct pkt").unwrap(), LP64, true, &read).unwrap();
        let get = |n: &str| root.fields.iter().find(|f| f.name == n).unwrap();
        assert_eq!(get("ver").value, json!(5));
        assert_eq!(get("kind").value, json!(21));
        assert_eq!(get("len").value, json!(0x1234));
        assert_eq!(get("name").text.as_deref(), Some("hi"));
        assert_eq!(get("tmp").value, json!(-2));
        // Field offsets lie inside the object and in increasing order.
        let mut all = Vec::new();
        flat(&root, &mut all);
        assert!(root.fields.windows(2).all(|w| w[0].offset <= w[1].offset));
        assert!(root.fields.iter().all(|f| f.offset + f.size <= root.size));
        // Big-endian reads flip multi-byte fields.
        let (be, _) = view_decl(&s, s.lookup("struct pkt").unwrap(), LP64, false, &read).unwrap();
        assert_eq!(be.fields.iter().find(|f| f.name == "len").unwrap().value, json!(0x3412));
    }

    #[test]
    fn unavailable_bytes_give_null_values_not_zero() {
        let s = set("struct s { int a; int b; };");
        let bytes = [1u8, 0, 0, 0];
        let read = |o: u64, n: usize| bytes.get(o as usize..o as usize + n).map(<[u8]>::to_vec);
        let (root, _) = view_decl(&s, s.lookup("s").unwrap(), LP64, true, &read).unwrap();
        assert_eq!(root.fields[0].value, json!(1));
        assert_eq!(root.fields[1].value, Value::Null);
    }

    #[test]
    fn errors_name_the_line_and_the_problem() {
        let e = parse_all(&["struct a { int x; };\nstruct b { missing_t y; };"]).unwrap_err();
        assert_eq!(e.line, 2);
        assert!(e.message.contains("missing_t"));
        assert!(parse_all(&["#define X 1\nstruct a { int x; };"]).is_err());
        assert!(parse_all(&["struct a { int x }"]).is_err());
        assert!(parse_all(&["struct a { struct b inner; };"]).unwrap_err().message.contains("not declared"));
        assert!(parse_all(&["struct a { struct a *next; int v; };"]).is_ok(), "a pointer to itself is fine");
        let by_value = set("struct a { struct a *p; };");
        assert!(by_value.size_of(by_value.lookup("a").unwrap(), LP64).is_ok());
        assert!(parse_all(&["int x;"]).is_err(), "variables are not types");
    }

    #[test]
    fn a_struct_that_contains_itself_has_no_layout() {
        let s = parse_all(&["struct a { struct a inner; };"]).unwrap();
        assert!(s.size_of(s.lookup("a").unwrap(), LP64).is_err());
    }

    #[test]
    fn later_sources_use_earlier_ones_and_duplicates_are_refused() {
        let ok = parse_all(&["typedef unsigned int id_t;", "struct a { id_t id; };"]).unwrap();
        assert_eq!(ok.decls.len(), 2);
        let dup = parse_all(&["struct a { int x; };", "struct a { int y; };"]).unwrap_err();
        assert!(dup.message.contains("already declared"));
        assert!(parse_all(&["enum e { X }; ", "enum f { X };"]).is_err(), "constant names cannot repeat");
    }

    #[test]
    fn function_pointer_members_are_pointers_and_multiple_declarators_work() {
        let s = set("struct ops { int (*open)(int, char *); int a, b[2]; struct { short x; short y; } pos; };");
        let p = s.place(s.lookup("ops").unwrap(), LP64, 0).unwrap();
        assert_eq!(p.fields.len(), 4);
        assert_eq!(p.fields[0].size, 8);
        assert_eq!(p.size, 8 + 4 + 8 + 4);
    }
}
