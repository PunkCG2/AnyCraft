//! Erlang/OTP BEAM files: the chunked container (an IFF-style `FOR1` form of type `BEAM`) and the
//! tables most useful for orientation: atoms, exports, imports, local functions, lambdas, the code
//! chunk's header, attributes and compile info (both in Erlang's external term format) and the
//! literal table's size. Instructions are not decoded and literals are not rendered.

use crate::FormatError;
use crate::bytes::Reader;
use serde::Serialize;
use sha2::Digest as _;
use std::fmt::Write as _;

/// Most atoms read.
const MAX_ATOMS: usize = 1_000_000;
/// Most entries read from any one table.
const MAX_ENTRIES: usize = 1_000_000;
/// Most chunks read.
const MAX_CHUNKS: usize = 4096;
/// Most bytes a literal table may inflate to when only its size is wanted.
const MAX_LITERAL_BYTES: usize = 256 << 20;

#[derive(Debug, Clone, Serialize)]
pub struct Chunk {
    pub id: String,
    /// File offset of the chunk's data (after its 8-byte header).
    pub offset: usize,
    pub size: usize,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Function {
    pub name: String,
    pub arity: u32,
    pub label: u32,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Import {
    pub module: String,
    pub function: String,
    pub arity: u32,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Lambda {
    pub function: String,
    pub arity: u32,
    pub label: u32,
    pub index: u32,
    pub free_variables: u32,
    pub old_unique: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct CodeHeader {
    pub header_size: u32,
    pub instruction_set: u32,
    pub max_opcode: u32,
    pub labels: u32,
    pub functions: u32,
    pub instruction_bytes: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct Literals {
    pub count: Option<u32>,
    pub declared_uncompressed_size: u32,
    pub inflated_size: Option<usize>,
    pub stored_size: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct Beam {
    pub form_size: usize,
    pub chunks: Vec<Chunk>,
    pub module: Option<String>,
    pub atoms: Option<Vec<String>>,
    pub exports: Option<Vec<Function>>,
    pub locals: Option<Vec<Function>>,
    pub imports: Option<Vec<Import>>,
    pub lambdas: Option<Vec<Lambda>>,
    pub code: Option<CodeHeader>,
    /// `(key, value)` rendered as Erlang terms.
    pub attributes: Option<Vec<(String, String)>>,
    pub compile_info: Option<Vec<(String, String)>>,
    pub literals: Option<Literals>,
    pub issues: Vec<String>,
}

fn is_plain_atom(s: &str) -> bool {
    let mut c = s.chars();
    c.next().is_some_and(|f| f.is_ascii_lowercase()) && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '@')
}

fn atom_text(s: &str) -> String {
    if is_plain_atom(s) { s.to_string() } else { format!("'{}'", s.replace('\'', "\\'")) }
}

fn printable(b: &[u8]) -> bool {
    !b.is_empty() && b.iter().all(|c| (0x20..0x7f).contains(c))
}

struct Etf<'a> {
    r: Reader<'a>,
    pos: usize,
    budget: usize,
}

impl Etf<'_> {
    fn take(&mut self, n: usize) -> Result<&[u8], String> {
        let s = self.r.slice(self.pos, n).ok_or("the term ends early")?;
        self.pos += n;
        Ok(s)
    }

    fn u8(&mut self) -> Result<usize, String> {
        Ok(usize::from(*self.take(1)?.first().ok_or("the term ends early")?))
    }

    fn u16(&mut self) -> Result<usize, String> {
        let v = self.r.u16_be(self.pos).ok_or("the term ends early")?;
        self.pos += 2;
        Ok(usize::from(v))
    }

    fn u32(&mut self) -> Result<usize, String> {
        let v = self.r.u32_be(self.pos).ok_or("the term ends early")?;
        self.pos += 4;
        Ok(v as usize)
    }

    fn charge(&mut self) -> Result<(), String> {
        self.budget = self.budget.checked_sub(1).ok_or("the term has more parts than the reader's limit")?;
        Ok(())
    }

    fn term(&mut self, depth: usize) -> Result<String, String> {
        if depth > 48 {
            return Err("the term nests too deeply".into());
        }
        self.charge()?;
        let tag = self.u8()?;
        Ok(match tag {
            97 => self.u8()?.to_string(),
            98 => i32::from_be_bytes(self.take(4)?.try_into().map_err(|_| "short integer")?).to_string(),
            100 | 118 => {
                let n = self.u16()?;
                atom_text(&String::from_utf8_lossy(self.take(n)?))
            }
            115 | 119 => {
                let n = self.u8()?;
                atom_text(&String::from_utf8_lossy(self.take(n)?))
            }
            104 | 105 => {
                let n = if tag == 104 { self.u8()? } else { self.u32()? };
                let mut parts = Vec::new();
                for _ in 0..n {
                    parts.push(self.term(depth + 1)?);
                }
                format!("{{{}}}", parts.join(","))
            }
            106 => "[]".into(),
            107 => {
                let n = self.u16()?;
                let b = self.take(n)?;
                if printable(b) { format!("\"{}\"", String::from_utf8_lossy(b)) } else { format!("{:?}", b) }
            }
            108 => {
                let n = self.u32()?;
                let mut parts = Vec::new();
                for _ in 0..n {
                    parts.push(self.term(depth + 1)?);
                }
                let tail = self.term(depth + 1)?;
                if tail == "[]" { format!("[{}]", parts.join(",")) } else { format!("[{}|{tail}]", parts.join(",")) }
            }
            109 => {
                let n = self.u32()?;
                let b = self.take(n)?;
                if printable(b) {
                    format!("<<\"{}\">>", String::from_utf8_lossy(b))
                } else {
                    format!("<<{}>>", b.iter().map(u8::to_string).collect::<Vec<_>>().join(","))
                }
            }
            110 | 111 => {
                let n = if tag == 110 { self.u8()? } else { self.u32()? };
                let sign = self.u8()?;
                let digits = self.take(n)?;
                if n <= 16 {
                    let v = digits.iter().rev().fold(0u128, |acc, d| (acc << 8) | u128::from(*d));
                    format!("{}{v}", if sign == 1 { "-" } else { "" })
                } else {
                    format!("<big integer of {n} bytes>")
                }
            }
            70 => f64::from_be_bytes(self.take(8)?.try_into().map_err(|_| "short float")?).to_string(),
            116 => {
                let n = self.u32()?;
                let mut parts = Vec::new();
                for _ in 0..n {
                    let k = self.term(depth + 1)?;
                    let v = self.term(depth + 1)?;
                    parts.push(format!("{k} => {v}"));
                }
                format!("#{{{}}}", parts.join(","))
            }
            other => return Err(format!("unsupported term tag {other}")),
        })
    }
}

/// Render the external term format (`131`, then a term) as Erlang text.
pub fn render_term(data: &[u8]) -> Result<String, String> {
    let r = Reader::new(data);
    if r.u8(0) != Some(131) {
        return Err("no external-term-format version byte (131)".into());
    }
    if r.u8(1) == Some(80) {
        return Err("a compressed term; not decoded".into());
    }
    let mut e = Etf { r, pos: 1, budget: 200_000 };
    e.term(0)
}

/// Render `[{Key, Value}, ...]` into pairs. Falls back to the whole term when it isn't that shape.
fn proplist(data: &[u8]) -> Result<Vec<(String, String)>, String> {
    let r = Reader::new(data);
    if r.u8(0) != Some(131) || r.u8(1) == Some(80) {
        return Err("not a plain external term".into());
    }
    let mut e = Etf { r, pos: 1, budget: 200_000 };
    let tag = e.u8()?;
    if tag == 106 {
        return Ok(Vec::new());
    }
    if tag != 108 {
        let mut whole = Etf { r, pos: 1, budget: 200_000 };
        return Ok(vec![("(term)".into(), whole.term(0)?)]);
    }
    let n = e.u32()?;
    let mut out = Vec::new();
    for _ in 0..n.min(MAX_ENTRIES) {
        let start = e.pos;
        let item = e.term(1)?;
        // Split a `{Key,Value}` top-level tuple by re-reading: key is the first element.
        let mut p = Etf { r, pos: start, budget: 200_000 };
        let (key, value) = match (p.u8()?, p.u8()) {
            (104, Ok(2)) => {
                let k = p.term(2)?;
                let v = p.term(2)?;
                (k, v)
            }
            _ => ("(term)".into(), item),
        };
        out.push((key, value));
    }
    Ok(out)
}

fn hex(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        let _ = write!(s, "{x:02x}");
    }
    s
}

fn atom(atoms: &[String], idx: u32, issues: &mut Vec<String>) -> String {
    match (idx as usize).checked_sub(1).and_then(|i| atoms.get(i)) {
        Some(a) => a.clone(),
        None => {
            let note = format!("atom index {idx} is outside the atom table");
            if !issues.contains(&note) {
                issues.push(note);
            }
            format!("<atom#{idx}>")
        }
    }
}

fn parse_atoms(d: &[u8]) -> Result<Vec<String>, FormatError> {
    let r = Reader::new(d);
    let n = r.u32_be(0).ok_or_else(|| FormatError::Truncated("atom table".into()))? as i32;
    let n = n.unsigned_abs() as usize;
    if n > MAX_ATOMS {
        return Err(FormatError::TooLarge("atom table".into()));
    }
    let mut out = Vec::new();
    let mut p = 4;
    for _ in 0..n {
        let len = usize::from(r.u8(p).ok_or_else(|| FormatError::Truncated("atom table".into()))?);
        let s = r.slice(p + 1, len).ok_or_else(|| FormatError::Truncated("atom table".into()))?;
        out.push(String::from_utf8_lossy(s).into_owned());
        p += 1 + len;
    }
    Ok(out)
}

fn table<T>(d: &[u8], words: usize, mut f: impl FnMut(&[u32]) -> T) -> Result<Vec<T>, FormatError> {
    let r = Reader::new(d);
    let n = r.u32_be(0).ok_or_else(|| FormatError::Truncated("table".into()))? as usize;
    if n > MAX_ENTRIES || n.checked_mul(words * 4).and_then(|b| b.checked_add(4)).is_none_or(|b| b > d.len()) {
        return Err(FormatError::Malformed("a table's count doesn't fit its chunk".into()));
    }
    let mut out = Vec::with_capacity(n);
    for i in 0..n {
        let row: Vec<u32> = (0..words).filter_map(|w| r.u32_be(4 + (i * words + w) * 4)).collect();
        out.push(f(&row));
    }
    Ok(out)
}

/// Read a BEAM file.
pub fn parse(data: &[u8]) -> Result<Beam, FormatError> {
    let r = Reader::new(data);
    if r.slice(0, 4) != Some(b"FOR1") || r.slice(8, 4) != Some(b"BEAM") {
        return Err(FormatError::Unsupported("not a BEAM file (no FOR1 form of type BEAM); gzip-compressed BEAM files aren't read".into()));
    }
    let form = r.u32_be(4).ok_or_else(|| FormatError::Truncated("BEAM header".into()))? as usize;
    let end = form.checked_add(8).filter(|e| *e <= data.len()).ok_or_else(|| FormatError::Truncated("the BEAM form is longer than the file".into()))?;
    let mut chunks = Vec::new();
    let mut bodies: Vec<(String, &[u8])> = Vec::new();
    let mut p = 12usize;
    while p + 8 <= end {
        if chunks.len() >= MAX_CHUNKS {
            return Err(FormatError::TooLarge("more chunks than the reader's limit".into()));
        }
        let id = String::from_utf8_lossy(r.slice(p, 4).unwrap_or(&[])).into_owned();
        let size = r.u32_be(p + 4).unwrap_or(0) as usize;
        let body = r
            .slice(p + 8, size)
            .filter(|_| p + 8 + size <= end)
            .ok_or_else(|| FormatError::Malformed(format!("chunk {id:?} runs past the end of the form")))?;
        chunks.push(Chunk { id: id.clone(), offset: p + 8, size, sha256: hex(&sha2::Sha256::digest(body)) });
        bodies.push((id, body));
        p += 8 + size.next_multiple_of(4);
    }
    let find = |id: &str| bodies.iter().find(|(i, _)| i == id).map(|(_, b)| *b);
    let mut issues = Vec::new();
    let atoms_chunk = find("AtU8").or_else(|| find("Atom"));
    let atoms = match atoms_chunk.map(parse_atoms).transpose() {
        Ok(a) => a,
        Err(e) => {
            issues.push(format!("the atom table couldn't be read: {e}"));
            None
        }
    };
    let names = atoms.as_deref().unwrap_or(&[]);
    let functions = |id: &str, issues: &mut Vec<String>| -> Option<Vec<Function>> {
        let d = find(id)?;
        match table(d, 3, |w| (w.first().copied().unwrap_or(0), w.get(1).copied().unwrap_or(0), w.get(2).copied().unwrap_or(0))) {
            Ok(rows) => Some(rows.into_iter().map(|(n, arity, label)| Function { name: atom(names, n, issues), arity, label }).collect()),
            Err(e) => {
                issues.push(format!("{id}: {e}"));
                None
            }
        }
    };
    let exports = functions("ExpT", &mut issues);
    let locals = functions("LocT", &mut issues);
    let imports =
        find("ImpT").and_then(|d| match table(d, 3, |w| (w.first().copied().unwrap_or(0), w.get(1).copied().unwrap_or(0), w.get(2).copied().unwrap_or(0))) {
            Ok(rows) => Some(
                rows.into_iter()
                    .map(|(m, f, arity)| Import { module: atom(names, m, &mut issues), function: atom(names, f, &mut issues), arity })
                    .collect::<Vec<_>>(),
            ),
            Err(e) => {
                issues.push(format!("ImpT: {e}"));
                None
            }
        });
    let lambdas = find("FunT").and_then(|d| {
        match table(d, 6, |w| {
            let g = |i: usize| w.get(i).copied().unwrap_or(0);
            (g(0), g(1), g(2), g(3), g(4), g(5))
        }) {
            Ok(rows) => Some(
                rows.into_iter()
                    .map(|(f, arity, label, index, free_variables, old_unique)| Lambda {
                        function: atom(names, f, &mut issues),
                        arity,
                        label,
                        index,
                        free_variables,
                        old_unique,
                    })
                    .collect::<Vec<_>>(),
            ),
            Err(e) => {
                issues.push(format!("FunT: {e}"));
                None
            }
        }
    });
    let code = find("Code").and_then(|d| {
        let rd = Reader::new(d);
        let header_size = rd.u32_be(0)?;
        Some(CodeHeader {
            header_size,
            instruction_set: rd.u32_be(4)?,
            max_opcode: rd.u32_be(8)?,
            labels: rd.u32_be(12)?,
            functions: rd.u32_be(16)?,
            instruction_bytes: d.len().saturating_sub(4 + header_size as usize),
        })
    });
    let props = |id: &str, issues: &mut Vec<String>| -> Option<Vec<(String, String)>> {
        let d = find(id)?;
        match proplist(d) {
            Ok(v) => Some(v),
            Err(e) => {
                issues.push(format!("{id} isn't decoded: {e}"));
                None
            }
        }
    };
    let attributes = props("Attr", &mut issues);
    let compile_info = props("CInf", &mut issues);
    let literals = find("LitT").and_then(|d| {
        let rd = Reader::new(d);
        let declared = rd.u32_be(0)?;
        let packed = d.get(4..)?;
        let inflated = if declared == 0 {
            None
        } else if declared as usize > MAX_LITERAL_BYTES {
            issues.push("the literal table is declared larger than the reader's limit and was not inflated".into());
            None
        } else {
            match miniz_oxide::inflate::decompress_to_vec_zlib_with_limit(packed, declared as usize) {
                Ok(v) => Some(v),
                Err(_) => {
                    issues.push("the literal table didn't inflate".into());
                    None
                }
            }
        };
        let count = inflated.as_ref().and_then(|v| Reader::new(v).u32_be(0));
        Some(Literals { count, declared_uncompressed_size: declared, inflated_size: inflated.as_ref().map(Vec::len), stored_size: packed.len() })
    });
    let module = names.first().cloned();
    Ok(Beam { form_size: form, chunks, module, atoms, exports, locals, imports, lambdas, code, attributes, compile_info, literals, issues })
}

#[cfg(test)]
pub(crate) mod build {
    pub fn chunk(id: &[u8; 4], body: &[u8]) -> Vec<u8> {
        let mut v = id.to_vec();
        v.extend((body.len() as u32).to_be_bytes());
        v.extend(body);
        while !v.len().is_multiple_of(4) {
            v.push(0);
        }
        v
    }

    pub fn beam(chunks: &[Vec<u8>]) -> Vec<u8> {
        let body: Vec<u8> = chunks.concat();
        let mut v = b"FOR1".to_vec();
        v.extend(((body.len() + 4) as u32).to_be_bytes());
        v.extend(b"BEAM");
        v.extend(body);
        v
    }

    pub fn atoms(names: &[&str]) -> Vec<u8> {
        let mut v = (names.len() as u32).to_be_bytes().to_vec();
        for n in names {
            v.push(n.len() as u8);
            v.extend(n.as_bytes());
        }
        chunk(b"AtU8", &v)
    }

    pub fn words(id: &[u8; 4], rows: &[&[u32]]) -> Vec<u8> {
        let mut v = (rows.len() as u32).to_be_bytes().to_vec();
        for r in rows {
            for w in *r {
                v.extend(w.to_be_bytes());
            }
        }
        chunk(id, &v)
    }

    /// `[{Key, [Value]}]` as an external term; keys and values are atoms.
    pub fn attr_term(pairs: &[(&str, &str)]) -> Vec<u8> {
        let atom = |s: &str| {
            let mut v = vec![119, s.len() as u8];
            v.extend(s.as_bytes());
            v
        };
        let mut v = vec![131, 108];
        v.extend((pairs.len() as u32).to_be_bytes());
        for (k, val) in pairs {
            v.extend([104, 2]);
            v.extend(atom(k));
            v.extend([108, 0, 0, 0, 1]);
            v.extend(atom(val));
            v.push(106);
        }
        v.push(106);
        v
    }
}

#[cfg(test)]
mod tests {
    use super::build::*;
    use super::*;

    fn sample() -> Vec<u8> {
        let mut code = Vec::new();
        for w in [16u32, 0, 180, 5, 2] {
            code.extend(w.to_be_bytes());
        }
        code.extend([1u8; 12]);
        let mut lit = Vec::new();
        lit.extend(1u32.to_be_bytes());
        lit.extend(3u32.to_be_bytes());
        lit.extend([131, 97, 5]);
        let mut litt = (lit.len() as u32).to_be_bytes().to_vec();
        litt.extend(miniz_oxide::deflate::compress_to_vec_zlib(&lit, 6));
        beam(&[
            atoms(&["demo", "run", "erlang", "display"]),
            words(b"ExpT", &[&[2, 0, 4], &[2, 1, 7]]),
            words(b"ImpT", &[&[3, 4, 1]]),
            chunk(b"Code", &code),
            chunk(b"Attr", &attr_term(&[("vsn", "ok")])),
            chunk(b"CInf", &attr_term(&[("version", "x")])),
            chunk(b"LitT", &litt),
        ])
    }

    #[test]
    fn tables_attributes_and_literal_size_are_read() {
        let b = parse(&sample()).unwrap();
        assert_eq!(b.module.as_deref(), Some("demo"));
        let ex = b.exports.unwrap();
        // The same name with different arities stays as two entries.
        assert_eq!(ex.len(), 2);
        assert!(ex.iter().all(|f| f.name == "run") && ex[0].arity != ex[1].arity);
        assert_eq!(b.imports.unwrap()[0].function, "display");
        assert_eq!(b.code.unwrap().functions, 2);
        assert_eq!(b.attributes.unwrap()[0].0, "vsn");
        assert_eq!(b.literals.unwrap().count, Some(1));
        assert!(b.lambdas.is_none() && b.locals.is_none(), "absent chunks are None, not empty");
        assert!(b.issues.is_empty());
    }

    #[test]
    fn a_bad_atom_index_is_reported_and_damage_fails() {
        let bad = beam(&[atoms(&["m"]), words(b"ExpT", &[&[9, 0, 1]])]);
        let b = parse(&bad).unwrap();
        assert!(b.issues.iter().any(|i| i.contains("atom index 9")));
        let good = sample();
        assert!(parse(&good[..good.len() - 5]).is_err());
        assert!(parse(b"FOR1\0\0\0\x04BEAM").is_ok());
        assert!(parse(b"nope").is_err());
    }
}
