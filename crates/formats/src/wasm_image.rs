//! A WebAssembly module read as a program image: the linear memory its active data segments build,
//! the function table its active element segments fill, and the function names of its `name`
//! custom section when it has one. Nothing runs; the module's code is not read.
//!
//! This is what a loader does before the first instruction, minus anything the host decides:
//!
//! - A data or element segment's offset is an `i32.const`, or a `global.get` of a defined global
//!   whose initial value is an `i32.const`, or of the imported global `tableBase`, which the loader
//!   Unity shipped with older WebGL builds sets to 0 when the embedding gives none (its framework
//!   script does exactly that). Any other imported global, a 64-bit offset, or a segment of another
//!   memory or table refuses the module and names the reason: guessing an offset would put data at
//!   the wrong address.
//! - Memory starts as zeros and segments are applied in order, a later one over an earlier one.
//!   Passive segments need code to run and are not applied.
//! - A call through the table takes a table index; [`WasmImage::function_index`] resolves it to the
//!   function index. A table slot no segment fills is empty.

use crate::FormatError;
use std::collections::HashMap;

/// Largest linear memory built (the highest end of any active data segment).
pub const MAX_MEMORY: u64 = 1 << 30;
/// Largest function table built, in entries.
pub const MAX_TABLE: u64 = 16 << 20;
/// Most types, functions and function names kept.
const MAX_ITEMS: usize = 4 << 20;
/// Most bytes of value types kept for all types together.
const MAX_VALUE_TYPES: usize = 32 << 20;
/// Most `dynCall_` exports read, and longest export name looked at.
const MAX_DYNAMIC_CALLS: usize = 1 << 16;
/// Longest function name kept.
const MAX_NAME_LEN: usize = 4096;

/// The readable parts of a module, as a loader would set them up.
#[derive(Debug, Default)]
pub struct WasmImage {
    /// Linear memory 0 as the data segments leave it, up to the end of the highest one.
    pub memory: Vec<u8>,
    /// Function table 0: table index to function index; `None` where no segment put a function.
    pub table: Vec<Option<u32>>,
    /// Functions the module imports; they take the first function indexes.
    pub imported_functions: u32,
    /// Imported plus defined functions.
    pub function_count: u32,
    /// Names from the `name` custom section, by function index (empty when there is none).
    pub function_names: HashMap<u32, String>,
    /// True when an element segment starts at the imported global `tableBase`: the layout of the
    /// older toolchain (Unity 2019 and before), which keeps one function table per signature in
    /// that table, so a function pointer is an index inside its signature's part, not into the
    /// whole table.
    pub per_signature_tables: bool,
    /// What was left out or assumed, in words.
    pub notes: Vec<String>,
    /// The exported `dynCall_<signature>` functions of the older toolchain, by their export name:
    /// each calls through the function table with an index folded into that signature's part of it.
    pub dynamic_calls: HashMap<String, DynamicCall>,
    /// Type index of each function, imported first.
    function_types: Vec<u32>,
    /// (parameters, results) of each type; `None` for a type that isn't a plain function type.
    types: Vec<Option<(u32, u32)>>,
    /// Each type's value types (parameters then results) as ranges of `value_types`.
    type_ranges: Vec<(u32, u32, u32)>,
    /// The value type bytes (0x7f i32, 0x7e i64, 0x7d f32, 0x7c f64) of every type, one after another.
    value_types: Vec<u8>,
}

/// What the older toolchain's `dynCall_<signature>(index, arguments...)` does: call table entry
/// `(index & mask) + base` through the function type `call_type`. The shape is one the toolchain
/// always emits, and nothing else is accepted (see `dynamic_call`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DynamicCall {
    /// Table index of the first entry of this signature's part of the table.
    pub base: u32,
    /// The index is masked with this before the base is added (the part's size minus one).
    pub mask: u32,
    /// The type index the call goes through.
    pub call_type: u32,
}

/// A cursor over one section's bytes.
struct Cur<'a> {
    data: &'a [u8],
    at: usize,
}

type R<T> = Result<T, FormatError>;

fn cut<T>() -> R<T> {
    Err(FormatError::Truncated("a section of the WebAssembly module ends early".into()))
}

impl<'a> Cur<'a> {
    fn u8(&mut self) -> R<u8> {
        let b = self.data.get(self.at).copied();
        self.at += 1;
        b.map_or_else(cut, Ok)
    }

    fn bytes(&mut self, n: usize) -> R<&'a [u8]> {
        let end = self.at.checked_add(n);
        let got = end.and_then(|e| self.data.get(self.at..e));
        self.at = end.unwrap_or(usize::MAX);
        got.map_or_else(cut, Ok)
    }

    /// An unsigned LEB128 of at most 64 bits.
    fn leb(&mut self) -> R<u64> {
        let (mut value, mut shift) = (0u64, 0u32);
        loop {
            let b = self.u8()?;
            if shift >= 64 {
                return Err(FormatError::Malformed("a LEB128 number is too long".into()));
            }
            value |= u64::from(b & 0x7f) << shift;
            shift += 7;
            if b & 0x80 == 0 {
                return Ok(value);
            }
        }
    }

    fn u32(&mut self) -> R<u32> {
        u32::try_from(self.leb()?).map_err(|_| FormatError::Malformed("a number doesn't fit 32 bits".into()))
    }

    /// A signed LEB128 of at most 64 bits.
    fn sleb(&mut self) -> R<i64> {
        let (mut value, mut shift) = (0i64, 0u32);
        loop {
            let b = self.u8()?;
            if shift >= 64 {
                return Err(FormatError::Malformed("a LEB128 number is too long".into()));
            }
            value |= i64::from(b & 0x7f) << shift;
            shift += 7;
            if b & 0x80 == 0 {
                if shift < 64 && b & 0x40 != 0 {
                    value |= -1i64 << shift;
                }
                return Ok(value);
            }
        }
    }

    fn name(&mut self) -> R<String> {
        let n = self.u32()? as usize;
        Ok(String::from_utf8_lossy(self.bytes(n)?).into_owned())
    }

    /// A count that has to fit in what is left (every item takes at least `each` bytes).
    fn count(&mut self, each: usize) -> R<usize> {
        let n = self.u32()? as usize;
        if n.saturating_mul(each) > self.data.len().saturating_sub(self.at) {
            return Err(FormatError::Malformed("a section counts more items than it holds".into()));
        }
        Ok(n)
    }

    /// A limits record's minimum (the maximum is skipped).
    fn limits(&mut self) -> R<u64> {
        let flags = self.u32()?;
        let min = self.leb()?;
        if flags & 1 != 0 {
            self.leb()?;
        }
        Ok(min)
    }
}

/// What a constant expression evaluates to.
enum Value {
    Const(i64),
    Global(u32),
    /// `ref.func f`
    Function(u32),
    /// `ref.null` or something that isn't a constant this reader follows.
    Other,
}

/// Read a constant expression, up to and including its `end`.
fn expr(c: &mut Cur<'_>) -> R<Value> {
    let mut value = Value::Other;
    for _ in 0..16 {
        match c.u8()? {
            0x0b => return Ok(value),
            0x41 => value = Value::Const(i64::from(c.sleb()? as i32)),
            0x42 => value = Value::Const(c.sleb()?),
            0x23 => value = Value::Global(c.u32()?),
            0xd2 => value = Value::Function(c.u32()?),
            0xd0 => {
                c.u8()?;
                value = Value::Other;
            }
            0x43 => {
                c.bytes(4)?;
            }
            0x44 => {
                c.bytes(8)?;
            }
            op => return Err(FormatError::Unsupported(format!("a constant expression uses the instruction {op:#x}, which isn't read"))),
        }
    }
    Err(FormatError::Malformed("a constant expression is too long".into()))
}

impl WasmImage {
    /// The function a table index calls, when a segment put one there.
    pub fn function_index(&self, table_index: u64) -> Option<u32> {
        self.table.get(usize::try_from(table_index).ok()?).copied().flatten()
    }

    /// True for a function the module defines (not one it imports).
    pub fn is_defined(&self, function: u32) -> bool {
        function >= self.imported_functions && function < self.function_count
    }

    /// (parameters, results) of a function's type.
    pub fn signature(&self, function: u32) -> Option<(u32, u32)> {
        let t = *self.function_types.get(usize::try_from(function).ok()?)?;
        self.types.get(usize::try_from(t).ok()?).copied().flatten()
    }

    /// The value types of a function: (parameters, results), each byte 0x7f (i32), 0x7e (i64),
    /// 0x7d (f32) or 0x7c (f64).
    pub fn signature_values(&self, function: u32) -> Option<(&[u8], &[u8])> {
        let t = *self.function_types.get(usize::try_from(function).ok()?)?;
        self.type_values(t)
    }

    /// The value types of a type: (parameters, results).
    pub fn type_values(&self, type_index: u32) -> Option<(&[u8], &[u8])> {
        let (start, params, results) = *self.type_ranges.get(usize::try_from(type_index).ok()?)?;
        if params == u32::MAX {
            return None;
        }
        let (start, params, results) = (start as usize, params as usize, results as usize);
        let all = self.value_types.get(start..start.checked_add(params)?.checked_add(results)?)?;
        Some(all.split_at(params))
    }

    /// Read a module. A module that isn't valid WebAssembly, or whose segments can't be placed, is
    /// an error saying why.
    pub fn read(data: &[u8]) -> R<Self> {
        if data.get(..4) != Some(b"\0asm") || data.get(4..8) != Some(&[1, 0, 0, 0]) {
            return Err(FormatError::Malformed("it isn't a version 1 WebAssembly module".into()));
        }
        let mut img = WasmImage::default();
        // Imported globals as (module, name); defined globals' constant values.
        let mut imported_globals: Vec<(String, String)> = Vec::new();
        let mut defined_globals: Vec<Option<i64>> = Vec::new();
        let mut defined_types: Vec<u32> = Vec::new();
        let mut dyn_exports: Vec<(String, u32)> = Vec::new();
        let mut segments = 0usize;
        let mut top = Cur { data, at: 8 };
        while top.at < data.len() {
            let id = top.u8()?;
            let size = top.u32()? as usize;
            let body = top.bytes(size)?;
            let mut c = Cur { data: body, at: 0 };
            match id {
                1 => {
                    for _ in 0..c.count(1)? {
                        if img.types.len() >= MAX_ITEMS {
                            return Err(FormatError::TooLarge("the module declares more types than are read".into()));
                        }
                        if c.u8()? != 0x60 {
                            img.notes.push("a type that isn't a plain function type ends the type list; later types are unknown".into());
                            break;
                        }
                        let params = c.count(1)?;
                        let start = img.value_types.len();
                        let pbytes = c.bytes(params)?;
                        let results = c.count(1)?;
                        let rbytes = c.bytes(results)?;
                        if img.value_types.len() + params + results <= MAX_VALUE_TYPES {
                            img.value_types.extend_from_slice(pbytes);
                            img.value_types.extend_from_slice(rbytes);
                            img.type_ranges.push((start as u32, params as u32, results as u32));
                        } else {
                            img.type_ranges.push((0, u32::MAX, 0));
                        }
                        img.types.push(Some((params as u32, results as u32)));
                    }
                }
                2 => {
                    for _ in 0..c.count(3)? {
                        let (module, name) = (c.name()?, c.name()?);
                        match c.u8()? {
                            0 => {
                                img.imported_functions = img.imported_functions.saturating_add(1);
                                img.function_types.push(c.u32()?);
                            }
                            1 => {
                                c.u8()?;
                                c.limits()?;
                            }
                            2 => {
                                c.limits()?;
                            }
                            3 => {
                                c.bytes(2)?;
                                imported_globals.push((module, name));
                            }
                            4 => {
                                c.u8()?;
                                c.u32()?;
                            }
                            other => return Err(FormatError::Malformed(format!("an import has the unknown kind {other}"))),
                        }
                    }
                }
                3 => {
                    for _ in 0..c.count(1)? {
                        if defined_types.len() >= MAX_ITEMS {
                            return Err(FormatError::TooLarge("the module defines more functions than are read".into()));
                        }
                        defined_types.push(c.u32()?);
                    }
                }
                7 => {
                    for _ in 0..c.count(3)? {
                        let name = c.name()?;
                        let kind = c.u8()?;
                        let index = c.u32()?;
                        if kind == 0 && name.starts_with("dynCall_") && dyn_exports.len() < MAX_DYNAMIC_CALLS {
                            dyn_exports.push((name, index));
                        }
                    }
                }
                10 => {
                    let count = c.count(1)?;
                    let wanted: HashMap<u32, usize> = dyn_exports.iter().enumerate().map(|(k, (_, f))| (*f, k)).collect();
                    for k in 0..count {
                        let size = c.u32()? as usize;
                        let body = c.bytes(size)?;
                        let Some(function) = u32::try_from(k).ok().and_then(|k| k.checked_add(img.imported_functions)) else { continue };
                        let Some(&which) = wanted.get(&function) else { continue };
                        let name = &dyn_exports[which].0;
                        if let Some(call) = dynamic_call(body, name.strip_prefix("dynCall_").unwrap_or_default()) {
                            img.dynamic_calls.insert(name.clone(), call);
                        }
                    }
                }
                6 => {
                    for _ in 0..c.count(3)? {
                        c.bytes(2)?;
                        defined_globals.push(match expr(&mut c)? {
                            Value::Const(v) => Some(v),
                            _ => None,
                        });
                    }
                }
                9 => {
                    for _ in 0..c.count(2)? {
                        let flags = c.u32()?;
                        let table = if flags & 3 == 2 { c.u32()? } else { 0 };
                        let active = flags & 1 == 0;
                        let base = if active { Some(expr(&mut c)?) } else { None };
                        // Flags 1, 2, 3 name an element kind or a reference type before the items.
                        if flags & 3 != 0 {
                            c.u8()?;
                        }
                        let by_expression = flags & 4 != 0;
                        let items = c.count(1)?;
                        let mut list = Vec::new();
                        for _ in 0..items.min(MAX_TABLE as usize) {
                            let item = if by_expression {
                                match expr(&mut c)? {
                                    Value::Function(f) => Some(f),
                                    _ => None,
                                }
                            } else {
                                Some(c.u32()?)
                            };
                            list.push(item);
                        }
                        let Some(base) = base.filter(|_| table == 0) else {
                            if active {
                                img.notes.push("an element segment of another table was not applied".into());
                            }
                            continue;
                        };
                        let (base, from_table_base) = offset(base, &imported_globals, &defined_globals, true)
                            .map_err(|why| FormatError::Unsupported(format!("an element segment: {why}")))?;
                        img.per_signature_tables |= from_table_base;
                        segments += 1;
                        let end = base
                            .checked_add(list.len() as u64)
                            .filter(|e| *e <= MAX_TABLE)
                            .ok_or_else(|| FormatError::TooLarge("an element segment reaches past the function table limit".into()))?;
                        let (base, end) = (base as usize, end as usize);
                        if img.table.len() < end {
                            img.table.resize(end, None);
                        }
                        if let Some(dst) = img.table.get_mut(base..end) {
                            dst.copy_from_slice(&list);
                        }
                    }
                }
                11 => {
                    for _ in 0..c.count(2)? {
                        let flags = c.u32()?;
                        let memory = if flags == 2 { c.u32()? } else { 0 };
                        let base = if flags & 1 == 0 { Some(expr(&mut c)?) } else { None };
                        let len = c.u32()? as usize;
                        let bytes = c.bytes(len)?;
                        let Some(base) = base else {
                            img.notes.push("a passive data segment was not applied".into());
                            continue;
                        };
                        if memory != 0 {
                            img.notes.push("a data segment of another memory was not applied".into());
                            continue;
                        }
                        let (base, _) = offset(base, &imported_globals, &defined_globals, false)
                            .map_err(|why| FormatError::Unsupported(format!("a data segment: {why}")))?;
                        let end = base
                            .checked_add(len as u64)
                            .filter(|e| *e <= MAX_MEMORY)
                            .ok_or_else(|| FormatError::TooLarge(format!("a data segment ends past {MAX_MEMORY} bytes of memory")))?;
                        let (base, end) = (base as usize, end as usize);
                        if img.memory.len() < end {
                            img.memory.resize(end, 0);
                        }
                        if let Some(dst) = img.memory.get_mut(base..end) {
                            dst.copy_from_slice(bytes);
                        }
                        segments += 1;
                    }
                }
                0 if c.name().is_ok_and(|n| n == "name") => read_names(&mut c, &mut img),
                _ => {}
            }
        }
        img.function_types.extend(defined_types);
        img.function_count = u32::try_from(img.function_types.len()).unwrap_or(u32::MAX);
        if segments == 0 {
            img.notes.push("the module has no active data or element segments".into());
        }
        Ok(img)
    }
}

/// A `dynCall_<signature>` function's body, when it is exactly what the older toolchain emits for
/// it, and nothing else. The signature's first letter is the result and the rest are the
/// arguments: `v` none, `i` an i32, `f` an f32, `d` an f64, `j` an i64. The exported function takes
/// the table index first and then each argument as JavaScript can pass it, so a float arrives as an
/// f64 and is demoted, and an i64 arrives as two i32 halves that are joined. The body is: no locals,
/// each argument in order, the index, `(index & mask) + base`, a call through table 0 (and, for an
/// `f` result, the promotion to f64; for a `j` result, the split of the i64 into the returned low
/// half and a global set to the high half), the end. A different shape (a different order, another
/// operation, trailing code) gives none.
fn dynamic_call(body: &[u8], signature: &str) -> Option<DynamicCall> {
    let mut c = Cur { data: body, at: 0 };
    let ok = |b: bool| b.then_some(());
    let mut letters = signature.chars();
    let result = letters.next()?;
    ok(matches!(result, 'v' | 'i' | 'f' | 'd' | 'j'))?;
    // An i64 result needs one i64 local to split the value into the two halves JavaScript sees.
    if result == 'j' {
        ok(c.leb().ok()? == 1 && c.leb().ok()? == 1 && c.u8().ok()? == 0x7e)?;
    } else {
        ok(c.leb().ok()? == 0)?;
    }
    let mut local = 1u32;
    for letter in letters {
        ok(c.u8().ok()? == 0x20 && c.u32().ok()? == local)?;
        local += 1;
        match letter {
            'i' | 'd' => {}
            'f' => ok(c.u8().ok()? == 0xb6)?,
            // lo extended, hi extended, shifted by 32, or-ed
            'j' => {
                ok(c.u8().ok()? == 0xad && c.u8().ok()? == 0x20 && c.u32().ok()? == local && c.u8().ok()? == 0xad)?;
                local += 1;
                ok(c.u8().ok()? == 0x42 && c.u8().ok()? == 0x20 && c.u8().ok()? == 0x86 && c.u8().ok()? == 0x84)?;
            }
            _ => return None,
        }
    }
    ok(c.u8().ok()? == 0x20 && c.u32().ok()? == 0)?;
    ok(c.u8().ok()? == 0x41)?;
    let mask = u32::try_from(c.sleb().ok()?).ok()?;
    ok(c.u8().ok()? == 0x71 && c.u8().ok()? == 0x41)?;
    let base = u32::try_from(c.sleb().ok()?).ok()?;
    ok(c.u8().ok()? == 0x6a && c.u8().ok()? == 0x11)?;
    let call_type = c.u32().ok()?;
    ok(c.u32().ok()? == 0)?;
    match result {
        'f' => ok(c.u8().ok()? == 0xbb)?,
        // tee the i64 into the local, hand its high half to a global (the host's second return
        // word), return its low half
        'j' => {
            ok(c.u8().ok()? == 0x22 && c.u32().ok()? == local)?;
            ok(c.u8().ok()? == 0x42 && c.u8().ok()? == 0x20 && c.u8().ok()? == 0x88 && c.u8().ok()? == 0xa7 && c.u8().ok()? == 0x24)?;
            c.u32().ok()?;
            ok(c.u8().ok()? == 0x20 && c.u32().ok()? == local && c.u8().ok()? == 0xa7)?;
        }
        _ => {}
    }
    ok(c.u8().ok()? == 0x0b && c.at == body.len())?;
    // The part's size is a power of two.
    ok(mask.checked_add(1).is_some_and(u32::is_power_of_two))?;
    Some(DynamicCall { base, mask, call_type })
}

/// The function names of a `name` section (its subsection 1), up to the first damage.
fn read_names(c: &mut Cur<'_>, img: &mut WasmImage) {
    while c.at < c.data.len() {
        let (Ok(id), Ok(size)) = (c.u8(), c.u32()) else { break };
        let Ok(body) = c.bytes(size as usize) else {
            img.notes.push("the name section is cut short".into());
            break;
        };
        if id != 1 {
            continue;
        }
        let mut s = Cur { data: body, at: 0 };
        let Ok(n) = s.count(2) else { break };
        for _ in 0..n {
            let (Ok(index), Ok(name)) = (s.u32(), s.name()) else {
                img.notes.push("the name section has a damaged function name; names read before it are kept".into());
                break;
            };
            if img.function_names.len() >= MAX_ITEMS {
                img.notes.push("more function names than are read; the rest were left out".into());
                break;
            }
            img.function_names.insert(index, name.chars().take(MAX_NAME_LEN).collect());
        }
    }
}

/// The value of a segment's offset expression.
/// The second value is true when it came from the imported global `tableBase`.
fn offset(value: Value, imported: &[(String, String)], defined: &[Option<i64>], table: bool) -> Result<(u64, bool), String> {
    match value {
        Value::Const(v) => {
            i32::try_from(v).map(|v| v as u32).or_else(|_| u32::try_from(v)).map(|v| (u64::from(v), false)).map_err(|_| "its offset doesn't fit 32 bits".into())
        }
        Value::Global(g) => {
            let i = usize::try_from(g).unwrap_or(usize::MAX);
            match imported.get(i) {
                Some((module, name)) if table && module == "env" && name == "tableBase" => Ok((0, true)),
                Some((module, name)) => Err(format!("its offset is the imported global {module}.{name}, whose value the host sets, so no address is assumed")),
                None => match i.checked_sub(imported.len()).and_then(|k| defined.get(k)).copied().flatten() {
                    Some(v) => Ok((u64::from(v as u32), false)),
                    None => Err("its offset is a global that isn't a constant".into()),
                },
            }
        }
        _ => Err("its offset isn't a 32-bit constant".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn leb(out: &mut Vec<u8>, mut v: u32) {
        loop {
            let b = (v & 0x7f) as u8;
            v >>= 7;
            out.push(b | if v == 0 { 0 } else { 0x80 });
            if v == 0 {
                break;
            }
        }
    }

    fn section(m: &mut Vec<u8>, id: u8, body: &[u8]) {
        m.push(id);
        leb(m, body.len() as u32);
        m.extend_from_slice(body);
    }

    /// Two imported functions, two defined ones, data at 1024 and (through a defined global) 2048,
    /// elements at table index 1 (and index 5 by the imported tableBase when `table_base`).
    fn module(table_base: bool, names: bool) -> Vec<u8> {
        let mut m = b"\0asm\x01\0\0\0".to_vec();
        // types: () -> (); (i32, i32) -> i32
        section(&mut m, 1, &[2, 0x60, 0, 0, 0x60, 2, 0x7f, 0x7f, 1, 0x7f]);
        let mut imports = vec![if table_base { 3 } else { 2 }];
        for n in *b"ab" {
            imports.extend_from_slice(&[3, b'e', b'n', b'v', 1, n, 0, 0]);
        }
        if table_base {
            imports.extend_from_slice(&[3, b'e', b'n', b'v', 9]);
            imports.extend_from_slice(b"tableBase");
            imports.extend_from_slice(&[3, 0x7f, 0]);
        }
        section(&mut m, 2, &imports);
        section(&mut m, 3, &[2, 0, 1]);
        section(&mut m, 4, &[1, 0x70, 0, 16]);
        section(&mut m, 5, &[1, 0, 1]);
        // one defined global: i32 const 2048
        section(&mut m, 6, &[1, 0x7f, 0, 0x41, 0x80, 0x10, 0x0b]);
        let base: &[u8] = if table_base { &[0x23, 0, 0x0b] } else { &[0x41, 1, 0x0b] };
        let mut elem = vec![if table_base { 2 } else { 1 }, 0];
        elem.extend_from_slice(base);
        elem.extend_from_slice(&[2, 2, 3]);
        if table_base {
            elem.extend_from_slice(&[0, 0x41, 5, 0x0b, 1, 0]);
        }
        section(&mut m, 9, &elem);
        section(&mut m, 10, &[2, 2, 0, 0x0b, 2, 0, 0x0b]);
        // data: at 1024 "AB", at global 1 (defined global index 1 = 2048 since tableBase is global 0) or global 0
        let global = if table_base { 1 } else { 0 };
        section(&mut m, 11, &[2, 0, 0x41, 0x80, 0x08, 0x0b, 2, b'A', b'B', 0, 0x23, global, 0x0b, 1, b'C']);
        if names {
            let mut name = vec![4, b'n', b'a', b'm', b'e', 1];
            let body = [2u8, 2, 4, b'M', b'a', b'i', b'n', 3, 3, b'f', b'o', b'o'];
            name.push(body.len() as u8);
            name.extend_from_slice(&body);
            section(&mut m, 0, &name);
        }
        m
    }

    #[test]
    fn data_builds_memory_and_elements_fill_the_table() {
        let img = WasmImage::read(&module(false, true)).unwrap();
        assert_eq!(img.memory.get(1024..1026), Some(&b"AB"[..]));
        assert_eq!(img.memory.get(2048), Some(&b'C'));
        assert_eq!(img.function_index(1), Some(2));
        assert_eq!(img.function_index(2), Some(3));
        assert_eq!(img.function_index(0), None);
        assert_eq!(img.function_index(1 << 40), None);
        assert_eq!((img.imported_functions, img.function_count), (2, 4));
        assert!(!img.is_defined(1) && img.is_defined(2) && !img.is_defined(4));
        assert_eq!(img.signature(2), Some((0, 0)));
        assert_eq!(img.signature(3), Some((2, 1)));
        assert_eq!(img.function_names.get(&2).map(String::as_str), Some("Main"));
        assert_eq!(img.function_names.get(&3).map(String::as_str), Some("foo"));
    }

    #[test]
    fn an_imported_table_base_counts_as_zero_and_other_imported_offsets_are_refused() {
        let img = WasmImage::read(&module(true, false)).unwrap();
        assert_eq!(img.function_index(0), Some(2));
        assert_eq!(img.function_index(1), Some(3));
        assert_eq!(img.function_index(5), Some(0));
        assert!(img.per_signature_tables && !WasmImage::read(&module(false, false)).unwrap().per_signature_tables);
        // The same module with the global named something else: its value is the host's to say.
        let mut other = module(true, false);
        let at = other.windows(9).position(|w| w == b"tableBase").unwrap();
        other[at..at + 9].copy_from_slice(b"tableBasf");
        assert!(matches!(WasmImage::read(&other), Err(FormatError::Unsupported(why)) if why.contains("tableBasf")));
    }

    #[test]
    fn a_data_segment_past_the_memory_limit_is_refused() {
        let mut m = b"\0asm\x01\0\0\0".to_vec();
        section(&mut m, 5, &[1, 0, 1]);
        // offset 0x7fffffff, one byte
        section(&mut m, 11, &[1, 0, 0x41, 0xff, 0xff, 0xff, 0xff, 0x07, 0x0b, 1, 7]);
        assert!(matches!(WasmImage::read(&m), Err(FormatError::TooLarge(_))));
    }

    #[test]
    fn damaged_modules_are_errors_and_never_panic() {
        let good = module(true, true);
        for n in 0..good.len() {
            let _ = WasmImage::read(&good[..n]);
        }
        for i in 0..good.len() {
            for v in [0u8, 0xff, 0x80, 0x7f] {
                let mut bad = good.clone();
                bad[i] = v;
                let _ = WasmImage::read(&bad);
            }
        }
        assert!(WasmImage::read(b"not wasm").is_err());
    }
}
