//! Native methods declared in an APK's DEX files, matched against what its `lib/<abi>/*.so`
//! libraries offer to the Java VM: exported `Java_*` symbols (looked up by the JNI naming rules,
//! which are public) and static `RegisterNatives` tables (arrays of name, signature and function
//! pointer found by scanning the library's data).
//!
//! A match is a candidate only: it shows the library offers a function with the right name, not
//! that the VM binds it at run time, that no other library wins, or that the class is the one the
//! registration call names (a registration table doesn't say which class it is for). Registration
//! calls built from computed strings are invisible to the scan.

use crate::binary::{self, Format};
use crate::{FormatError, dex, zip};
use serde::Serialize;
use std::collections::{BTreeMap, HashMap};

const MAX_LIBS: usize = 512;
const MAX_LIB_BYTES: u64 = 256 << 20;
const MAX_DEX_BYTES: u64 = 256 << 20;
const MAX_REGISTRATIONS: usize = 100_000;
const ACC_NATIVE: u32 = 0x100;

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Native {
    pub dex: String,
    /// Java-style name: `com.example.Foo`.
    pub class: String,
    pub method: String,
    /// JNI descriptor: `(ILjava/lang/String;)V`.
    pub descriptor: String,
}

/// JNI name mangling for one string (the JNI specification's rules).
pub fn mangle(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars() {
        match c {
            'a'..='z' | 'A'..='Z' | '0'..='9' => out.push(c),
            '_' => out.push_str("_1"),
            ';' => out.push_str("_2"),
            '[' => out.push_str("_3"),
            '/' | '.' => out.push('_'),
            other => {
                let mut buf = [0u16; 2];
                for u in other.encode_utf16(&mut buf) {
                    out.push_str(&format!("_0{u:04x}"));
                }
            }
        }
    }
    out
}

/// `Java_<class>_<method>`.
pub fn short_symbol(class: &str, method: &str) -> String {
    format!("Java_{}_{}", mangle(class), mangle(method))
}

/// The overloaded form: the short name plus `__` and the mangled parameter descriptors.
pub fn long_symbol(class: &str, method: &str, descriptor: &str) -> String {
    let args = descriptor.strip_prefix('(').and_then(|d| d.split(')').next()).unwrap_or("");
    format!("{}__{}", short_symbol(class, method), mangle(args))
}

/// The methods a DEX file declares `native`.
pub fn natives_in_dex(name: &str, bytes: &[u8]) -> Result<Vec<Native>, FormatError> {
    let d = dex::parse(bytes)?;
    let mut out = Vec::new();
    for c in &d.classes {
        let class = dex::java_name(&d.class_name(c));
        let cd = d.class_data(c);
        for m in cd.direct_methods.iter().chain(&cd.virtual_methods).filter(|m| m.access & ACC_NATIVE != 0) {
            let proto = d.methods.get(m.method_idx as usize).map(|id| d.proto_desc(u32::from(id.type_or_proto))).unwrap_or_default();
            out.push(Native { dex: name.to_string(), class: class.clone(), method: d.method_name(m.method_idx).to_string(), descriptor: proto });
        }
    }
    Ok(out)
}

#[derive(Debug, Clone, Serialize)]
pub struct Registration {
    pub name: String,
    pub signature: String,
    pub function_address: String,
    pub table_slot_address: String,
    /// `in-place` (the pointer is stored in the file) or `relative-relocation` (taken from the
    /// loader's relocation addend).
    pub pointer_source: &'static str,
}

#[derive(Debug, Clone)]
pub struct LibraryScan {
    pub java_exports: Vec<(String, u64)>,
    pub jni_on_load: Option<u64>,
    pub registrations: Vec<Registration>,
    pub notes: Vec<String>,
}

fn valid_method_name(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= 256
        && n.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '$' | '<' | '>'))
        && !n.starts_with(|c: char| c.is_ascii_digit())
}

/// A JNI method descriptor: `(` types `)` type.
pub fn valid_descriptor(d: &str) -> bool {
    fn one(b: &[u8], mut i: usize, allow_void: bool) -> Option<usize> {
        while b.get(i) == Some(&b'[') {
            i += 1;
        }
        match b.get(i)? {
            b'B' | b'C' | b'D' | b'F' | b'I' | b'J' | b'S' | b'Z' => Some(i + 1),
            b'V' if allow_void && (i == 0 || b.get(i - 1) != Some(&b'[')) => Some(i + 1),
            b'L' => {
                let end = b.get(i..)?.iter().position(|&c| c == b';')? + i;
                (end > i + 1).then_some(end + 1)
            }
            _ => None,
        }
    }
    let b = d.as_bytes();
    if b.first() != Some(&b'(') {
        return false;
    }
    let mut i = 1;
    while b.get(i) != Some(&b')') {
        match one(b, i, false) {
            Some(n) => i = n,
            None => return false,
        }
    }
    one(b, i + 1, true).is_some_and(|end| end == b.len())
}

/// Look inside one ELF library.
pub fn scan_library(data: &[u8]) -> Result<LibraryScan, FormatError> {
    let bin = binary::parse_binary(data)?;
    if bin.format != Format::Elf {
        return Err(FormatError::Unsupported("not an ELF library".into()));
    }
    let mut notes = Vec::new();
    let java_exports: Vec<(String, u64)> = bin.exports.iter().filter(|e| e.name.starts_with("Java_")).map(|e| (e.name.clone(), e.addr)).collect();
    let jni_on_load = bin.exports.iter().find(|e| e.name == "JNI_OnLoad").map(|e| e.addr);
    let ptr = usize::from(bin.bits / 8);
    if ptr != 4 && ptr != 8 {
        return Err(FormatError::Unsupported("unexpected pointer size".into()));
    }
    let relative: HashMap<u64, i64> = bin.relocations.iter().filter(|r| r.kind.contains("RELATIVE") && r.addend != 0).map(|r| (r.addr, r.addend)).collect();
    if bin.relocation_count > bin.relocations.len() {
        notes.push("The relocation list was cut short by a limit, so registration pointers set by later relocations may be missed.".into());
    }
    let to_off = |va: u64| -> Option<usize> {
        let s = bin.sections.iter().find(|s| s.alloc && s.file_offset.is_some() && va >= s.addr && va - s.addr < s.file_size)?;
        usize::try_from(s.file_offset?.checked_add(va - s.addr)?).ok()
    };
    let word = |off: usize| -> Option<u64> {
        let b = data.get(off..off.checked_add(ptr)?)?;
        let mut v = [0u8; 8];
        if bin.little_endian {
            v.get_mut(..ptr)?.copy_from_slice(b);
            Some(u64::from_le_bytes(v))
        } else {
            v.get_mut(8 - ptr..)?.copy_from_slice(b);
            Some(u64::from_be_bytes(v))
        }
    };
    let slot = |va: u64, off: usize| -> Option<(u64, &'static str)> {
        match relative.get(&va) {
            Some(a) => Some((*a as u64, "relative-relocation")),
            None => word(off).filter(|v| *v != 0).map(|v| (v, "in-place")),
        }
    };
    let cstr = |va: u64| -> Option<String> {
        let off = to_off(va)?;
        let rest = data.get(off..)?;
        let rest = rest.get(..rest.len().min(1024))?;
        let end = rest.iter().position(|&b| b == 0)?;
        std::str::from_utf8(rest.get(..end)?).ok().map(str::to_string)
    };
    let is_code = |va: u64| bin.sections.iter().any(|s| s.exec && s.alloc && (va & !1) >= s.addr && (va & !1) - s.addr < s.size);
    let mut registrations: Vec<Registration> = Vec::new();
    'sections: for s in bin.sections.iter().filter(|s| s.alloc && !s.exec && s.file_offset.is_some() && s.file_size >= (ptr * 3) as u64) {
        let (Some(start), Ok(len)) = (s.file_offset.and_then(|o| usize::try_from(o).ok()), usize::try_from(s.file_size.min(MAX_LIB_BYTES))) else { continue };
        let mut k = 0usize;
        while k + ptr * 3 <= len {
            let va = s.addr + k as u64;
            let off = start + k;
            if let (Some((n, src)), Some((sg, _)), Some((f, _))) = (slot(va, off), slot(va + ptr as u64, off + ptr), slot(va + 2 * ptr as u64, off + 2 * ptr))
                && is_code(f)
                && let (Some(name), Some(sig)) = (cstr(n), cstr(sg))
                && valid_method_name(&name)
                && valid_descriptor(&sig)
            {
                if registrations.len() >= MAX_REGISTRATIONS {
                    notes.push("Stopped at the registration limit.".into());
                    break 'sections;
                }
                registrations.push(Registration {
                    name,
                    signature: sig,
                    function_address: format!("{f:#x}"),
                    table_slot_address: format!("{va:#x}"),
                    pointer_source: src,
                });
                k += ptr * 3;
                continue;
            }
            k += ptr;
        }
    }
    Ok(LibraryScan { java_exports, jni_on_load, registrations, notes })
}

#[derive(Debug, Clone, Serialize)]
pub struct Library {
    pub path: String,
    pub abi: String,
    pub size: u64,
    pub sha256: Option<String>,
    pub java_exports: usize,
    pub has_jni_on_load: bool,
    pub registrations: usize,
    pub error: Option<String>,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Binding {
    pub class: String,
    pub method: String,
    pub descriptor: String,
    pub dex: String,
    pub library: String,
    pub abi: String,
    /// `short-name`, `long-name` or `registration-table`.
    pub kind: &'static str,
    pub symbol: Option<String>,
    pub address: String,
    /// True when exactly one declared native could own this symbol or registration. For a
    /// registration (which doesn't name a class), false means other classes declare the same
    /// method name and descriptor.
    pub unique_declaration: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct UnmatchedExport {
    pub library: String,
    pub abi: String,
    pub symbol: String,
    pub address: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct UnmatchedRegistration {
    pub library: String,
    pub abi: String,
    pub name: String,
    pub signature: String,
    pub function_address: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub declarations: Vec<Native>,
    pub libraries: Vec<Library>,
    pub bindings: Vec<Binding>,
    /// Declared natives no library offers by symbol or table.
    pub unmatched_declarations: Vec<Native>,
    pub unmatched_exports: Vec<UnmatchedExport>,
    pub unmatched_registrations: Vec<UnmatchedRegistration>,
    pub issues: Vec<String>,
}

fn abi_of(path: &str) -> Option<&str> {
    let mut parts = path.split('/');
    (parts.next() == Some("lib")).then_some(())?;
    let abi = parts.next()?;
    (parts.next().is_some_and(|f| f.ends_with(".so")) && parts.next().is_none()).then_some(abi)
}

/// Match an APK's declared natives against its libraries.
pub fn analyze(apk: &[u8]) -> Result<Report, FormatError> {
    if !zip::looks_like_zip(apk) {
        return Err(FormatError::Unsupported("not a ZIP-based package (APK)".into()));
    }
    let z = zip::parse(apk, 500_000).map_err(|e| FormatError::Malformed(e.to_string()))?;
    let mut issues = Vec::new();
    let mut declarations: Vec<Native> = Vec::new();
    for e in z.entries.iter().filter(|e| !e.is_dir && !e.name.contains('/') && e.name.starts_with("classes") && e.name.ends_with(".dex")) {
        match zip::read_entry(apk, e, MAX_DEX_BYTES).map_err(|x| x.to_string()).and_then(|b| natives_in_dex(&e.name, &b).map_err(|x| x.to_string())) {
            Ok(mut n) => declarations.append(&mut n),
            Err(err) => issues.push(format!("{}: {err}", e.name)),
        }
    }
    let mut libraries = Vec::new();
    let mut scans: Vec<(usize, LibraryScan)> = Vec::new();
    for e in z.entries.iter().filter(|e| !e.is_dir && abi_of(&e.name).is_some()).take(MAX_LIBS) {
        let abi = abi_of(&e.name).unwrap_or("").to_string();
        let mut lib = Library {
            path: e.name.clone(),
            abi,
            size: e.uncompressed_size,
            sha256: None,
            java_exports: 0,
            has_jni_on_load: false,
            registrations: 0,
            error: None,
            notes: vec![],
        };
        if e.encrypted {
            lib.error = Some("encrypted member, not read".into());
        } else {
            match zip::read_entry(apk, e, MAX_LIB_BYTES) {
                Ok(bytes) => {
                    use sha2::Digest as _;
                    lib.sha256 = Some(sha2::Sha256::digest(&bytes).iter().map(|b| format!("{b:02x}")).collect());
                    match scan_library(&bytes) {
                        Ok(s) => {
                            lib.java_exports = s.java_exports.len();
                            lib.has_jni_on_load = s.jni_on_load.is_some();
                            lib.registrations = s.registrations.len();
                            lib.notes = s.notes.clone();
                            scans.push((libraries.len(), s));
                        }
                        Err(err) => lib.error = Some(err.to_string()),
                    }
                }
                Err(err) => lib.error = Some(err.to_string()),
            }
        }
        libraries.push(lib);
    }
    let mut bound = vec![false; declarations.len()];
    let mut bindings = Vec::new();
    let mut unmatched_exports = Vec::new();
    let mut unmatched_registrations = Vec::new();
    // Symbol name to the declarations it could mean.
    let mut by_symbol: BTreeMap<String, Vec<(usize, &'static str)>> = BTreeMap::new();
    for (i, n) in declarations.iter().enumerate() {
        by_symbol.entry(short_symbol(&n.class, &n.method)).or_default().push((i, "short-name"));
        by_symbol.entry(long_symbol(&n.class, &n.method, &n.descriptor)).or_default().push((i, "long-name"));
    }
    for (li, scan) in &scans {
        let lib = &libraries[*li];
        for (sym, addr) in &scan.java_exports {
            match by_symbol.get(sym) {
                Some(cands) => {
                    for (di, kind) in cands {
                        bound[*di] = true;
                        let d = &declarations[*di];
                        bindings.push(Binding {
                            class: d.class.clone(),
                            method: d.method.clone(),
                            descriptor: d.descriptor.clone(),
                            dex: d.dex.clone(),
                            library: lib.path.clone(),
                            abi: lib.abi.clone(),
                            kind,
                            symbol: Some(sym.clone()),
                            address: format!("{addr:#x}"),
                            unique_declaration: cands.len() == 1,
                        });
                    }
                }
                None => unmatched_exports.push(UnmatchedExport {
                    library: lib.path.clone(),
                    abi: lib.abi.clone(),
                    symbol: sym.clone(),
                    address: format!("{addr:#x}"),
                }),
            }
        }
        for r in &scan.registrations {
            let cands: Vec<usize> =
                declarations.iter().enumerate().filter(|(_, d)| d.method == r.name && d.descriptor == r.signature).map(|(i, _)| i).collect();
            if cands.is_empty() {
                unmatched_registrations.push(UnmatchedRegistration {
                    library: lib.path.clone(),
                    abi: lib.abi.clone(),
                    name: r.name.clone(),
                    signature: r.signature.clone(),
                    function_address: r.function_address.clone(),
                });
            }
            for di in &cands {
                bound[*di] = true;
                let d = &declarations[*di];
                bindings.push(Binding {
                    class: d.class.clone(),
                    method: d.method.clone(),
                    descriptor: d.descriptor.clone(),
                    dex: d.dex.clone(),
                    library: lib.path.clone(),
                    abi: lib.abi.clone(),
                    kind: "registration-table",
                    symbol: None,
                    address: r.function_address.clone(),
                    unique_declaration: cands.len() == 1,
                });
            }
        }
    }
    let unmatched_declarations = declarations.iter().zip(&bound).filter(|(_, b)| !**b).map(|(d, _)| d.clone()).collect();
    if declarations.is_empty() {
        issues.push("No DEX file in this package declares a native method.".into());
    }
    if libraries.is_empty() {
        issues.push("The package has no lib/<abi>/*.so library.".into());
    }
    Ok(Report { declarations, libraries, bindings, unmatched_declarations, unmatched_exports, unmatched_registrations, issues })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_follow_the_jni_mangling_rules() {
        assert_eq!(short_symbol("com.example.Foo_Bar", "do_it"), "Java_com_example_Foo_1Bar_do_1it");
        assert_eq!(long_symbol("a.B", "f", "(I[Ljava/lang/String;)V"), "Java_a_B_f__I_3Ljava_lang_String_2");
        assert_eq!(mangle("Inner$X"), "Inner_00024X");
    }

    #[test]
    fn declarations_are_matched_per_library_and_the_rest_is_listed_on_each_side() {
        let r = analyze(&craft_anything_testkit::jni::jni_apk()).unwrap();
        assert_eq!(r.declarations.len(), 5);
        assert_eq!(r.libraries.len(), 2);
        assert!(r.libraries.iter().all(|l| l.error.is_none() && l.has_jni_on_load));
        let of = |lib: &str, method: &str| r.bindings.iter().filter(|b| b.library.contains(lib) && b.method == method).collect::<Vec<_>>();
        assert_eq!(of("arm64", "add")[0].kind, "short-name");
        assert_eq!(of("x86_64", "add").len(), 1, "the same method is bound once per ABI");
        // hello(I) is found by its long name only; hello() is not claimed by that symbol.
        let hello = of("arm64", "hello");
        assert_eq!(hello.len(), 1);
        assert_eq!(hello[0].descriptor, "(I)V");
        assert_eq!(hello[0].kind, "long-name");
        assert_eq!(of("arm64", "registered")[0].kind, "registration-table");
        let missing: Vec<&str> = r.unmatched_declarations.iter().map(|d| d.method.as_str()).collect();
        assert!(missing.contains(&"orphan") && missing.contains(&"hello"), "{missing:?}");
        assert!(!missing.contains(&"add"));
        assert_eq!(r.unmatched_exports.len(), 1);
        assert!(r.unmatched_exports[0].symbol.ends_with("Gone_stale"));
        assert_eq!(r.unmatched_registrations.len(), 1);
        assert_eq!(r.unmatched_registrations[0].name, "unrelated");
    }

    #[test]
    fn a_package_without_native_code_says_so() {
        let r = analyze(&craft_anything_testkit::electron::zip_stored(&[("a.txt", b"x")])).unwrap();
        assert!(r.declarations.is_empty() && r.libraries.is_empty() && r.issues.len() == 2);
        assert!(analyze(b"not a zip").is_err());
    }

    #[test]
    fn descriptors_are_validated() {
        for ok in ["()V", "(I)I", "(Ljava/lang/String;[I)[Ljava/lang/Object;", "(JD)Z"] {
            assert!(valid_descriptor(ok), "{ok}");
        }
        for bad in ["", "V", "(V)V", "(I", "(I)", "(Lfoo)V", "()[V", "(I)II"] {
            assert!(!valid_descriptor(bad), "{bad}");
        }
    }
}
