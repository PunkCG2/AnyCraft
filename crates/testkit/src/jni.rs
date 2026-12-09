//! JNI samples: a DEX with native methods, an ELF library offering some of them, and the APK
//! around both. Built in code; nothing here comes from a real application.

use crate::android::{ClassSpec, DexBuilder, MethodSpec};
use crate::electron::zip_stored;

const CLASS: &str = "Lcom/example/jni/Native;";
const STRING: &str = "Ljava/lang/String;";

/// `classes.dex` with `com.example.jni.Native`: native `add(II)I`, overloaded `hello()V` and
/// `hello(I)V`, `registered(String)V` and `orphan()V`, none with code.
pub fn jni_dex() -> Vec<u8> {
    let mut b = DexBuilder::default();
    let cls = b.ty(CLASS);
    let object = b.ty("Ljava/lang/Object;");
    let add = b.method(CLASS, "add", "I", &["I", "I"]);
    let hello = b.method(CLASS, "hello", "V", &[]);
    let hello_i = b.method(CLASS, "hello", "V", &["I"]);
    let registered = b.method(CLASS, "registered", "V", &[STRING]);
    let orphan = b.method(CLASS, "orphan", "V", &[]);
    let native = |method, access| MethodSpec { method, access, code: None };
    b.classes.push(ClassSpec {
        class: cls,
        access: 0x1,
        superclass: object,
        direct: vec![native(add, 0x109), native(hello, 0x109), native(hello_i, 0x109), native(registered, 0x109), native(orphan, 0x109)],
        ..ClassSpec::default()
    });
    b.build()
}

fn put(v: &mut Vec<u8>, off: usize, bytes: &[u8]) {
    if v.len() < off + bytes.len() {
        v.resize(off + bytes.len(), 0);
    }
    v[off..off + bytes.len()].copy_from_slice(bytes);
}

/// A little-endian ELF64 shared library (no program headers) whose `.dynsym` defines `JNI_OnLoad`
/// and each of `exports`, and whose `.data.rel.ro` holds one 24-byte (name, signature, function)
/// record per `registrations` entry, pointing into `.rodata` and `.text`. Virtual addresses equal
/// file offsets.
pub fn jni_elf64(exports: &[&str], registrations: &[(&str, &str)]) -> Vec<u8> {
    let funcs = 1 + exports.len() + registrations.len();
    let text_off = 0x40usize;
    let text_size = funcs * 8;
    let rodata_off = text_off + text_size;
    let mut rodata = Vec::new();
    let mut string_at = |s: &str| -> u64 {
        let va = (rodata_off + rodata.len()) as u64;
        rodata.extend(s.as_bytes());
        rodata.push(0);
        va
    };
    let reg_strings: Vec<(u64, u64)> = registrations.iter().map(|(n, s)| (string_at(n), string_at(s))).collect();
    let data_off = (rodata_off + rodata.len()).next_multiple_of(8);
    let data_size = registrations.len() * 24;
    let dynstr_off = data_off + data_size;
    let mut dynstr = vec![0u8];
    let mut names = vec!["JNI_OnLoad"];
    names.extend(exports.iter().copied());
    let name_offs: Vec<u32> = names
        .iter()
        .map(|n| {
            let o = dynstr.len() as u32;
            dynstr.extend(n.as_bytes());
            dynstr.push(0);
            o
        })
        .collect();
    let dynsym_off = (dynstr_off + dynstr.len()).next_multiple_of(8);
    let dynsym_size = (names.len() + 1) * 24;
    let shstr_off = dynsym_off + dynsym_size;
    let sec_names = ["", ".text", ".rodata", ".data.rel.ro", ".dynsym", ".dynstr", ".shstrtab"];
    let mut shstr = Vec::new();
    let sec_name_offs: Vec<u32> = sec_names
        .iter()
        .map(|n| {
            let o = shstr.len() as u32;
            shstr.extend(n.as_bytes());
            shstr.push(0);
            o
        })
        .collect();
    let shoff = (shstr_off + shstr.len()).next_multiple_of(8);
    let mut v = vec![0u8; shoff + 7 * 64];
    put(&mut v, 0, b"\x7fELF\x02\x01\x01");
    put(&mut v, 16, &3u16.to_le_bytes()); // ET_DYN
    put(&mut v, 18, &183u16.to_le_bytes()); // AArch64
    put(&mut v, 20, &1u32.to_le_bytes());
    put(&mut v, 40, &(shoff as u64).to_le_bytes());
    put(&mut v, 52, &64u16.to_le_bytes());
    put(&mut v, 54, &56u16.to_le_bytes());
    put(&mut v, 58, &64u16.to_le_bytes());
    put(&mut v, 60, &7u16.to_le_bytes());
    put(&mut v, 62, &6u16.to_le_bytes());
    put(&mut v, text_off, &vec![0xc3u8; text_size]);
    put(&mut v, rodata_off, &rodata);
    for (i, (n, s)) in reg_strings.iter().enumerate() {
        let f = (text_off + 8 * (1 + exports.len() + i)) as u64;
        for (j, w) in [*n, *s, f].iter().enumerate() {
            put(&mut v, data_off + i * 24 + j * 8, &w.to_le_bytes());
        }
    }
    put(&mut v, dynstr_off, &dynstr);
    for (i, o) in name_offs.iter().enumerate() {
        let at = dynsym_off + (i + 1) * 24;
        put(&mut v, at, &o.to_le_bytes());
        v[at + 4] = 0x12; // GLOBAL FUNC
        put(&mut v, at + 6, &1u16.to_le_bytes()); // defined in .text
        put(&mut v, at + 8, &((text_off + 8 * i) as u64).to_le_bytes());
        put(&mut v, at + 16, &8u64.to_le_bytes());
    }
    put(&mut v, shstr_off, &shstr);
    // (name, type, flags, offset and address, size, link, info, align, entsize)
    let headers: [(usize, u32, u64, usize, usize, u32, u32, u64, u64); 7] = [
        (0, 0, 0, 0, 0, 0, 0, 0, 0),
        (1, 1, 6, text_off, text_size, 0, 0, 16, 0),
        (2, 1, 2, rodata_off, rodata.len(), 0, 0, 1, 0),
        (3, 1, 3, data_off, data_size, 0, 0, 8, 0),
        (4, 11, 2, dynsym_off, dynsym_size, 5, 1, 8, 24),
        (5, 3, 2, dynstr_off, dynstr.len(), 0, 0, 1, 0),
        (6, 3, 0, shstr_off, shstr.len(), 0, 0, 1, 0),
    ];
    for (i, (name, ty, flags, off, size, link, info, align, entsize)) in headers.iter().enumerate() {
        let at = shoff + i * 64;
        put(&mut v, at, &sec_name_offs[*name].to_le_bytes());
        put(&mut v, at + 4, &ty.to_le_bytes());
        put(&mut v, at + 8, &flags.to_le_bytes());
        // Not loaded: the section-name table has no address.
        let addr = if *name == 6 { 0 } else { *off as u64 };
        put(&mut v, at + 16, &addr.to_le_bytes());
        put(&mut v, at + 24, &(*off as u64).to_le_bytes());
        put(&mut v, at + 32, &(*size as u64).to_le_bytes());
        put(&mut v, at + 40, &link.to_le_bytes());
        put(&mut v, at + 44, &info.to_le_bytes());
        put(&mut v, at + 48, &align.to_le_bytes());
        put(&mut v, at + 56, &entsize.to_le_bytes());
    }
    v
}

/// An APK with the JNI DEX and two ABIs. `arm64-v8a` exports `add` by its short name, `hello(I)`
/// by its long name and a `Gone.stale` that no DEX declares, and registers `registered` plus an
/// `unrelated` method no DEX declares; `x86_64` exports only `add`. `orphan` and `hello()` have no
/// counterpart anywhere.
pub fn jni_apk() -> Vec<u8> {
    let arm = jni_elf64(
        &["Java_com_example_jni_Native_add", "Java_com_example_jni_Native_hello__I", "Java_com_example_jni_Gone_stale"],
        &[("registered", "(Ljava/lang/String;)V"), ("unrelated", "()V")],
    );
    let x86 = jni_elf64(&["Java_com_example_jni_Native_add"], &[]);
    zip_stored(&[("classes.dex", &jni_dex()), ("lib/arm64-v8a/libnative.so", &arm), ("lib/x86_64/libnative.so", &x86), ("assets/readme.txt", b"x")])
}
