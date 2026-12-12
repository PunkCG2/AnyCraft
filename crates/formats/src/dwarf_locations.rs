//! Readable text for where a local variable lives: a DWARF location expression or a PDB def-range
//! rendered as `[rbp-0x18]`, `rdi`, `pieces: ...` or a list of program-counter ranges, with the
//! register names of the target architecture. Static description only: no register or memory
//! is read and nothing is evaluated beyond folding constant offsets, so a location that needs the
//! program's state (a dereference, a call frame address) is named, not resolved.
//!
//! Written from the DWARF 5 specification (section 2.5 and the register number tables of the
//! psABI documents for x86-64, i386, AArch64, Arm and RISC-V) and the public CodeView register
//! numbering.

use crate::hex_addr;
use gimli::ReaderOffset;
use serde::Serialize;

/// The instruction set a DWARF register number belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Isa {
    #[default]
    Unknown,
    X86,
    X86_64,
    Aarch64,
    Arm,
    Riscv32,
    Riscv64,
}

impl Isa {
    pub fn from_object(a: object::Architecture) -> Isa {
        match a {
            object::Architecture::I386 => Isa::X86,
            object::Architecture::X86_64 | object::Architecture::X86_64_X32 => Isa::X86_64,
            object::Architecture::Aarch64 | object::Architecture::Aarch64_Ilp32 => Isa::Aarch64,
            object::Architecture::Arm => Isa::Arm,
            object::Architecture::Riscv32 => Isa::Riscv32,
            object::Architecture::Riscv64 => Isa::Riscv64,
            _ => Isa::Unknown,
        }
    }

    /// The ISA a PDB's machine number (`IMAGE_FILE_MACHINE_*`) names.
    pub fn from_machine(m: u16) -> Isa {
        match m {
            0x8664 => Isa::X86_64,
            0x14c => Isa::X86,
            0xaa64 => Isa::Aarch64,
            0x1c4 | 0x1c0 => Isa::Arm,
            _ => Isa::Unknown,
        }
    }
}

/// The name of DWARF register number `reg` on `isa`.
pub fn dwarf_register_name(isa: Isa, reg: u16) -> Option<String> {
    let n = |s: &str| Some(s.to_string());
    match isa {
        Isa::X86_64 => match reg {
            0..=15 => n(["rax", "rdx", "rcx", "rbx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"].get(usize::from(reg))?),
            16 => n("rip"),
            17..=32 => Some(format!("xmm{}", reg - 17)),
            33..=40 => Some(format!("st{}", reg - 33)),
            41..=48 => Some(format!("mm{}", reg - 41)),
            49 => n("rflags"),
            50..=55 => n(["es", "cs", "ss", "ds", "fs", "gs"].get(usize::from(reg - 50))?),
            58 => n("fs_base"),
            59 => n("gs_base"),
            64 => n("mxcsr"),
            65 => n("fcw"),
            66 => n("fsw"),
            67..=82 => Some(format!("xmm{}", reg - 67 + 16)),
            _ => None,
        },
        Isa::X86 => match reg {
            0..=7 => n(["eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi"].get(usize::from(reg))?),
            8 => n("eip"),
            9 => n("eflags"),
            11..=18 => Some(format!("st{}", reg - 11)),
            21..=28 => Some(format!("xmm{}", reg - 21)),
            29..=36 => Some(format!("mm{}", reg - 29)),
            37 => n("mxcsr"),
            40..=45 => n(["es", "cs", "ss", "ds", "fs", "gs"].get(usize::from(reg - 40))?),
            _ => None,
        },
        Isa::Aarch64 => match reg {
            0..=30 => Some(format!("x{reg}")),
            31 => n("sp"),
            32 => n("pc"),
            64..=95 => Some(format!("v{}", reg - 64)),
            96..=127 => Some(format!("z{}", reg - 96)),
            _ => None,
        },
        Isa::Arm => match reg {
            0..=12 => Some(format!("r{reg}")),
            13 => n("sp"),
            14 => n("lr"),
            15 => n("pc"),
            64..=95 => Some(format!("s{}", reg - 64)),
            256..=287 => Some(format!("d{}", reg - 256)),
            _ => None,
        },
        Isa::Riscv32 | Isa::Riscv64 => match reg {
            0..=31 => n([
                "zero", "ra", "sp", "gp", "tp", "t0", "t1", "t2", "s0", "s1", "a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7", "s2", "s3", "s4", "s5", "s6",
                "s7", "s8", "s9", "s10", "s11", "t3", "t4", "t5", "t6",
            ]
            .get(usize::from(reg))?),
            32..=63 => Some(format!("f{}", reg - 32)),
            _ => None,
        },
        Isa::Unknown => None,
    }
}

/// The name of CodeView register number `reg` for the PDB machine `machine`.
pub fn cv_register_name(machine: u16, reg: u16) -> Option<String> {
    let x64 = machine == 0x8664;
    let x86 = machine == 0x14c || x64;
    let n = |s: &str| Some(s.to_string());
    match machine {
        0xaa64 => match reg {
            10..=40 => Some(format!("w{}", reg - 10)),
            41 => n("wzr"),
            50..=78 => Some(format!("x{}", reg - 50)),
            79 => n("fp"),
            80 => n("lr"),
            81 => n("sp"),
            82 => n("xzr"),
            _ => None,
        },
        _ if x86 => match reg {
            1..=8 => n(["al", "cl", "dl", "bl", "ah", "ch", "dh", "bh"].get(usize::from(reg - 1))?),
            9..=16 => n(["ax", "cx", "dx", "bx", "sp", "bp", "si", "di"].get(usize::from(reg - 9))?),
            17..=24 => n(["eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi"].get(usize::from(reg - 17))?),
            25..=30 => n(["es", "cs", "ss", "ds", "fs", "gs"].get(usize::from(reg - 25))?),
            31 => n(if x64 { "rip" } else { "ip" }),
            32 => n(if x64 { "rflags" } else { "flags" }),
            33 => n(if x64 { "rip" } else { "eip" }),
            34 => n(if x64 { "rflags" } else { "eflags" }),
            128..=135 => Some(format!("st{}", reg - 128)),
            146..=153 => Some(format!("mm{}", reg - 146)),
            154..=161 => Some(format!("xmm{}", reg - 154)),
            252..=259 if x64 => Some(format!("xmm{}", reg - 252 + 8)),
            328..=335 if x64 => n(["rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp"].get(usize::from(reg - 328))?),
            336..=343 if x64 => Some(format!("r{}", reg - 328)),
            _ => None,
        },
        _ => None,
    }
}

/// Where a function's frame base is, from its `DW_AT_frame_base`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FrameBase {
    /// `DW_OP_call_frame_cfa`: the canonical frame address (needs the call frame information).
    Cfa,
    /// A register plus a constant.
    Register { register: u16, offset: i64 },
}

/// One program-counter range of a location.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LocRange {
    #[serde(with = "hex_addr")]
    pub start: u64,
    /// Exclusive.
    #[serde(with = "hex_addr")]
    pub end: u64,
    pub text: String,
}

/// Most ranges kept for one location.
pub const MAX_RANGES: usize = 64;

/// `[a..b): text; ...` for a list of ranges, with the count left out when capped.
pub fn ranges_text(ranges: &[LocRange], total: usize) -> String {
    let mut s = String::from("location list: ");
    for (i, r) in ranges.iter().enumerate() {
        if i > 0 {
            s.push_str("; ");
        }
        s.push_str(&format!("[{:#x}..{:#x}) {}", r.start, r.end, r.text));
    }
    if total > ranges.len() {
        s.push_str(&format!("; {} more", total - ranges.len()));
    }
    s
}

/// `base+0x10`, `base-0x8` or `base`; a plain number when there is no base.
fn signed(base: &str, off: i64) -> String {
    match off {
        0 => base.to_string(),
        o if o > 0 => format!("{base}+{o:#x}"),
        o => format!("{base}-{:#x}", o.unsigned_abs()),
    }
}

#[derive(Clone)]
enum V {
    /// A base (a register or `cfa`) plus a constant; no base is a plain number.
    Lin {
        base: Option<String>,
        off: i64,
    },
    Txt(String),
}

impl V {
    fn show(&self) -> String {
        match self {
            V::Lin { base: None, off } => {
                if *off < 0 {
                    format!("-{:#x}", off.unsigned_abs())
                } else {
                    format!("{off:#x}")
                }
            }
            V::Lin { base: Some(b), off } => signed(b, *off),
            V::Txt(t) => t.clone(),
        }
    }
}

enum Loc {
    Reg(String),
    Mem(V),
    Val(V),
    Implicit(String),
    Opt,
}

fn finish(l: Loc) -> String {
    match l {
        Loc::Reg(r) => r,
        Loc::Mem(v) => format!("[{}]", v.show()),
        Loc::Val(v) => format!("value {}", v.show()),
        Loc::Implicit(s) => format!("constant {s}"),
        Loc::Opt => "optimised out".into(),
    }
}

/// What the description needs to know about the function and the file.
pub struct Cx<'a> {
    pub isa: Isa,
    pub frame_base: Option<&'a FrameBase>,
    /// The address `.debug_addr` holds at an index.
    pub addr: &'a dyn Fn(u64) -> Option<u64>,
}

fn reg_text(isa: Isa, r: u16) -> String {
    dwarf_register_name(isa, r).unwrap_or_else(|| format!("reg{r}"))
}

fn hex(bytes: &[u8]) -> String {
    let mut s = String::from("0x");
    for b in bytes.iter().take(16) {
        s.push_str(&format!("{b:02x}"));
    }
    if bytes.len() > 16 {
        s.push_str("...");
    }
    s
}

/// Describe a DWARF location expression. `depth` bounds nested `DW_OP_entry_value`.
pub fn describe_expression<R: gimli::Reader>(expr: gimli::Expression<R>, encoding: gimli::Encoding, cx: &Cx<'_>) -> String {
    describe_at(expr, encoding, cx, 0)
}

fn describe_at<R: gimli::Reader>(expr: gimli::Expression<R>, encoding: gimli::Encoding, cx: &Cx<'_>, depth: usize) -> String {
    let isa = cx.isa;
    let mut ops = expr.operations(encoding);
    let mut stack: Vec<V> = Vec::new();
    let mut pieces: Vec<(String, u64)> = Vec::new();
    let mut reg: Option<String> = None;
    let mut implicit: Option<String> = None;
    let mut stack_value = false;
    let mut count = 0usize;
    let bad = |n: usize| format!("undecodable expression ({n} operations read)");
    loop {
        count += 1;
        if count > 256 {
            return "expression of more than 256 operations".into();
        }
        let op = match ops.next() {
            Ok(Some(o)) => o,
            Ok(None) => break,
            Err(_) => return bad(count - 1),
        };
        let lin = |base: Option<String>, off: i64| V::Lin { base, off };
        match op {
            gimli::Operation::Register { register } => reg = Some(reg_text(isa, register.0)),
            gimli::Operation::RegisterOffset { register, offset, .. } => stack.push(lin(Some(reg_text(isa, register.0)), offset)),
            gimli::Operation::FrameOffset { offset } => stack.push(match cx.frame_base {
                Some(FrameBase::Register { register, offset: b }) => lin(Some(reg_text(isa, *register)), b.saturating_add(offset)),
                Some(FrameBase::Cfa) => lin(Some("cfa".into()), offset),
                None => lin(Some("fb".into()), offset),
            }),
            gimli::Operation::CallFrameCFA => stack.push(lin(Some("cfa".into()), 0)),
            gimli::Operation::Address { address } => stack.push(lin(None, address as i64)),
            gimli::Operation::AddressIndex { index } | gimli::Operation::ConstantIndex { index } => {
                let i = index.0.into_u64();
                stack.push(match (cx.addr)(i) {
                    Some(a) => lin(None, a as i64),
                    None => V::Txt(format!("addrx({i})")),
                });
            }
            gimli::Operation::UnsignedConstant { value } => stack.push(lin(None, value as i64)),
            gimli::Operation::SignedConstant { value } => stack.push(lin(None, value)),
            gimli::Operation::PlusConstant { value } => match stack.pop() {
                Some(V::Lin { base, off }) => stack.push(V::Lin { base, off: off.saturating_add(value as i64) }),
                Some(V::Txt(t)) => stack.push(V::Txt(format!("({t}+{value:#x})"))),
                None => return bad(count),
            },
            gimli::Operation::Plus | gimli::Operation::Minus => {
                let plus = matches!(op, gimli::Operation::Plus);
                let (Some(b), Some(a)) = (stack.pop(), stack.pop()) else { return bad(count) };
                stack.push(match (a, b) {
                    (V::Lin { base, off }, V::Lin { base: None, off: c }) => {
                        V::Lin { base, off: if plus { off.saturating_add(c) } else { off.saturating_sub(c) } }
                    }
                    (V::Lin { base: None, off }, V::Lin { base, off: c }) if plus => V::Lin { base, off: off.saturating_add(c) },
                    (a, b) => V::Txt(format!("({} {} {})", a.show(), if plus { "+" } else { "-" }, b.show())),
                });
            }
            gimli::Operation::Deref { size, .. } => {
                let Some(a) = stack.pop() else { return bad(count) };
                stack.push(V::Txt(format!("*{}({})", if size > 0 && size != encoding.address_size { format!("{size}") } else { String::new() }, a.show())));
            }
            gimli::Operation::Drop => {
                stack.pop();
            }
            gimli::Operation::Nop => {}
            gimli::Operation::StackValue => stack_value = true,
            gimli::Operation::ImplicitValue { data } => {
                let Ok(bytes) = data.to_slice() else { return bad(count) };
                implicit = Some(hex(&bytes));
            }
            gimli::Operation::TLS => {
                let Some(a) = stack.pop() else { return bad(count) };
                stack.push(V::Txt(format!("tls({})", a.show())));
            }
            gimli::Operation::PushObjectAddress => stack.push(V::Txt("object_address".into())),
            gimli::Operation::EntryValue { expression } => {
                if depth >= 4 {
                    return "expression nested too deeply".into();
                }
                let inner = describe_at(gimli::Expression(expression), encoding, cx, depth + 1);
                stack.push(V::Txt(format!("entry_value({inner})")));
            }
            gimli::Operation::ImplicitPointer { value, byte_offset } => {
                implicit = Some(format!(
                    "pointer to the object at .debug_info {:#x}{}",
                    value.0.into_u64(),
                    if byte_offset != 0 { format!(" +{byte_offset}") } else { String::new() }
                ));
            }
            gimli::Operation::Piece { size_in_bits, .. } => {
                let loc = if let Some(r) = reg.take() {
                    Loc::Reg(r)
                } else if let Some(i) = implicit.take() {
                    Loc::Implicit(i)
                } else if let Some(top) = stack.pop() {
                    if stack_value { Loc::Val(top) } else { Loc::Mem(top) }
                } else {
                    Loc::Opt
                };
                stack.clear();
                stack_value = false;
                pieces.push((finish(loc), size_in_bits));
            }
            other => {
                let name = format!("{other:?}");
                let short = name.split([' ', '{', '(']).next().unwrap_or("?").to_string();
                return format!("expression using {short}");
            }
        }
    }
    let tail = if let Some(r) = reg {
        Some(Loc::Reg(r))
    } else if let Some(i) = implicit {
        Some(Loc::Implicit(i))
    } else if let Some(top) = stack.pop() {
        Some(if stack_value { Loc::Val(top) } else { Loc::Mem(top) })
    } else if pieces.is_empty() {
        Some(Loc::Opt)
    } else {
        None
    };
    if pieces.is_empty() {
        return tail.map(finish).unwrap_or_default();
    }
    let size = |bits: u64| if bits.is_multiple_of(8) { format!("{} bytes", bits / 8) } else { format!("{bits} bits") };
    let mut parts: Vec<String> = pieces.iter().map(|(t, b)| format!("{t} ({})", size(*b))).collect();
    if let Some(t) = tail {
        parts.push(finish(t));
    }
    format!("pieces: {}", parts.join(", "))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn enc() -> gimli::Encoding {
        gimli::Encoding { format: gimli::Format::Dwarf32, version: 5, address_size: 8 }
    }

    fn describe(isa: Isa, fb: Option<&FrameBase>, bytes: &[u8]) -> String {
        let none = |_: u64| None;
        let cx = Cx { isa, frame_base: fb, addr: &none };
        let e = gimli::Expression(gimli::EndianSlice::new(bytes, gimli::LittleEndian));
        describe_expression(e, enc(), &cx)
    }

    #[test]
    fn registers_and_offsets_use_the_architecture_names() {
        // DW_OP_reg5 on x86-64 is rdi; on AArch64 it is x5.
        assert_eq!(describe(Isa::X86_64, None, &[0x55]), "rdi");
        assert_eq!(describe(Isa::Aarch64, None, &[0x55]), "x5");
        // DW_OP_breg6 -24: [rbp-0x18].
        assert_eq!(describe(Isa::X86_64, None, &[0x76, 0x68]), "[rbp-0x18]");
        // fbreg with a register frame base folds the base in.
        let fb = FrameBase::Register { register: 6, offset: 16 };
        assert_eq!(describe(Isa::X86_64, Some(&fb), &[0x91, 0x68]), "[rbp-0x8]");
        assert_eq!(describe(Isa::X86_64, Some(&FrameBase::Cfa), &[0x91, 0x68]), "[cfa-0x18]");
        // 32-bit x86 numbers differ: register 5 is ebp.
        assert_eq!(describe(Isa::X86, None, &[0x55]), "ebp");
    }

    #[test]
    fn pieces_and_computed_locations_are_named_not_evaluated() {
        // DW_OP_reg0 DW_OP_piece 4 DW_OP_breg7 8 DW_OP_piece 4
        let t = describe(Isa::X86_64, None, &[0x50, 0x93, 4, 0x77, 8, 0x93, 4]);
        assert!(t.starts_with("pieces: rax (4 bytes), [rsp+0x8] (4 bytes)"), "{t}");
        // DW_OP_lit5 DW_OP_stack_value
        assert_eq!(describe(Isa::X86_64, None, &[0x35, 0x9f]), "value 0x5");
        // DW_OP_breg6 0 DW_OP_deref
        assert_eq!(describe(Isa::X86_64, None, &[0x76, 0, 0x06]), "[*(rbp)]");
        assert_eq!(describe(Isa::X86_64, None, &[]), "optimised out");
    }

    #[test]
    fn hostile_expressions_end_with_text() {
        for len in 0..40usize {
            for seed in 0..64u32 {
                let bytes: Vec<u8> = (0..len as u32).map(|i| (i.wrapping_mul(2_654_435_761).wrapping_add(seed.wrapping_mul(97)) >> 7) as u8).collect();
                let _ = describe(Isa::X86_64, None, &bytes);
            }
        }
    }

    #[test]
    fn codeview_registers_name_the_x64_set() {
        assert_eq!(cv_register_name(0x8664, 330).as_deref(), Some("rcx"));
        assert_eq!(cv_register_name(0x8664, 335).as_deref(), Some("rsp"));
        assert_eq!(cv_register_name(0x14c, 22).as_deref(), Some("ebp"));
        assert_eq!(cv_register_name(0x8664, 9999), None);
    }
}
