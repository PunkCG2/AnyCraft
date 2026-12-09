//! Interrupt and exception vector tables of microcontroller firmware.
//!
//! ARM-M follows the public ARMv6-M, ARMv7-M and ARMv8-M architecture reference manuals: word 0
//! is the initial stack pointer, words 1 and up are exception handlers (Thumb bit set) and
//! external interrupts start at exception number 16. RISC-V follows the privileged
//! specification: in vectored mode `mtvec` points at a table of jump instructions, one per
//! interrupt cause, and exceptions use the first entry. Nothing here executes code.

use crate::FormatError;
use crate::bytes::Reader;
use crate::xml_lite;
use serde::Serialize;
use std::collections::BTreeMap;

/// Most external interrupts an ARM-M core has (exception numbers 16 to 511).
pub const MAX_ARM_IRQS: usize = 496;
/// A handler used by at least this many slots is reported as shared.
pub const SHARED_MIN: usize = 3;

/// The ARM-M architecture profiles this module knows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum Profile {
    V6M,
    V7M,
    V7EM,
    V8MBase,
    V8MMain,
    V81MMain,
}

impl Profile {
    pub fn name(self) -> &'static str {
        match self {
            Profile::V6M => "armv6-m",
            Profile::V7M => "armv7-m",
            Profile::V7EM => "armv7e-m",
            Profile::V8MBase => "armv8-m.base",
            Profile::V8MMain => "armv8-m.main",
            Profile::V81MMain => "armv8.1-m.main",
        }
    }

    fn mainline(self) -> bool {
        !matches!(self, Profile::V6M | Profile::V8MBase)
    }

    fn secure_fault(self) -> bool {
        matches!(self, Profile::V8MMain | Profile::V81MMain)
    }
}

/// The architecture spellings accepted: an ARM-M profile or `riscv`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Arch {
    Arm(Profile),
    Riscv,
}

pub fn parse_arch(s: &str) -> Option<Arch> {
    let t = s.trim().to_ascii_lowercase().replace('_', "-");
    Some(match t.as_str() {
        "armv6-m" | "armv6m" => Arch::Arm(Profile::V6M),
        "armv7-m" | "armv7m" => Arch::Arm(Profile::V7M),
        "armv7e-m" | "armv7em" => Arch::Arm(Profile::V7EM),
        "armv8-m.base" | "armv8m.base" => Arch::Arm(Profile::V8MBase),
        "armv8-m.main" | "armv8m.main" => Arch::Arm(Profile::V8MMain),
        "armv8.1-m.main" | "armv8.1m.main" => Arch::Arm(Profile::V81MMain),
        "riscv" | "risc-v" | "riscv32" | "rv32" => Arch::Riscv,
        _ => return None,
    })
}

/// An interrupt a CMSIS-SVD description names.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SvdInterrupt {
    pub number: u32,
    pub name: String,
    pub peripheral: String,
    pub description: Option<String>,
}

/// Most SVD text read.
pub const MAX_SVD_BYTES: usize = 8 << 20;

fn parse_number(s: &str) -> Option<u32> {
    let t = s.trim();
    match t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        Some(h) => u32::from_str_radix(h, 16).ok(),
        None => t.parse().ok(),
    }
}

/// Read the interrupts of a CMSIS-SVD document (`device/peripherals/peripheral/interrupt`).
pub fn svd_interrupts(xml: &str) -> Result<Vec<SvdInterrupt>, FormatError> {
    if xml.len() > MAX_SVD_BYTES {
        return Err(FormatError::TooLarge(format!("the SVD text is {} bytes; the limit is {MAX_SVD_BYTES}", xml.len())));
    }
    let root = xml_lite::parse(xml)?;
    if root.name != "device" {
        return Err(FormatError::Malformed(format!("the SVD root element is <{}>, not <device>", root.name)));
    }
    let mut out = Vec::new();
    if let Some(ps) = root.child("peripherals") {
        for p in ps.children_named("peripheral") {
            let pname = p.child_text("name").unwrap_or_default();
            for i in p.children_named("interrupt") {
                let (Some(name), Some(num)) = (i.child_text("name"), i.child_text("value").and_then(|v| parse_number(&v))) else { continue };
                out.push(SvdInterrupt { number: num, name, peripheral: pname.clone(), description: i.child_text("description") });
            }
        }
    }
    Ok(out)
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Slot {
    pub slot: usize,
    /// `Reset`, `HardFault`, `IRQ5`, `reserved`...
    pub name: String,
    /// `system`, `irq` or `reserved`.
    pub class: &'static str,
    pub irq: Option<u32>,
    pub raw: u32,
    /// The handler address with the Thumb bit cleared, for a populated slot.
    pub handler: Option<u64>,
    /// `ok`, `unused` (zero), `erased` (0xffffffff), `thumb_bit_clear`, `outside_image`, `reserved_nonzero`.
    pub status: &'static str,
    /// Interrupt names from the SVD description, `peripheral.interrupt`.
    pub svd: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct StackPointer {
    pub value: u32,
    pub aligned_4: bool,
    pub aligned_8: bool,
    /// The value lies in the common SRAM window 0x2000_0000..0x4000_0000 (or the 0x1000_0000 window).
    pub in_sram_window: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct SharedHandler {
    pub handler: u64,
    pub count: usize,
    pub slots: Vec<usize>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ArmVectors {
    pub profile: &'static str,
    pub table_address: u64,
    pub table_file_offset: u64,
    pub initial_sp: StackPointer,
    pub slots: Vec<Slot>,
    pub irq_slots: usize,
    pub populated: usize,
    pub thumb_violations: usize,
    pub outside_image: usize,
    pub shared_handlers: Vec<SharedHandler>,
    /// The most shared handler, when it serves at least [`SHARED_MIN`] slots.
    pub likely_default_handler: Option<u64>,
    /// How the number of external interrupts was decided: `svd`, `scan` or `limit`.
    pub irq_count_source: &'static str,
    pub svd_interrupts_beyond_table: Vec<SvdInterrupt>,
    pub issues: Vec<String>,
}

fn system_name(profile: Profile, slot: usize) -> Option<&'static str> {
    Some(match slot {
        1 => "Reset",
        2 => "NMI",
        3 => "HardFault",
        4 if profile.mainline() => "MemManage",
        5 if profile.mainline() => "BusFault",
        6 if profile.mainline() => "UsageFault",
        7 if profile.secure_fault() => "SecureFault",
        11 => "SVCall",
        12 if profile.mainline() => "DebugMonitor",
        14 => "PendSV",
        15 => "SysTick",
        _ => return None,
    })
}

/// Read an ARM-M vector table. `base` is the address the image is loaded at and `table_offset`
/// where the table starts in `data`. `svd` names external interrupts. `max_irqs` bounds the
/// external interrupt slots read; without an SVD description the table is read while words look
/// like handlers (Thumb address in the image, zero or erased).
pub fn arm_vectors(
    data: &[u8],
    profile: Profile,
    base: u64,
    table_offset: u64,
    max_irqs: usize,
    svd: Option<&[SvdInterrupt]>,
) -> Result<ArmVectors, FormatError> {
    let off = usize::try_from(table_offset).map_err(|_| FormatError::Malformed("vector table offset".into()))?;
    let r = Reader::new(data);
    let image_end = base.saturating_add(data.len() as u64);
    let word = |i: usize| off.checked_add(i.checked_mul(4)?).and_then(|o| r.u32_le(o));
    let sp = word(0).ok_or_else(|| FormatError::Truncated("the vector table starts past the end of the file".into()))?;
    if word(15).is_none() {
        return Err(FormatError::Truncated("fewer than 16 vector words at the table offset".into()));
    }
    let mut issues = Vec::new();
    let initial_sp = StackPointer {
        value: sp,
        aligned_4: sp % 4 == 0,
        aligned_8: sp % 8 == 0,
        in_sram_window: (0x2000_0000..0x4000_0000).contains(&sp) || (0x1000_0000..0x2000_0000).contains(&sp),
    };
    if sp == 0 || sp == u32::MAX {
        issues.push(format!("the initial stack pointer is {sp:#010x}, which is not a stack"));
    } else if !initial_sp.aligned_4 {
        issues.push(format!("the initial stack pointer {sp:#010x} is not word aligned"));
    } else if !initial_sp.in_sram_window {
        issues.push(format!("the initial stack pointer {sp:#010x} is outside the usual SRAM windows (it may be a tightly coupled or external memory)"));
    }
    // An even address inside the image still looks like a handler (with the Thumb bit missing).
    let plausible = |v: u32| v == 0 || v == u32::MAX || (u64::from(v & !1) >= base && u64::from(v & !1) < image_end);
    let svd_max = svd.and_then(|s| s.iter().map(|i| i.number).max());
    let available = (data.len().saturating_sub(off) / 4).saturating_sub(16);
    let limit = max_irqs.min(MAX_ARM_IRQS).min(available);
    let (irq_count, source) = match svd_max {
        Some(m) => (((m as usize) + 1).min(limit), "svd"),
        None => {
            let mut n = 0usize;
            while n < limit && word(16 + n).is_some_and(plausible) {
                n += 1;
            }
            // Unused words at the end are padding, not interrupts.
            while n > 0 && word(16 + n - 1).is_some_and(|v| v == 0 || v == u32::MAX) {
                n -= 1;
            }
            (n, if n == limit && limit == max_irqs.min(MAX_ARM_IRQS) { "limit" } else { "scan" })
        }
    };
    let mut by_irq: BTreeMap<u32, Vec<String>> = BTreeMap::new();
    if let Some(s) = svd {
        for i in s {
            by_irq.entry(i.number).or_default().push(format!("{}.{}", i.peripheral, i.name));
        }
    }
    let mut slots = Vec::new();
    for i in 1..16 + irq_count {
        let Some(raw) = word(i) else { break };
        let (name, class, irq) = if i >= 16 {
            (format!("IRQ{}", i - 16), "irq", Some((i - 16) as u32))
        } else if let Some(n) = system_name(profile, i) {
            (n.to_string(), "system", None)
        } else {
            ("reserved".to_string(), "reserved", None)
        };
        let status = if class == "reserved" {
            if raw == 0 || raw == u32::MAX { "unused" } else { "reserved_nonzero" }
        } else if raw == 0 {
            "unused"
        } else if raw == u32::MAX {
            "erased"
        } else if raw & 1 == 0 {
            "thumb_bit_clear"
        } else if u64::from(raw & !1) < base || u64::from(raw & !1) >= image_end {
            "outside_image"
        } else {
            "ok"
        };
        let handler = matches!(status, "ok" | "outside_image" | "thumb_bit_clear").then(|| u64::from(raw & !1));
        let svd_names = irq.and_then(|n| by_irq.get(&n).cloned()).unwrap_or_default();
        slots.push(Slot { slot: i, name, class, irq, raw, handler, status, svd: svd_names });
    }
    let mut groups: BTreeMap<u64, Vec<usize>> = BTreeMap::new();
    for s in &slots {
        if s.status == "ok"
            && let Some(h) = s.handler
        {
            groups.entry(h).or_default().push(s.slot);
        }
    }
    let mut shared: Vec<SharedHandler> =
        groups.into_iter().filter(|(_, v)| v.len() >= SHARED_MIN).map(|(handler, slots)| SharedHandler { handler, count: slots.len(), slots }).collect();
    shared.sort_by(|a, b| b.count.cmp(&a.count).then(a.handler.cmp(&b.handler)));
    let likely_default_handler = shared.first().map(|s| s.handler);
    let svd_beyond: Vec<SvdInterrupt> = svd.map(|s| s.iter().filter(|i| (i.number as usize) >= irq_count).cloned().collect()).unwrap_or_default();
    if !svd_beyond.is_empty() {
        issues.push(format!("{} SVD interrupt(s) have numbers beyond the {irq_count} slot(s) the file holds", svd_beyond.len()));
    }
    if slots.iter().find(|s| s.name == "Reset").is_some_and(|s| s.status != "ok") {
        issues.push("the Reset vector is not a Thumb address inside the image; check base_address and vector_table_offset".into());
    }
    let count = |st: &str| slots.iter().filter(|s| s.status == st).count();
    Ok(ArmVectors {
        profile: profile.name(),
        table_address: base.saturating_add(table_offset),
        table_file_offset: table_offset,
        initial_sp,
        irq_slots: irq_count,
        populated: slots.iter().filter(|s| matches!(s.status, "ok" | "outside_image")).count(),
        thumb_violations: count("thumb_bit_clear"),
        outside_image: count("outside_image"),
        slots,
        shared_handlers: shared,
        likely_default_handler,
        irq_count_source: source,
        svd_interrupts_beyond_table: svd_beyond,
        issues,
    })
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct RiscvSlot {
    pub index: usize,
    pub address: u64,
    pub raw: String,
    /// `jal`, `c.j`, `auipc+jalr`, `register_jump`, `empty`, `other`.
    pub kind: &'static str,
    /// Bytes the decoded jump spans (2, 4 or 8).
    pub length: usize,
    /// A jump whose link register is not x0 returns; the slot is then a call.
    pub is_call: bool,
    pub target: Option<u64>,
    pub target_in_image: Option<bool>,
    pub svd: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct RiscvVectors {
    pub table_address: u64,
    pub table_file_offset: u64,
    /// Slot 0: where synchronous exceptions (and, in direct mode, everything) go.
    pub trap_entry: Option<RiscvSlot>,
    pub slots: Vec<RiscvSlot>,
    pub decoded: usize,
    pub undecoded: usize,
    pub shared_targets: Vec<SharedHandler>,
    pub base_alignment_64: bool,
    pub issues: Vec<String>,
}

fn sext(v: u32, bits: u32) -> i64 {
    let shift = 64 - bits;
    (i64::from(v) << shift) >> shift
}

/// Decode a jump at `pc` from the bytes of the slot (and the next four bytes for a pair).
fn decode_jump(b: &[u8], pc: u64) -> (&'static str, usize, bool, Option<u64>) {
    let r = Reader::new(b);
    let Some(h) = r.u16_le(0) else { return ("other", 0, false, None) };
    if h & 3 != 3 {
        // 16-bit compressed.
        if h == 0 {
            return ("empty", 2, false, None);
        }
        if h & 3 == 1 && h >> 13 == 0b101 {
            let v = u32::from(h);
            let imm = ((v >> 12 & 1) << 11)
                | ((v >> 11 & 1) << 4)
                | ((v >> 9 & 3) << 8)
                | ((v >> 8 & 1) << 10)
                | ((v >> 7 & 1) << 6)
                | ((v >> 6 & 1) << 7)
                | ((v >> 3 & 7) << 1)
                | ((v >> 2 & 1) << 5);
            return ("c.j", 2, false, Some(pc.wrapping_add_signed(sext(imm, 12))));
        }
        // c.jr / c.jalr: funct4 100x, rs2 = 0, rs1 != 0, op 10.
        if h & 3 == 2 && h >> 13 == 0b100 && (h >> 2) & 0x1f == 0 && (h >> 7) & 0x1f != 0 {
            return ("register_jump", 2, h >> 12 & 1 == 1, None);
        }
        return ("other", 2, false, None);
    }
    let Some(w) = r.u32_le(0) else { return ("other", 0, false, None) };
    if w == 0x0000_0013 {
        return ("empty", 4, false, None);
    }
    match w & 0x7f {
        0x6f => {
            let imm = ((w >> 31 & 1) << 20) | ((w >> 21 & 0x3ff) << 1) | ((w >> 20 & 1) << 11) | ((w >> 12 & 0xff) << 12);
            ("jal", 4, (w >> 7) & 0x1f != 0, Some(pc.wrapping_add_signed(sext(imm, 21))))
        }
        0x17 => {
            let rd = (w >> 7) & 0x1f;
            match r.u32_le(4) {
                Some(n) if n & 0x7f == 0x67 && (n >> 12) & 7 == 0 && (n >> 15) & 0x1f == rd => {
                    let hi = i64::from(w & 0xffff_f000) << 32 >> 32;
                    let lo = sext(n >> 20, 12);
                    ("auipc+jalr", 8, (n >> 7) & 0x1f != 0, Some(pc.wrapping_add_signed(hi + lo)))
                }
                _ => ("other", 4, false, None),
            }
        }
        0x67 => ("register_jump", 4, (w >> 7) & 0x1f != 0, None),
        _ => ("other", 4, false, None),
    }
}

/// Read a RISC-V `mtvec` vector table: one jump per interrupt cause. `max_entries` bounds the
/// slots decoded, which are four bytes apart; the table's real length is not recorded in the
/// image.
pub fn riscv_vectors(data: &[u8], base: u64, table_offset: u64, max_entries: usize, svd: Option<&[SvdInterrupt]>) -> Result<RiscvVectors, FormatError> {
    let off = usize::try_from(table_offset).map_err(|_| FormatError::Malformed("vector table offset".into()))?;
    if off >= data.len() {
        return Err(FormatError::Truncated("the vector table starts past the end of the file".into()));
    }
    let image_end = base.saturating_add(data.len() as u64);
    let table_address = base.saturating_add(table_offset);
    let mut by_irq: BTreeMap<u32, Vec<String>> = BTreeMap::new();
    if let Some(s) = svd {
        for i in s {
            // SVD interrupt 0 is machine-mode cause 16 on cores with local interrupts; names are
            // matched by slot number, which is how vendors list them for vectored tables.
            by_irq.entry(i.number).or_default().push(format!("{}.{}", i.peripheral, i.name));
        }
    }
    let n = max_entries.min((data.len() - off) / 4);
    let mut slots = Vec::new();
    for i in 0..n {
        let at = off + i * 4;
        let pc = base.wrapping_add(at as u64);
        let b = data.get(at..(at + 8).min(data.len())).unwrap_or(&[]);
        let (kind, length, is_call, target) = decode_jump(b, pc);
        let raw = data.get(at..at + length.clamp(2, 4)).map(|x| x.iter().rev().map(|v| format!("{v:02x}")).collect::<String>()).unwrap_or_default();
        let target_in_image = target.map(|t| t >= base && t < image_end);
        slots.push(RiscvSlot {
            index: i,
            address: pc,
            raw,
            kind,
            length,
            is_call,
            target,
            target_in_image,
            svd: by_irq.get(&(i as u32)).cloned().unwrap_or_default(),
        });
    }
    let mut groups: BTreeMap<u64, Vec<usize>> = BTreeMap::new();
    for s in &slots {
        if let Some(t) = s.target {
            groups.entry(t).or_default().push(s.index);
        }
    }
    let mut shared: Vec<SharedHandler> =
        groups.into_iter().filter(|(_, v)| v.len() >= SHARED_MIN).map(|(handler, slots)| SharedHandler { handler, count: slots.len(), slots }).collect();
    shared.sort_by(|a, b| b.count.cmp(&a.count).then(a.handler.cmp(&b.handler)));
    let decoded = slots.iter().filter(|s| s.target.is_some()).count();
    let mut issues = Vec::new();
    if !table_address.is_multiple_of(64) {
        issues.push(format!("the table address {table_address:#x} is not 64-byte aligned, which vectored mtvec mode needs"));
    }
    for s in &slots {
        if s.kind == "auipc+jalr" {
            issues.push(format!("slot {} holds an AUIPC+JALR pair that spans two four-byte slots", s.index));
        }
        if s.target_in_image == Some(false) {
            issues.push(format!("slot {} jumps outside the image to {:#x}", s.index, s.target.unwrap_or(0)));
        }
    }
    Ok(RiscvVectors {
        table_address,
        table_file_offset: table_offset,
        trap_entry: slots.first().cloned(),
        decoded,
        undecoded: slots.len() - decoded,
        slots,
        shared_targets: shared,
        base_alignment_64: table_address.is_multiple_of(64),
        issues,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: u64 = 0x0800_0000;

    /// A table: SP, then handlers for slots 1..: `words` as given.
    fn table(sp: u32, words: &[u32]) -> Vec<u8> {
        let mut v = sp.to_le_bytes().to_vec();
        for w in words {
            v.extend_from_slice(&w.to_le_bytes());
        }
        v.resize(v.len().max(0x400), 0);
        v
    }

    fn thumb(off: u32) -> u32 {
        (BASE as u32 + off) | 1
    }

    #[test]
    fn mainline_names_system_exceptions_and_flags_a_missing_thumb_bit() {
        let mut w = vec![0u32; 15];
        w[0] = thumb(0x100); // Reset
        w[1] = thumb(0x110); // NMI
        w[2] = thumb(0x120); // HardFault
        w[3] = BASE as u32 + 0x130; // MemManage, Thumb bit clear
        w[10] = thumb(0x140); // SVCall
        w[13] = thumb(0x150); // PendSV
        w[14] = thumb(0x160); // SysTick
        for k in 0..4 {
            w.push(thumb(0x200 + k * 4));
        }
        let data = table(0x2000_8000, &w);
        let v = arm_vectors(&data, Profile::V7M, BASE, 0, 496, None).unwrap();
        let name = |n: &str| v.slots.iter().find(|s| s.name == n).unwrap();
        assert_eq!(name("Reset").handler, Some(BASE + 0x100));
        assert_eq!(name("MemManage").status, "thumb_bit_clear");
        assert_eq!(v.thumb_violations, 1);
        assert_eq!(v.irq_slots, 4, "the scan stops where words stop looking like handlers");
        assert_eq!(v.slots.last().unwrap().name, "IRQ3");
        assert!(v.initial_sp.in_sram_window);
        assert!(v.issues.is_empty());
    }

    #[test]
    fn profile_decides_which_slots_are_system_exceptions() {
        let data = table(0x2000_8000, &[thumb(0x100); 20]);
        let names =
            |p| arm_vectors(&data, p, BASE, 0, 4, None).unwrap().slots.iter().filter(|s| s.class == "system").map(|s| s.name.clone()).collect::<Vec<_>>();
        let m0 = names(Profile::V6M);
        let m4 = names(Profile::V7EM);
        let m33 = names(Profile::V8MMain);
        assert!(!m0.contains(&"BusFault".to_string()));
        assert!(m4.contains(&"BusFault".to_string()) && !m4.contains(&"SecureFault".to_string()));
        assert!(m33.contains(&"SecureFault".to_string()));
        assert!(m0.len() < m4.len() && m4.len() < m33.len());
    }

    #[test]
    fn shared_default_handler_is_found_and_svd_names_irqs() {
        let mut w = vec![thumb(0x100); 15];
        w.extend([thumb(0x300), thumb(0x300), thumb(0x310), thumb(0x300)]);
        let data = table(0x2000_8000, &w);
        let svd = r#"<device><peripherals>
            <peripheral><name>UART0</name><interrupt><name>RX</name><value>2</value></interrupt></peripheral>
            <peripheral><name>TIMER</name><interrupt><name>TICK</name><value>0x3</value></interrupt></peripheral>
        </peripherals></device>"#;
        let ints = svd_interrupts(svd).unwrap();
        let v = arm_vectors(&data, Profile::V7M, BASE, 0, 496, Some(&ints)).unwrap();
        assert_eq!(v.irq_count_source, "svd");
        assert_eq!(v.irq_slots, 4);
        assert_eq!(v.slots.iter().find(|s| s.irq == Some(2)).unwrap().svd, vec!["UART0.RX"]);
        assert_eq!(v.slots.iter().find(|s| s.irq == Some(3)).unwrap().svd, vec!["TIMER.TICK"]);
        // The 0x100 handler serves every system slot, so it is the shared one.
        assert_eq!(v.likely_default_handler, Some(BASE + 0x100));
        let sh = v.shared_handlers.iter().find(|s| s.handler == BASE + 0x300).unwrap();
        assert_eq!(sh.count, 3);
    }

    #[test]
    fn table_offset_and_short_input_are_handled() {
        let mut data = vec![0xffu8; 0x40];
        data.extend(table(0x2000_8000, &[thumb(0x100); 15]));
        let v = arm_vectors(&data, Profile::V7M, BASE, 0x40, 8, None).unwrap();
        assert_eq!(v.table_address, BASE + 0x40);
        assert_eq!(v.initial_sp.value, 0x2000_8000);
        assert!(arm_vectors(&data[..0x44], Profile::V7M, BASE, 0x40, 8, None).is_err());
        assert!(arm_vectors(&data, Profile::V7M, BASE, 1 << 40, 8, None).is_err());
    }

    #[test]
    fn svd_that_is_not_an_svd_is_refused() {
        assert!(svd_interrupts("<package/>").is_err());
        assert!(svd_interrupts("not xml at all").is_err());
    }

    fn jal(rd: u32, imm: i32) -> u32 {
        let i = imm as u32;
        ((i >> 20 & 1) << 31) | ((i >> 1 & 0x3ff) << 21) | ((i >> 11 & 1) << 20) | ((i >> 12 & 0xff) << 12) | (rd << 7) | 0x6f
    }

    #[test]
    fn riscv_slots_decode_jal_compressed_jump_and_auipc_pairs() {
        let mut data = vec![0u8; 0x100];
        let put = |d: &mut Vec<u8>, at: usize, w: u32| d[at..at + 4].copy_from_slice(&w.to_le_bytes());
        put(&mut data, 0, jal(0, 0x80)); // slot 0: j +0x80
        // slot 1: c.j +8 (imm[3:1] = 100 sits in bits 5:3).
        data[4..6].copy_from_slice(&0xa021u16.to_le_bytes());
        put(&mut data, 8, jal(1, 0x40)); // slot 2: jal ra, +0x40 (a call)
        // slots 3 and 4: auipc t0, 0 ; jalr x0, 0x20(t0)
        put(&mut data, 12, 0x0000_0297);
        put(&mut data, 16, 0x0202_8067);
        put(&mut data, 20, jal(0, 0x80));
        let v = riscv_vectors(&data, 0x2000_0000, 0, 6, None).unwrap();
        assert_eq!(v.slots[0].kind, "jal");
        assert_eq!(v.slots[0].target, Some(0x2000_0080));
        assert_eq!(v.slots[1].kind, "c.j");
        assert_eq!(v.slots[1].target, Some(0x2000_0004 + 8));
        assert!(v.slots[2].is_call);
        assert_eq!(v.slots[3].kind, "auipc+jalr");
        assert_eq!(v.slots[3].target, Some(0x2000_000c + 0x20));
        assert_eq!(v.trap_entry.as_ref().map(|s| s.index), Some(0));
        assert!(v.slots.iter().filter(|s| s.target.is_some()).all(|s| s.target_in_image == Some(true)));
        assert!(v.issues.iter().any(|i| i.contains("spans two")));
        // The table sits at an aligned address, so no alignment complaint.
        assert!(v.base_alignment_64);
        let odd = riscv_vectors(&data, 0x2000_0004, 0, 2, None).unwrap();
        assert!(odd.issues.iter().any(|i| i.contains("64-byte")));
    }
}
