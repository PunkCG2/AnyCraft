//! The interrupt and exception vector table of a raw microcontroller image (ARM-M or RISC-V),
//! read from the file with no execution and no emulation.

use super::elf_static_tools::{check_limits, d_limit, d_max_file, finish, parse_address, partial};
use super::native_common::{page, params_json, spec};
use super::static_input;
use crate::tool::{Ctx, Effects, Requires, ToolOutput, ToolSpec, Toolset, parse_params, schema_of};
use craft_anything_evidence::{Coverage, Limitation, ToolError};
use craft_anything_formats::vector_table::{self, Arch};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub fn specs() -> Vec<ToolSpec> {
    vec![spec(
        "native_firmware_vectors_show",
        "Firmware vector table",
        "Read the vector table of a raw microcontroller firmware image. For ARM-M (armv6-m, armv7-m, armv7e-m, armv8-m.base, armv8-m.main, armv8.1-m.main) it gives the initial stack pointer, the profile's system exceptions (Reset, NMI, HardFault, SVCall, PendSV, SysTick; MemManage, BusFault, UsageFault and DebugMonitor on v7-M and v8-M Mainline; SecureFault on v8-M Mainline), the external interrupt handlers, Thumb-bit violations, handlers outside the image and handlers shared by many slots (usually a default stub). For riscv it decodes the jump in each slot of an mtvec table (JAL, C.J, AUIPC+JALR) and the trap entry. Needs the load address (base_address). An optional CMSIS-SVD document (svd_xml) names the interrupts. Paged; nothing is executed.",
        "See where a microcontroller image starts and which handler serves each interrupt.",
        Toolset::Formats,
        Effects::EVIDENCE | Effects::CARRIES_TARGET_CONTENT,
        Requires::Nothing,
        schema_of::<VectorParams>,
        native_firmware_vectors_show,
    )]
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct VectorParams {
    /// Absolute path of the firmware image; the active target when omitted.
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default = "d_max_file")]
    pub max_file_bytes: u64,
    /// armv6-m, armv7-m, armv7e-m, armv8-m.base, armv8-m.main, armv8.1-m.main or riscv.
    pub architecture: String,
    /// Address the image is loaded at (hex or decimal), for example 0x08000000.
    pub base_address: String,
    /// Where the vector table starts in the file (hex or decimal; default 0).
    #[serde(default)]
    pub vector_table_offset: Option<String>,
    /// Most external interrupt slots read (ARM-M: 1..=496, default 496, stopping where the table
    /// stops looking like handlers; RISC-V: slots decoded, default 32).
    #[serde(default)]
    pub max_irqs: Option<usize>,
    /// Text of a CMSIS-SVD description (up to 8 MiB) used to name the interrupts.
    #[serde(default)]
    pub svd_xml: Option<String>,
    #[serde(default)]
    pub offset: usize,
    /// Rows per page (1..=5000, default 200).
    #[serde(default = "d_limit")]
    pub limit: usize,
}

fn native_firmware_vectors_show(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: VectorParams = parse_params(params)?;
    check_limits(p.max_file_bytes, p.limit, None)?;
    let arch = vector_table::parse_arch(&p.architecture).ok_or_else(|| {
        ToolError::invalid(format!("{:?} is not a known architecture", p.architecture))
            .with_remediation("Use armv6-m, armv7-m, armv7e-m, armv8-m.base, armv8-m.main, armv8.1-m.main or riscv.")
    })?;
    let base = parse_address(&p.base_address)?;
    let table_offset = p.vector_table_offset.as_deref().map(parse_address).transpose()?.unwrap_or(0);
    if p.max_irqs == Some(0) {
        return Err(ToolError::invalid("max_irqs must be at least 1"));
    }
    let svd = match p.svd_xml.as_deref() {
        Some(x) => Some(vector_table::svd_interrupts(x).map_err(|e| ToolError::invalid(format!("Couldn't read svd_xml as a CMSIS-SVD description: {e}")))?),
        None => None,
    };
    let input = static_input::load(ctx, p.path.as_deref(), p.max_file_bytes)?;
    let refuse = |e: craft_anything_formats::FormatError| ToolError::invalid(format!("Couldn't read a vector table at offset {table_offset:#x}: {e}"));
    let mut lims = vec![
        Limitation::new(
            "table_not_proven",
            "The table is read where you said it is. Nothing proves these words are vectors: check the stack pointer and Reset handler look right, and that base_address matches how the image is loaded.",
        ),
        Limitation::new("not_executed", "Handlers are addresses read from the file; the code they point at is not decoded or run."),
    ];
    if svd.is_some() {
        lims.push(Limitation::new("svd_names", "Interrupt names come from the SVD text you supplied; they are not checked against the image."));
    }
    let (result, summary, cov, capped) = match arch {
        Arch::Arm(profile) => {
            let v = vector_table::arm_vectors(&input.bytes, profile, base, table_offset, p.max_irqs.unwrap_or(vector_table::MAX_ARM_IRQS), svd.as_deref())
                .map_err(refuse)?;
            let (rows, cov) = page(&v.slots, p.offset, p.limit);
            let summary = format!(
                "{} vector table: stack at {:#010x}, {} external interrupt slot(s), {} populated handler(s), {} Thumb-bit violation(s), {} handler(s) outside the image.",
                v.profile, v.initial_sp.value, v.irq_slots, v.populated, v.thumb_violations, v.outside_image
            );
            if v.irq_count_source == "scan" {
                lims.push(Limitation::new(
                    "irq_count_from_scan",
                    "Without an SVD description the number of external interrupts is where the words stop looking like handlers; a table whose later entries point outside the image looks shorter than it is.",
                ));
            }
            if v.irq_count_source == "limit" {
                lims.push(Limitation::new("irq_count_capped", "The table was still handler-like at max_irqs; later slots are not listed."));
            }
            lims.extend(v.issues.iter().map(|i| Limitation::new("vector_table", i.clone())));
            let capped = v.irq_count_source == "limit";
            let result = json!({"path": input.path, "architecture": v.profile, "table_address": v.table_address, "table_file_offset": v.table_file_offset,
                "initial_sp": v.initial_sp, "irq_slots": v.irq_slots, "irq_count_source": v.irq_count_source, "populated": v.populated,
                "thumb_violations": v.thumb_violations, "outside_image": v.outside_image, "shared_handlers": v.shared_handlers,
                "likely_default_handler": v.likely_default_handler, "svd_interrupts_beyond_table": v.svd_interrupts_beyond_table,
                "total_slots": v.slots.len(), "slots": rows});
            (result, summary, cov, capped)
        }
        Arch::Riscv => {
            let v = vector_table::riscv_vectors(&input.bytes, base, table_offset, p.max_irqs.unwrap_or(32), svd.as_deref()).map_err(refuse)?;
            let (rows, cov) = page(&v.slots, p.offset, p.limit);
            let trap = v.trap_entry.as_ref().and_then(|t| t.target.map(|a| format!("{a:#x}"))).unwrap_or_else(|| "undecoded".into());
            let summary =
                format!("RISC-V vector table at {:#x}: {} of {} slot(s) decoded as jumps; trap entry {trap}.", v.table_address, v.decoded, v.slots.len());
            lims.push(Limitation::new(
                "riscv_slot_count",
                "The number of table entries is not recorded in the image; this reads max_irqs slots of four bytes. Jumps through a register (JR, JALR) have no static target. Only the 32-bit and compressed jump forms listed are decoded.",
            ));
            lims.extend(v.issues.iter().map(|i| Limitation::new("vector_table", i.clone())));
            let result = json!({"path": input.path, "architecture": "riscv", "table_address": v.table_address, "table_file_offset": v.table_file_offset,
                "trap_entry": v.trap_entry, "decoded": v.decoded, "undecoded": v.undecoded, "shared_targets": v.shared_targets,
                "base_alignment_64": v.base_alignment_64, "total_slots": v.slots.len(), "slots": rows});
            (result, summary, cov, false)
        }
    };
    let cov: Coverage = partial(cov, capped);
    finish(ctx, "native_firmware_vectors_show", &input, params_json(&p), result, summary, cov, lims)
}

#[cfg(test)]
mod tests {
    use super::super::native_common::test_support::{call, call_err, engine_with};
    use serde_json::json;

    const BASE: u32 = 0x0800_0000;

    fn image() -> Vec<u8> {
        let thumb = |off: u32| (BASE + off) | 1;
        let mut w = vec![0x2000_4000u32, thumb(0x100), thumb(0x110), thumb(0x120)];
        w.resize(16, thumb(0x120));
        w[11] = thumb(0x130);
        // IRQ0..4: three share a default stub; IRQ2 has the Thumb bit clear.
        w.extend([thumb(0x200), thumb(0x300), BASE + 0x300, thumb(0x300), thumb(0x300)]);
        let mut v: Vec<u8> = w.iter().flat_map(|x| x.to_le_bytes()).collect();
        v.resize(0x400, 0);
        v
    }

    #[test]
    fn arm_table_names_exceptions_irqs_and_flags_violations() {
        let e = engine_with("fw.bin", &image());
        let r = call(&e, "native_firmware_vectors_show", json!({"architecture": "armv7e-m", "base_address": "0x08000000"}));
        let res = &r["result"];
        assert_eq!(res["irq_slots"], 5);
        assert_eq!(res["thumb_violations"], 1);
        let slots = res["slots"].as_array().unwrap();
        let reset = slots.iter().find(|s| s["name"] == "Reset").unwrap();
        assert_eq!(reset["handler"], 0x0800_0100u64);
        assert!(res["shared_handlers"].as_array().unwrap().iter().any(|s| s["handler"] == 0x0800_0300u64));
        // A profile without Mainline faults names fewer system exceptions for the same bytes.
        let m0 = call(&e, "native_firmware_vectors_show", json!({"architecture": "armv6-m", "base_address": "0x08000000"}));
        let sys = |v: &serde_json::Value| v["result"]["slots"].as_array().unwrap().iter().filter(|s| s["class"] == "system").count();
        assert!(sys(&m0) < sys(&r));
        assert!(r["limitations"].as_array().unwrap().iter().any(|l| l["code"] == "table_not_proven"));
    }

    #[test]
    fn svd_names_the_interrupts_it_describes() {
        let e = engine_with("fw.bin", &image());
        let svd = "<device><peripherals><peripheral><name>USART1</name><interrupt><name>USART1</name><value>1</value></interrupt></peripheral></peripherals></device>";
        let r = call(&e, "native_firmware_vectors_show", json!({"architecture": "armv7-m", "base_address": "0x08000000", "svd_xml": svd}));
        let irq1 = r["result"]["slots"].as_array().unwrap().iter().find(|s| s["irq"] == 1).unwrap();
        assert_eq!(irq1["svd"], json!(["USART1.USART1"]));
    }

    #[test]
    fn bad_input_is_refused_in_plain_words() {
        let e = engine_with("fw.bin", &image());
        assert!(call_err(&e, "native_firmware_vectors_show", json!({"architecture": "z80", "base_address": "0"})).message.contains("architecture"));
        assert!(
            !call_err(&e, "native_firmware_vectors_show", json!({"architecture": "armv7-m", "base_address": "0x0", "svd_xml": "<nope/>"})).message.is_empty()
        );
        assert!(
            !call_err(&e, "native_firmware_vectors_show", json!({"architecture": "armv7-m", "base_address": "0x0", "vector_table_offset": "0x10000"}))
                .message
                .is_empty()
        );
    }

    #[test]
    fn riscv_table_decodes_jumps_and_names_the_trap_entry() {
        // slot 0: jal x0, +0x40; slot 1: jal x0, +0x3c; both at 64-byte aligned addresses.
        let mut d = vec![0u8; 0x100];
        let jal = |imm: u32| ((imm >> 1 & 0x3ff) << 21) | 0x6f;
        d[0..4].copy_from_slice(&jal(0x40).to_le_bytes());
        d[4..8].copy_from_slice(&jal(0x3c).to_le_bytes());
        let e = engine_with("rv.bin", &d);
        let r = call(&e, "native_firmware_vectors_show", json!({"architecture": "riscv", "base_address": "0x20000000", "max_irqs": 2}));
        assert_eq!(r["result"]["trap_entry"]["target"], 0x2000_0040u64);
        assert_eq!(r["result"]["slots"][1]["target"], 0x2000_0040u64, "both slots land on the same handler");
        assert_eq!(r["result"]["decoded"], 2);
    }
}
