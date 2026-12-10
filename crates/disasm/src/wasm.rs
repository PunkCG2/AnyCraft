//! WebAssembly decoding: every function body in a module's code section, operator by operator,
//! into the same [`Insn`] the x86 and ARM decoders produce.
//!
//! WebAssembly is a stack machine with structured control flow, so one operator can't be decoded
//! on its own the way [`crate::decode`] decodes one x86 instruction at an address: a `br 1` names
//! a label depth, and what it reaches depends on the blocks around it. Each body is read once,
//! front to back, with a stack of open blocks, and branch targets are resolved to the byte offset
//! they reach. Addresses are byte offsets in the module file, so they match `wasm-objdump`-style
//! listings and the offsets [`craft_anything_formats::wasm`] reports.
//!
//! How control leaves each operator, in the [`Flow`] terms the other decoders use:
//! - `br` jumps, and `br_if`, `if` and the `br_on_*` family branch on a condition. A branch to a
//!   `block`, `if` or `try_table` reaches that block's `end`; a branch to a `loop` reaches the
//!   `loop` itself. `if` branches, when its condition is zero, to the operator after its `else`,
//!   or to its `end` when it has none. `else` (and a legacy `catch`) jumps to the block's `end`.
//! - `br_table` is an indirect jump; its resolved targets are the [`Op::Addr`] operands, the
//!   default last.
//! - `call` of a function defined in the module is a call to that function's body offset (its
//!   [`craft_anything_formats::wasm::WasmFunction::body_offset`]); `return_call` jumps there.
//!   A call to an imported function, or to one the module listing didn't keep, has no body in
//!   the module, so it is an indirect call (or jump) with the function index as an
//!   [`Op::Imm`]. `call_indirect` and `call_ref` are indirect.
//! - `return` and the function's last `end` return; `unreachable` and the `throw` family stop.
//!
//! Locals and globals are named `local<N>` and `global<N>` in [`Insn::reads`] and
//! [`Insn::writes`]; the operand stack isn't modelled. Basic blocks and the call graph are built
//! from this output elsewhere. Everything is bounded by [`WasmLimits`] and cancellable, and
//! nothing here panics on hostile input: a body that can't be read is decoded up to the operator
//! that failed, and the function says why it stopped.

use std::collections::HashMap;

use serde::Serialize;
use wasmparser::{
    BinaryReader, BlockType, BrTable, FunctionBody, HeapType, Ieee32, Ieee64, MemArg, Operator, Ordering, RefType, ResumeTable, TryTable, V128, ValType,
};

use crate::decode::{Flow, Insn, Kind, MemOp, Op};
use crate::{Control, DisasmError};

/// Caps that keep a huge or hostile module from exhausting memory or time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct WasmLimits {
    /// Functions decoded; later ones are left out and the result is marked truncated.
    pub max_functions: usize,
    /// Operators kept per function; decoding of that function stops after them.
    pub max_insns_per_function: usize,
    /// Operators kept across the whole module.
    pub max_total_insns: usize,
    /// Largest function body decoded, in bytes.
    pub max_body: usize,
    /// `br_table` targets kept as operands of one operator.
    pub max_table_targets: usize,
    /// `br_table` targets kept across the whole module. Each one is an [`Op::Addr`] and a
    /// pending fix-up, so a module of nothing but large tables is bounded by this, not only by
    /// its operator count. Decoding stops at the `br_table` that reaches it.
    pub max_total_targets: usize,
}

impl Default for WasmLimits {
    fn default() -> Self {
        WasmLimits {
            max_functions: 100_000,
            max_insns_per_function: 200_000,
            max_total_insns: 1_000_000,
            max_body: 16 << 20,
            max_table_targets: 4096,
            max_total_targets: 1_000_000,
        }
    }
}

/// `br_table` label depths written out in an operator's text; longer tables are summarised.
const TABLE_TEXT_DEPTHS: usize = 32;

/// One decoded function body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WasmFunctionCode {
    /// Index in the function index space (imports first).
    pub index: u32,
    pub name: Option<String>,
    /// File offset of the body (its local declarations), as the module listing gives it.
    pub body_offset: u64,
    pub body_size: u64,
    /// File offset of the first operator, after the local declarations.
    pub code_offset: Option<u64>,
    pub insns: Vec<Insn>,
    /// `br_table` targets read into this function's operators. Targets whose block never
    /// closed (the body stopped early) are dropped afterwards but still counted here, since they
    /// were held while decoding.
    pub table_targets: usize,
    /// The body was read to its final `end` with every branch target resolved.
    pub complete: bool,
    /// Decoding stopped at an operator limit, or a `br_table` kept only some of its targets.
    pub truncated: bool,
    /// Why decoding stopped early, with the file offset where it did.
    pub error: Option<String>,
}

/// Every decoded function body of a module.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WasmCode {
    pub functions: Vec<WasmFunctionCode>,
    pub total_insns: usize,
    /// `br_table` targets read across every decoded function (at most
    /// [`WasmLimits::max_total_targets`]); see [`WasmFunctionCode::table_targets`].
    pub total_targets: usize,
    /// Some functions or operators were left out: by these limits, or because the module
    /// listing itself was cut short.
    pub truncated: bool,
    /// Set when the module's structure could not be read to the end, so later functions may be
    /// missing.
    pub module_error: Option<String>,
    pub limits: WasmLimits,
}

impl WasmCode {
    /// The decoded function with this function index, if it was decoded.
    pub fn function(&self, index: u32) -> Option<&WasmFunctionCode> {
        self.functions.iter().find(|f| f.index == index)
    }
}

/// Decode every function body of a core WebAssembly module.
pub fn decode_module(data: &[u8], limits: &WasmLimits, ctl: &dyn Control) -> Result<WasmCode, DisasmError> {
    let report = craft_anything_formats::wasm::inspect(data).map_err(DisasmError::Format)?;
    if report.encoding != "module" {
        return Err(DisasmError::Unsupported(format!("WebAssembly {}: only core modules have a code section to decode", report.encoding)));
    }
    let bodies: HashMap<u32, u64> = report.functions.iter().map(|f| (f.index, f.body_offset)).collect();
    let mut out = WasmCode {
        functions: Vec::new(),
        total_insns: 0,
        total_targets: 0,
        truncated: report.truncated,
        module_error: report.parse_error.clone(),
        limits: *limits,
    };
    for f in &report.functions {
        if ctl.cancelled() {
            return Err(DisasmError::Cancelled);
        }
        if out.functions.len() >= limits.max_functions || out.total_insns >= limits.max_total_insns || out.total_targets >= limits.max_total_targets {
            out.truncated = true;
            break;
        }
        let budget = Budget {
            insns: limits.max_insns_per_function.min(limits.max_total_insns.saturating_sub(out.total_insns)),
            targets: limits.max_total_targets.saturating_sub(out.total_targets),
        };
        let code = decode_function(data, f.index, f.name.clone(), f.body_offset, f.body_size, &bodies, limits, budget, ctl)?;
        out.total_insns = out.total_insns.saturating_add(code.insns.len());
        out.total_targets = out.total_targets.saturating_add(code.table_targets);
        out.truncated |= code.truncated;
        out.functions.push(code);
    }
    Ok(out)
}

/// What one function may still keep of the module's limits.
#[derive(Debug, Clone, Copy)]
struct Budget {
    insns: usize,
    /// `br_table` targets.
    targets: usize,
}

/// A branch target not known yet: a forward branch waits for its block's `end`.
const UNRESOLVED: u64 = u64::MAX;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FrameKind {
    Function,
    Block,
    Loop,
    If,
    Else,
    Try,
    TryTable,
}

/// A branch operand waiting for its target: operand `op` of instruction `insn`, and its flow too
/// when `flow` is set.
#[derive(Debug, Clone, Copy)]
struct Fix {
    insn: usize,
    op: usize,
    flow: bool,
}

#[derive(Debug)]
struct Frame {
    kind: FrameKind,
    /// The frame's own operator offset: where a branch to a `loop` goes.
    start: u64,
    /// The `if` whose target is the operator after `else`, or `end` when there is no `else`.
    if_fix: Option<Fix>,
    pending: Vec<Fix>,
}

#[allow(clippy::too_many_arguments)]
fn decode_function(
    data: &[u8],
    index: u32,
    name: Option<String>,
    body_offset: u64,
    body_size: u64,
    bodies: &HashMap<u32, u64>,
    limits: &WasmLimits,
    budget: Budget,
    ctl: &dyn Control,
) -> Result<WasmFunctionCode, DisasmError> {
    let mut code = WasmFunctionCode {
        index,
        name,
        body_offset,
        body_size,
        code_offset: None,
        insns: Vec::new(),
        table_targets: 0,
        complete: false,
        truncated: false,
        error: None,
    };
    let Some(bytes) = body_bytes(data, body_offset, body_size) else {
        code.error = Some(format!("the body at {body_offset:#x} ({body_size} bytes) is outside the file"));
        return Ok(code);
    };
    if bytes.len() > limits.max_body {
        code.truncated = true;
        code.error = Some(format!("the body at {body_offset:#x} is {} bytes, over the {} byte limit", bytes.len(), limits.max_body));
        return Ok(code);
    }
    let body = FunctionBody::new(BinaryReader::new(bytes, body_offset));
    let mut reader = match body.get_operators_reader() {
        Ok(r) => r,
        Err(e) => {
            code.error = Some(format!("local declarations: {e}"));
            return Ok(code);
        }
    };
    code.code_offset = Some(reader.original_position());
    let mut stack = vec![Frame { kind: FrameKind::Function, start: reader.original_position(), if_fix: None, pending: Vec::new() }];
    let mut ended = false;
    while !reader.eof() {
        if code.insns.len().is_multiple_of(4096) && ctl.cancelled() {
            return Err(DisasmError::Cancelled);
        }
        let start = reader.original_position();
        if ended {
            code.error = Some(format!("operators after the function's final end at {start:#x}"));
            break;
        }
        if code.insns.len() >= budget.insns {
            code.truncated = true;
            code.error = Some(format!("stopped after {} operators at {start:#x}", budget.insns));
            break;
        }
        let op = match reader.read() {
            Ok(op) => op,
            Err(e) => {
                code.error = Some(e.to_string());
                break;
            }
        };
        // A `br_table` can be far longer than any x86 or ARM instruction; its whole length is
        // kept, so the next operator starts at `insn.end()`.
        let Ok(len) = u32::try_from(reader.original_position().saturating_sub(start)) else {
            code.error = Some(format!("the operator at {start:#x} is over {} bytes long", u32::MAX));
            break;
        };
        let mut raw = Raw::default();
        raw.visit_operator(&op);
        let mut insn = Insn {
            addr: start,
            len,
            mnemonic: wat_name(raw.visit),
            operands: raw.text.join(" "),
            kind: Kind::Other,
            flow: Flow::Next,
            cond: None,
            refs: Vec::new(),
            ops: raw.ops,
            reads: raw.reads,
            writes: raw.writes,
            sets_flags: false,
            implicit: Default::default(),
        };
        insn.kind = kind_of(&insn.mnemonic);
        if let Some(m) = insn.ops.iter_mut().find_map(|o| if let Op::Mem(m) = o { Some(m) } else { None }) {
            m.size = access_size(&insn.mnemonic);
        }
        let tables = Tables { per_op: limits.max_table_targets, left: budget.targets.saturating_sub(code.table_targets) };
        match control(&op, &mut insn, &mut code.insns, start, &mut stack, bodies, tables) {
            Ok(Step::Next) => {}
            Ok(Step::FunctionEnd) => ended = true,
            Ok(Step::Targets { kept, cut: false }) => code.table_targets = code.table_targets.saturating_add(kept),
            Ok(Step::Targets { kept, cut: true }) => {
                code.table_targets = code.table_targets.saturating_add(kept);
                code.truncated = true;
            }
            Ok(Step::TargetsExhausted { kept }) => {
                // The module's target budget is spent: keep this table's share and stop, as the
                // operator limits do.
                code.table_targets = code.table_targets.saturating_add(kept);
                code.truncated = true;
                code.error = Some(format!("stopped after {} br_table targets across the module at {start:#x}", limits.max_total_targets));
                code.insns.push(insn);
                break;
            }
            Err(e) => {
                code.error = Some(format!("{e} at {start:#x}"));
                code.insns.push(insn);
                break;
            }
        }
        code.insns.push(insn);
    }
    if code.error.is_none() && !ended {
        code.error = Some(format!("the body ends at {:#x} with {} block(s) still open", reader.original_position(), stack.len()));
    }
    // Targets that never resolved (the body stopped early) are unknown, not made up.
    let mut unresolved = false;
    for insn in &mut code.insns {
        let before = insn.ops.len();
        insn.ops.retain(|o| *o != Op::Addr(UNRESOLVED));
        unresolved |= insn.ops.len() != before;
        if matches!(insn.flow, Flow::Jump { target: UNRESOLVED } | Flow::Cond { target: UNRESOLVED }) {
            insn.flow = Flow::IndirectJump { slot: None };
            unresolved = true;
        }
    }
    code.complete = ended && code.error.is_none() && !unresolved && !code.truncated;
    Ok(code)
}

fn body_bytes(data: &[u8], offset: u64, size: u64) -> Option<&[u8]> {
    let start = usize::try_from(offset).ok()?;
    let end = start.checked_add(usize::try_from(size).ok()?)?;
    data.get(start..end)
}

enum Step {
    Next,
    FunctionEnd,
    /// A `br_table` kept `kept` targets; `cut` when its own limit left some out.
    Targets {
        kept: usize,
        cut: bool,
    },
    /// A `br_table` reached the module's target limit after keeping `kept` targets.
    TargetsExhausted {
        kept: usize,
    },
}

/// How many `br_table` targets the next operator may keep.
#[derive(Debug, Clone, Copy)]
struct Tables {
    /// [`WasmLimits::max_table_targets`].
    per_op: usize,
    /// What is left of [`WasmLimits::max_total_targets`] for the module.
    left: usize,
}

fn set_target(insns: &mut [Insn], fix: Fix, target: u64) {
    let Some(insn) = insns.get_mut(fix.insn) else { return };
    if let Some(op) = insn.ops.get_mut(fix.op) {
        *op = Op::Addr(target);
    }
    if fix.flow {
        insn.flow = match insn.flow {
            Flow::Jump { .. } => Flow::Jump { target },
            Flow::Cond { .. } => Flow::Cond { target },
            other => other,
        };
    }
}

/// Close the innermost block at its `end` (at `end`): every branch waiting on it lands there, and
/// so does an `if` with no `else`.
fn close(insns: &mut [Insn], stack: &mut Vec<Frame>, end: u64) {
    if let Some(frame) = stack.pop() {
        for &fix in frame.pending.iter().chain(frame.if_fix.iter()) {
            set_target(insns, fix, end);
        }
    }
}

/// Fill in `insn`'s flow from a control operator, and keep the block stack.
fn control(
    op: &Operator<'_>,
    insn: &mut Insn,
    insns: &mut [Insn],
    start: u64,
    stack: &mut Vec<Frame>,
    bodies: &HashMap<u32, u64>,
    tables: Tables,
) -> Result<Step, String> {
    let at = insns.len();
    let open = |stack: &mut Vec<Frame>, kind| stack.push(Frame { kind, start, if_fix: None, pending: Vec::new() });
    match op {
        Operator::Block { .. } => open(stack, FrameKind::Block),
        Operator::Loop { .. } => open(stack, FrameKind::Loop),
        Operator::Try { .. } => open(stack, FrameKind::Try),
        Operator::TryTable { .. } => open(stack, FrameKind::TryTable),
        Operator::If { .. } => {
            insn.flow = Flow::Cond { target: UNRESOLVED };
            insn.kind = Kind::Branch;
            let fix = Fix { insn: at, op: insn.ops.len(), flow: true };
            insn.ops.push(Op::Addr(UNRESOLVED));
            stack.push(Frame { kind: FrameKind::If, start, if_fix: Some(fix), pending: Vec::new() });
        }
        Operator::Else | Operator::Catch { .. } | Operator::CatchAll => {
            let want = if matches!(op, Operator::Else) { FrameKind::If } else { FrameKind::Try };
            let frame = stack.last_mut().filter(|f| f.kind == want).ok_or_else(|| format!("{} outside its block", insn.mnemonic))?;
            insn.flow = Flow::Jump { target: UNRESOLVED };
            insn.kind = Kind::Branch;
            let fix = Fix { insn: at, op: insn.ops.len(), flow: true };
            insn.ops.push(Op::Addr(UNRESOLVED));
            frame.pending.push(fix);
            if want == FrameKind::If {
                frame.kind = FrameKind::Else;
                // The `if`'s zero path starts right after this `else`.
                if let Some(fix) = frame.if_fix.take() {
                    set_target(insns, fix, insn.end());
                }
            }
        }
        Operator::End | Operator::Delegate { .. } => {
            if matches!(op, Operator::Delegate { .. }) && stack.last().map(|f| f.kind) != Some(FrameKind::Try) {
                return Err("delegate outside a try block".to_string());
            }
            if stack.len() == 1 {
                // The function's own label: a branch to it lands on this final `end`.
                close(insns, stack, start);
                insn.flow = Flow::Return;
                insn.kind = Kind::Ret;
                return Ok(Step::FunctionEnd);
            }
            close(insns, stack, start);
        }
        Operator::Br { relative_depth } => branch(insn, at, *relative_depth, stack, Flow::Jump { target: UNRESOLVED })?,
        Operator::BrIf { relative_depth }
        | Operator::BrOnNull { relative_depth }
        | Operator::BrOnNonNull { relative_depth }
        | Operator::BrOnCast { relative_depth, .. }
        | Operator::BrOnCastFail { relative_depth, .. }
        | Operator::BrOnCastDescEq { relative_depth, .. }
        | Operator::BrOnCastDescEqFail { relative_depth, .. } => branch(insn, at, *relative_depth, stack, Flow::Cond { target: UNRESOLVED })?,
        Operator::BrTable { targets } => {
            insn.flow = Flow::IndirectJump { slot: None };
            insn.kind = Kind::Branch;
            insn.ops.clear();
            let total = u64::from(targets.len()).saturating_add(1);
            let cap = tables.per_op.min(tables.left);
            let mut depths = Vec::new();
            let mut cut = false;
            for t in targets.targets() {
                if depths.len() >= cap {
                    cut = true;
                    break;
                }
                depths.push(t.map_err(|e| e.to_string())?);
            }
            if !cut {
                if depths.len() >= cap {
                    cut = true;
                } else {
                    depths.push(targets.default());
                }
            }
            insn.operands = table_text(&depths, total, cut);
            let kept = depths.len();
            for depth in depths {
                let fix = Fix { insn: at, op: insn.ops.len(), flow: false };
                insn.ops.push(Op::Addr(UNRESOLVED));
                label(stack, depth, fix, insn)?;
            }
            // The module's budget, not this table's own limit, is what ran out.
            if cut && cap < tables.per_op {
                return Ok(Step::TargetsExhausted { kept });
            }
            return Ok(Step::Targets { kept, cut });
        }
        Operator::Return => {
            insn.flow = Flow::Return;
            insn.kind = Kind::Ret;
        }
        Operator::Unreachable | Operator::Throw { .. } | Operator::ThrowRef | Operator::Rethrow { .. } => insn.flow = Flow::Stop,
        Operator::Call { function_index } => {
            insn.kind = Kind::Call;
            insn.flow = match bodies.get(function_index) {
                Some(&body) => {
                    insn.ops.push(Op::Addr(body));
                    Flow::Call { target: body }
                }
                None => Flow::IndirectCall { slot: None },
            };
        }
        Operator::ReturnCall { function_index } => {
            insn.kind = Kind::Branch;
            insn.flow = match bodies.get(function_index) {
                Some(&body) => {
                    insn.ops.push(Op::Addr(body));
                    Flow::Jump { target: body }
                }
                None => Flow::IndirectJump { slot: None },
            };
        }
        Operator::CallIndirect { .. } | Operator::CallRef { .. } => {
            insn.kind = Kind::Call;
            insn.flow = Flow::IndirectCall { slot: None };
        }
        Operator::ReturnCallIndirect { .. } | Operator::ReturnCallRef { .. } => {
            insn.kind = Kind::Branch;
            insn.flow = Flow::IndirectJump { slot: None };
        }
        _ => {}
    }
    Ok(Step::Next)
}

/// A `br_table`'s operand text: every label depth (the default last) for a short table; for a
/// long or cut one the first few, then how many there are, so the text stays bounded.
fn table_text(depths: &[u32], total: u64, cut: bool) -> String {
    let shown = depths.iter().take(TABLE_TEXT_DEPTHS).map(u32::to_string).collect::<Vec<_>>().join(" ");
    if cut {
        format!("{shown} ... ({total} targets, {} kept)", depths.len())
    } else if depths.len() > TABLE_TEXT_DEPTHS {
        format!("{shown} ... ({total} targets)")
    } else {
        shown
    }
}

fn branch(insn: &mut Insn, at: usize, depth: u32, stack: &mut [Frame], flow: Flow) -> Result<(), String> {
    insn.flow = flow;
    insn.kind = Kind::Branch;
    // The label depth stays as an immediate (`br 1`); the target goes after it.
    let fix = Fix { insn: at, op: insn.ops.len(), flow: true };
    insn.ops.push(Op::Addr(UNRESOLVED));
    label(stack, depth, fix, insn)
}

/// Point `fix` at the label `depth` blocks out: a loop's start now, any other block's `end` later.
fn label(stack: &mut [Frame], depth: u32, fix: Fix, insn: &mut Insn) -> Result<(), String> {
    let n = stack.len();
    let i = usize::try_from(depth)
        .ok()
        .and_then(|d| n.checked_sub(d.checked_add(1)?))
        .ok_or_else(|| format!("branch depth {depth} with {n} enclosing block(s)"))?;
    let frame = stack.get_mut(i).ok_or_else(|| format!("branch depth {depth} with {n} enclosing block(s)"))?;
    if frame.kind == FrameKind::Loop {
        let target = frame.start;
        if let Some(op) = insn.ops.get_mut(fix.op) {
            *op = Op::Addr(target);
        }
        if fix.flow {
            insn.flow = match insn.flow {
                Flow::Jump { .. } => Flow::Jump { target },
                Flow::Cond { .. } => Flow::Cond { target },
                other => other,
            };
        }
    } else {
        frame.pending.push(fix);
    }
    Ok(())
}

/// The text-format name of an operator from its visitor name: `visit_i32_load8_s` is
/// `i32.load8_s`, `visit_local_get` is `local.get`, `visit_br_if` stays `br_if`.
fn wat_name(visit: &str) -> String {
    const PREFIXES: &[&str] = &[
        "i32", "i64", "f32", "f64", "v128", "i8x16", "i16x8", "i32x4", "i64x2", "f32x4", "f64x2", "local", "global", "memory", "table", "ref", "data", "elem",
        "struct", "array", "any", "extern", "i31", "atomic", "cont",
    ];
    let name = visit.strip_prefix("visit_").unwrap_or(visit);
    let Some((head, rest)) = name.split_once('_') else { return name.to_string() };
    if !PREFIXES.contains(&head) {
        return name.to_string();
    }
    let mut out = format!("{head}.");
    let mut rest = rest;
    // `i32_atomic_rmw8_add_u` is `i32.atomic.rmw8.add_u`.
    if let Some(r) = rest.strip_prefix("atomic_") {
        out.push_str("atomic.");
        rest = r;
        if rest.starts_with("rmw")
            && let Some((rmw, r)) = rest.split_once('_')
        {
            out.push_str(rmw);
            out.push('.');
            rest = r;
        }
    }
    out.push_str(rest);
    out
}

/// What an operator does, coarsely, from its name (for the lifter and heuristics).
fn kind_of(mnemonic: &str) -> Kind {
    let op = mnemonic.rsplit('.').next().unwrap_or(mnemonic);
    match mnemonic {
        "nop" => return Kind::Nop,
        "local.get" | "local.set" | "local.tee" | "global.get" | "global.set" => return Kind::Mov,
        _ => {}
    }
    if !mnemonic.contains('.') {
        return Kind::Other;
    }
    if mnemonic.contains(".atomic.") {
        return if op.starts_with("load") {
            Kind::Load
        } else if op.starts_with("store") {
            Kind::Store
        } else {
            Kind::Other
        };
    }
    match op {
        "const" => Kind::Mov,
        "add" => Kind::Add,
        "sub" => Kind::Sub,
        "mul" => Kind::Mul,
        "div" | "div_s" | "div_u" | "rem_s" | "rem_u" => Kind::Div,
        "and" => Kind::And,
        "or" => Kind::Or,
        "xor" => Kind::Xor,
        "shl" => Kind::Shl,
        "shr_u" => Kind::Shr,
        "shr_s" => Kind::Sar,
        "neg" => Kind::Neg,
        "eqz" => Kind::Test,
        "eq" | "ne" | "lt" | "lt_s" | "lt_u" | "gt" | "gt_s" | "gt_u" | "le" | "le_s" | "le_u" | "ge" | "ge_s" | "ge_u" => Kind::Cmp,
        _ if op.starts_with("load") && !mnemonic.starts_with("memory.") => Kind::Load,
        _ if op.starts_with("store") && !mnemonic.starts_with("memory.") => Kind::Store,
        _ => Kind::Other,
    }
}

/// Bytes a load or store touches, from its name: `i64.load8_u` is 1, `i32.atomic.rmw16.add_u` 2,
/// `v128.load8x8_s` 8, `f64.store` 8. 0 when the name doesn't say.
fn access_size(mnemonic: &str) -> u8 {
    let (ty, op) = mnemonic.split_once('.').unwrap_or(("", mnemonic));
    let op = op.strip_prefix("atomic.").unwrap_or(op);
    // The access width written after the operation's name, if any.
    let width = if let Some(r) = op.strip_prefix("rmw") {
        r.split('.').next().unwrap_or("")
    } else if let Some(r) = op.strip_prefix("load").or_else(|| op.strip_prefix("store")) {
        if r.contains('x') {
            // `v128.load8x8_s`, `v128.load32x2_u`: eight bytes widened into lanes.
            return 8;
        }
        r.split('_').next().unwrap_or("")
    } else {
        return 0;
    };
    match width {
        "8" => 1,
        "16" => 2,
        "32" => 4,
        "64" => 8,
        _ => match ty {
            "i32" | "f32" => 4,
            "i64" | "f64" => 8,
            "v128" => 16,
            _ => 0,
        },
    }
}

/// An operator's name and operands, gathered by visiting it.
#[derive(Default)]
struct Raw {
    visit: &'static str,
    text: Vec<String>,
    ops: Vec<Op>,
    reads: Vec<String>,
    writes: Vec<String>,
}

/// One operand of an operator, in text and as an [`Op`].
trait Arg {
    fn put(&self, name: &str, raw: &mut Raw);
}

impl Arg for u32 {
    fn put(&self, name: &str, raw: &mut Raw) {
        match name {
            "local_index" | "global_index" => {
                let reg = format!("{}{self}", name.trim_end_matches("_index"));
                raw.text.push(self.to_string());
                raw.ops.push(Op::Reg(reg));
            }
            _ => {
                raw.text.push(self.to_string());
                raw.ops.push(Op::Imm(i64::from(*self)));
            }
        }
    }
}

impl Arg for u8 {
    fn put(&self, _: &str, raw: &mut Raw) {
        raw.text.push(self.to_string());
        raw.ops.push(Op::Imm(i64::from(*self)));
    }
}

impl Arg for i32 {
    fn put(&self, _: &str, raw: &mut Raw) {
        raw.text.push(self.to_string());
        raw.ops.push(Op::Imm(i64::from(*self)));
    }
}

impl Arg for i64 {
    fn put(&self, _: &str, raw: &mut Raw) {
        raw.text.push(self.to_string());
        raw.ops.push(Op::Imm(*self));
    }
}

impl Arg for Ieee32 {
    fn put(&self, _: &str, raw: &mut Raw) {
        raw.text.push(f32::from_bits(self.bits()).to_string());
        // The encoded bits, so a NaN keeps its payload.
        raw.ops.push(Op::Imm(i64::from(self.bits())));
    }
}

impl Arg for Ieee64 {
    fn put(&self, _: &str, raw: &mut Raw) {
        raw.text.push(f64::from_bits(self.bits()).to_string());
        raw.ops.push(Op::Imm(self.bits() as i64));
    }
}

impl Arg for V128 {
    fn put(&self, _: &str, raw: &mut Raw) {
        let words: Vec<String> = self.bytes().as_chunks::<4>().0.iter().map(|c| format!("{:#010x}", u32::from_le_bytes(*c))).collect();
        raw.text.push(format!("i32x4 {}", words.join(" ")));
    }
}

impl Arg for [u8; 16] {
    fn put(&self, _: &str, raw: &mut Raw) {
        let lanes: Vec<String> = self.iter().map(u8::to_string).collect();
        raw.text.push(lanes.join(" "));
    }
}

impl Arg for MemArg {
    fn put(&self, _: &str, raw: &mut Raw) {
        let mut parts = Vec::new();
        if self.memory != 0 {
            parts.push(self.memory.to_string());
        }
        if self.offset != 0 {
            parts.push(format!("offset={}", self.offset));
        }
        if self.align != self.max_align {
            parts.push(format!("align={}", 1u64.checked_shl(u32::from(self.align)).unwrap_or(0)));
        }
        if !parts.is_empty() {
            raw.text.push(parts.join(" "));
        }
        raw.ops.push(Op::Mem(MemOp {
            base: None,
            index: None,
            index_shift: None,
            scale: 1,
            disp: i64::try_from(self.offset).unwrap_or(i64::MAX),
            size: 0,
            addr: None,
            seg: None,
        }));
    }
}

impl Arg for BlockType {
    fn put(&self, _: &str, raw: &mut Raw) {
        match self {
            BlockType::Empty => {}
            BlockType::Type(t) => raw.text.push(format!("(result {t})")),
            BlockType::FuncType(i) => raw.text.push(format!("(type {i})")),
        }
    }
}

impl Arg for BrTable<'_> {
    fn put(&self, _: &str, raw: &mut Raw) {
        // Listed by `control`, which keeps a bounded number of targets.
        raw.text.push(format!("{} targets", u64::from(self.len()).saturating_add(1)));
    }
}

impl Arg for ValType {
    fn put(&self, _: &str, raw: &mut Raw) {
        raw.text.push(self.to_string());
    }
}

impl Arg for Vec<ValType> {
    fn put(&self, _: &str, raw: &mut Raw) {
        if !self.is_empty() {
            let tys: Vec<String> = self.iter().map(ValType::to_string).collect();
            raw.text.push(format!("(result {})", tys.join(" ")));
        }
    }
}

impl Arg for RefType {
    fn put(&self, _: &str, raw: &mut Raw) {
        raw.text.push(self.to_string());
    }
}

macro_rules! debug_arg {
    ($($t:ty),*) => {$(
        impl Arg for $t {
            fn put(&self, _: &str, raw: &mut Raw) {
                raw.text.push(format!("{self:?}"));
            }
        }
    )*};
}
debug_arg!(HeapType, Ordering, TryTable, ResumeTable);

macro_rules! define_visit {
    ($(@$proposal:ident $op:ident $({ $($arg:ident: $argty:ty),* })? => $visit:ident ($($ann:tt)*))*) => {
        $(
            fn $visit(&mut self $($(,$arg: $argty)*)?) -> Self::Output {
                self.visit = stringify!($visit);
                $($( $arg.put(stringify!($arg), self); )*)?
            }
        )*
    };
}

impl<'a> wasmparser::VisitOperator<'a> for Raw {
    type Output = ();

    fn simd_visitor(&mut self) -> Option<&mut dyn wasmparser::VisitSimdOperator<'a, Output = Self::Output>> {
        Some(self)
    }

    wasmparser::for_each_visit_operator!(define_visit);
}

impl wasmparser::VisitSimdOperator<'_> for Raw {
    wasmparser::for_each_visit_simd_operator!(define_visit);
}

impl Raw {
    fn visit_operator(&mut self, op: &Operator<'_>) {
        wasmparser::VisitOperator::visit_operator(self, op);
        let reg = self.ops.iter().find_map(|o| if let Op::Reg(r) = o { Some(r.clone()) } else { None });
        if let Some(reg) = reg {
            match self.visit {
                "visit_local_get" | "visit_global_get" => self.reads.push(reg),
                "visit_local_set" | "visit_local_tee" | "visit_global_set" => self.writes.push(reg),
                _ => {}
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::NoControl;

    fn leb(out: &mut Vec<u8>, mut v: usize) {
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
        leb(m, body.len());
        m.extend_from_slice(body);
    }

    /// Function 1: nested block/loop with `br_if 1` and `br 0`, an `if`/`else`, a call to the
    /// imported function 0 and one to function 2.
    pub(crate) const BRANCHES: &[u8] = &[
        0x02, 0x40, // 0 block
        0x03, 0x40, // 1 loop
        0x20, 0, // 2 local.get 0
        0x0d, 1, // 3 br_if 1
        0x0c, 0,    // 4 br 0
        0x0b, // 5 end (loop)
        0x0b, // 6 end (block)
        0x20, 0, // 7 local.get 0
        0x04, 0x7f, // 8 if (result i32)
        0x41, 1,    // 9 i32.const 1
        0x05, // 10 else
        0x41, 2,    // 11 i32.const 2
        0x0b, // 12 end (if)
        0x10, 0, // 13 call 0 (imported)
        0x10, 2,    // 14 call 2
        0x0b, // 15 end (function)
    ];

    /// Function 2: `br_table 0 1 1` out of two nested blocks.
    pub(crate) const TABLE: &[u8] = &[
        0x02, 0x40, // 0 block
        0x02, 0x40, // 1 block
        0x20, 0, // 2 local.get 0
        0x0e, 2, 0, 1, 1,    // 3 br_table 0 1 (default 1)
        0x0b, // 4 end (inner)
        0x41, 10,   // 5 i32.const 10
        0x0f, // 6 return
        0x0b, // 7 end (outer)
        0x41, 20,   // 8 i32.const 20
        0x0b, // 9 end (function)
    ];

    /// A valid module: `env.f: (i32) -> i32` imported, then two `(i32) -> i32` functions with
    /// these bodies (no locals).
    pub(crate) fn module(bodies: &[&[u8]]) -> Vec<u8> {
        let mut m = b"\0asm\x01\0\0\0".to_vec();
        section(&mut m, 1, &[1, 0x60, 1, 0x7f, 1, 0x7f]);
        section(&mut m, 2, &[1, 3, b'e', b'n', b'v', 1, b'f', 0, 0]);
        let mut funcs = Vec::new();
        leb(&mut funcs, bodies.len());
        funcs.extend(std::iter::repeat_n(0u8, bodies.len()));
        section(&mut m, 3, &funcs);
        let mut code = Vec::new();
        leb(&mut code, bodies.len());
        for body in bodies {
            leb(&mut code, body.len() + 1);
            code.push(0); // no local declarations
            code.extend_from_slice(body);
        }
        section(&mut m, 10, &code);
        m
    }

    /// A body of `tables` `br_table`s inside one block, each with `targets` label depths (all 0)
    /// and a default, so every one branches to the block's `end`.
    pub(crate) fn tables_body(tables: usize, targets: usize) -> Vec<u8> {
        let mut body = vec![0x02, 0x40]; // block
        for _ in 0..tables {
            body.extend_from_slice(&[0x20, 0, 0x0e]); // local.get 0; br_table
            leb(&mut body, targets);
            body.extend(std::iter::repeat_n(0u8, targets + 1)); // the depths, then the default
        }
        body.extend_from_slice(&[0x0b, 0x41, 0, 0x0b]); // end; i32.const 0; end
        body
    }

    fn decoded(bodies: &[&[u8]], limits: &WasmLimits) -> WasmCode {
        decode_module(&module(bodies), limits, &NoControl).unwrap()
    }

    #[test]
    fn module_listing_is_valid() {
        let report = craft_anything_formats::wasm::inspect(&module(&[BRANCHES, TABLE])).unwrap();
        assert!(report.validation.valid, "{:?}", report.validation);
        assert_eq!(report.functions.len(), 2);
    }

    #[test]
    fn structured_branches_resolve_to_the_offsets_they_reach() {
        let code = decoded(&[BRANCHES, TABLE], &WasmLimits::default());
        let (f, g) = (code.function(1).unwrap(), code.function(2).unwrap());
        assert!(f.complete && f.error.is_none(), "{f:?}");
        let i = &f.insns;
        assert_eq!(i.len(), 16);
        // Operators are contiguous from the first one after the locals.
        assert_eq!(Some(i[0].addr), f.code_offset);
        assert_eq!(f.code_offset, Some(f.body_offset + 1));
        assert!(i.windows(2).all(|w| w[0].end() == w[1].addr));
        // `br_if 1` inside the loop leaves the outer block: it lands on that block's `end`.
        assert_eq!((i[3].mnemonic.as_str(), i[3].flow, i[3].kind), ("br_if", Flow::Cond { target: i[6].addr }, Kind::Branch));
        assert_eq!(i[3].ops, [Op::Imm(1), Op::Addr(i[6].addr)]);
        // `br 0` to a loop goes back to the loop.
        assert_eq!(i[4].flow, Flow::Jump { target: i[1].addr });
        // `if` skips to after `else` when its condition is zero; `else` jumps to the `end`.
        assert_eq!(i[8].flow, Flow::Cond { target: i[11].addr });
        assert_eq!(i[10].flow, Flow::Jump { target: i[12].addr });
        assert_eq!(i[5].flow, Flow::Next);
        // An imported callee has no body here; a defined one is called at its body offset.
        assert_eq!((i[13].flow, &i[13].ops), (Flow::IndirectCall { slot: None }, &vec![Op::Imm(0)]));
        assert_eq!(i[14].flow, Flow::Call { target: g.body_offset });
        assert_eq!(i[15].flow, Flow::Return);
        assert_eq!((i[2].text(), &i[2].reads, i[2].kind), ("local.get 0".to_string(), &vec!["local0".to_string()], Kind::Mov));
        assert_eq!(i[9].text(), "i32.const 1");
        assert_eq!(i[8].text(), "if (result i32)");

        let t = &g.insns;
        assert!(g.complete, "{g:?}");
        assert_eq!(t[3].flow, Flow::IndirectJump { slot: None });
        assert_eq!(t[3].ops, [Op::Addr(t[4].addr), Op::Addr(t[7].addr), Op::Addr(t[7].addr)]);
        assert_eq!(t[3].text(), "br_table 0 1 1");
        assert_eq!(t[6].flow, Flow::Return);
        assert_eq!(code.total_insns, 26);
    }

    #[test]
    fn an_if_without_else_skips_to_its_end() {
        // local.get 0; if; nop; end; i32.const 0; end
        let body: &[u8] = &[0x20, 0, 0x04, 0x40, 0x01, 0x0b, 0x41, 0, 0x0b];
        let code = decoded(&[body], &WasmLimits::default());
        let i = &code.function(1).unwrap().insns;
        assert_eq!(i[1].flow, Flow::Cond { target: i[3].addr });
    }

    #[test]
    fn a_body_cut_short_keeps_what_it_read_and_no_made_up_targets() {
        let m = module(&[BRANCHES]);
        let report = craft_anything_formats::wasm::inspect(&m).unwrap();
        let f = &report.functions[0];
        // Stop the body right after `br_if 1`, before the block it leaves is closed.
        let bodies = HashMap::new();
        let budget = Budget { insns: usize::MAX, targets: usize::MAX };
        let code = decode_function(&m, f.index, None, f.body_offset, 1 + 8, &bodies, &WasmLimits::default(), budget, &NoControl).unwrap();
        assert!(!code.complete);
        assert!(code.error.as_deref().is_some_and(|e| e.contains("still open")), "{:?}", code.error);
        assert_eq!(code.insns.len(), 4);
        assert_eq!(code.insns[3].flow, Flow::IndirectJump { slot: None });
        assert_eq!(code.insns[3].ops, [Op::Imm(1)]);
    }

    #[test]
    fn a_branch_past_the_outermost_block_stops_with_its_offset() {
        // br 3 with only the function's own label around it.
        let code = decoded(&[&[0x0c, 3, 0x0b]], &WasmLimits::default());
        let f = code.function(1).unwrap();
        assert!(!f.complete);
        assert!(f.error.as_deref().is_some_and(|e| e.contains("branch depth 3")), "{:?}", f.error);
        assert!(f.insns.iter().all(|i| !i.ops.contains(&Op::Addr(UNRESOLVED))));
    }

    #[test]
    fn limits_cut_functions_operators_and_table_targets() {
        let small = WasmLimits { max_insns_per_function: 5, ..WasmLimits::default() };
        let code = decoded(&[BRANCHES, TABLE], &small);
        assert!(code.truncated);
        assert!(code.functions.iter().all(|f| f.insns.len() == 5 && f.truncated && !f.complete));

        let total = WasmLimits { max_total_insns: 20, ..WasmLimits::default() };
        let code = decoded(&[BRANCHES, TABLE], &total);
        assert_eq!((code.total_insns, code.truncated), (20, true));

        let one = WasmLimits { max_functions: 1, ..WasmLimits::default() };
        let code = decoded(&[BRANCHES, TABLE], &one);
        assert_eq!((code.functions.len(), code.truncated), (1, true));

        let table = WasmLimits { max_table_targets: 1, ..WasmLimits::default() };
        let code = decoded(&[TABLE], &table);
        let f = code.function(1).unwrap();
        assert!(f.truncated && !f.complete && code.truncated);
        assert_eq!(f.insns[3].ops.len(), 1);
    }

    #[test]
    fn many_large_tables_stop_at_the_module_target_limit() {
        // Three functions of three 4,000-target tables each (12,003 targets a function): 36,009
        // wanted, 15,000 allowed. The first function fits; the second stops in its first table.
        let body = tables_body(3, 4000);
        let limits = WasmLimits { max_total_targets: 15_000, ..WasmLimits::default() };
        let code = decoded(&[&body, &body, &body], &limits);
        assert!(code.truncated);
        assert_eq!(code.total_targets, 15_000);
        assert_eq!(code.functions.len(), 2);
        let targets = |f: &WasmFunctionCode| f.insns.iter().map(|i| i.ops.iter().filter(|o| matches!(o, Op::Addr(_))).count()).sum::<usize>();
        let (first, stopped) = (&code.functions[0], &code.functions[1]);
        assert!(first.complete && first.error.is_none(), "{:?}", first.error);
        assert_eq!((first.table_targets, targets(first)), (12_003, 12_003));
        // The function holding the table that reached the limit says so and stops there.
        assert!(stopped.truncated && !stopped.complete);
        assert!(stopped.error.as_deref().is_some_and(|e| e.contains("br_table targets across the module")), "{:?}", stopped.error);
        assert_eq!(stopped.table_targets, 2_997);
        assert_eq!(stopped.insns.last().map(|i| (i.mnemonic.as_str(), i.flow)), Some(("br_table", Flow::IndirectJump { slot: None })));
        // Its block never closed, so none of those targets is made up.
        assert!(stopped.insns.iter().all(|i| !i.ops.contains(&Op::Addr(UNRESOLVED))));
        // Operand text stays short however many targets a table has.
        assert!(code.functions.iter().flat_map(|f| &f.insns).all(|i| i.operands.len() < 200), "operand text over 200 bytes");

        // The default limit holds too: 300 tables of 4,001 targets ask for 1,200,300.
        let big = tables_body(300, 4000);
        let code = decoded(&[&big], &WasmLimits::default());
        assert!(code.truncated && code.total_targets == WasmLimits::default().max_total_targets, "{}", code.total_targets);
    }

    #[test]
    fn a_long_table_keeps_its_whole_length() {
        // 300 depths: the operator is 1 + 2 (LEB count) + 300 + 1 (default) = 304 bytes.
        let body = tables_body(1, 300);
        let code = decoded(&[&body], &WasmLimits::default());
        let f = code.function(1).unwrap();
        assert!(f.complete, "{f:?}");
        let i = &f.insns;
        assert_eq!((i[2].mnemonic.as_str(), i[2].len), ("br_table", 304));
        assert_eq!(i[3].addr, i[2].addr + u64::from(i[2].len));
        assert_eq!(i[3].addr, i[2].end());
        assert!(i.windows(2).all(|w| w[0].end() == w[1].addr));
        assert_eq!(i[2].ops.len(), 301);
        assert!(i[2].operands.ends_with("... (301 targets)"), "{}", i[2].operands);
    }

    #[test]
    fn a_cancelled_decode_stops() {
        struct Stop;
        impl Control for Stop {
            fn cancelled(&self) -> bool {
                true
            }
        }
        assert_eq!(decode_module(&module(&[BRANCHES]), &WasmLimits::default(), &Stop), Err(DisasmError::Cancelled));
    }

    #[test]
    fn components_are_refused() {
        assert!(matches!(decode_module(b"\0asm\x0d\0\x01\0", &WasmLimits::default(), &NoControl), Err(DisasmError::Unsupported(_))));
    }

    #[test]
    fn operator_names_follow_the_text_format() {
        for (visit, wat) in [
            ("visit_i32_load8_s", "i32.load8_s"),
            ("visit_local_get", "local.get"),
            ("visit_br_if", "br_if"),
            ("visit_call_indirect", "call_indirect"),
            ("visit_i32_atomic_rmw8_add_u", "i32.atomic.rmw8.add_u"),
            ("visit_memory_atomic_wait32", "memory.atomic.wait32"),
            ("visit_i8x16_extract_lane_s", "i8x16.extract_lane_s"),
            ("visit_ref_is_null", "ref.is_null"),
        ] {
            assert_eq!(wat_name(visit), wat);
        }
        for (name, size) in [
            ("i64.load8_u", 1),
            ("i32.store16", 2),
            ("i64.store32", 4),
            ("f64.load", 8),
            ("v128.load8x8_s", 8),
            ("v128.load32_zero", 4),
            ("v128.load", 16),
            ("i32.atomic.rmw16.add_u", 2),
            ("i64.atomic.rmw.cmpxchg", 8),
            ("memory.copy", 0),
        ] {
            assert_eq!(access_size(name), size, "{name}");
        }
    }

    #[test]
    fn memory_operands_keep_offset_and_access_size() {
        // local.get 0; i64.load16_u offset=8 align=1; i32.wrap_i64; end
        let code = decoded(&[&[0x20, 0, 0x33, 0, 8, 0xa7, 0x0b]], &WasmLimits::default());
        let i = &code.function(1).unwrap().insns[1];
        assert_eq!((i.text(), i.kind), ("i64.load16_u offset=8 align=1".to_string(), Kind::Load));
        assert!(matches!(&i.ops[..], [Op::Mem(MemOp { disp: 8, size: 2, .. })]), "{:?}", i.ops);
    }
}
