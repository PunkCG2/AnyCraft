use craft_anything_disasm::{Mode, decode};

fn effects(bytes: &[u8]) -> (Vec<String>, Vec<String>, bool, bool) {
    let i = decode(Mode::X64, bytes, 0x1000, true).expect("decodes");
    (i.all_reads(), i.all_writes(), i.implicit.mem_reads, i.implicit.mem_writes)
}

fn has(list: &[String], r: &str) -> bool {
    list.iter().any(|x| x == r)
}

#[test]
fn push_and_pop_use_the_stack_pointer_and_stack_memory() {
    let (reads, writes, mem_r, mem_w) = effects(&[0x53]); // push rbx
    assert!(has(&reads, "rbx") && has(&reads, "rsp"), "{reads:?}");
    assert!(has(&writes, "rsp") && mem_w && !mem_r, "{writes:?}");
    let (reads, writes, mem_r, mem_w) = effects(&[0x5b]); // pop rbx
    assert!(has(&reads, "rsp") && has(&writes, "rbx") && has(&writes, "rsp"), "{reads:?} {writes:?}");
    assert!(mem_r && !mem_w);
}

#[test]
fn call_and_ret_use_the_stack() {
    let (reads, writes, _, mem_w) = effects(&[0xe8, 0, 0, 0, 0]);
    assert!(has(&reads, "rsp") && has(&writes, "rsp") && mem_w);
    let (reads, writes, mem_r, mem_w) = effects(&[0xc3]);
    assert!(has(&reads, "rsp") && has(&writes, "rsp") && mem_r && !mem_w);
}

#[test]
fn flags_and_implicit_registers_are_listed() {
    let (reads, writes, ..) = effects(&[0x48, 0x01, 0xd8]); // add rax, rbx
    assert!(has(&writes, "rflags") && !has(&reads, "rflags"), "{reads:?} {writes:?}");
    let (reads, ..) = effects(&[0x0f, 0x94, 0xc0]); // sete al
    assert!(has(&reads, "rflags"));
    let (reads, writes, ..) = effects(&[0x48, 0xf7, 0xe3]); // mul rbx
    assert!(has(&reads, "rax") && has(&writes, "rax") && has(&writes, "rdx"), "{reads:?} {writes:?}");
    let (reads, writes, mem_r, mem_w) = effects(&[0xf3, 0xa4]); // rep movsb
    assert!(has(&reads, "rsi") && has(&reads, "rdi") && has(&reads, "rcx"), "{reads:?}");
    assert!(has(&writes, "rcx") && mem_r && mem_w, "{writes:?}");
}

#[test]
fn explicit_memory_operands_set_the_memory_flags() {
    let (_, _, mem_r, mem_w) = effects(&[0x48, 0x8b, 0x03]); // mov rax, [rbx]
    assert!(mem_r && !mem_w);
    let (_, _, mem_r, mem_w) = effects(&[0x48, 0x89, 0x03]); // mov [rbx], rax
    assert!(!mem_r && mem_w);
    let (_, _, mem_r, mem_w) = effects(&[0x48, 0x8d, 0x03]); // lea rax, [rbx]
    assert!(!mem_r && !mem_w);
}

#[test]
fn stack_effects_stay_out_of_the_data_register_lists() {
    let i = decode(Mode::X64, &[0x53], 0x1000, true).unwrap();
    assert!(!has(&i.reads, "rsp") && !has(&i.writes, "rsp"));
}
