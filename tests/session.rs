//! End-to-end tests that type commands into a session.

mod common;

use common::*;
use opasm::arch::Arch;
use opasm::assembler::Assembler;
use opasm::engine::STACK_OFFSET;
use opasm::session::{COMMANDS, Session, Status};
use proptest::prelude::*;

// ----- Jumps are encoded for the address they run at -------------------------

fn jump(arch: &str, target: u64) -> String {
    let name = match arch {
        "x86" | "x64" => "jmp",
        "mips32" | "mips64" => "j",
        _ => "b",
    };
    format!("{name} 0x{target:x}")
}

#[test]
fn jump_target_is_encoded_from_its_own_address() {
    for arch in ARCHES {
        let mut session = session(arch);
        let source = session.engine.arch().code_base + 0x20;
        let target = session.engine.arch().code_base + 0x40;
        let code = session
            .engine
            .assemble(&jump(arch, target), source)
            .unwrap();
        session.engine.write_memory(source, &code).unwrap();
        let operands = &session.engine.disassemble(source, 1).unwrap()[0].operands;
        assert!(
            operands.contains(&format!("{target:x}")),
            "{arch}: {operands}"
        );
    }
}

// ----- One step runs one instruction -----------------------------------------

/// Two instructions that put 1 and 2 in two registers.
fn two_moves(arch: &str) -> [&'static str; 4] {
    match arch {
        "x86" => ["mov eax, 1", "mov ebx, 2", "eax", "ebx"],
        "x64" => ["mov rax, 1", "mov rbx, 2", "rax", "rbx"],
        "arm" => ["mov r0, #1", "mov r1, #2", "r0", "r1"],
        "arm64" => ["mov x0, #1", "mov x1, #2", "x0", "x1"],
        "mips32" | "mips64" => ["addiu $v0, $zero, 1", "addiu $v1, $zero, 2", "v0", "v1"],
        _ => ["li 3, 1", "li 4, 2", "r3", "r4"],
    }
}

#[test]
fn typed_instructions_run_and_advance() {
    for arch in ARCHES {
        let [first, second, a, b] = two_moves(arch);
        let mut session = session(arch);
        let start = session.engine.ip();
        ok(&mut session, first);
        let middle = session.engine.ip();
        ok(&mut session, second);
        assert!(start < middle && middle < session.engine.ip(), "{arch}");
        assert_eq!((reg(&session, a), reg(&session, b)), (1, 2), "{arch}");
    }
}

#[test]
fn step_runs_loaded_instructions_in_turn() {
    for arch in ARCHES {
        let [first, second, a, b] = two_moves(arch);
        let mut session = session(arch);
        place(&mut session, &[first, second]);
        ok(&mut session, "step");
        assert_eq!((reg(&session, a), reg(&session, b)), (1, 0), "{arch}");
        ok(&mut session, "step");
        assert_eq!((reg(&session, a), reg(&session, b)), (1, 2), "{arch}");
    }
}

#[test]
fn step_stops_at_the_jump_target() {
    for arch in ARCHES {
        let mut session = session(arch);
        let target = session.engine.arch().code_base + 0x40;
        place(&mut session, &[&jump(arch, target)]);
        ok(&mut session, "step");
        assert_eq!(session.engine.ip(), target, "{arch}");
    }
}

#[test]
fn run_counts_instructions_inside_a_loop() {
    let mut x64 = session("x64");
    place(&mut x64, &["mov rcx, 3", "x: dec rcx; jnz x"]);
    ok(&mut x64, "run 3");
    assert_eq!((reg(&x64, "rcx"), reg(&x64, "rip")), (2, 0x400007));
}

#[test]
fn breakpoint_inside_a_loop_is_hit() {
    let mut x64 = session("x64");
    place(&mut x64, &["mov rcx, 3", "x: dec rcx; jnz x"]);
    ok(&mut x64, "bp 0x40000a");
    ok(&mut x64, "run 100");
    assert_eq!((reg(&x64, "rcx"), reg(&x64, "rip")), (2, 0x40000A));
}

#[test]
fn jump_to_itself_returns() {
    let mut x64 = session("x64");
    ok(&mut x64, "jmp 0x400000");
    ok(&mut x64, "step");
    assert_eq!(reg(&x64, "rip"), 0x400000);
}

#[test]
fn rep_prefix_finishes_in_one_step() {
    let mut x64 = session("x64");
    for line in [
        "set_reg rdi 0x10000000",
        "mov al, 0x41",
        "mov rcx, 5",
        "rep stosb",
    ] {
        ok(&mut x64, line);
    }
    assert_eq!(reg(&x64, "rcx"), 0);
    assert_eq!(x64.engine.read_memory(0x10000000, 6).unwrap(), b"AAAAA\0");

    ok(&mut x64, "reset");
    place(
        &mut x64,
        &["mov rcx, 5", "lea rdi, [rsp]", "rep stosb", "nop"],
    );
    ok(&mut x64, "run 3");
    assert_eq!(reg(&x64, "rcx"), 0);
    let next = x64.engine.disassemble(x64.engine.ip(), 1).unwrap();
    assert_eq!(next[0].mnemonic, "nop");
}

#[test]
fn every_instruction_on_a_typed_line_runs() {
    let mut x64 = session("x64");
    ok(&mut x64, "mov rax, 1; mov rbx, 2");
    assert_eq!((reg(&x64, "rax"), reg(&x64, "rbx")), (1, 2));
    ok(&mut x64, "mov rcx, 3; x: inc rdx; dec rcx; jnz x");
    assert_eq!((reg(&x64, "rcx"), reg(&x64, "rdx")), (0, 3));
}

#[test]
fn mips_branch_includes_its_delay_slot() {
    for (branch, landing) in [("beq $v0, $v0, 16", 0x10), ("bne $v0, $v0, 16", 0x8)] {
        let mut mips = session("mips32");
        ok(&mut mips, branch);
        assert_eq!(mips.engine.ip(), 0x400000 + landing, "{branch}");
    }
}

#[test]
fn direct_mode_keeps_ip_even_for_jumps() {
    let mut x64 = session("x64");
    ok(&mut x64, "toggle_direct");
    ok(&mut x64, "jmp 0x400040");
    assert!(ok(&mut x64, "mov rax, 7").contains("Executed (direct): mov rax, 7"));
    assert_eq!((reg(&x64, "rip"), reg(&x64, "rax")), (0x400000, 7));
    assert_eq!(x64.engine.read_memory(0x400000, 8).unwrap(), [0; 8]);
    // Also when the line fails
    assert!(enter(&mut x64, "mov rax, [0]").contains("error: Memory access error"));
    assert_eq!(reg(&x64, "rip"), 0x400000);
}

#[test]
fn rewritten_code_is_not_run_from_cache() {
    for arch in ARCHES {
        let [first, second, a, b] = two_moves(arch);
        let mut session = session(arch);
        for line in ["toggle_direct", first, second] {
            ok(&mut session, line);
        }
        assert_eq!((reg(&session, a), reg(&session, b)), (1, 2), "{arch}");
    }
}

#[test]
fn patching_part_of_an_instruction_takes_effect() {
    let mut x64 = session("x64");
    for line in [
        "mov rax, 1",
        "set_mem 0x400003 9 1",
        "set_reg rip 0x400000",
        "step",
    ] {
        ok(&mut x64, line);
    }
    assert_eq!(reg(&x64, "rax"), 9);
}

#[test]
fn endless_execution_can_be_interrupted() {
    let mut x64 = session("x64");
    ok(&mut x64, "nop");
    place(&mut x64, &["x: inc rax; jmp x"]);
    ok(&mut x64, "set_reg rip 0x400000");
    for endless in ["run 0xffffffffffff", "x: inc rax; jmp x"] {
        let slice = std::time::Duration::from_millis(5);
        assert_eq!(x64.start(endless), Status::Busy);
        assert_eq!(x64.poll(slice), Status::Busy);
        x64.cancel();
        assert_eq!(x64.poll(slice), Status::Ready);
        assert!(
            x64.take_output()
                .last()
                .unwrap()
                .to_string()
                .contains("Interrupted")
        );
    }
    assert!(reg(&x64, "rax") > 2);
    assert!(ok(&mut x64, "run 4").contains("Executed 4 instructions"));
}

/// Keystone reads the 16 as an address here, which is the branch itself. The line
/// also holds the delay slot, so control never leaves it.
#[test]
fn mips_branch_to_itself_can_be_interrupted() {
    for arch in ["mips32", "mips64"] {
        let mut mips = session(arch);
        ok(&mut mips, "beq $v0, $v0, 16");
        assert_eq!(mips.start("beq $v0, $v0, 16"), Status::Busy);
        assert_eq!(mips.poll(std::time::Duration::from_millis(5)), Status::Busy);
        mips.cancel();
        mips.take_output();
        ok(&mut mips, "step");
        assert_eq!(mips.engine.ip(), 0x400010);
        assert!(ok(&mut mips, "run 5").contains("Executed 5 instructions"));
    }
}

// ----- Every architecture can use its stack ----------------------------------

#[test]
fn stack_store_and_load() {
    for arch in ARCHES {
        let (lines, register) = match arch {
            "x86" => (["mov eax, 5", "push eax", "pop ebx"], "ebx"),
            "x64" => (["mov rax, 5", "push rax", "pop rbx"], "rbx"),
            "arm" => (["mov r0, #5", "push {r0}", "pop {r1}"], "r1"),
            "arm64" => (
                ["mov x0, #5", "str x0, [sp, #-16]!", "ldr x1, [sp], #16"],
                "x1",
            ),
            "mips32" => (
                ["addiu $v0, $zero, 5", "sw $v0, 0($sp)", "lw $v1, 0($sp)"],
                "v1",
            ),
            "mips64" => (
                ["daddiu $v0, $zero, 5", "sd $v0, 0($sp)", "ld $v1, 0($sp)"],
                "v1",
            ),
            "ppc32" => (["li 3, 5", "stw 3, 0(1)", "lwz 4, 0(1)"], "r4"),
            _ => (["li 3, 5", "std 3, 0(1)", "ld 4, 0(1)"], "r4"),
        };
        let mut session = session(arch);
        for line in lines {
            ok(&mut session, line);
        }
        assert_eq!(reg(&session, register), 5, "{arch}");
    }
}

#[test]
fn ppc64_runs_64_bit_instructions() {
    let mut ppc = session("ppc64");
    for line in [
        "li 3, 5",
        "sldi 4, 3, 32",
        "mulld 5, 4, 3",
        "divd 6, 5, 3",
        "bl 0x10000040",
        "mflr 7",
    ] {
        ok(&mut ppc, line);
    }
    assert_eq!(reg(&ppc, "r4"), 5 << 32);
    assert_eq!(reg(&ppc, "r5"), 25 << 32);
    assert_eq!(reg(&ppc, "r6"), 5 << 32);
    assert_eq!(reg(&ppc, "r7"), 0x10000014);
}

// ----- Mistakes are reported, not fatal --------------------------------------

#[test]
fn bad_input_prints_an_error() {
    let mut x64 = session("x64");
    for (line, expected) in [
        ("set_reg nope 1", "error: Unknown register 'nope'"),
        ("set_reg rax", "error: Usage: set_reg"),
        ("set_reg rax nope", "error: Cannot parse value 'nope'"),
        ("set_mem $rsp -1", "error: -0x1 does not fit in 4 bytes"),
        (
            "set_mem $rsp 0x1122334455667788",
            "error: 0x1122334455667788 does not fit",
        ),
        ("set_mem $rsp 1 0xffffffffffff", "error: Cannot read"),
        ("memory $rsp -1", "error: Not a valid size"),
        ("memory $rsp 0xffffffffffffffff", "error: Cannot read"),
        (
            "memory $nope",
            "error: Cannot parse value '$nope': Unknown register: nope",
        ),
        ("memory 0xffffffffffffffff 2", "error: Cannot read"),
        ("memory -1", "error: Not an address"),
        ("memory", "error: Usage: memory"),
        ("disasm $rsp -1", "error: "),
        ("disasm 0xdead0000", "error: Cannot read"),
        ("telescope 0xdead0000", "error: Cannot read"),
        ("watch 0xdead0000", "error: Cannot read"),
        ("watch $rsp 0", "error: Nothing to watch"),
        ("unwatch $rsp", "error: Not watching"),
        ("clear_bp 0x400000", "error: No breakpoint"),
        ("arch z80", "error: Unknown architecture: z80"),
        ("load /nope", "error: Cannot read state file '/nope'"),
        ("load_bin [/nope]", "error: Cannot read file '[/nope]'"),
        ("save /nope/nope", "error: Cannot write state file"),
        (
            "mov rax, [/rbx]",
            "error: Assembly failed for 'mov rax, [/rbx]'",
        ),
        ("badinsn foo", "Invalid mnemonic"),
        ("]", "error: Assembly failed for ']': Keystone got stuck"),
        ("mov rax, é\0", "error: "),
        ("label:", "error: Failed to assemble"),
        ("?", "error: Usage"),
        ("? 1/0", "error: Division by zero"),
    ] {
        let output = enter(&mut x64, line);
        assert!(output.contains(expected), "{line}: {output}");
        ok(&mut x64, "nop");
    }
}

#[test]
fn blank_lines_do_nothing() {
    assert_eq!(enter(&mut session("x64"), "   "), "");
}

#[test]
fn quitting_is_reported() {
    assert_eq!(session("x64").exec("EXIT").0, Status::Quit);
}

// ----- Breakpoints -----------------------------------------------------------

#[test]
fn run_continues_past_a_breakpoint() {
    let mut x64 = session("x64");
    place(&mut x64, &["mov rax, 1", "mov rbx, 2", "mov rcx, 3"]);
    ok(&mut x64, "bp 0x400007");
    let output = ok(&mut x64, "run 3");
    assert!(output.contains("Executed 1 instructions"), "{output}");
    assert!(output.contains("Hit breakpoint at 0x400007"), "{output}");
    let output = ok(&mut x64, "run 2");
    assert!(output.contains("Executed 2 instructions"), "{output}");
    assert!(!output.contains("Hit breakpoint"), "{output}");
    assert_eq!((reg(&x64, "rbx"), reg(&x64, "rcx")), (2, 3));
}

#[test]
fn run_stops_each_time_round_a_loop() {
    let mut x64 = session("x64");
    place(&mut x64, &["mov rcx, 3", "x: dec rcx; jnz x"]);
    ok(&mut x64, "bp 0x400007");
    for left in [3, 2, 1] {
        assert!(ok(&mut x64, "run 100").contains("Hit breakpoint"));
        assert_eq!(reg(&x64, "rcx"), left);
    }
}

#[test]
fn breakpoints_are_listed_and_removed() {
    let mut x64 = session("x64");
    assert!(ok(&mut x64, "list_bp").contains("No breakpoints"));
    ok(&mut x64, "bp $rip");
    assert!(ok(&mut x64, "list_bp").contains("  0x400000"));
    ok(&mut x64, "clear_bp 0x400000");
    assert!(x64.engine.breakpoints.is_empty());
}

// ----- Registers and flags ---------------------------------------------------

fn flags_set(session: &Session) -> Vec<&'static str> {
    let flags = session.engine.arch().flags.iter();
    let set = flags.filter(|flag| session.engine.flags() >> flag.bit & 1 == 1);
    set.map(|flag| flag.name).collect()
}

#[test]
fn ppc_compare_sets_flags() {
    for arch in ["ppc32", "ppc64"] {
        for (value, flag) in [(4, "GT"), (5, "EQ"), (6, "LT")] {
            let mut session = session(arch);
            ok(&mut session, "li 3, 5");
            ok(&mut session, &format!("cmpwi 3, {value}"));
            assert_eq!(flags_set(&session), [flag], "{arch}");
        }
    }
}

#[test]
fn every_register_and_flag_is_listed() {
    for arch in ARCHES {
        let mut session = session(arch);
        let registers = session.engine.arch().registers.iter();
        let names: Vec<_> = registers.map(|r| r.name.clone()).collect();
        for (i, name) in names.iter().enumerate() {
            // Values that are all different
            session
                .engine
                .write_register(name, 0x1234_5600 + i as u64)
                .unwrap();
        }
        let values = session.engine.registers();
        let digits = session.engine.arch().word_size * 2;
        for width in [1, 60, 80, 100, 200] {
            session.width = width;
            let output = ok(&mut session, "registers");
            assert!(output.contains("Flags ("), "{arch}");
            let words = output.split_whitespace().collect::<Vec<_>>().join(" ");
            for (name, value) in names.iter().zip(&values) {
                let expected = format!("${name} 0x{value:0digits$x} {value}");
                assert!(
                    words.contains(&expected),
                    "{arch} at {width}: {expected}\n{output}"
                );
            }
        }
    }
    let mut x64 = session("x64");
    ok(&mut x64, "xor eax, eax");
    let output = ok(&mut x64, "registers");
    assert!(output.contains("Flags (RFLAGS) = 0x46"), "{output}");
    assert!(output.contains("ZF  1  Zero"), "{output}");
}

#[test]
fn mips_registers_answer_to_both_names() {
    for arch in ["mips32", "mips64"] {
        let mut mips = session(arch);
        ok(&mut mips, "set_reg v0 0x12");
        ok(&mut mips, "set_reg R3 0x34");
        assert_eq!((reg(&mips, "r2"), reg(&mips, "v1")), (0x12, 0x34));
        assert_eq!(reg(&mips, "r2 (v0)"), 0x12);
        assert!(ok(&mut mips, "? $v0 + $r3").contains("0x46"));
        ok(&mut mips, "? $CP0_STATUS");
    }
}

#[test]
fn set_reg_shows_the_stored_value() {
    let mut x64 = session("x64");
    assert!(ok(&mut x64, "set_reg rax -1").contains("RAX = 0xffffffffffffffff\n"));
    assert!(ok(&mut x64, "set_reg ebx 0x100000002").contains("EBX = 0x2\n"));
}

// ----- Looking at things -----------------------------------------------------

#[test]
fn help_lists_every_command_with_its_arguments() {
    let output = ok(&mut session("x64"), "help");
    assert!(output.contains("arch [name]"));
    assert!(output.contains("memory <addr> [size]"));
    for command in COMMANDS {
        assert!(output.contains(&format!("\n{} ", command.name)) || command.name == "?");
        for alias in command.aliases {
            assert!(output.contains(alias));
        }
    }
}

/// A command that shares its name with an instruction would make that
/// instruction impossible to type.
#[test]
fn commands_do_not_hide_instructions() {
    let operands = [
        "",
        " 1",
        " r1",
        " r1, r2",
        " eax",
        " $v0",
        " $v0, $v1",
        " 1, 2, 3",
    ];
    let names = COMMANDS
        .iter()
        .flat_map(|c| [&[c.name], c.aliases].concat());
    let lines: Vec<String> = names
        .filter(|name| *name != "?")
        .flat_map(|name| operands.map(|operands| format!("{name}{operands}")))
        .collect();
    let lines: Vec<&str> = lines.iter().map(String::as_str).collect();
    for name in ARCHES {
        let arch = Arch::get(name).unwrap();
        let assembler = Assembler::new(arch.ks.0, arch.ks.1).unwrap();
        let results = assembler.assemble_each(&lines, 0, |_| false).unwrap();
        assert_eq!(results.len(), lines.len());
        for (line, result) in lines.iter().zip(results) {
            let error = result.expect_err(line).message;
            assert!(error.contains("mnemonic"), "{name}: {line}: {error}");
        }
    }
}

#[test]
fn memory_is_shown_in_full() {
    let mut x64 = session("x64");
    let data: Vec<u8> = (0x41..0x41 + 36).collect();
    for address in [0x400000u64, 0x7FFF00080000] {
        x64.engine.write_memory(address, &data).unwrap();
        for (width, per_row) in [(60, 8), (80, 8), (100, 16), (200, 16)] {
            x64.width = width;
            let output = ok(&mut x64, &format!("memory {address:#x} 36"));
            assert!(output.lines().all(|line| line.len() <= width), "{output}");
            for (row, line) in data.chunks(per_row).zip(output.lines()) {
                let hex: Vec<_> = row.iter().map(|byte| format!("{byte:02x}")).collect();
                let words: Vec<_> = line.split_whitespace().collect();
                assert_eq!(words[1..=row.len()], hex[..], "{line}");
                assert!(line.ends_with(&format!("|{}|", str::from_utf8(row).unwrap())));
            }
        }
    }
}

#[test]
fn telescope_follows_pointers() {
    let mut x64 = session("x64");
    for line in [
        "set_mem 0x10000000 0x4847464544434241 8", // "ABCDEFGH"
        "set_mem 0x10000010 0x10000000 8",
        "set_mem 0x10000020 0x10000020 8", // points to itself
        "mov rax, 0x10000010",
        "push rax",
        "push 0x400000",
    ] {
        ok(&mut x64, line);
    }
    let output = ok(&mut x64, "telescope");
    let lines: Vec<_> = output.lines().collect();
    assert_eq!(lines.len(), 10);
    assert_eq!(
        lines[0],
        "0x00007fff0007fff0│+0x0000: 0x0000000000400000 → mov rax, 0x10000010  ← $rsp"
    );
    assert_eq!(
        lines[1],
        "0x00007fff0007fff8│+0x0008: 0x0000000010000010 → 0x0000000010000000 → 0x4847464544434241 \"ABCDEFGH\""
    );
    let output = ok(&mut x64, "telescope 0x10000020 1");
    assert_eq!(
        output,
        "0x0000000010000020│+0x0000: 0x0000000010000020 → 0x0000000010000020\n"
    );
    // Stops at the end of memory
    assert_eq!(ok(&mut x64, "telescope 0x100ffff0 100").lines().count(), 2);
}

#[test]
fn watches_survive_reset_but_not_arch() {
    let mut x64 = session("x64");
    ok(&mut x64, "watch $rsp");
    ok(&mut x64, "watch 0x10000000 32");
    ok(&mut x64, "watch 0x10000000 8");
    ok(&mut x64, "reset");
    let watches: Vec<_> = x64.watches.iter().map(|w| (w.address, w.size)).collect();
    assert_eq!(watches, [(0x7FFF00080000, 16), (0x10000000, 8)]);
    ok(&mut x64, "unwatch 0x10000000");
    assert_eq!(x64.watches.len(), 1);
    ok(&mut x64, "arch arm");
    assert!(x64.watches.is_empty());
}

// ----- Change highlighting ---------------------------------------------------

fn changed(session: &Session) -> Vec<String> {
    let registers = session.engine.arch().registers.iter();
    let values = session.engine.registers().into_iter().enumerate();
    let pairs = registers.zip(values);
    let changed = pairs.filter(|(_, (i, value))| session.is_register_changed(*i, *value));
    changed.map(|(register, _)| register.name.clone()).collect()
}

#[test]
fn changes_are_highlighted_until_the_next_one() {
    let mut x64 = session("x64");
    assert!(changed(&x64).is_empty());
    ok(&mut x64, "push 5");
    for look in ["", "memory $rsp", "registers"] {
        ok(&mut x64, look);
        assert_eq!(changed(&x64), ["rsp", "rip"], "{look}");
        let sp = x64.engine.sp();
        assert!(x64.is_memory_changed(sp, &x64.engine.read_memory(sp, 8).unwrap()));
        assert!(!x64.is_memory_changed(sp + 8, &x64.engine.read_memory(sp + 8, 8).unwrap()));
    }
    ok(&mut x64, "nop");
    assert_eq!(changed(&x64), ["rip"]);
    ok(&mut x64, "arch x86");
    assert!(changed(&x64).is_empty());
}

#[test]
fn nothing_outside_memory_counts_as_changed() {
    let mut x64 = session("x64");
    ok(&mut x64, "set_reg rsp 0x100ffffc");
    assert!(!x64.is_memory_changed(0x100ffffc, &[0; 8]));
    assert!(!x64.is_memory_changed(0, &[0; 8]));
}

// ----- Assembly files --------------------------------------------------------

#[test]
fn load_asm_supports_labels_and_comments() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("loop.asm");
    let source = "; counts to three\n# another comment\n  ; nop\nmov rcx, 3 ; don't panic\nagain:\n  \
                  inc rax\n  dec rcx\n  jnz again\nmov bl, ';'\n";
    std::fs::write(&path, source).unwrap();
    let mut x64 = session("x64");
    let output = ok(&mut x64, &format!("load_asm {}", path.display()));
    assert!(output.contains("Loaded 6 lines"), "{output}");
    ok(&mut x64, "run 11");
    assert_eq!(
        (reg(&x64, "rax"), reg(&x64, "rcx"), reg(&x64, "rbx")),
        (3, 0, u64::from(b';'))
    );
}

#[test]
fn load_asm_at_an_address() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("jump.asm");
    std::fs::write(&path, "jmp 0x400200\n").unwrap();
    let mut x64 = session("x64");
    ok(&mut x64, &format!("load_asm {} 0x400100", path.display()));
    ok(&mut x64, "step");
    assert_eq!(reg(&x64, "rip"), 0x400200);
}

#[test]
fn failed_load_asm_changes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("bad.asm");
    for (text, expected) in [
        (
            "mov rax, 1\n\nbadinsn foo\njnz later\n",
            "Line 3: 'badinsn foo': Invalid mnemonic",
        ),
        ("mov rax, 1\njmp nowhere\n", "Cannot find a symbol"),
        ("nop\nnop\n]\n", "Line 3: ']': Keystone got stuck"),
    ] {
        std::fs::write(&path, text).unwrap();
        let mut x64 = session("x64");
        let output = enter(&mut x64, &format!("load_asm {}", path.display()));
        assert!(output.contains(expected), "{output}");
        assert!(x64.engine.history.is_empty());
        assert_eq!(x64.engine.read_memory(0x400000, 8).unwrap(), [0; 8]);
    }
    std::fs::write(&path, "; nothing\n").unwrap();
    let output = ok(&mut session("x64"), &format!("load_asm {}", path.display()));
    assert!(output.contains("No valid instructions"), "{output}");
}

#[test]
fn dumped_assembly_can_be_loaded_again() {
    let dir = tempfile::tempdir().unwrap();
    let (source, dump) = (dir.path().join("a.asm"), dir.path().join("b.asm"));
    std::fs::write(&source, "mov rcx, 2\nagain: dec rcx\njnz again\n").unwrap();
    let mut x64 = session("x64");
    ok(&mut x64, &format!("load_asm {}", source.display()));
    ok(&mut x64, "run 5");
    ok(&mut x64, "mov rax, 1; mov rbx, 2");
    let code = x64.engine.read_memory(0x400000, 64).unwrap();

    ok(&mut x64, &format!("dump_asm {}", dump.display()));
    ok(&mut x64, "reset");
    ok(&mut x64, &format!("load_asm {}", dump.display()));
    assert_eq!(x64.engine.read_memory(0x400000, 64).unwrap(), code);
}

#[test]
fn binaries_can_be_loaded_and_dumped() {
    let dir = tempfile::tempdir().unwrap();
    let (source, dump) = (dir.path().join("a.bin"), dir.path().join("b.bin"));
    std::fs::write(&source, [0x90, 0x90, 0x48, 0xFF, 0xC0]).unwrap();
    let mut x64 = session("x64");
    ok(&mut x64, &format!("load_bin {} 0x400100", source.display()));
    ok(&mut x64, "run 3");
    assert_eq!((reg(&x64, "rax"), reg(&x64, "rip")), (1, 0x400105));
    ok(&mut x64, &format!("dump_mem {} 0x400100 5", dump.display()));
    assert_eq!(std::fs::read(dump).unwrap(), std::fs::read(source).unwrap());
}

#[test]
fn last_instruction_in_a_region_can_be_used() {
    let mut x64 = session("x64");
    x64.engine.write_memory(0x4FFFFE, &[0x90, 0x90]).unwrap();
    ok(&mut x64, "set_reg rip 0x4ffffe");
    assert!(ok(&mut x64, "disasm 0x4ffffe").contains("nop"));
    ok(&mut x64, "step");
    let around = x64.engine.code_around(0x4FFFFF, 3, 3);
    assert_eq!(around.last().unwrap().address, 0x4FFFFF);
    ok(&mut x64, "run 1");
    assert!(enter(&mut x64, "step").contains("error: Cannot read"));
}

// ----- Initial state ---------------------------------------------------------

#[test]
fn reset_restores_the_initial_state() {
    for arch in ARCHES {
        let mut session = session(arch);
        let (registers, floats) = (session.engine.registers(), session.engine.float_state());
        ok(&mut session, two_moves(arch)[0]);
        ok(&mut session, "bp 0x10");
        let sp = session.engine.sp();
        session.engine.write_memory(sp, b"dirt").unwrap();

        ok(&mut session, "reset");
        let engine = &session.engine;
        assert_eq!(engine.ip(), engine.arch().code_base);
        assert_eq!(engine.sp(), engine.arch().stack_base + STACK_OFFSET);
        assert_eq!(
            (engine.registers(), engine.float_state()),
            (registers, floats)
        );
        assert!(engine.breakpoints.is_empty() && engine.history.is_empty());
        for region in engine.regions() {
            let data = engine
                .read_memory(region.base, region.size as usize)
                .unwrap();
            assert!(data.iter().all(|byte| *byte == 0), "{arch} {}", region.name);
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(300))]

    /// Nothing that can be typed ends the session.
    #[test]
    fn odd_commands_never_panic(
        command in 0..COMMANDS.len(),
        arguments in prop::collection::vec(
            prop_oneof![
                Just("$rsp".to_owned()), Just("rax".to_owned()), Just("-1".to_owned()),
                Just("0".to_owned()), Just("0xffffffffffffffff".to_owned()),
                Just("0x400000".to_owned()), Just("1<<70".to_owned()), "\\PC{0,8}",
            ],
            0..4,
        ),
    ) {
        let name = COMMANDS[command].name;
        // These would write to files, and take their time
        prop_assume!(!["save", "dump_asm", "dump_mem", "run", "asm", "assemble"].contains(&name));
        let mut session = session("x64");
        session.exec(&format!("{name} {}", arguments.join(" ")));
    }
}
