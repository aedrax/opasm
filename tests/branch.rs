//! Branch predictions, checked by taking the branches.

mod common;

use common::*;
use opasm::arch::{Arch, Family};
use opasm::assembler::Assembler;
use opasm::branch::predict;
use opasm::engine::Engine;

/// Where all the branches go, after the start of the code.
const DISTANCE: u64 = 0x40;

const VALUES: [u64; 12] = [
    0,
    1,
    2,
    8,
    0xFFFF,
    0x1_0001,
    0x8000_0000,
    0xFFFF_FFFF,
    0x1_0000_0000,
    0x1_0000_0001,
    1 << 63,
    u64::MAX,
];

fn with(names: &[&str], conditions: &str, suffix: &str) -> Vec<String> {
    let conditions = conditions.split(' ');
    let lines = conditions.flat_map(|c| names.iter().map(move |n| n.replace('?', c)));
    lines.map(|name| format!("{name}{suffix}")).collect()
}

fn branches(arch: &Arch) -> Vec<String> {
    let target = format!(" {:#x}", arch.code_base + DISTANCE);
    match arch.family {
        Family::X86 => {
            let all = "o no b ae e ne be a s ns p np l ge le g";
            let mut lines = with(&["j?"], all, &target);
            lines.extend(with(&["?"], "loop loope loopne jecxz", &target));
            // Forms that Keystone has no name for, with the smaller counter
            lines.extend(with(&[".byte 0x67, 0xe?, 0x3d"], "0 1 2", ""));
            lines.push(match arch.word_size {
                8 => format!("jrcxz{target}"),
                _ => format!("jcxz{target}"),
            });
            lines
        }
        Family::Arm => {
            let all = "eq ne hs lo mi pl vs vc hi ls ge lt gt le";
            let mut lines = with(&["b?", "bl?"], all, &target);
            lines.extend(with(&["bx?", "blx?"], all, " lr"));
            lines
        }
        Family::Arm64 => {
            let all = "eq ne hs lo mi pl vs vc hi ls ge lt gt le";
            let mut lines = with(&["b.?"], all, &target);
            for register in (0..31).map(|i| i.to_string()).chain(["zr".to_owned()]) {
                for size in ["x", "w"] {
                    let operands = format!(" {size}{register},{target}");
                    lines.extend(with(&["cb?"], "z nz", &operands));
                    let operands = format!(" {size}{register}, #3,{target}");
                    lines.extend(with(&["tb?"], "z nz", &operands));
                }
            }
            lines.extend(with(&["tb?"], "z nz", &format!(" x1, #63,{target}")));
            lines.extend(with(&["tb?"], "z nz", &format!(" x1, #32,{target}")));
            lines
        }
        Family::Mips => {
            let mut lines = Vec::new();
            // Register 0 is always zero, which makes these unconditional
            for register in 1..32 {
                let zero = "eqz nez lez gtz ltz gez ltzal gezal lezl gtzl ltzl gezl ltzall gezall";
                lines.extend(with(&["b?"], zero, &format!(" ${register}, {DISTANCE}")));
                let two = format!(" ${register}, $v1, {DISTANCE}");
                lines.extend(with(&["b?"], "eq ne eql nel", &two));
            }
            lines.extend(with(&["bc1?"], "t f tl fl", &format!(" {DISTANCE}")));
            // The 64-bit CPU is an older one that has a single condition
            let conditions = if arch.word_size == 4 { 8 } else { 1 };
            for condition in 1..conditions {
                let operands = format!(" $fcc{condition}, {DISTANCE}");
                lines.extend(with(&["bc1?"], "t f", &operands));
            }
            lines
        }
        Family::Ppc => {
            let all = "lt gt eq so ge le ne ns un nu";
            let mut lines = with(&["b?", "b?l", "b?+", "b?-"], all, &target);
            lines.extend(with(&["b?lr", "b?lrl", "b?ctr", "b?ctrl"], all, ""));
            for field in 1..8 {
                lines.extend(with(&["b?"], all, &format!(" {field},{target}")));
                lines.extend(with(&["b?lr"], all, &format!(" {field}")));
            }
            lines.extend(with(&["bd?", "bd?l"], "z nz", &target));
            lines.extend(with(&["bd?lr"], "z nz", ""));
            lines
        }
    }
}

/// All combinations of the flags that branches look at.
fn flag_values(arch: &Arch) -> Vec<u64> {
    let spread = |bits: &'static [u32]| {
        let one = move |n: u64| (0..).zip(bits).map(|(i, bit)| (n >> i & 1) << bit).sum();
        (0..1u64 << bits.len()).map(one).collect::<Vec<u64>>()
    };
    match arch.family {
        Family::X86 => spread(&[0, 2, 6, 7, 11]),
        Family::Arm | Family::Arm64 => spread(&[28, 29, 30, 31]),
        Family::Ppc => (0..16)
            .map(|n| (n * 0x1234_8765) & 0xFFFF_FFFF)
            .chain(0..16)
            .collect(),
        Family::Mips => Vec::new(), // It has none
    }
}

/// Predict the instruction at the start of the code, run it and compare.
/// Returns whether the branch was taken.
fn check(engine: &mut Engine, line: &str, state: &str) -> bool {
    let start = engine.arch().code_base;
    engine.set_ip(start);
    let instruction = &engine.disassemble(start, 1).unwrap()[0];
    let text = format!(
        "{} {line} ({}) with {state}",
        engine.arch().name,
        instruction.text()
    );
    let prediction =
        predict(engine, instruction).unwrap_or_else(|| panic!("{text}: no prediction"));
    engine
        .step()
        .unwrap_or_else(|error| panic!("{text}: {error}"));
    let taken = engine.ip() == start + DISTANCE;
    assert_eq!(prediction.taken, taken, "{text}: {}", prediction.reason);
    taken
}

#[test]
fn predictions_match_what_happens() {
    for name in ARCHES {
        let arch = Arch::get(name).unwrap();
        let lines = branches(arch);
        let sources: Vec<&str> = lines.iter().map(String::as_str).collect();
        let assembler = Assembler::new(arch.ks.0, arch.ks.1).unwrap();
        let codes = assembler
            .assemble_each(&sources, arch.code_base, |_| false)
            .unwrap();
        assert_eq!(codes.len(), lines.len());

        let mut engine = Engine::new(arch).unwrap();
        for (line, code) in lines.iter().zip(codes) {
            let code = code.unwrap_or_else(|error| panic!("{name} {line}: {}", error.message));
            engine.write_memory(arch.code_base, &code).unwrap();
            let mut outcomes = Vec::new();

            let target = arch.code_base + DISTANCE;
            for flags in flag_values(arch) {
                // Returns go to the same place
                for register in ["lr", "ctr"] {
                    let _ = engine.write_register(register, target);
                }
                let others = match arch.family {
                    Family::X86 => engine.flags() & !0x8C5,
                    Family::Arm => engine.flags() & 0x0FFF_FFFF,
                    _ => 0,
                };
                engine
                    .write_register(arch.flag_register, flags | others)
                    .unwrap();
                outcomes.push(check(&mut engine, line, &format!("flags {flags:#x}")));
            }
            for value in VALUES {
                // Conditions on MIPS are in bit 23 and from 25 up
                let conditions = if value == 8 {
                    1 << 23
                } else {
                    value & 0xFE00_0000
                };
                engine.set_float_state("fcsr", u128::from(conditions));
                // Everything that a branch could look at
                for register in arch.registers.iter().filter(|register| register.in_panel) {
                    let keep = [arch.flag_register, "lr", "msr"];
                    if register.id != arch.ip && !keep.contains(&register.name.as_str()) {
                        engine.write_register(&register.name, value).unwrap();
                    }
                }
                let _ = engine.write_register("lr", target);
                // Something to compare with, that is the same half of the time
                let _ = engine.write_register("v1", value ^ (outcomes.len() as u64 % 2));
                if line.ends_with("ctr") || line.ends_with("ctrl") {
                    continue; // It would go to the value
                }
                outcomes.push(check(&mut engine, line, &format!("registers {value:#x}")));
            }
            // Zero, or a register compared with itself, only goes one way
            let fixed = line.contains("zr,") || line.contains("$3, $v1");
            let both = outcomes.contains(&true) && outcomes.contains(&false);
            assert!(both || fixed, "{name} {line}: only one outcome was tested");
        }
    }
}

#[test]
fn reasons_state_what_is_true() {
    let mut x64 = session("x64");
    let mut hint = |line: &str| {
        let start = x64.engine.arch().code_base;
        let code = x64.engine.assemble(line, start).unwrap();
        x64.engine.write_memory(start, &code).unwrap();
        let instruction = &x64.engine.disassemble(start, 1).unwrap()[0];
        predict(&x64.engine, instruction).map(|p| (p.taken, p.reason))
    };
    let expect = |taken, reason: &str| Some((taken, reason.to_owned()));
    assert_eq!(hint("jne 0x400040"), expect(true, "!Z"));
    assert_eq!(hint("je 0x400040"), expect(false, "!Z"));
    assert_eq!(hint("ja 0x400040"), expect(true, "!C && !Z"));
    assert_eq!(hint("jrcxz 0x400040"), expect(true, "rcx == 0"));
    assert_eq!(hint("jecxz 0x400040"), expect(true, "ecx == 0"));
}

#[test]
fn other_instructions_have_no_prediction() {
    for (arch, lines) in [
        (
            "x64",
            &[
                "jmp 0x400040",
                "call 0x400040",
                "nop",
                "ret",
                "cmove rax, rbx",
            ][..],
        ),
        ("x86", &["jmp 0x400040", "call 0x400040", "nop", "ret"]),
        (
            "arm",
            &[
                "b 0x10040",
                "bl 0x10040",
                "bx lr",
                "bic r0, r1",
                "moveq r0, r1",
            ],
        ),
        (
            "arm64",
            &[
                "b 0x400040",
                "bl 0x400040",
                "ret",
                "br x0",
                "bic x0, x1, x2",
            ],
        ),
        (
            "mips32",
            &[
                "j 0x400040",
                "jal 0x400040",
                "b 16",
                "bal 16",
                "jr $ra",
                "nop",
            ],
        ),
        (
            "mips64",
            &[
                "j 0x400040",
                "jal 0x400040",
                "b 16",
                "bal 16",
                "jr $ra",
                "nop",
            ],
        ),
        (
            "ppc32",
            &[
                "b 0x10000040",
                "bl 0x10000040",
                "blr",
                "bctr",
                "bctrl",
                "nop",
            ],
        ),
        (
            "ppc64",
            &[
                "b 0x10000040",
                "bl 0x10000040",
                "blr",
                "bctr",
                "bdnzt 2, 0x10000040",
            ],
        ),
    ] {
        let mut session = session(arch);
        for line in lines {
            place(&mut session, &[line]);
            let start = session.engine.arch().code_base;
            let instruction = &session.engine.disassemble(start, 1).unwrap()[0];
            assert_eq!(
                predict(&session.engine, instruction),
                None,
                "{arch}: {line}"
            );
        }
    }
}
