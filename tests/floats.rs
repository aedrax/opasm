//! Floating-point and vector units, in programs and in saved files.

mod common;

use std::collections::BTreeSet;

use common::*;
use opasm::session::Session;

fn family(arch: &str) -> &str {
    match arch {
        "mips32" | "mips64" => "mips",
        "ppc32" | "ppc64" => "ppc",
        _ => arch,
    }
}

/// Put data on the stack, run a program, and read what it stored after the data.
fn run_on_stack(session: &mut Session, program: &[&str], data: &[u8], size: usize) -> Vec<u8> {
    let stack = session.engine.sp();
    session.engine.write_memory(stack, data).unwrap();
    for line in program {
        ok(session, line);
    }
    let end = stack + data.len() as u64;
    session.engine.read_memory(end, size).unwrap()
}

/// Little- or big-endian bytes, whichever the architecture uses.
fn in_order<const N: usize>(session: &Session, mut little_endian: [u8; N]) -> [u8; N] {
    if !session.engine.arch().little_endian {
        little_endian.reverse();
    }
    little_endian
}

#[test]
fn doubles_can_be_added() {
    for arch in ARCHES {
        let program: &[&str] = match arch {
            "x86" => &[
                "fld qword ptr [esp]",
                "fadd qword ptr [esp+8]",
                "fstp qword ptr [esp+16]",
            ],
            "x64" => &[
                "movsd xmm0, [rsp]",
                "addsd xmm0, [rsp+8]",
                "movsd [rsp+16], xmm0",
            ],
            "arm" => &[
                "vldr d1, [sp]",
                "vldr d2, [sp, #8]",
                "vadd.f64 d0, d1, d2",
                "vstr d0, [sp, #16]",
            ],
            "arm64" => &[
                "ldr d1, [sp]",
                "ldr d2, [sp, #8]",
                "fadd d0, d1, d2",
                "str d0, [sp, #16]",
            ],
            "mips32" => &[
                "ldc1 $f2, 0($sp)",
                "ldc1 $f4, 8($sp)",
                "add.d $f0, $f2, $f4",
                "sdc1 $f0, 16($sp)",
            ],
            // Odd registers only hold doubles in 64-bit mode
            "mips64" => &[
                "ldc1 $f1, 0($sp)",
                "ldc1 $f2, 8($sp)",
                "add.d $f3, $f1, $f2",
                "sdc1 $f3, 16($sp)",
            ],
            "ppc32" => &[
                "lfd 1, 0(1)",
                "lfd 2, 8(1)",
                "fadd 3, 1, 2",
                "stfd 3, 16(1)",
            ],
            _ => &[
                "lfd 1, 0(1)",
                "lfd 2, 8(1)",
                "xsadddp 3, 1, 2",
                "stfd 3, 16(1)",
            ],
        };
        let mut session = session(arch);
        let double = |value: f64| in_order(&session, value.to_le_bytes());
        let (data, sum) = ([double(1.5), double(2.25)].concat(), double(3.75));
        assert_eq!(run_on_stack(&mut session, program, &data, 8), sum, "{arch}");
    }
}

#[test]
fn vectors_can_be_added() {
    for arch in ["x86", "x64", "arm", "arm64", "ppc32", "ppc64"] {
        let program: &[&str] = match arch {
            "x86" => &[
                "movups xmm0, [esp]",
                "movups xmm1, [esp+16]",
                "paddd xmm0, xmm1",
                "movups [esp+32], xmm0",
            ],
            "x64" => &[
                "movups xmm0, [rsp]",
                "movups xmm1, [rsp+16]",
                "paddd xmm0, xmm1",
                "movups [rsp+32], xmm0",
            ],
            "arm" => &[
                "vldmia sp, {d0, d1, d2, d3}",
                "vadd.i32 q2, q0, q1",
                "add r0, sp, #32",
                "vstmia r0, {d4, d5}",
            ],
            "arm64" => &[
                "ldp q0, q1, [sp]",
                "add v2.4s, v0.4s, v1.4s",
                "str q2, [sp, #32]",
            ],
            _ => &[
                "li 5, 16",
                "li 6, 32",
                "lvx 1, 0, 1",
                "lvx 2, 5, 1",
                "vadduwm 3, 1, 2",
                "stvx 3, 6, 1",
            ],
        };
        let mut session = session(arch);
        let words = |values: [u32; 4]| values.map(|v| in_order(&session, v.to_le_bytes())).concat();
        let data = [words([1, 2, 3, 4]), words([10, 20, 30, 40])].concat();
        let sum = words([11, 22, 33, 44]);
        assert_eq!(
            run_on_stack(&mut session, program, &data, 16),
            sum,
            "{arch}"
        );
    }
}

#[test]
fn floating_point_survives_faults_and_reset() {
    for (arch, fault, add) in [
        ("arm", "mov r0, #0; ldr r0, [r0]", "vadd.f64 d0, d1, d2"),
        ("ppc32", "lwz 3, 0(0)", "fadd 1, 2, 3"),
        ("ppc64", "lwz 3, 0(0)", "fadd 1, 2, 3"),
    ] {
        let mut session = session(arch);
        assert!(enter(&mut session, fault).contains("error"));
        ok(&mut session, add);
        ok(&mut session, "reset");
        ok(&mut session, add);
    }
}

#[test]
fn ppc_compares_floats() {
    for arch in ["ppc32", "ppc64"] {
        let mut ppc = session(arch);
        ok(&mut ppc, &format!("set_reg fpr2 {}", 1.5f64.to_bits()));
        ok(&mut ppc, &format!("set_reg fpr3 {}", 2.25f64.to_bits()));
        for line in [
            "fadd 1, 2, 3",
            "stfd 1, 0(1)",
            "lfd 4, 0(1)",
            "fcmpu 0, 4, 2",
        ] {
            ok(&mut ppc, line);
        }
        assert_eq!(reg(&ppc, "fpr4"), 3.75f64.to_bits());
        assert_eq!(ppc.engine.flags() >> 28, 0b0100, "{arch}"); // GT
    }
}

#[test]
fn x87_and_sse_start_like_after_fninit() {
    for (arch, pointer) in [("x86", "esp"), ("x64", "rsp")] {
        let mut session = session(arch);
        ok(&mut session, &format!("fnstcw word ptr [{pointer}]"));
        ok(&mut session, &format!("stmxcsr dword ptr [{pointer}+4]"));
        let data = session.engine.read_memory(session.engine.sp(), 8).unwrap();
        assert_eq!(data, [0x7F, 0x03, 0, 0, 0x80, 0x1F, 0, 0], "{arch}");
    }
}

// ----- The fregs command -----------------------------------------------------

/// Run fregs and return the line for one register, with single spaces.
fn freg(session: &mut Session, name: &str) -> String {
    let output = ok(session, "fregs");
    let mut lines = output
        .lines()
        .map(|line| line.split_whitespace().collect::<Vec<_>>());
    lines.find(|words| words[0] == name).unwrap()[1..].join(" ")
}

#[test]
fn fregs_lists_every_register() {
    for arch in ARCHES {
        let names: Vec<String> = match arch {
            "x86" => (0..8)
                .map(|i| format!("ST{i}"))
                .chain((0..8).map(|i| format!("XMM{i}")))
                .collect(),
            "x64" => (0..8)
                .map(|i| format!("ST{i}"))
                .chain((0..16).map(|i| format!("XMM{i}")))
                .collect(),
            "arm" => (0..32).map(|i| format!("D{i}")).collect(),
            "arm64" => (0..32).map(|i| format!("V{i}")).collect(),
            "ppc32" | "ppc64" => (0..32).map(|i| format!("FPR{i}")).collect(),
            _ => (0..32).map(|i| format!("F{i}")).collect(),
        };
        let output = ok(&mut session(arch), "fregs");
        let found: Vec<_> = output
            .lines()
            .map(|line| line.split(' ').next().unwrap())
            .collect();
        assert_eq!(found, names, "{arch}");
        for line in output.lines() {
            let value = line.split_whitespace().nth(1).unwrap();
            let expected = if line.starts_with("ST") {
                "empty"
            } else {
                "0x0"
            };
            assert!(value.starts_with(expected), "{line}");
        }
    }
}

#[test]
fn fregs_follows_the_x87_stack() {
    for arch in ["x86", "x64"] {
        let mut x86 = session(arch);
        for line in ["fldpi", "fld1", "fchs"] {
            ok(&mut x86, line);
        }
        assert_eq!(freg(&mut x86, "ST0"), "0xbfff8000000000000000 double -1");
        assert_eq!(
            freg(&mut x86, "ST1"),
            "0x4000c90fdaa22168c235 double 3.141592653589793"
        );
        ok(&mut x86, "fstp st(0)");
        assert!(freg(&mut x86, "ST0").ends_with("3.141592653589793"));
        assert_eq!(freg(&mut x86, "ST7"), "empty");
    }
}

#[test]
fn fregs_shows_infinity_and_nan() {
    let mut x64 = session("x64");
    for line in [
        "fld1",
        "fldz",
        "fdivp st(1), st(0)",
        "fldz",
        "fldz",
        "fdivp st(1), st(0)",
    ] {
        ok(&mut x64, line);
    }
    assert!(freg(&mut x64, "ST0").ends_with("double nan"));
    assert!(freg(&mut x64, "ST1").ends_with("double inf"));
}

#[test]
fn fregs_shows_every_vector_lane() {
    for (arch, load) in [("x86", "movups xmm3, [esp]"), ("x64", "movups xmm3, [rsp]")] {
        let mut x86 = session(arch);
        let data = [1.5f32, -2.0, 0.0, 0.1].map(f32::to_le_bytes).concat();
        run_on_stack(&mut x86, &[load], &data, 0);
        let line = freg(&mut x86, "XMM3");
        assert!(
            line.starts_with("0x3dcccccd00000000c00000003fc00000 double"),
            "{line}"
        );
        assert!(line.ends_with("float 1.5, -2, 0, 0.1"), "{line}");
    }
}

#[test]
fn fregs_on_arm() {
    let mut arm = session("arm");
    for line in [
        "vmov.f32 s0, #1.5",
        "vmov.f32 s1, #3.0",
        "vmov.f64 d20, #0.25",
    ] {
        ok(&mut arm, line);
    }
    assert!(freg(&mut arm, "D0").starts_with("0x404000003fc00000"));
    assert!(freg(&mut arm, "D0").ends_with("float 1.5, 3"));
    assert!(freg(&mut arm, "D20").contains("double 0.25"));

    let mut arm64 = session("arm64");
    ok(&mut arm64, "fmov d1, #1.5");
    ok(&mut arm64, "fmov v2.2d, #2.0");
    let expected = format!("0x{}3ff8000000000000 double 1.5 ", "0".repeat(16));
    assert!(freg(&mut arm64, "V1").starts_with(&expected));
    assert!(freg(&mut arm64, "V2").contains("double 2, 2 "));
}

#[test]
fn fregs_on_mips_and_ppc() {
    for arch in ["mips32", "mips64"] {
        let mut mips = session(arch);
        let data = [&(-1.1f64).to_be_bytes()[..], &2.5f32.to_be_bytes()].concat();
        run_on_stack(
            &mut mips,
            &["ldc1 $f2, 0($sp)", "lwc1 $f5, 8($sp)"],
            &data,
            0,
        );
        assert!(freg(&mut mips, "F2").contains("double -1.1"));
        assert!(freg(&mut mips, "F5").ends_with("float 2.5"));
        if arch == "mips32" {
            // A double takes an even register and the next one
            assert!(freg(&mut mips, "F3").starts_with("0xbff19999 float"));
        }
    }
    for arch in ["ppc32", "ppc64"] {
        let mut ppc = session(arch);
        run_on_stack(&mut ppc, &["lfs 1, 0(1)"], &2.5f32.to_be_bytes(), 0);
        // PPC keeps singles as doubles, so there are no floats
        assert_eq!(freg(&mut ppc, "FPR1"), "0x4004000000000000 double 2.5");
    }
}

// ----- save and load keep the floating-point state ---------------------------

fn save_reset_load(session: &mut Session) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.json");
    ok(session, &format!("save {}", path.display()));
    ok(session, "reset");
    ok(session, &format!("load {}", path.display()));
}

#[test]
fn load_restores_every_float_register() {
    for arch in ARCHES {
        let mut session = session(arch);
        for i in 0..32u8 {
            let bits = u128::from_le_bytes(std::array::from_fn(|n| i + 1 + n as u8));
            for prefix in ["fp", "xmm", "d", "v", "f"] {
                session
                    .engine
                    .set_float_state(&format!("{prefix}{i}"), bits);
            }
            if family(arch) == "ppc" {
                // These count as general registers
                ok(&mut session, &format!("set_reg fpr{i} {}", bits as u64));
            }
        }
        let before = ok(&mut session, "fregs");
        let values: BTreeSet<_> = before
            .lines()
            .map(|l| l.split_whitespace().nth(1))
            .collect();
        assert!(values.len() > 8, "{arch}: {before}");
        save_reset_load(&mut session);
        assert_eq!(ok(&mut session, "fregs"), before, "{arch}");
    }
}

#[test]
fn load_restores_precision_and_rounding() {
    for arch in ARCHES {
        // Divide 1 by the 3.0 on the stack and store the result after it
        let (program, control, round_up): (&[&str], _, _) = match family(arch) {
            "x86" => (
                &["fld1", "fdiv qword ptr [esp]", "fstp qword ptr [esp+8]"],
                "fpcw",
                0xB7F,
            ),
            "x64" => (
                &["fld1", "fdiv qword ptr [rsp]", "fstp qword ptr [rsp+8]"],
                "fpcw",
                0xB7F,
            ),
            "arm" => (
                &[
                    "vldr d1, [sp]",
                    "vdiv.f64 d2, d1, d1",
                    "vdiv.f64 d2, d2, d1",
                    "vstr d2, [sp, #8]",
                ],
                "fpscr",
                1 << 22,
            ),
            "arm64" => (
                &[
                    "ldr d1, [sp]",
                    "fdiv d2, d1, d1",
                    "fdiv d2, d2, d1",
                    "str d2, [sp, #8]",
                ],
                "fpcr",
                1 << 22,
            ),
            "mips" => (
                &[
                    "ldc1 $f2, 0($sp)",
                    "div.d $f4, $f2, $f2",
                    "div.d $f4, $f4, $f2",
                    "sdc1 $f4, 8($sp)",
                ],
                "fcsr",
                2,
            ),
            _ => (
                &[
                    "lfd 1, 0(1)",
                    "fdiv 2, 1, 1",
                    "fdiv 2, 2, 1",
                    "stfd 2, 8(1)",
                ],
                "fpscr",
                2,
            ),
        };
        for (rounds_up, expected) in [(false, 1.0f64 / 3.0), (true, (1.0f64 / 3.0).next_up())] {
            let mut session = session(arch);
            if rounds_up {
                session.engine.set_float_state(control, round_up);
            }
            save_reset_load(&mut session);
            let three = in_order(&session, 3f64.to_le_bytes());
            let expected = in_order(&session, expected.to_le_bytes());
            let result = run_on_stack(&mut session, program, &three, 8);
            assert_eq!(result, expected, "{arch} {rounds_up}");
        }
    }
}

#[test]
fn load_restores_the_x87_stack() {
    for arch in ["x86", "x64"] {
        let mut x86 = session(arch);
        for line in ["fldpi", "fld1", "fchs"] {
            ok(&mut x86, line);
        }
        let before = ok(&mut x86, "fregs");
        save_reset_load(&mut x86);
        assert_eq!(ok(&mut x86, "fregs"), before);
        ok(&mut x86, "faddp");
        assert!(freg(&mut x86, "ST0").ends_with("double 2.141592653589793"));
        assert_eq!(freg(&mut x86, "ST1"), "empty");
    }
}
