//! Predicts whether a conditional branch will be taken.

use crate::arch::Family;
use crate::engine::{Engine, Instruction};

#[derive(Debug, Clone, PartialEq)]
pub struct Prediction {
    pub taken: bool,
    /// The condition that holds, such as "!Z".
    pub reason: String,
}

/// Predict a branch from the current flags and registers. None if the
/// instruction is not a conditional branch, or not one that is understood.
pub fn predict(engine: &Engine, instruction: &Instruction) -> Option<Prediction> {
    let operands: Vec<&str> = instruction.operands.split(", ").collect();
    let name = instruction.mnemonic.as_str();
    match engine.arch().family {
        Family::X86 => x86(engine, name, &instruction.bytes),
        Family::Arm => arm(engine, name),
        Family::Arm64 => arm64(engine, name, &operands),
        Family::Mips => mips(engine, name, &operands),
        Family::Ppc => ppc(engine, name, &operands),
    }
}

/// Pick the reason that goes with the outcome.
fn when(taken: bool, if_taken: impl Into<String>, if_not: impl Into<String>) -> Option<Prediction> {
    Some(Prediction {
        taken,
        reason: if taken {
            if_taken.into()
        } else {
            if_not.into()
        },
    })
}

fn x86(engine: &Engine, name: &str, bytes: &[u8]) -> Option<Prediction> {
    let flags = engine.flags();
    let bit = |n: u32| flags >> n & 1 == 1;
    let (c, p, z, s, o) = (bit(0), bit(2), bit(6), bit(7), bit(11));

    // The counter is as wide as an address, which a prefix can halve
    let prefixes = &bytes[..bytes.len().saturating_sub(2)];
    let halved = prefixes.contains(&0x67);
    let (counter, mask) = match (engine.arch().word_size, halved) {
        (8, false) => ("rcx", u64::MAX),
        (8, true) | (_, false) => ("ecx", 0xFFFF_FFFF),
        (_, true) => ("cx", 0xFFFF),
    };
    let count = engine.read_register(counter).ok()? & mask;
    let left = count.wrapping_sub(1) & mask != 0;

    match name {
        "jo" => when(o, "O", "!O"),
        "jno" => when(!o, "!O", "O"),
        "jb" => when(c, "C", "!C"),
        "jae" => when(!c, "!C", "C"),
        "je" => when(z, "Z", "!Z"),
        "jne" => when(!z, "!Z", "Z"),
        "jbe" => when(c || z, "C || Z", "!C && !Z"),
        "ja" => when(!c && !z, "!C && !Z", "C || Z"),
        "js" => when(s, "S", "!S"),
        "jns" => when(!s, "!S", "S"),
        "jp" => when(p, "P", "!P"),
        "jnp" => when(!p, "!P", "P"),
        "jl" => when(s != o, "S != O", "S == O"),
        "jge" => when(s == o, "S == O", "S != O"),
        "jle" => when(z || s != o, "Z || S != O", "!Z && S == O"),
        "jg" => when(!z && s == o, "!Z && S == O", "Z || S != O"),
        "jcxz" | "jecxz" | "jrcxz" => when(
            count == 0,
            format!("{counter} == 0"),
            format!("{counter} != 0"),
        ),
        "loop" => when(left, format!("{counter} != 1"), format!("{counter} == 1")),
        "loope" => when(
            left && z,
            format!("{counter} != 1 && Z"),
            format!("{counter} == 1 || !Z"),
        ),
        "loopne" => when(
            left && !z,
            format!("{counter} != 1 && !Z"),
            format!("{counter} == 1 || Z"),
        ),
        _ => None,
    }
}

/// A condition code, as used by both ARM families.
fn arm_condition(flags: u64, code: &str) -> Option<Prediction> {
    let bit = |n: u32| flags >> n & 1 == 1;
    let (n, z, c, v) = (bit(31), bit(30), bit(29), bit(28));
    match code {
        "eq" => when(z, "Z", "!Z"),
        "ne" => when(!z, "!Z", "Z"),
        "hs" => when(c, "C", "!C"),
        "lo" => when(!c, "!C", "C"),
        "mi" => when(n, "N", "!N"),
        "pl" => when(!n, "!N", "N"),
        "vs" => when(v, "V", "!V"),
        "vc" => when(!v, "!V", "V"),
        "hi" => when(c && !z, "C && !Z", "!C || Z"),
        "ls" => when(!c || z, "!C || Z", "C && !Z"),
        "ge" => when(n == v, "N == V", "N != V"),
        "lt" => when(n != v, "N != V", "N == V"),
        "gt" => when(!z && n == v, "!Z && N == V", "Z || N != V"),
        "le" => when(z || n != v, "Z || N != V", "!Z && N == V"),
        _ => None,
    }
}

fn arm(engine: &Engine, name: &str) -> Option<Prediction> {
    // Shortest first, so that "bls" is b + ls and not bl + s
    let mut codes = ["b", "bl", "bx", "blx"]
        .iter()
        .filter_map(|branch| name.strip_prefix(branch));
    codes.find_map(|code| arm_condition(engine.flags(), code))
}

fn arm64(engine: &Engine, name: &str, operands: &[&str]) -> Option<Prediction> {
    if let Some(code) = name.strip_prefix("b.") {
        return arm_condition(engine.flags(), code);
    }
    let register = *operands.first()?;
    // w0 is the lower half of x0
    let value = match register.split_at_checked(1)? {
        (_, "zr") => 0,
        ("w", number) => engine.read_register(&format!("x{number}")).ok()? & 0xFFFF_FFFF,
        _ => engine.read_register(register).ok()?,
    };
    let zero = (format!("{register} == 0"), format!("{register} != 0"));
    match name {
        "cbz" => when(value == 0, zero.0, zero.1),
        "cbnz" => when(value != 0, zero.1, zero.0),
        "tbz" | "tbnz" => {
            let bit = number(operands.get(1)?.strip_prefix('#')?)?;
            let is_set = value.checked_shr(bit)? & 1 == 1;
            let clear = format!("bit {bit} of {register} is 0");
            let set = format!("bit {bit} of {register} is 1");
            match name {
                "tbz" => when(!is_set, clear, set),
                _ => when(is_set, set, clear),
            }
        }
        _ => None,
    }
}

/// A decimal or hexadecimal number, as Capstone prints them.
fn number(text: &str) -> Option<u32> {
    match text.strip_prefix("0x") {
        Some(digits) => u32::from_str_radix(digits, 16).ok(),
        None => text.parse().ok(),
    }
}

fn mips(engine: &Engine, name: &str, operands: &[&str]) -> Option<Prediction> {
    // "Likely" branches only differ in what happens to the next instruction, and
    // linking ones in also storing the return address
    let base = match name {
        "bgezal" | "bltzal" | "bgezall" | "bltzall" => &name[..4],
        _ => name.strip_suffix('l').unwrap_or(name),
    };
    if base == "bc1t" || base == "bc1f" {
        // With one operand it tests condition 0, which is apart from the others
        let condition = match operands {
            [_] => 0,
            [code, _] => number(code.strip_prefix("$fcc")?)?,
            _ => return None,
        };
        let bit = if condition == 0 { 23 } else { 24 + condition };
        let mut state = engine.float_state().into_iter();
        let (_, control) = state.find(|(name, _)| *name == "fcsr")?;
        let is_set = control >> bit & 1 == 1;
        let (set, clear) = (
            format!("fcc{condition} is 1"),
            format!("fcc{condition} is 0"),
        );
        return match base {
            "bc1t" => when(is_set, set, clear),
            _ => when(!is_set, clear, set),
        };
    }

    let value = |operand: &str| {
        let value = engine.read_register(operand.strip_prefix('$')?).ok()?;
        Some(match engine.arch().word_size {
            8 => value as i64,
            _ => i64::from(value as i32),
        })
    };
    let register = *operands.first()?;
    let left = value(register)?;
    let compare = |taken: bool, operator: &str, opposite: &str, right: &str| {
        when(
            taken,
            format!("{register} {operator} {right}"),
            format!("{register} {opposite} {right}"),
        )
    };
    match base {
        "beq" => compare(left == value(operands.get(1)?)?, "==", "!=", operands[1]),
        "bne" => compare(left != value(operands.get(1)?)?, "!=", "==", operands[1]),
        "beqz" => compare(left == 0, "==", "!=", "0"),
        "bnez" => compare(left != 0, "!=", "==", "0"),
        "blez" => compare(left <= 0, "<=", ">", "0"),
        "bgtz" => compare(left > 0, ">", "<=", "0"),
        "bltz" => compare(left < 0, "<", ">=", "0"),
        "bgez" => compare(left >= 0, ">=", "<", "0"),
        _ => None,
    }
}

fn ppc(engine: &Engine, name: &str, operands: &[&str]) -> Option<Prediction> {
    let name = name.trim_end_matches(['+', '-']); // Hints to the CPU's own predictor
    let (condition, rest) = match name {
        _ if name.starts_with("bdnz") => name.split_at(4),
        _ => name.split_at_checked(3)?,
    };
    // What the branch goes to, and whether it stores the return address
    if !["", "l", "a", "la", "lr", "lrl", "ctr", "ctrl"].contains(&rest) {
        return None;
    }
    if condition == "bdnz" || condition == "bdz" {
        let left = engine.arch().truncate(engine.read_register("ctr").ok()?) != 1;
        return match condition {
            "bdnz" => when(left, "ctr != 1", "ctr == 1"),
            _ => when(!left, "ctr == 1", "ctr != 1"),
        };
    }

    // Without a field, it tests cr0
    let field = operands
        .first()
        .and_then(|operand| operand.strip_prefix("cr"));
    let field = field.map_or(Some(0), number)?;
    let bits = engine.flags() >> 28u32.checked_sub(4 * field)?;
    let test = |bit: u32, expected: bool, flag: &str| {
        let is_set = bits >> bit & 1 == 1;
        let prefix = if field == 0 {
            String::new()
        } else {
            format!("cr{field}.")
        };
        let (set, clear) = (format!("{prefix}{flag}"), format!("!{prefix}{flag}"));
        match expected {
            true => when(is_set, set, clear),
            false => when(!is_set, clear, set),
        }
    };
    match condition {
        "blt" => test(3, true, "LT"),
        "bge" => test(3, false, "LT"),
        "bgt" => test(2, true, "GT"),
        "ble" => test(2, false, "GT"),
        "beq" => test(1, true, "EQ"),
        "bne" => test(1, false, "EQ"),
        "bso" | "bun" => test(0, true, "SO"),
        "bns" | "bnu" => test(0, false, "SO"),
        _ => None,
    }
}
