//! Turns the state of the machine into styled lines.

use num_bigint::BigInt;
use num_traits::{Signed, ToPrimitive};

use crate::deref::{self, Link};
use crate::engine::{Engine, FloatRegister, Instruction, Region};
use crate::session::Session;
use crate::text::{Line, Style, Target, columns};

/// Columns that disassembly with bytes should have besides the address.
const MIN_CODE_WIDTH: usize = 42;

/// An address or general register, with all its digits.
pub fn word(engine: &Engine, value: u64) -> String {
    format!("0x{value:0width$x}", width = engine.arch().word_size * 2)
}

/// The color for a value, by what it points to.
pub fn pointer_style(engine: &Engine, value: u64) -> Style {
    match engine.region_of(value).map(|region| region.name) {
        Some("code") => Style::Code,
        Some("stack") => Style::Stack,
        Some(_) => Style::Data,
        None => Style::Plain,
    }
}

/// " → value → ..." for whatever a value leads to.
pub fn chain(engine: &Engine, value: u64) -> Line {
    let links = deref::chain(engine, value).into_iter();
    links.fold(Line::default(), |line, link| match link {
        Link::Value(value) => line
            .add(Style::Dim, " → ")
            .add(pointer_style(engine, value), word(engine, value)),
        Link::Instruction(text) => line.add(Style::Dim, " → ").add(Style::Code, text),
        Link::Text(text) => line.add(Style::String, format!(" \"{text}\"")),
    })
}

/// Words of memory and what they point to, one per line. If there is room, with the
/// distance of each from an origin.
pub fn telescope(
    session: &Session,
    start: u64,
    count: usize,
    origin: u64,
    width: usize,
) -> Vec<Line> {
    let engine = &session.engine;
    let has_distance = width >= 2 * word(engine, 0).len() + "│+0x0000: ".len();
    let size = engine.arch().word_size;
    let registers = engine.arch().registers.iter().zip(engine.registers());
    let registers: Vec<_> = registers
        .filter(|(register, _)| register.in_panel)
        .collect();
    let mut lines = Vec::new();
    for offset in (0..count).map(|i| i * size) {
        let Some(address) = start.checked_add(offset as u64) else {
            break;
        };
        let Ok(bytes) = engine.read_memory(address, size) else {
            break;
        };
        let value = engine.arch().word(&bytes);
        let style = match session.is_memory_changed(address, &bytes) {
            true => Style::Changed,
            false => pointer_style(engine, value),
        };
        let sign = if address < origin { '-' } else { '+' };
        let distance = address.abs_diff(origin);
        let gap = match has_distance {
            true => format!("│{sign}0x{distance:04x}: "),
            false => ": ".to_owned(),
        };
        let mut line = Line::new(pointer_style(engine, address), word(engine, address))
            .add(Style::Dim, gap)
            .add(style, word(engine, value))
            .append(chain(engine, value));
        let here = registers.iter().filter(|(_, value)| *value == address);
        let names: Vec<_> = here
            .map(|(register, _)| format!("${}", register.short_name()))
            .collect();
        if !names.is_empty() {
            line = line.add(Style::Name, format!("  ← {}", names.join(", ")));
        }
        lines.push(line.tag(Target::Word(address)));
    }
    lines
}

/// All general registers with their decimal values, then the flags.
pub fn registers(engine: &Engine, width: usize) -> Vec<Line> {
    let registers = &engine.arch().registers;
    let longest = registers.iter().map(|r| r.name.len()).max().unwrap_or(0);
    let items = registers.iter().zip(engine.registers()).map(|(r, value)| {
        Line::new(Style::Name, format!("${:<longest$} ", r.name))
            .add(pointer_style(engine, value), word(engine, value))
            .add(Style::Dim, format!("  {value}"))
    });
    let mut lines = columns(items.collect(), width);

    let value = engine.flags();
    let name = engine.arch().flag_register.to_uppercase();
    let flags = engine.arch().flags.iter().map(|flag| {
        let is_set = value >> flag.bit & 1;
        let style = if is_set == 1 { Style::Info } else { Style::Dim };
        Line::new(
            style,
            format!("{:<3} {is_set}  {}", flag.name, flag.description),
        )
    });
    lines.push(Line::new(
        Style::Plain,
        format!("Flags ({name}) = 0x{value:x}"),
    ));
    lines.extend(columns(flags.collect(), width));
    lines
}

/// Floating-point and vector registers with the numbers they hold.
pub fn float_registers(registers: &[FloatRegister]) -> Vec<Line> {
    let longest = |get: fn(&FloatRegister) -> &str| {
        let lengths = registers.iter().map(|register| get(register).len());
        lengths.max().unwrap_or(0)
    };
    let (name_width, raw_width) = (longest(|r| &r.name), longest(|r| &r.raw));
    let lines = registers.iter().map(|register| {
        let mut line = Line::new(
            Style::Name,
            format!("{:<name_width$}  ", register.name.to_uppercase()),
        )
        .add(Style::Plain, format!("{:<raw_width$}", register.raw));
        let doubles = register
            .doubles
            .iter()
            .map(|value| number(*value, format!("{value:e}")));
        let floats = register
            .floats
            .iter()
            .map(|value| number(f64::from(*value), format!("{value:e}")));
        for (kind, numbers) in [("double", join(doubles)), ("float", join(floats))] {
            if !numbers.is_empty() {
                line = line
                    .add(Style::Dim, format!("  {kind} "))
                    .add(Style::Info, numbers);
            }
        }
        line
    });
    lines.collect()
}

/// Write a number with as few digits as identify it, given its scientific form.
/// Only very large and very small ones stay in that form.
fn number(value: f64, scientific: String) -> String {
    if value.is_nan() {
        return "nan".to_owned();
    }
    let parts = scientific.split_once('e');
    match parts.and_then(|(_, exponent)| exponent.parse::<i32>().ok()) {
        Some(exponent @ -4..16) => {
            // Print no more digits than the scientific form has
            let digits = parts.map_or(0, |(digits, _)| {
                digits.split_once('.').map_or(0, |d| d.1.len())
            });
            format!("{value:.0$}", (digits as i32 - exponent).max(0) as usize)
        }
        _ => scientific,
    }
}

/// Join the numbers in a register, leaving out zeros at the end.
fn join(numbers: impl Iterator<Item = String>) -> String {
    let mut numbers: Vec<_> = numbers.collect();
    while numbers.len() > 1 && numbers.last().is_some_and(|number| number == "0") {
        numbers.pop();
    }
    numbers.join(", ")
}

/// How many bytes a row of a hex dump has.
pub fn bytes_per_row(engine: &Engine, width: usize) -> usize {
    let fits = |per_row: &usize| dump_width(engine, *per_row) <= width;
    [16, 8].into_iter().find(fits).unwrap_or(4)
}

/// The address, gaps, two digits and a space per byte, and the text in its borders.
pub fn dump_width(engine: &Engine, per_row: usize) -> usize {
    word(engine, 0).len() + 2 + per_row * 3 + 2 + per_row + 2
}

/// A hex dump that highlights what the last command changed. The bytes stand for
/// those of a watch if it is for one.
pub fn memory(
    session: &Session,
    address: u64,
    data: &[u8],
    width: usize,
    watch: Option<usize>,
) -> Vec<Line> {
    let engine = &session.engine;
    let per_row = bytes_per_row(engine, width);
    let rows = data.chunks(per_row).enumerate().map(|(i, row)| {
        let start = address + (i * per_row) as u64;
        let mut line = Line::new(pointer_style(engine, start), word(engine, start));
        for (byte, at) in row.iter().zip(start..) {
            let gap = if (at - start).is_multiple_of(8) {
                "  "
            } else {
                " "
            };
            let style = match session.is_memory_changed(at, &[*byte]) {
                true => Style::Changed,
                false if *byte == 0 => Style::Dim,
                false => Style::Plain,
            };
            let digits = Line::new(style, format!("{byte:02x}"));
            line = line.add(Style::Plain, gap).append(match watch {
                Some(watch) => digits.tag(Target::Byte(watch, at)),
                None => digits,
            });
        }
        let text = row.iter().map(|byte| match byte {
            b' '..=b'~' => char::from(*byte),
            _ => '.',
        });
        line.pad(dump_width(engine, per_row) - per_row - 2)
            .add(Style::Dim, "|")
            .add(Style::String, text.collect::<String>())
            .add(Style::Dim, "|")
    });
    rows.collect()
}

pub fn regions(engine: &Engine) -> Vec<Line> {
    let purpose = |region: &Region| match region.name {
        "code" => "Executable code region",
        "stack" => "Stack memory region",
        _ => "Data storage region",
    };
    let lines = engine.regions().iter().map(|region| {
        let (first, last) = (region.base, region.base + region.size - 1);
        Line::new(Style::Name, format!("{:<6}", region.name))
            .add(
                pointer_style(engine, first),
                format!("{} - {}", word(engine, first), word(engine, last)),
            )
            .add(Style::Plain, format!("  {}KB", region.size / 1024))
            .add(Style::Dim, format!("  {}", purpose(region)))
    });
    lines.collect()
}

/// Disassembly, with an arrow at the instruction pointer. The bytes are left out if
/// that would leave little room for the instructions.
pub fn code(session: &Session, instructions: &[Instruction], width: usize) -> Vec<Line> {
    let engine = &session.engine;
    let has_bytes = width >= word(engine, 0).len() + MIN_CODE_WIDTH;
    let ip = engine.ip();
    let longest = instructions
        .iter()
        .map(|i| i.bytes.len())
        .max()
        .unwrap_or(0);
    let lines = instructions.iter().map(|instruction| {
        let is_current = instruction.address == ip;
        let is_breakpoint = engine.breakpoints.contains(&instruction.address);
        let style = |other| if is_current { Style::Current } else { other };
        let bytes: String = instruction
            .bytes
            .iter()
            .map(|byte| format!("{byte:02x} "))
            .collect();
        let bytes = match has_bytes {
            true => format!("  {bytes:<0$} ", longest * 3),
            false => "  ".to_owned(),
        };
        let text = Line::new(style(Style::Code), word(engine, instruction.address))
            .add(style(Style::Dim), bytes)
            .add(style(Style::Plain), instruction.text())
            .tag(Target::Instruction(instruction.address));
        Line::new(Style::Error, if is_breakpoint { "●" } else { " " })
            .add(Style::Current, if is_current { "→ " } else { "  " })
            .append(text)
    });
    lines.collect()
}

/// A calculated value in several notations.
pub fn calculation(value: &BigInt, word_size: usize) -> Vec<Line> {
    let range = BigInt::from(1) << (word_size * 8);
    let wrapped = ((value % &range) + &range) % &range;

    let mut rows = vec![
        ("Decimal", value.to_string()),
        ("Hexadecimal", format!("{value:#x}")),
    ];
    if value.is_negative() && -value < range {
        rows.push(("Unsigned", wrapped.to_string()));
    } else {
        rows.push(("Octal", format!("{value:#o}")));
    }
    rows.push(("Binary", format!("0b{wrapped:b}")));
    if let Some(byte @ 0..=127) = value.to_u8() {
        let text = match byte {
            b' '..=b'~' => format!("'{}'", char::from(byte)),
            _ => format!("'\\x{byte:02x}'"),
        };
        rows.push(("ASCII", text));
    }
    // Which bits are set, for values that are likely to be flags
    if let Some(bits @ 1..) = value.to_u32() {
        let set = (0..32).filter(|bit| bits >> bit & 1 == 1);
        let powers: Vec<_> = set.map(|bit| format!("2^{bit}")).collect();
        rows.push(("Powers", powers.join(" + ")));
    }
    let lines = rows
        .into_iter()
        .map(|(name, text)| Line::new(Style::Name, format!("{name:<13}")).add(Style::Plain, text));
    lines.collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_are_short_and_exact() {
        let double = |value: f64| number(value, format!("{value:e}"));
        let float = |value: f32| number(f64::from(value), format!("{value:e}"));
        assert_eq!(double(3.0), "3");
        assert_eq!(double(-1.1), "-1.1");
        assert_eq!(double(-0.0), "-0");
        assert_eq!(double(std::f64::consts::PI), "3.141592653589793");
        assert_eq!(double(0.0001), "0.0001");
        assert_eq!(double(123456789012345.0), "123456789012345");
        assert_eq!(double(1e16), "1e16");
        assert_eq!(double(-2.2250738585072014e-308), "-2.2250738585072014e-308");
        assert_eq!(double(f64::INFINITY), "inf");
        assert_eq!(double(f64::NAN), "nan");
        assert_eq!(float(0.1), "0.1");
        assert_eq!(float(-1.166_384_2e-7), "-1.1663842e-7");
        assert_eq!(float(16_777_216.0), "16777216");
    }

    #[test]
    fn calculations_cover_the_usual_notations() {
        let text = |value: i64, size| -> Vec<String> {
            let lines = calculation(&BigInt::from(value), size);
            let words = lines.iter().map(|line| line.to_string());
            words
                .map(|line| line.split_whitespace().collect::<Vec<_>>().join(" "))
                .collect()
        };
        assert_eq!(
            text(65, 8),
            [
                "Decimal 65",
                "Hexadecimal 0x41",
                "Octal 0o101",
                "Binary 0b1000001",
                "ASCII 'A'",
                "Powers 2^0 + 2^6"
            ]
        );
        assert_eq!(
            text(-1, 4),
            [
                "Decimal -1",
                "Hexadecimal -0x1",
                "Unsigned 4294967295",
                &format!("Binary 0b{}", "1".repeat(32))
            ]
        );
        assert_eq!(text(0, 8)[4], r"ASCII '\x00'");
        assert_eq!(text(i64::from(u32::MAX), 8)[4].matches("2^").count(), 32);
    }
}
