//! Evaluates arithmetic and bitwise expressions on numbers of any size.

use num_bigint::{BigInt, Sign};
use num_traits::{FromPrimitive, Signed, ToPrimitive, Zero};

use crate::error::{Error, Result};

/// Shifting further than this would only fill up memory.
const MAX_SHIFT: u32 = 1 << 16;
const MAX_DEPTH: usize = 200;

#[derive(Debug, Clone, PartialEq)]
enum Number {
    Int(BigInt),
    Float(f64),
}
use Number::{Float, Int};

/// Evaluate an expression and drop any fraction of the result.
///
/// Operators have the same precedence as in Python: `|`, `^`, `&`, shifts, `+ -`,
/// `* / //`, then unary `+ - ~`. Dividing whole numbers with `/` drops the
/// remainder, as a CPU would. `register` gives the value of a `$name`.
pub fn evaluate(expression: &str, register: &dyn Fn(&str) -> Option<u64>) -> Result<BigInt> {
    let mut parser = Parser {
        rest: expression,
        depth: 0,
        register,
    };
    let result = parser.binary(0)?;
    if !parser.rest.trim().is_empty() {
        return Err(syntax());
    }
    match result {
        Int(value) => Ok(value),
        Float(value) => {
            BigInt::from_f64(value).ok_or_else(|| Error::new("The result is not a finite number"))
        }
    }
}

fn syntax() -> Error {
    Error::new("Invalid expression syntax")
}

struct Parser<'a> {
    rest: &'a str,
    depth: usize,
    register: &'a dyn Fn(&str) -> Option<u64>,
}

/// Binary operators, weakest first. Longer ones come before their prefixes.
const OPERATORS: [&[&str]; 6] = [
    &["|"],
    &["^"],
    &["&"],
    &["<<", ">>"],
    &["+", "-"],
    &["//", "/", "*"],
];

impl Parser<'_> {
    /// Consume an operator if it comes next.
    fn accept(&mut self, operators: &[&'static str]) -> Option<&'static str> {
        let rest = self.rest.trim_start();
        let found = operators.iter().find(|op| rest.starts_with(**op))?;
        self.rest = &rest[found.len()..];
        Some(found)
    }

    fn binary(&mut self, level: usize) -> Result<Number> {
        let Some(operators) = OPERATORS.get(level) else {
            return self.unary();
        };
        let mut left = self.binary(level + 1)?;
        while let Some(operator) = self.accept(operators) {
            let right = self.binary(level + 1)?;
            left = apply(operator, left, right)?;
        }
        Ok(left)
    }

    fn unary(&mut self) -> Result<Number> {
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            return Err(Error::new("The expression is nested too deeply"));
        }
        let result = match self.accept(&["-", "+", "~", "("]) {
            Some("(") => {
                let inner = self.binary(0)?;
                self.accept(&[")"]).ok_or_else(syntax)?;
                inner
            }
            Some(operator) => match (operator, self.unary()?) {
                ("-", Int(value)) => Int(-value),
                ("-", Float(value)) => Float(-value),
                ("~", Int(value)) => Int(!value),
                ("~", Float(_)) => return Err(whole_numbers_only("~")),
                (_, value) => value,
            },
            None => self.atom()?,
        };
        self.depth -= 1;
        Ok(result)
    }

    /// A number or a register.
    fn atom(&mut self) -> Result<Number> {
        let rest = self.rest.trim_start();
        if let Some(name) = rest.strip_prefix('$') {
            let name = &name[..word_length(name)];
            self.rest = &rest[1 + name.len()..];
            return match (self.register)(name) {
                Some(value) => Ok(Int(value.into())),
                None => Err(Error(format!("Unknown register: {name}"))),
            };
        }
        let mut length = word_length(rest);
        if !rest.starts_with("0x") && !rest.starts_with("0X") {
            // A fraction, then the digits of an exponent with a sign
            if rest[length..].starts_with('.') {
                length += 1 + word_length(&rest[length + 1..]);
            }
            if rest[..length].ends_with(['e', 'E']) && rest[length..].starts_with(['+', '-']) {
                length += 1 + word_length(&rest[length + 1..]);
            }
        }
        self.rest = &rest[length..];
        parse_number(&rest[..length]).ok_or_else(syntax)
    }
}

fn word_length(text: &str) -> usize {
    text.find(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .unwrap_or(text.len())
}

fn parse_number(text: &str) -> Option<Number> {
    if text.starts_with('_') || text.ends_with('_') || text.contains("__") {
        return None;
    }
    let digits = text.replace('_', "").to_lowercase();
    let radixes = [("0x", 16), ("0o", 8), ("0b", 2)];
    for (prefix, radix) in radixes {
        if let Some(digits) = digits.strip_prefix(prefix) {
            let plain = digits.chars().all(|c| c.is_digit(radix));
            return plain
                .then(|| BigInt::parse_bytes(digits.as_bytes(), radix))?
                .map(Int);
        }
    }
    if digits.contains(['.', 'e']) {
        // Rust would also take words such as "inf"
        let plain = digits.starts_with(|c: char| c.is_ascii_digit() || c == '.');
        return plain.then(|| digits.parse().ok())?.map(Float);
    }
    // Like Python, refuse "010", which could be meant as octal
    if digits.len() > 1 && digits.starts_with('0') && digits.contains(|c| c != '0') {
        return None;
    }
    BigInt::parse_bytes(digits.as_bytes(), 10).map(Int)
}

fn apply(operator: &str, left: Number, right: Number) -> Result<Number> {
    let (left, right) = match (left, right) {
        (Int(left), Int(right)) => return apply_whole(operator, left, right).map(Int),
        (left, right) => (to_float(left)?, to_float(right)?),
    };
    Ok(Float(match operator {
        "+" => left + right,
        "-" => left - right,
        "*" => left * right,
        "/" | "//" if right == 0.0 => return Err(Error::new("Division by zero")),
        "/" => left / right,
        "//" => (left / right).floor(),
        _ => return Err(whole_numbers_only(operator)),
    }))
}

fn apply_whole(operator: &str, left: BigInt, right: BigInt) -> Result<BigInt> {
    Ok(match operator {
        "|" => left | right,
        "^" => left ^ right,
        "&" => left & right,
        "+" => left + right,
        "-" => left - right,
        "*" => left * right,
        "/" | "//" if right.is_zero() => return Err(Error::new("Division by zero")),
        "/" => left / right, // rounds toward zero
        "//" => {
            let uneven = !(&left % &right).is_zero();
            let negative = left.is_negative() != right.is_negative();
            left / right - i32::from(uneven && negative)
        }
        _ => match right.to_u32() {
            _ if right.is_negative() => return Err(Error::new("Negative shift count")),
            Some(count) if operator == "<<" && count <= MAX_SHIFT => left << count,
            Some(count) if operator == ">>" => left >> count,
            None if operator == ">>" && left.is_negative() => BigInt::from(-1),
            None if operator == ">>" => BigInt::ZERO,
            _ => return Err(Error::new("Shift count is too large")),
        },
    })
}

fn to_float(number: Number) -> Result<f64> {
    let value = match number {
        Int(value) => value.to_f64().unwrap_or(f64::INFINITY),
        Float(value) => value,
    };
    let error = || Error::new("A number is too large to combine with a fraction");
    value.is_finite().then_some(value).ok_or_else(error)
}

fn whole_numbers_only(operator: &str) -> Error {
    Error(format!("'{operator}' only works on whole numbers"))
}

/// The low 64 bits, with negative numbers in two's complement.
pub fn low_bits(value: &BigInt) -> u64 {
    let bits = value & BigInt::from(u64::MAX);
    bits.to_u64().expect("masked to 64 bits")
}

/// A value as bytes, lowest first, or None if it is negative or needs more bytes.
pub fn to_bytes(value: &BigInt, size: usize) -> Option<Vec<u8>> {
    let (sign, mut bytes) = value.to_bytes_le();
    if sign == Sign::NoSign {
        bytes.clear();
    }
    if sign == Sign::Minus || bytes.len() > size {
        return None;
    }
    bytes.resize(size, 0);
    Some(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn registers(name: &str) -> Option<u64> {
        match name {
            "rax" => Some(0x10),
            "r2" => Some(u64::MAX),
            _ => None,
        }
    }

    fn eval(expression: &str) -> String {
        match evaluate(expression, &registers) {
            Ok(value) => value.to_string(),
            Err(error) => format!("error: {error}"),
        }
    }

    #[test]
    fn follows_the_usual_precedence() {
        for (expression, expected) in [
            ("1 + 2 * 3", "7"),
            ("(1 + 2) * 3", "9"),
            ("1 | 2 ^ 3 & 4", "3"),
            ("1 << 2 + 3", "32"),
            ("-2 + ~1", "-4"),
            ("0xFF + 0b11 + 0o17 + 1_000", "1273"),
            ("$rax + 0x100", "272"),
            ("$r2 + 1", "18446744073709551616"),
            ("1 << 100 >> 98", "4"),
            ("-1 >> 70000", "-1"),
        ] {
            assert_eq!(eval(expression), expected, "{expression}");
        }
    }

    #[test]
    fn division_is_exact_and_rounds_toward_zero() {
        for (expression, expected) in [
            ("9007199254740993 / 1", "9007199254740993"),
            ("0xffffffffffffffff / 3", "6148914691236517205"),
            ("-7 / 2", "-3"),
            ("7 / -2", "-3"),
            ("-7 / -2", "3"),
            ("-7 // 2", "-4"),
            ("(7 / 2) & 1", "1"),
            ("7.5 / 2.5", "3"),
        ] {
            assert_eq!(eval(expression), expected, "{expression}");
        }
    }

    #[test]
    fn mistakes_are_errors() {
        let deep = "(".repeat(100_000);
        let long = "1".repeat(50) + &"-".repeat(100_000) + "1";
        for expression in [
            "",
            "1 +",
            "(1",
            "1)",
            "1 2",
            "$nope",
            "$",
            "rax",
            "1 / 0",
            "1 // 0",
            "1 << -1",
            "1 << (1 << 40)",
            "0x",
            "1.5 & 1",
            "1e999",
            "é",
            &deep,
            &long,
        ] {
            assert!(eval(expression).starts_with("error: "), "{expression:.20}");
        }
    }

    #[test]
    fn values_become_bytes_only_if_they_fit() {
        let bytes = |value: i64, size| to_bytes(&BigInt::from(value), size);
        assert_eq!(bytes(0x1234, 4), Some(vec![0x34, 0x12, 0, 0]));
        assert_eq!(bytes(0, 0), Some(vec![]));
        assert_eq!(bytes(256, 1), None);
        assert_eq!(bytes(-1, 8), None);
        assert_eq!(low_bits(&BigInt::from(-1)), u64::MAX);
        assert_eq!(low_bits(&(BigInt::from(1) << 64)), 0);
    }

    /// An expression together with its value.
    fn expression() -> impl Strategy<Value = (String, BigInt)> {
        let leaf = prop_oneof![
            (0u64..1000).prop_map(|n| (n.to_string(), BigInt::from(n))),
            any::<u64>().prop_map(|n| (format!("{n:#x}"), BigInt::from(n))),
            Just(("$rax".to_owned(), BigInt::from(0x10))),
        ];
        leaf.prop_recursive(4, 32, 2, |inner| {
            prop_oneof![
                (inner.clone(), inner.clone(), 0..6usize).prop_map(|((l, a), (r, b), i)| {
                    let values = [&a + &b, &a - &b, &a * &b, &a & &b, &a | &b, &a ^ &b];
                    let operator = ["+", "-", "*", "&", "|", "^"][i];
                    (format!("({l} {operator} {r})"), values[i].clone())
                }),
                inner
                    .clone()
                    .prop_map(|(text, a)| (format!("(~{text})"), -a - 1)),
                (inner.clone(), 0..70u32).prop_map(|((l, a), n)| (format!("({l} << {n})"), a << n)),
                (inner, 0..70u32).prop_map(|((l, a), n)| (format!("({l} >> {n})"), a >> n)),
            ]
        })
    }

    proptest! {
        #[test]
        fn nested_expressions_are_exact((text, expected) in expression()) {
            prop_assert_eq!(eval(&text), expected.to_string());
        }

        #[test]
        fn odd_text_never_panics(text in "[-+*/&|^~<>()$0-9a-fxob._ ]{0,30}") {
            eval(&text);
        }
    }
}
