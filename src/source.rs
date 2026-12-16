//! Splitting of assembly text into statements.

/// Split a line into statements at each ";" outside quotes.
pub fn split_statements(line: &str) -> Vec<&str> {
    let mut statements = Vec::new();
    let mut start = 0;
    let mut i = 0;
    while let Some(c) = line[i..].chars().next() {
        match c {
            ';' => {
                statements.push(&line[start..i]);
                start = i + 1;
            }
            // Without a closing quote it is just a character
            '"' | '\'' => i += quoted_length(&line[i + 1..], c).unwrap_or(0),
            _ => {}
        }
        i += c.len_utf8();
    }
    statements.push(&line[start..]);
    let trimmed = statements.into_iter().map(str::trim);
    trimmed.filter(|statement| !statement.is_empty()).collect()
}

/// Bytes up to and including the closing quote.
fn quoted_length(text: &str, quote: char) -> Option<usize> {
    let mut escaped = false;
    for (i, c) in text.char_indices() {
        match c {
            _ if escaped => escaped = false,
            '\\' => escaped = true,
            _ if c == quote => return Some(i + 1),
            _ => {}
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::split_statements;

    #[test]
    fn splits_outside_quotes() {
        let cases: [(&str, &[&str]); 8] = [
            ("mov rax, 1; mov rbx, 2", &["mov rax, 1", "mov rbx, 2"]),
            ("nop ;; ; nop", &["nop", "nop"]),
            ("mov bl, ';'; nop", &["mov bl, ';'", "nop"]),
            (r#".ascii "a;\";b"; nop"#, &[r#".ascii "a;\";b""#, "nop"]),
            ("nop ; don't panic", &["nop", "don't panic"]),
            ("'é;'; nop", &["'é;'", "nop"]),
            ("';'';';nop", &["';'';'", "nop"]),
            ("", &[]),
        ];
        for (line, expected) in cases {
            assert_eq!(split_statements(line), expected, "{line}");
        }
    }
}
