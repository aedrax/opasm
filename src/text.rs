//! Styled text. The interface turns styles into colors, plain output drops them.

use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Style {
    Plain,
    Info,
    Warning,
    Error,
    Dim,
    /// Names of registers, commands and other things.
    Name,
    /// Values that the last command changed.
    Changed,
    /// Addresses, by what they point to.
    Code,
    Stack,
    Data,
    /// Text found in memory.
    String,
    /// The instruction that runs next.
    Current,
    Taken,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Span {
    pub text: String,
    pub style: Style,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Line {
    pub spans: Vec<Span>,
}

impl Line {
    pub fn new(style: Style, text: impl Into<String>) -> Self {
        Self::default().add(style, text)
    }

    pub fn add(mut self, style: Style, text: impl Into<String>) -> Self {
        let text = text.into();
        self.spans.push(Span { text, style });
        self
    }

    pub fn append(mut self, other: Line) -> Self {
        self.spans.extend(other.spans);
        self
    }

    /// Characters across.
    pub fn width(&self) -> usize {
        self.spans
            .iter()
            .map(|span| span.text.chars().count())
            .sum()
    }

    /// Add spaces up to a width.
    pub fn pad(self, width: usize) -> Self {
        let missing = width.saturating_sub(self.width());
        self.add(Style::Plain, " ".repeat(missing))
    }

    /// Cut down to a width, ending in "…" if anything was lost.
    pub fn truncate(self, width: usize) -> Self {
        if self.width() <= width {
            return self;
        }
        let mut room = width.saturating_sub(1);
        let mut result = Line::default();
        for span in self.spans {
            let text: String = span.text.chars().take(room).collect();
            room -= text.chars().count();
            result = result.add(span.style, text);
        }
        let mark = if width > 0 { "…" } else { "" };
        result.add(Style::Dim, mark)
    }

    /// Break into lines of at most `width`, between words where possible.
    pub fn wrap(&self, width: usize) -> Vec<Line> {
        let width = width.max(1);
        let characters: Vec<(char, Style)> = self
            .spans
            .iter()
            .flat_map(|span| span.text.chars().map(|c| (c, span.style)))
            .collect();
        let mut lines = Vec::new();
        let mut rest = &characters[..];
        while rest.len() > width {
            // The last space that still fits, unless only indentation is before it
            let indent = rest.iter().take_while(|(c, _)| *c == ' ').count();
            let space = rest[..=width].iter().rposition(|(c, _)| *c == ' ');
            let (end, next) = match space {
                Some(space) if space > indent => (space, space + 1),
                _ => (width, width),
            };
            lines.push(collect(&rest[..end]));
            rest = &rest[next..];
        }
        lines.push(collect(rest));
        lines
    }
}

fn collect(characters: &[(char, Style)]) -> Line {
    let runs = characters.chunk_by(|a, b| a.1 == b.1);
    runs.fold(Line::default(), |line, run| {
        line.add(run[0].1, run.iter().map(|(c, _)| *c).collect::<String>())
    })
}

impl fmt::Display for Line {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.spans
            .iter()
            .try_for_each(|span| f.write_str(&span.text))
    }
}

/// Arrange items in as many columns as fit, filled from top to bottom.
pub fn columns(items: Vec<Line>, width: usize) -> Vec<Line> {
    let widest = items.iter().map(Line::width).max().unwrap_or(0) + COLUMN_GAP;
    let count = ((width + COLUMN_GAP) / widest).max(1);
    in_columns(items, count)
}

pub const COLUMN_GAP: usize = 3;

/// Arrange items in this many columns, filled from top to bottom.
pub fn in_columns(items: Vec<Line>, count: usize) -> Vec<Line> {
    let height = items.len().div_ceil(count);
    let widest = items.iter().map(Line::width).max().unwrap_or(0) + COLUMN_GAP;
    let mut rows = vec![Line::default(); height];
    for (i, item) in items.into_iter().enumerate() {
        let row = std::mem::take(&mut rows[i % height]);
        rows[i % height] = row.pad(i / height * widest).append(item);
    }
    rows
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wraps_between_words_and_keeps_styles() {
        let line = Line::new(Style::Info, "one two ").add(Style::Error, "three");
        let wrapped = line.wrap(9);
        assert_eq!(wrapped.len(), 2);
        assert_eq!(wrapped[0].to_string(), "one two");
        assert_eq!(wrapped[1], Line::new(Style::Error, "three"));

        let text = |line: &str, width| -> Vec<String> {
            let lines = Line::new(Style::Plain, line).wrap(width);
            lines.iter().map(Line::to_string).collect()
        };
        assert_eq!(text("abcdefgh", 3), ["abc", "def", "gh"]);
        assert_eq!(text("  abcdef", 4), ["  ab", "cdef"]);
        assert_eq!(text("abc def", 3), ["abc", "def"]);
        assert_eq!(text("", 3), [""]);
    }

    #[test]
    fn truncates_with_a_mark() {
        let line = Line::new(Style::Plain, "abc").add(Style::Info, "déf");
        assert_eq!(line.clone().truncate(6).to_string(), "abcdéf");
        assert_eq!(line.clone().truncate(5).to_string(), "abcd…");
        assert_eq!(line.clone().truncate(1).to_string(), "…");
        assert_eq!(line.truncate(0).to_string(), "");
    }

    #[test]
    fn fills_columns_from_top_to_bottom() {
        let items = |n| {
            (0..n)
                .map(|i| Line::new(Style::Plain, i.to_string()))
                .collect()
        };
        let text =
            |lines: Vec<Line>| -> Vec<String> { lines.iter().map(Line::to_string).collect() };
        assert_eq!(text(columns(items(5), 9)), ["0   2   4", "1   3"]);
        assert_eq!(text(columns(items(2), 1)), ["0", "1"]);
        assert!(columns(Vec::new(), 10).is_empty());
    }
}
