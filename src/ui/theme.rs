//! Colors. They come from the terminal's own palette, to suit light and dark ones.

use ratatui::style::{Color, Modifier, Style as Look};

use crate::text::{Line, Style, Target};

pub const SELECTED: Look = Look::new().add_modifier(Modifier::REVERSED);

/// Where a panel goes when it is dropped.
pub const DROP: Look = Look::new().bg(Color::Blue);

pub fn look(style: Style) -> Look {
    let plain = Look::new();
    match style {
        Style::Plain => plain,
        Style::Info => plain.fg(Color::Green),
        Style::Warning => plain.fg(Color::Yellow),
        Style::Error => plain.fg(Color::Red),
        // Not a gray, which some palettes make the same as the background
        Style::Dim => plain.add_modifier(Modifier::DIM),
        Style::Name => plain.fg(Color::Cyan),
        Style::Changed => plain.fg(Color::Red).bold(),
        Style::Code => plain.fg(Color::LightBlue),
        Style::Stack => plain.fg(Color::Magenta),
        Style::Data => plain.fg(Color::Green),
        Style::String => plain.fg(Color::Yellow),
        Style::Current => plain.fg(Color::Green).bold(),
    }
}

pub fn paint(line: &Line) -> ratatui::text::Line<'_> {
    paint_selected(line, None)
}

/// Draw a line with what is selected as a solid bar.
pub fn paint_selected(line: &Line, selected: Option<Target>) -> ratatui::text::Line<'_> {
    let spans = line.spans.iter();
    spans
        .map(|span| {
            let is_selected = selected.is_some() && span.target == selected;
            let look = if is_selected {
                SELECTED
            } else {
                look(span.style)
            };
            ratatui::text::Span::styled(span.text.as_str(), look)
        })
        .collect()
}
