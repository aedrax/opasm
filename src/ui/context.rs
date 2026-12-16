//! The panels above the output: registers, code, watched memory and the stack.

use crate::branch;
use crate::session::Session;
use crate::text::{Line, Style, in_columns};
use crate::view;

const CODE_ROWS: usize = 9;
const STACK_ROWS: usize = 8;
const WATCH_ROWS: usize = 12;
/// A pointer chain shorter than this says nothing.
const MIN_CHAIN: usize = 8;
const GAP: usize = 2;

/// Draw as many panels as there is room for. With more room than `comfortable`,
/// registers still get fewer columns, which leaves space for what they point to.
pub fn panels(session: &Session, width: usize, room: usize, comfortable: usize) -> Vec<Line> {
    let name = session.engine.arch().name;
    let watched: usize = session.watches.iter().map(|w| w.size.div_ceil(8)).sum();
    let watch = watch(session, width, watched.min(WATCH_ROWS));

    // Every panel also has a title
    let watch_height = if watch.is_empty() { 0 } else { watch.len() + 1 };
    let others = CODE_ROWS + 1 + STACK_ROWS + 1 + watch_height;
    let registers = registers(session, width, comfortable.saturating_sub(others + 1));

    // The least important panels are the first to shrink and then to go
    let mut room = room;
    let mut take = |least: usize, most: usize, reserved: usize| {
        if most == 0 {
            return 0;
        }
        let rows = room.saturating_sub(reserved + 1).clamp(least, most);
        if rows >= room {
            room = 0; // Nothing for the panels after this one either
            return 0;
        }
        room -= rows + 1;
        rows
    };
    let register_rows = take(registers.len().min(4), registers.len(), 0);
    let watch_wish = if watch.is_empty() { 0 } else { 2 };
    let code_rows = take(3, CODE_ROWS, watch_wish + 3);
    let watch_rows = take(1, watch.len(), 3);
    let stack_rows = take(2, STACK_ROWS, 0);

    let mut lines = Vec::new();
    let mut panel = |name: &str, content: Vec<Line>, rows: usize| {
        if rows > 0 {
            lines.push(title(name, width));
            lines.extend(
                shorten(content, rows)
                    .into_iter()
                    .map(|line| line.truncate(width)),
            );
        }
    };
    panel(&format!("registers:{name}"), registers, register_rows);
    panel(
        "stack",
        view::telescope(session, session.engine.sp(), stack_rows),
        stack_rows,
    );
    panel(&format!("code:{name}"), code(session, code_rows), code_rows);
    panel("watch", watch, watch_rows);
    lines
}

/// A rule with a name near its end.
pub fn title(name: &str, width: usize) -> Line {
    let rest = width.saturating_sub(name.chars().count() + 6);
    Line::new(Style::Dim, "─".repeat(rest))
        .add(Style::Name, format!(" {name} "))
        .add(Style::Dim, "────")
        .truncate(width)
}

/// Make lines take up exactly this many rows.
fn shorten(mut lines: Vec<Line>, rows: usize) -> Vec<Line> {
    if lines.len() > rows {
        let hidden = lines.len() - rows + 1;
        lines.truncate(rows - 1);
        lines.push(Line::new(Style::Dim, format!("… {hidden} more lines")));
    }
    lines.resize(rows, Line::default());
    lines
}

/// General registers in as few columns as fit in `rows`, or else as many as fit
/// in the width. Then the flags.
fn registers(session: &Session, width: usize, rows: usize) -> Vec<Line> {
    let engine = &session.engine;
    let values = engine.registers().into_iter().enumerate();
    let all = engine.arch().registers.iter().zip(values);
    let is_flags = |name: &str| name == engine.arch().flag_register;
    let shown: Vec<_> = all
        .filter(|(register, _)| register.in_panel && !is_flags(&register.name))
        .collect();
    let names = shown
        .iter()
        .map(|(register, _)| register.short_name().len());
    let longest = names.max().unwrap_or(0);
    let items: Vec<(Line, u64)> = shown
        .into_iter()
        .map(|(register, (i, value))| {
            let style = match session.is_register_changed(i, value) {
                true => Style::Changed,
                false => view::pointer_style(engine, value),
            };
            let name = Line::new(Style::Name, format!("${:<longest$}", register.short_name()));
            let line = name
                .add(Style::Dim, ": ")
                .add(style, view::word(engine, value));
            (line, value)
        })
        .collect();

    let flags = flags(session).wrap(width);
    let narrowest = items.first().map_or(0, |(line, _)| line.width()) + GAP;
    let most = ((width + GAP) / narrowest).max(1);
    let fits = |columns: &usize| items.len().div_ceil(*columns) + flags.len() <= rows;
    let columns = (1..=most).find(fits).unwrap_or(most);

    // Whatever a column has left goes to what the value points to
    let spare = ((width + GAP) / columns).saturating_sub(narrowest);
    let with_chains = items.into_iter().map(|(line, value)| match spare {
        MIN_CHAIN.. => {
            let used = line.width();
            line.append(view::chain(engine, value).truncate(spare))
                .pad(used + spare)
        }
        _ => line,
    });
    let mut lines = in_columns(with_chains.collect(), columns, GAP);
    lines.extend(flags);
    lines
}

/// The flag register in words, with the ones that are set in capitals.
fn flags(session: &Session) -> Line {
    let arch = session.engine.arch();
    let value = session.engine.flags();
    let index = arch
        .registers
        .iter()
        .position(|r| r.name == arch.flag_register);
    let is_changed = index.is_some_and(|i| session.is_register_changed(i, value));
    let style = if is_changed {
        Style::Changed
    } else {
        Style::Plain
    };
    let mut line = Line::new(
        Style::Name,
        format!("${}", arch.flag_register.to_lowercase()),
    )
    .add(Style::Dim, ": ")
    .add(style, format!("{value:#x}"))
    .add(Style::Dim, " [");
    let mut gap = "";
    for flag in arch.flags {
        let is_set = value >> flag.bit & 1 == 1;
        if flag.rare && !is_set {
            continue;
        }
        let (style, label) = match is_set {
            true => (Style::Current, flag.label.to_uppercase()),
            false => (Style::Dim, flag.label.to_owned()),
        };
        line = line.add(Style::Plain, gap).add(style, label);
        gap = " ";
    }
    line.add(Style::Dim, "]")
}

/// The instructions around the current one, and whether that one will branch.
fn code(session: &Session, rows: usize) -> Vec<Line> {
    let engine = &session.engine;
    let after = rows.saturating_sub(1);
    let mut instructions = engine.code_around_ip(after / 3, after);
    instructions.truncate(rows);
    let current = instructions.iter().position(|i| i.address == engine.ip());
    let mut lines = view::code(session, &instructions);
    let Some(current) = current else {
        let text = format!(
            "   {}  no instruction here",
            view::word(engine, engine.ip())
        );
        return vec![Line::new(Style::Dim, text)];
    };
    if let Some(prediction) = branch::predict(engine, &instructions[current]) {
        let (style, text) = match prediction.taken {
            true => (Style::Current, "TAKEN"),
            false => (Style::Error, "NOT taken"),
        };
        let line = std::mem::take(&mut lines[current]);
        let reason = format!("   {text} [Reason: {}]", prediction.reason);
        lines[current] = line.add(style, reason);
    }
    lines
}

fn watch(session: &Session, width: usize, rows: usize) -> Vec<Line> {
    let mut lines = Vec::new();
    for watch in &session.watches {
        // One row too many, to show that something is missing
        let size = watch.size.min((rows + 1) * 16);
        let data = session.engine.read_memory(watch.address, size);
        lines.extend(view::memory(
            session,
            watch.address,
            &data.unwrap_or_default(),
            width,
        ));
    }
    lines
}
