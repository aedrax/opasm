//! The panels above the output: registers, the stack, code and watched memory.

use super::select::{Pane, View};
use crate::branch;
use crate::session::Session;
use crate::text::{Line, Style, Target, in_columns};
use crate::view;

const CODE_ROWS: usize = 9;
const STACK_ROWS: usize = 8;
const WATCH_ROWS: usize = 12;
/// A pointer chain shorter than this says nothing.
const MIN_CHAIN: usize = 8;
const GAP: usize = 2;

pub struct Panel {
    pub pane: Pane,
    pub title: Line,
    /// Everything there is to scroll through. For the stack and code, where that is
    /// all of memory, only what is visible.
    pub content: Vec<Line>,
    /// Which part of the content is visible.
    offset: usize,
    pub rows: usize,
}

impl Panel {
    /// The visible lines: exactly as many as there are rows.
    pub fn lines(&self) -> Vec<Line> {
        let rest = self.content.iter().skip(self.offset);
        let mut lines: Vec<Line> = rest.take(self.rows).cloned().collect();
        lines.resize(self.rows, Line::default());
        lines
    }
}

/// Draw as many panels as there is room for. With more room than `comfortable`,
/// registers still get fewer columns, which leaves space for what they point to.
pub fn panels(
    session: &Session,
    view: &mut View,
    width: usize,
    room: usize,
    comfortable: usize,
) -> Vec<Panel> {
    let per_row = view::bytes_per_row(&session.engine, width);
    let sizes = session.watches.iter().map(|watch| watch.size);
    let watched: usize = sizes.map(|size| size.div_ceil(per_row)).sum();
    // Enough to move a page down
    let enough = watched.min(view.watch + 3 * WATCH_ROWS);
    let mut watch = watch(session, width, enough);
    let unread = watched - enough;
    let watch_rows = watch.len().min(WATCH_ROWS);

    // Every panel also has a title
    let watch_height = if watch.is_empty() { 0 } else { watch_rows + 1 };
    let others = CODE_ROWS + 1 + STACK_ROWS + 1 + watch_height;
    let rows = comfortable.saturating_sub(others + 1);
    let mut registers = registers(session, view.selected, width, rows);

    let wishes = [
        (Pane::Registers, registers.len().min(4), registers.len()),
        (Pane::Code, 3, CODE_ROWS),
        (Pane::Watch, watch_rows.min(1), watch_rows),
        (Pane::Stack, 2, STACK_ROWS),
    ];
    let mut panels = Vec::new();
    for (pane, rows) in share(wishes, view.favored, room) {
        let (content, offset) = match pane {
            Pane::Stack => (stack(session, view, rows), 0),
            Pane::Code => (code(session, view, rows), 0),
            Pane::Registers => {
                view.registers = view.settle(view.registers, &registers, rows);
                (std::mem::take(&mut registers), view.registers)
            }
            Pane::Watch => {
                view.watch = view.settle(view.watch, &watch, rows);
                (std::mem::take(&mut watch), view.watch)
            }
        };
        let mut title = label(session, view, pane);
        let below = content.len().saturating_sub(offset + rows);
        if below > 0 {
            let unread = if pane == Pane::Watch { unread } else { 0 };
            let note = format!(", {} more below", below + unread);
            title = title.add(Style::Plain, note);
        }
        panels.push(Panel {
            pane,
            title,
            content: content
                .into_iter()
                .map(|line| line.truncate(width))
                .collect(),
            offset,
            rows,
        });
    }
    view.reveal = false;
    panels
}

/// Divide the room among panels, given the least and most rows that each can use,
/// the most important one first. The least important ones are the first to shrink
/// and then to go. Returns them from top to bottom.
fn share(
    mut wishes: [(Pane, usize, usize); 4],
    favored: Option<Pane>,
    mut room: usize,
) -> Vec<(Pane, usize)> {
    if let Some(i) = wishes.iter().position(|(pane, ..)| Some(*pane) == favored) {
        wishes[i].1 = wishes[i].2.min(3);
        wishes[..=i].rotate_right(1);
    }
    let mut result = Vec::new();
    for (i, &(pane, least, most)) in wishes.iter().enumerate() {
        let later = wishes[i + 1..].iter().filter(|(.., most)| *most > 0);
        let reserved = match pane {
            Pane::Registers => 0,
            _ => later
                .map(|(pane, least, most)| match pane {
                    Pane::Registers => most + 1,
                    _ => least + 1,
                })
                .sum(),
        };
        let rows = room.saturating_sub(reserved + 1).clamp(least, most);
        if rows == 0 {
            continue;
        }
        if rows >= room {
            break; // Nothing for the panels after this one either
        }
        room -= rows + 1;
        result.push((pane, rows));
    }
    result.sort_by_key(|(pane, _)| Pane::ALL.iter().position(|other| other == pane));
    result
}

/// The name of a panel, and how to undo that it was moved.
fn label(session: &Session, view: &View, pane: Pane) -> Line {
    let engine = &session.engine;
    let region = |address| engine.region_of(address).map_or("memory", |r| r.name);
    let (name, is_moved) = match pane {
        Pane::Registers => (format!("registers:{}", engine.arch().name), false),
        Pane::Stack => (
            view.stack.map_or("stack", region).to_owned(),
            view.stack.is_some(),
        ),
        Pane::Code => (format!("code:{}", engine.arch().name), view.code.is_some()),
        Pane::Watch => ("watch".to_owned(), false),
    };
    let style = match view.pane() == Some(pane) {
        true => Style::Current,
        false => Style::Name,
    };
    let name = Line::new(style, name);
    match pane.pointer(engine.arch()) {
        Some(pointer) if is_moved => name.add(Style::Plain, format!(" [back to ${pointer}]")),
        _ => name,
    }
}

/// A rule with a name near its end.
pub fn title(name: Line, width: usize) -> Line {
    let rest = width.saturating_sub(name.width() + 6);
    Line::new(Style::Dim, "─".repeat(rest) + " ")
        .append(name)
        .add(Style::Dim, " ────")
        .truncate(width)
}

/// General registers in as few columns as fit in `rows`, or else as many as fit
/// in the width. Then the flags.
fn registers(session: &Session, selected: Option<Target>, width: usize, rows: usize) -> Vec<Line> {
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
                .add(style, view::word(engine, value))
                .tag(Target::Register(i));
            (line, value)
        })
        .collect();

    let flags = flags(session, selected).wrap(width);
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
fn flags(session: &Session, selected: Option<Target>) -> Line {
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
    .add(style, format!("{value:#x}"));
    if let Some(index) = index {
        line = line.tag(Target::Register(index));
    }
    line = line.add(Style::Dim, " [");
    let mut gap = "";
    for flag in arch.flags {
        let is_set = value >> flag.bit & 1 == 1;
        let target = Target::Flag(flag.bit);
        // One that was just switched off has to stay, to switch it on again
        if flag.rare && !is_set && selected != Some(target) {
            continue;
        }
        let (style, label) = match is_set {
            true => (Style::Current, flag.label.to_uppercase()),
            false => (Style::Dim, flag.label.to_owned()),
        };
        line = line
            .add(Style::Plain, gap)
            .append(Line::new(style, label).tag(target));
        gap = " ";
    }
    line.add(Style::Dim, "]")
}

/// Words from the stack pointer on, or from where the panel was moved to.
fn stack(session: &Session, view: &mut View, rows: usize) -> Vec<Line> {
    let engine = &session.engine;
    let size = engine.arch().word_size as u64;
    let sp = engine.sp();
    let mut top = view.stack.unwrap_or(sp);
    if let Some(Target::Word(address)) = view.selected
        && view.reveal
    {
        let distance = (rows as u64 - 1) * size;
        if address < top {
            top = address;
        } else if address - top > distance {
            top = address - distance;
        }
        if top != view.stack.unwrap_or(sp) {
            view.stack = Some(top);
        }
    }
    let lines = view::telescope(session, top, rows, view.origin.unwrap_or(sp));
    if let Some(Target::Word(address)) = &mut view.selected {
        let last = lines.len().saturating_sub(1) as u64;
        *address = top.saturating_add((address.saturating_sub(top) / size).min(last) * size);
    }
    lines
}

/// The instructions around the current one, or from where the panel was moved to.
/// The current one says whether it will branch.
fn code(session: &Session, view: &mut View, rows: usize) -> Vec<Line> {
    let engine = &session.engine;
    let ip = engine.ip();
    let visible = |first: Option<u64>| {
        let mut instructions = match first {
            Some(address) => engine.code_around(address, 0, rows - 1),
            None => engine.code_around(ip, (rows - 1) / 3, rows - 1),
        };
        instructions.truncate(rows);
        instructions
    };
    let mut instructions = visible(view.code);
    if let Some(Target::Instruction(address)) = view.selected
        && let Some(first) = instructions.first().map(|i| i.address)
        && instructions.iter().all(|i| i.address != address)
    {
        if view.reveal {
            let above = engine.code_around(address, rows - 1, 0);
            let top = above.first().map_or(address, |i| i.address);
            view.code = Some(if address < first { address } else { top });
            instructions = visible(view.code);
        } else {
            let mut addresses = instructions.iter().rev().map(|i| i.address);
            let nearest = addresses.find(|other| *other < address).unwrap_or(first);
            view.selected = Some(Target::Instruction(nearest));
        }
    }

    let mut lines = view::code(session, &instructions);
    if instructions.is_empty() {
        let text = format!("   {}  no instruction here", view::word(engine, ip));
        return vec![Line::new(Style::Dim, text)];
    }
    if let Some(current) = instructions.iter().position(|i| i.address == ip)
        && let Some(prediction) = branch::predict(engine, &instructions[current])
    {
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

/// The first rows of watched memory.
fn watch(session: &Session, width: usize, rows: usize) -> Vec<Line> {
    let per_row = view::bytes_per_row(&session.engine, width);
    let mut lines = Vec::new();
    for (i, watch) in session.watches.iter().enumerate() {
        let size = watch.size.min((rows - lines.len()) * per_row);
        let data = session.engine.read_memory(watch.address, size);
        let data = data.unwrap_or_default();
        lines.extend(view::memory(session, watch.address, &data, width, Some(i)));
    }
    lines
}
