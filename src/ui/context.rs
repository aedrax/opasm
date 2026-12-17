//! The panels: how much room each one gets, and what they show.

use ratatui::layout::Rect;

use super::layout::{Axis, Layout, Part};
use super::select::{Pane, View};
use crate::branch;
use crate::session::Session;
use crate::text::{Line, Style, Target, in_columns};
use crate::view;

const CODE_ROWS: usize = 9;
const STACK_ROWS: usize = 8;
const WATCH_ROWS: usize = 12;
const MIN_OUTPUT_ROWS: usize = 5;
/// The same while another panel is in use, which then needs the room more.
const MIN_OUTPUT_ROWS_ASIDE: usize = 3;
/// A pointer chain shorter than this says nothing.
const MIN_CHAIN: usize = 8;
const GAP: usize = 2;

pub struct Panel {
    pub pane: Pane,
    /// Where it is on the screen. The first row is the title.
    pub area: Rect,
    pub title: Line,
    /// Everything there is to scroll through. For the stack and code, where that is
    /// all of memory, only what is visible.
    pub content: Vec<Line>,
    /// Which part of the content is visible.
    offset: usize,
}

impl Panel {
    /// Rows below the title.
    pub fn rows(&self) -> usize {
        usize::from(self.area.height) - 1
    }

    /// Whether it has all the rows that it would take by itself.
    pub fn has_enough(&self) -> bool {
        let most = match self.pane {
            Pane::Watch => WATCH_ROWS,
            _ => usize::MAX,
        };
        self.rows() >= self.content.len().min(most)
    }

    /// The visible lines.
    pub fn lines(&self) -> &[Line] {
        let rest = &self.content[self.offset..];
        &rest[..rest.len().min(self.rows())]
    }
}

/// What decides about the sizes of panels.
pub struct Sizes<'a> {
    pub session: &'a Session,
    pub view: &'a View,
    pub zoomed: Option<Pane>,
    pub screen: Rect,
    /// How many rows the output of the last command takes, given the columns.
    pub printed: &'a dyn Fn(usize) -> usize,
}

/// How many rows a part of the layout can use, including titles.
#[derive(Clone, Copy)]
struct Need {
    /// The most important part has the lowest one.
    rank: usize,
    least: usize,
    most: usize,
    /// Everything in it matters, so less important parts should rather go.
    is_firm: bool,
    /// Can use any number of rows, if there are some left.
    grows: bool,
}

/// The rank of the output, which is always there and gets what is left over.
const OUTPUT_RANK: usize = 0;

impl Sizes<'_> {
    /// Divide an area among the panels, and note the lines between columns.
    /// Panels without enough room are left out, the least important ones first.
    pub fn arrange(
        &self,
        layout: &Layout,
        area: Rect,
        found: &mut Vec<(Pane, Rect)>,
        borders: &mut Vec<Rect>,
    ) {
        let (width, height) = (usize::from(area.width), usize::from(area.height));
        match layout {
            // A title alone says nothing
            Layout::Pane(pane) if *pane != Pane::Output && height < 2 => {}
            Layout::Pane(pane) => found.push((*pane, area)),
            Layout::Split(Axis::Down, parts) => {
                let mut y = area.y;
                for (part, height) in parts.iter().zip(self.heights(parts, width, height)) {
                    let height = height as u16;
                    if height > 0 {
                        self.arrange(&part.layout, Rect { y, height, ..area }, found, borders);
                    }
                    y += height;
                }
            }
            Layout::Split(Axis::Across, parts) => {
                let widths = self.widths(parts, width, Some(height));
                let mut x = area.x;
                for (i, (part, width)) in parts.iter().zip(widths).enumerate() {
                    if i > 0 {
                        let width = 1;
                        borders.push(Rect { x, width, ..area });
                        x += 1;
                    }
                    let width = width as u16;
                    self.arrange(&part.layout, Rect { x, width, ..area }, found, borders);
                    x += width;
                }
            }
        }
    }

    /// The same layout, or if it is too wide, one with some parts below each other
    /// instead of side by side and with automatic sizes.
    pub fn fit(&self, layout: &Layout, width: usize) -> Layout {
        let automatic = layout.automatic();
        let stacked = self.stack(&automatic, width);
        if stacked == automatic {
            return layout.clone();
        }
        stacked
    }

    fn stack(&self, layout: &Layout, width: usize) -> Layout {
        let Layout::Split(axis, parts) = layout else {
            return layout.clone();
        };
        let least = parts
            .iter()
            .map(|part| least_width(self.session, &part.layout, true));
        let is_row = *axis == Axis::Across && least.sum::<usize>() + parts.len() - 1 <= width;
        let widths = match is_row {
            true => self.widths(parts, width, None),
            false => vec![width; parts.len()],
        };
        let parts = parts.iter().zip(widths);
        let parts = parts.map(|(part, width)| self.stack(&part.layout, width));
        let axis = if is_row { Axis::Across } else { Axis::Down };
        Layout::split(axis, parts.collect())
    }

    /// The columns that show everything there is to show.
    fn full_width(&self, layout: &Layout) -> usize {
        let word = view::word(&self.session.engine, 0).len();
        match layout {
            Layout::Pane(pane) => match pane {
                Pane::Registers => register_width(self.session) + word + 5,
                Pane::Stack => 3 * word + 22,
                Pane::Code => word + 60,
                Pane::Watch => view::dump_width(&self.session.engine, 16),
                Pane::Output => 80,
            },
            Layout::Split(axis, parts) => {
                let widths = parts.iter().map(|part| self.full_width(&part.layout));
                match axis {
                    Axis::Down => widths.max().unwrap_or(0),
                    Axis::Across => widths.sum::<usize>() + parts.len() - 1,
                }
            }
        }
    }

    /// Divide columns among parts with lines between them. There have to be enough
    /// for the least that each part needs. The height is None until it is settled
    /// what goes side by side.
    fn widths(&self, parts: &[Part], width: usize, height: Option<usize>) -> Vec<usize> {
        let least = |is_open| -> Vec<usize> {
            let parts = parts.iter();
            parts
                .map(|part| least_width(self.session, &part.layout, is_open))
                .collect()
        };
        // Stacking within a part is only for when there is no other way
        let mut least = match least(false) {
            widths if widths.iter().sum::<usize>() + parts.len() - 1 <= width => widths,
            _ => least(true),
        };
        let chosen = parts
            .iter()
            .filter_map(|part| part.size.filter(|size| *size > 0));
        let chosen: Vec<_> = chosen.map(usize::from).collect();
        if !chosen.is_empty() {
            let average = chosen.iter().sum::<usize>().div_ceil(chosen.len());
            let weight = |part: &Part| match part.size {
                None | Some(0) => average,
                Some(size) => usize::from(size),
            };
            let weights: Vec<_> = parts.iter().map(weight).collect();
            return divide((width + 1).saturating_sub(parts.len()), &weights, &least);
        }
        // Rather than being too long, registers take several columns if they can
        if let Some(height) = height
            && let Some(i) = parts
                .iter()
                .position(|part| part.layout == Layout::from(Pane::Registers))
        {
            let step = least[i] + GAP;
            let spare = (width + 1).saturating_sub(parts.len() + least.iter().sum::<usize>());
            let most = 1 + spare / step;
            let fits = |count: &usize| {
                let width = count * step - GAP;
                registers(self.session, self.view.selected, width, 0).len() < height
            };
            least[i] = (1..=most).find(fits).unwrap_or(most) * step - GAP;
        }
        let wishes = parts.iter().zip(&least);
        let wishes: Vec<_> = wishes
            .map(|(part, least)| self.full_width(&part.layout).saturating_sub(*least))
            .collect();
        let wished: usize = wishes.iter().sum();
        let left = (width + 1).saturating_sub(parts.len() + least.iter().sum::<usize>());
        // First what they wish for, then the same for each
        let (mut granted, mut total) = (left.min(wished), wished);
        let shares = split_evenly(left - granted, parts.len());
        let widths = least.into_iter().zip(wishes).zip(shares);
        let widths = widths.map(|((least, wish), share)| {
            // Going by what is left spreads out the rounding
            let more = (granted * wish).checked_div(total).unwrap_or(0);
            granted -= more;
            total -= wish;
            least + more + share
        });
        widths.collect()
    }

    fn need(&self, layout: &Layout, width: usize, height: usize) -> Need {
        match layout {
            Layout::Pane(pane) => self.need_of_pane(*pane, width, height),
            Layout::Split(axis, parts) => {
                let needs = match axis {
                    Axis::Down => {
                        let mut needs = self.needs(parts, width, height);
                        for (need, part) in needs.iter_mut().zip(parts) {
                            if let Some(size @ 1..) = part.size {
                                need.most = size.into();
                                need.least = need.least.min(need.most);
                            }
                        }
                        needs
                    }
                    Axis::Across => {
                        let widths = self.widths(parts, width, Some(height));
                        let parts = parts.iter().zip(widths);
                        let needs = parts.map(|(part, w)| self.need(&part.layout, w, height));
                        needs.collect()
                    }
                };
                let most = needs.iter().map(|need| need.most);
                let first = needs.iter().min_by_key(|need| need.rank);
                Need {
                    rank: first.map_or(0, |need| need.rank),
                    least: match axis {
                        Axis::Down => first.map_or(0, |need| need.least),
                        Axis::Across => needs.iter().map(|need| need.least).max().unwrap_or(0),
                    },
                    most: match axis {
                        Axis::Down => most.sum(),
                        Axis::Across => most.max().unwrap_or(0),
                    },
                    is_firm: false,
                    grows: needs.iter().any(|need| need.grows),
                }
            }
        }
    }

    fn need_of_pane(&self, pane: Pane, width: usize, height: usize) -> Need {
        let is_favored = self.view.favored == Some(pane);
        let is_zoomed = self.zoomed == Some(pane);
        let (rank, least, most) = match pane {
            Pane::Output => {
                let least = match self.view.favored.or(self.zoomed) {
                    Some(_) => MIN_OUTPUT_ROWS_ASIDE,
                    None => MIN_OUTPUT_ROWS,
                };
                // With a row for the prompt
                let rows = (self.printed)(width).max(least) + 1;
                (OUTPUT_RANK, rows, rows)
            }
            Pane::Registers => {
                let rows = height.saturating_sub(1);
                let rows = registers(self.session, self.view.selected, width, rows).len();
                (2, rows.min(4), rows)
            }
            Pane::Code => (3, 3, if is_zoomed { height } else { CODE_ROWS }),
            Pane::Watch => {
                let rows = watched_rows(self.session, width);
                let most = if is_zoomed {
                    rows
                } else {
                    rows.min(WATCH_ROWS)
                };
                (4, most.min(1), most)
            }
            Pane::Stack => (5, 2, if is_zoomed { height } else { STACK_ROWS }),
        };
        let most = most.max(least);
        Need {
            rank: if is_favored { 1 } else { rank },
            least: if is_favored { most.min(3) } else { least } + 1,
            most: most + 1,
            is_firm: pane == Pane::Registers,
            grows: matches!(pane, Pane::Output | Pane::Code | Pane::Stack),
        }
    }

    /// What each part of a column needs. Registers use more columns if they would
    /// otherwise leave too little room for the rest.
    fn needs(&self, parts: &[Part], width: usize, height: usize) -> Vec<Need> {
        let needs = parts.iter();
        let needs = needs.map(|part| self.need(&part.layout, width, height));
        let mut needs: Vec<_> = needs.collect();
        let has_registers = |part: &Part| part.layout.panes().contains(&Pane::Registers);
        if let Some(i) = parts.iter().position(has_registers) {
            let others = needs.iter().enumerate().filter(|(j, _)| *j != i);
            let others = others.map(|(j, need)| match need.rank {
                _ if parts[j].size > Some(0) => parts[j].size.map_or(0, usize::from),
                OUTPUT_RANK => need.most.max(usize::from(self.screen.height) / 4 + 2),
                _ => need.most,
            });
            let left = height.saturating_sub(others.sum());
            needs[i] = self.need(&parts[i].layout, width, left);
        }
        needs
    }

    /// Divide rows among the parts of a column, some of which may get none.
    fn heights(&self, parts: &[Part], width: usize, height: usize) -> Vec<usize> {
        self.chosen_heights(parts, width, height)
            .unwrap_or_else(|| {
                let parts = parts.iter().map(|part| part.layout.clone().into());
                let parts: Vec<Part> = parts.collect();
                automatic_heights(&self.needs(&parts, width, height), height)
            })
    }

    /// The rows that the user chose for the parts of a column, if so and if they fit.
    /// Registers and watched memory keep them, and the others share the rest.
    fn chosen_heights(&self, parts: &[Part], width: usize, height: usize) -> Option<Vec<usize>> {
        let sizes = parts.iter().filter_map(|part| part.size);
        let chosen: usize = sizes.map(usize::from).sum();
        if chosen == 0 {
            return None;
        }
        let needs = self.needs(parts, width, height);
        let is_needed = |part: &Part| {
            let mut panes = part.layout.panes().into_iter();
            panes.any(|pane| pane == Pane::Output || self.view.favored == Some(pane))
        };
        let is_elastic = |i: usize| needs[i].grows && parts[i].size.is_some_and(|size| size > 0);
        let mut heights = vec![0; parts.len()];
        let mut least = vec![0; parts.len()];
        for (i, part) in parts.iter().enumerate() {
            match part.size.map(usize::from) {
                // There was no room for it, but it has to be there now
                Some(0) if is_needed(part) => heights[i] = needs[i].least,
                Some(0) => {}
                Some(size) => {
                    let fewest = least_height(&part.layout).min(size.max(2));
                    match is_elastic(i) {
                        true => least[i] = fewest,
                        false => heights[i] = size.max(fewest),
                    }
                }
                None => heights[i] = needs[i].least,
            }
        }
        let used = heights.iter().chain(&least).sum();
        let mut room = height.checked_sub(used)?;
        // Then everything that automatic parts can use
        for (i, part) in parts.iter().enumerate() {
            if part.size.is_none() {
                let rows = room.min(needs[i].most - needs[i].least);
                heights[i] += rows;
                room -= rows;
            }
        }
        // There may be more rows for the others now than there were then
        let mut order: Vec<usize> = (0..parts.len()).collect();
        order.sort_by_key(|i| needs[*i].rank);
        let automatic = (0..parts.len()).filter(|i| parts[*i].size.is_none());
        let automatic: usize = automatic.map(|i| heights[i]).sum();
        let mut more = height.saturating_sub(chosen + automatic).min(room);
        for i in order {
            if parts[i].size == Some(0) && heights[i] == 0 && needs[i].least <= more {
                heights[i] = needs[i].most.min(more);
                more -= heights[i];
                room -= heights[i];
            }
        }

        let elastic: Vec<usize> = (0..parts.len()).filter(|i| is_elastic(*i)).collect();
        if elastic.is_empty() {
            let last = heights.iter().rposition(|rows| *rows > 0)?;
            heights[last] += room;
            return Some(heights);
        }
        let weights: Vec<_> = elastic.iter().filter_map(|i| parts[*i].size).collect();
        let weights: Vec<_> = weights.into_iter().map(usize::from).collect();
        let least: Vec<_> = elastic.iter().map(|i| least[*i]).collect();
        let rows = room + least.iter().sum::<usize>();
        for (i, rows) in elastic.into_iter().zip(divide(rows, &weights, &least)) {
            heights[i] = rows;
        }
        Some(heights)
    }
}

/// The columns that values need. If it is not settled yet what goes side by side,
/// it may as well go below each other.
pub fn least_width(session: &Session, layout: &Layout, is_open: bool) -> usize {
    let word = view::word(&session.engine, 0).len();
    match layout {
        Layout::Pane(pane) => match pane {
            Pane::Registers => register_width(session),
            // With a column for the … when there is more after a value
            Pane::Stack => 2 * word + 3,
            Pane::Code => word + 22,
            Pane::Watch => word + 18,
            Pane::Output => 30,
        },
        Layout::Split(axis, parts) => {
            let widths = parts.iter();
            let widths = widths.map(|part| least_width(session, &part.layout, is_open));
            match axis {
                Axis::Across if !is_open => widths.sum::<usize>() + parts.len() - 1,
                _ => widths.max().unwrap_or(0),
            }
        }
    }
}

/// The rows in which something of every panel can be seen.
pub fn least_height(layout: &Layout) -> usize {
    match layout {
        Layout::Pane(Pane::Output) => 3,
        Layout::Pane(_) => 2,
        Layout::Split(axis, parts) => {
            let heights = parts.iter().map(|part| least_height(&part.layout));
            match axis {
                Axis::Down => heights.sum(),
                Axis::Across => heights.max().unwrap_or(0),
            }
        }
    }
}

/// Divide rows among the parts of a column. The least important ones are the first
/// to shrink and then to go, which is a height of 0.
fn automatic_heights(needs: &[Need], height: usize) -> Vec<usize> {
    let mut order: Vec<usize> = (0..needs.len()).collect();
    order.sort_by_key(|i| needs[*i].rank);
    let mut heights = vec![0; needs.len()];
    let mut room = height;
    for (n, &i) in order.iter().enumerate() {
        let need = needs[i];
        let later = order[n + 1..].iter().map(|j| needs[*j]);
        let later = later.map(|n| if n.is_firm { n.most } else { n.least });
        let reserved = match need.is_firm || need.rank == OUTPUT_RANK {
            true => 0,
            false => later.sum(),
        };
        let mut rows = room.saturating_sub(reserved).clamp(need.least, need.most);
        if need.rank == OUTPUT_RANK {
            rows = rows.min(room);
        }
        if rows > room {
            break; // Nothing for the ones after this one either
        }
        heights[i] = rows;
        room -= rows;
    }

    let is_shown = |i: &&usize| heights[**i] > 0;
    let mut growing: Vec<usize> = match order.first() {
        Some(first) if needs[*first].rank == OUTPUT_RANK => vec![*first],
        _ => {
            let shown = order.iter().filter(is_shown);
            shown.filter(|i| needs[**i].grows).copied().collect()
        }
    };
    if growing.is_empty() {
        growing.extend(order.iter().rfind(is_shown));
    }
    let shares = split_evenly(room, growing.len());
    for (i, share) in growing.into_iter().zip(shares) {
        heights[i] += share;
    }
    heights
}

/// Divide a number in proportion to some weights, with at least so much for each.
/// It has to be enough for that.
fn divide(total: usize, weights: &[usize], least: &[usize]) -> Vec<usize> {
    let all = || 0..weights.len();
    let mut result: Vec<Option<usize>> = vec![None; weights.len()];
    let (mut room, mut weight) = (total, weights.iter().sum::<usize>());
    // Those that would get too little come first
    while let Some(i) =
        all().find(|i| result[*i].is_none() && weights[*i] * room < least[*i] * weight)
    {
        result[i] = Some(least[i]);
        room = room.saturating_sub(least[i]);
        weight -= weights[i];
    }
    let shares = result.into_iter().zip(weights).map(|(fixed, own)| {
        fixed.unwrap_or_else(|| {
            // Going by what is left spreads out the rounding
            let share = (room * own).checked_div(weight).unwrap_or(0);
            room -= share;
            weight -= own;
            share
        })
    });
    shares.collect()
}

/// A number in so many parts that add up to it.
fn split_evenly(total: usize, count: usize) -> impl Iterator<Item = usize> {
    (0..count).map(move |i| total / count + usize::from(i < total % count))
}

/// Columns that one register takes up. The flags don't count because they wrap.
fn register_width(session: &Session) -> usize {
    let arch = session.engine.arch();
    let registers = arch.registers.iter();
    let names = registers
        .filter(|r| r.in_panel && r.name != arch.flag_register)
        .map(|r| r.short_name().len());
    "$: ".len() + names.max().unwrap_or(0) + view::word(&session.engine, 0).len()
}

fn watched_rows(session: &Session, width: usize) -> usize {
    let per_row = view::bytes_per_row(&session.engine, width);
    let sizes = session.watches.iter().map(|watch| watch.size);
    sizes.map(|size| size.div_ceil(per_row)).sum()
}

/// Draw what a panel shows into its area, including the title.
pub fn panel(session: &Session, view: &mut View, pane: Pane, area: Rect, is_zoomed: bool) -> Panel {
    let (width, rows) = (usize::from(area.width), usize::from(area.height) - 1);
    let mut unread = 0;
    let (content, offset) = match pane {
        Pane::Stack => (stack(session, view, width, rows), 0),
        Pane::Code => (code(session, view, width, rows), 0),
        Pane::Registers => {
            let content = registers(session, view.selected, width, rows);
            view.registers = view.settle(view.registers, &content, rows);
            (content, view.registers)
        }
        Pane::Watch => {
            // Enough to move a page down
            let watched = watched_rows(session, width);
            let enough = watched.min(view.watch + 3 * rows);
            unread = watched - enough;
            let content = watch(session, width, enough);
            view.watch = view.settle(view.watch, &content, rows);
            (content, view.watch)
        }
        Pane::Output => (Vec::new(), 0),
    };
    let mut title = label(session, view, pane);
    let below = content.len().saturating_sub(offset + rows);
    if below > 0 {
        title = title.add(Style::Plain, format!(", {} more below", below + unread));
    }
    if is_zoomed {
        title = title.add(Style::Plain, ", zoomed");
    }
    let content = content.into_iter().map(|line| line.truncate(width));
    Panel {
        pane,
        area,
        title: self::title(title, width),
        content: content.collect(),
        offset,
    }
}

/// The name of a panel, and how to undo that it was moved.
fn label(session: &Session, view: &View, pane: Pane) -> Line {
    let engine = &session.engine;
    let region = |address| engine.region_of(address).map_or("memory", |r| r.name);
    let name = match pane {
        Pane::Registers => format!("registers:{}", engine.arch().name),
        Pane::Stack => view.stack.map_or("stack", region).to_owned(),
        Pane::Code => format!("code:{}", engine.arch().name),
        Pane::Watch => "watch".to_owned(),
        Pane::Output => "output".to_owned(),
    };
    let style = match view.pane() == Some(pane) {
        true => Style::Current,
        false => Style::Name,
    };
    let name = Line::new(style, name);
    match pane.pointer(engine.arch()) {
        Some(pointer) if view.is_moved(pane) => {
            name.add(Style::Plain, format!(" [back to ${pointer}]"))
        }
        _ => name,
    }
}

/// A rule with a name near its end.
pub fn title(name: Line, width: usize) -> Line {
    let rest = width.saturating_sub(name.width() + 2);
    let end = rest.min(4);
    Line::new(Style::Dim, "─".repeat(rest - end) + " ")
        .append(name)
        .add(Style::Dim, format!(" {}", "─".repeat(end)))
        .truncate(width)
}

/// Whether a title has its rule in this column, and not the name.
pub fn is_rule(title: &Line, column: usize) -> bool {
    title
        .to_string()
        .chars()
        .nth(column)
        .is_none_or(|c| c == '─')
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
fn stack(session: &Session, view: &mut View, width: usize, rows: usize) -> Vec<Line> {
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
    let lines = view::telescope(session, top, rows, view.origin.unwrap_or(sp), width);
    if let Some(Target::Word(address)) = &mut view.selected {
        let last = lines.len().saturating_sub(1) as u64;
        *address = top.saturating_add((address.saturating_sub(top) / size).min(last) * size);
    }
    lines
}

/// The instructions around the current one, or from where the panel was moved to.
/// The current one says whether it will branch.
fn code(session: &Session, view: &mut View, width: usize, rows: usize) -> Vec<Line> {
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

    let mut lines = view::code(session, &instructions, width);
    if lines.iter().any(|line| line.width() > width) {
        // Instructions matter more than their bytes, which are left out without any room
        lines = view::code(session, &instructions, 0);
    }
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::layout::Side;
    use proptest::prelude::*;

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(400))]

        /// Whatever the layout and the size, panels stay on the screen and apart.
        #[test]
        fn panels_never_overlap(
            arch in prop::sample::select(vec!["x64", "arm", "ppc64", "mips32"]),
            moves in prop::collection::vec((0..5usize, 0..4usize), 0..12),
            (width, height) in (0..220u16, 0..90u16),
            (favored, zoomed) in (0..5usize, 0..5usize),
            (has_watch, printed) in (any::<bool>(), 0..60usize),
            chosen in prop::collection::vec((0..5usize, 0..5usize, any::<u64>()), 0..4),
        ) {
            let mut session = Session::new().unwrap();
            session.exec(&format!("arch {arch}"));
            if has_watch {
                let sp = session.engine.sp();
                session.exec(&format!("watch {sp} 100"));
            }
            let mut layout = Layout::default();
            for (pane, side) in moves {
                let side = [Side::Left, Side::Right, Side::Above, Side::Below][side];
                layout.shift(Pane::ALL[pane], side, None);
            }
            for (one, other, sizes) in chosen {
                if let Some(divider) = layout.between(Pane::ALL[one], Pane::ALL[other]) {
                    // Some of them 0 and some automatic
                    layout.choose_sizes(&divider, |part| {
                        let pane = part.layout.panes()[0] as u32;
                        let size = (sizes >> (pane * 8)) as u8;
                        size.checked_sub(50).map(|size| u16::from(size.saturating_sub(50)))
                    });
                }
            }
            if !has_watch {
                layout = layout.without(Pane::Watch);
            }
            let selectable = &Pane::ALL[..4];
            let view = View {
                favored: selectable.get(favored).copied(),
                ..View::default()
            };
            let screen = Rect::new(0, 0, width, height);
            let sizes = Sizes {
                session: &session,
                view: &view,
                zoomed: selectable.get(zoomed).copied(),
                screen,
                printed: &|_| printed,
            };
            let layout = sizes.fit(&layout, usize::from(width));
            let (mut areas, mut borders) = (Vec::new(), Vec::new());
            sizes.arrange(&layout, screen, &mut areas, &mut borders);

            let output = areas.iter().find(|(pane, _)| *pane == Pane::Output);
            prop_assert!(output.is_some() || height == 0, "{layout:?}");
            let panels = areas.iter().filter(|(pane, _)| *pane != Pane::Output);
            for (pane, area) in panels {
                prop_assert!(area.height >= 2, "{pane:?} {area:?}");
                let least = least_width(&session, &(*pane).into(), false);
                prop_assert!(usize::from(area.width) >= least.min(width.into()), "{pane:?} {area:?}");
            }
            // The prompt, and something above it
            let rows = output.map_or(0, |(_, area)| area.height);
            prop_assert!(rows >= height.min(2), "{layout:?}");
            let all: Vec<Rect> = areas.iter().map(|(_, area)| *area).chain(borders).collect();
            let mut cells = 0;
            for (i, area) in all.iter().enumerate() {
                prop_assert_eq!(area.intersection(screen), *area);
                for other in &all[i + 1..] {
                    prop_assert!(!area.intersects(*other), "{area:?} {other:?} {layout:?}");
                }
                cells += area.area();
            }
            // Nothing is left empty either, unless a column has no panel that fits
            let is_stacked = matches!(layout, Layout::Split(Axis::Down, _));
            if is_stacked && all.len() == areas.len() {
                prop_assert_eq!(cells, screen.area());
            }
        }
    }
}
