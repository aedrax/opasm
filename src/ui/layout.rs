//! How the panels are arranged: rows and columns, which may hold each other.

use std::fs;
use std::io::{self, ErrorKind};
use std::path::Path;

use ratatui::layout::Rect;
use serde::{Deserialize, Serialize};

use super::select::Pane;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Axis {
    /// One below the other.
    Down,
    /// Side by side.
    Across,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    Left,
    Right,
    Above,
    Below,
}

impl Side {
    fn axis(self) -> Axis {
        match self {
            Side::Left | Side::Right => Axis::Across,
            Side::Above | Side::Below => Axis::Down,
        }
    }

    /// The half of an area that is on this side.
    pub fn half(self, area: Rect) -> Rect {
        let (width, height) = (area.width.div_ceil(2), area.height.div_ceil(2));
        match self {
            Side::Left => Rect { width, ..area },
            Side::Above => Rect { height, ..area },
            Side::Right => Rect {
                x: area.right() - width,
                width,
                ..area
            },
            Side::Below => Rect {
                y: area.bottom() - height,
                height,
                ..area
            },
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Layout {
    Pane(Pane),
    /// At least two parts. None of them is split along the same axis.
    Split(Axis, Vec<Part>),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Part {
    pub layout: Layout,
    /// The rows or columns it had when the user last changed the sizes next to each
    /// other here, which is 0 if there was no room for it. None is for automatic.
    pub size: Option<u16>,
}

use Axis::{Across, Down};
use Layout::Split;

fn split<const N: usize>(axis: Axis, parts: [Layout; N]) -> Layout {
    Split(axis, parts.map(Part::from).into())
}

impl From<Layout> for Part {
    fn from(layout: Layout) -> Self {
        Part { layout, size: None }
    }
}

impl From<Pane> for Layout {
    fn from(pane: Pane) -> Self {
        Layout::Pane(pane)
    }
}

impl Default for Layout {
    fn default() -> Self {
        split(Down, Pane::ALL.map(Layout::Pane))
    }
}

impl Layout {
    /// Parts along an axis, without any pointless splits.
    pub fn split(axis: Axis, parts: Vec<Layout>) -> Self {
        let mut layout = Split(axis, parts.into_iter().map(Part::from).collect());
        layout.tidy();
        layout
    }

    /// The ready-made layouts: all in one column, the classic debugger with two
    /// columns above the output, and two columns from top to bottom.
    fn presets() -> [Layout; 3] {
        let pane = Layout::Pane;
        let grid = [
            split(Across, [pane(Pane::Code), pane(Pane::Registers)]),
            split(Across, [pane(Pane::Stack), pane(Pane::Watch)]),
            pane(Pane::Output),
        ];
        let left = [Pane::Code, Pane::Watch, Pane::Output].map(pane);
        let right = [Pane::Registers, Pane::Stack].map(pane);
        [
            Self::default(),
            split(Down, grid),
            split(Across, [split(Down, left), split(Down, right)]),
        ]
    }

    /// The same layout with automatic sizes.
    pub fn automatic(&self) -> Self {
        match self {
            Layout::Pane(_) => self.clone(),
            Split(axis, parts) => {
                let parts = parts.iter().map(|part| part.layout.automatic().into());
                Split(*axis, parts.collect())
            }
        }
    }

    /// The same layout with automatic sizes. If it has them already, the ready-made
    /// one after it, or the first one if it is none of them.
    pub fn next(&self) -> Self {
        let automatic = self.automatic();
        if automatic != *self {
            return automatic;
        }
        let mut presets = Self::presets();
        let here = presets.iter().position(|preset| preset == self);
        presets.rotate_left(here.map_or(0, |i| i + 1) % 3);
        let [next, ..] = presets;
        next
    }

    /// All panels, row by row and column by column.
    pub fn panes(&self) -> Vec<Pane> {
        match self {
            Layout::Pane(pane) => vec![*pane],
            Split(_, parts) => parts.iter().flat_map(|part| part.layout.panes()).collect(),
        }
    }

    /// The row or column in which two panels are in different parts, and these parts.
    pub fn between(&self, one: Pane, other: Pane) -> Option<Divider> {
        let (mut path, other) = (self.path(one)?, self.path(other)?);
        let depth = path.iter().zip(&other).position(|(a, b)| a != b)?;
        let (one, other) = (path[depth], other[depth]);
        path.truncate(depth);
        Some(Divider { path, one, other })
    }

    /// The axis and the parts of the row or column that this is in.
    pub fn around(&self, divider: &Divider) -> Option<(Axis, &[Part])> {
        self.split_at(&divider.path)
    }

    fn split_at(&self, path: &[usize]) -> Option<(Axis, &[Part])> {
        match (path.split_first(), self) {
            (Some((index, rest)), Split(_, parts)) => parts.get(*index)?.layout.split_at(rest),
            (None, Split(axis, parts)) => Some((*axis, parts)),
            _ => None,
        }
    }

    /// Choose the sizes of all parts of the row or column that this is in, and of those
    /// around it that go the same way.
    pub fn choose_sizes(&mut self, divider: &Divider, size: impl Fn(&Part) -> Option<u16>) {
        let Some((axis, _)) = self.around(divider) else {
            return;
        };
        for depth in 0..=divider.path.len() {
            if let Split(found, parts) = self.at(&divider.path[..depth])
                && *found == axis
            {
                for part in parts {
                    part.size = size(part);
                }
            }
        }
    }

    /// Make the first part larger and the other one smaller by this much, or the
    /// reverse. Once that has nothing to spare, the next one further along gives some.
    pub fn resize(&mut self, divider: &Divider, by: i32, spare: &[u16]) {
        let Split(_, parts) = self.at(&divider.path) else {
            return;
        };
        let (grows, gives) = match by {
            0.. => (divider.one, divider.other),
            _ => (divider.other, divider.one),
        };
        let further: Vec<usize> = match gives > grows {
            true => (gives..parts.len()).collect(),
            false => (0..=gives).rev().collect(),
        };
        let wanted = by.unsigned_abs().min(u16::MAX.into()) as u16;
        let mut left = wanted;
        for i in further {
            if let Some(size) = &mut parts[i].size {
                let given = left.min(spare[i]).min(*size);
                *size -= given;
                left -= given;
            }
        }
        if let Some(size) = &mut parts[grows].size {
            *size = size.saturating_add(wanted - left);
        }
    }

    /// The closest panel that a panel shares a row or column with, of those that pass.
    /// Rather one after it than one before.
    pub fn closest(&self, pane: Pane, axis: Axis, passes: impl Fn(Pane) -> bool) -> Option<Pane> {
        let path = self.path(pane)?;
        (0..path.len()).rev().find_map(|depth| {
            let (found, parts) = self.split_at(&path[..depth])?;
            let (before, after) = (&parts[..path[depth]], &parts[path[depth] + 1..]);
            let others = after.iter().chain(before.iter().rev());
            let mut panes = others.flat_map(|part| part.layout.panes());
            panes.find(|pane| found == axis && passes(*pane))
        })
    }

    /// The layout without a panel.
    pub fn without(&self, pane: Pane) -> Self {
        let mut rest = self.clone();
        rest.remove(pane);
        rest.tidy();
        rest
    }

    /// Move a panel to one side of another one, or of everything.
    pub fn place(&mut self, pane: Pane, beside: Option<Pane>, side: Side) {
        if beside == Some(pane) {
            return;
        }
        self.remove(pane);
        let path = beside.and_then(|beside| self.path(beside));
        self.at(&path.unwrap_or_default()).attach(pane, side);
        self.tidy();
    }

    /// Move a panel one step: past its neighbor, out of the row or column it is in,
    /// next to its neighbor, or to the edge of everything. A hidden panel is nobody's
    /// neighbor.
    pub fn shift(&mut self, pane: Pane, side: Side, hidden: Option<Pane>) {
        match hidden {
            Some(hidden) => self.change_without(hidden, |layout| layout.shift_visible(pane, side)),
            None => self.shift_visible(pane, side),
        }
    }

    /// Make sure that the rows and columns stay the same without a hidden panel. They
    /// don't if it is next to several panels that would then join those around them.
    pub fn separate(&mut self, hidden: Pane) {
        let path = self.path(hidden).unwrap_or_default();
        let parents = path.split_last().map_or(&[][..], |(_, parents)| parents);
        if let Some((_, parts)) = self.split_at(parents)
            && parts.len() == 2
            && parts.iter().any(|part| matches!(part.layout, Split(..)))
        {
            self.change_without(hidden, |_| {});
        }
    }

    /// Change the layout as if a hidden panel was not there. It stays near one that it
    /// was next to.
    fn change_without(&mut self, hidden: Pane, change: impl FnOnce(&mut Self)) {
        let spot = self.neighbor(hidden);
        *self = self.without(hidden);
        change(self);
        if let Some((beside, side)) = spot {
            self.place(hidden, Some(beside), side);
            self.give_back(hidden, beside);
        }
    }

    /// Return the room that a hidden panel got from the one it was put next to.
    fn give_back(&mut self, hidden: Pane, beside: Pane) {
        if let Some(divider) = self.between(hidden, beside)
            && let Split(_, parts) = self.at(&divider.path)
            && let Some(size) = parts[divider.one].size.take()
            && let Some(rest) = &mut parts[divider.other].size
        {
            *rest = rest.saturating_add(size);
        }
    }

    fn shift_visible(&mut self, pane: Pane, side: Side) {
        let path = self.path(pane).unwrap_or_default();
        let Some((&index, parents)) = path.split_last() else {
            return; // It is the only one
        };
        let next = match side {
            Side::Left | Side::Above => index.wrapping_sub(1),
            Side::Right | Side::Below => index + 1,
        };
        let is_along = |layout: &Layout| matches!(layout, Split(axis, _) if *axis == side.axis());
        let holder = self.at(parents);
        if is_along(holder)
            && let Split(_, parts) = holder
            && next < parts.len()
        {
            return parts.swap(index, next);
        }
        // Out to the closest row or column that goes this way
        let outer = (0..parents.len())
            .rev()
            .find(|depth| is_along(self.at(&path[..*depth])));
        let beside = match outer {
            Some(depth) => &path[..=depth],
            None if !parents.is_empty() => &[],
            None if is_along(self) => return, // Nothing is further out
            None => &[if index == 0 { 1 } else { index - 1 }],
        };
        self.remove(pane);
        self.at(beside).attach(pane, side);
        self.tidy();
    }

    /// The panel that another one is next to, and on which side of it.
    fn neighbor(&mut self, pane: Pane) -> Option<(Pane, Side)> {
        let path = self.path(pane)?;
        let (&index, parents) = path.split_last()?;
        let Split(axis, parts) = self.at(parents) else {
            return None;
        };
        let (before, after) = match axis {
            Down => (Side::Above, Side::Below),
            Across => (Side::Left, Side::Right),
        };
        let previous = parts[..index].last().map(|part| (part, after));
        let next = parts.get(index + 1).map(|part| (part, before));
        let sides = [previous, next].into_iter().flatten();
        let sides = sides.map(|(part, side)| (part.layout.panes(), side));
        // Rather one that is as long as this one
        let (panes, side) = sides.min_by_key(|(panes, _)| panes.len())?;
        Some((*panes.first()?, side))
    }

    /// Which part to take on each level to get to a panel.
    fn path(&self, pane: Pane) -> Option<Vec<usize>> {
        match self {
            Layout::Pane(found) => (*found == pane).then(Vec::new),
            Split(_, parts) => parts.iter().enumerate().find_map(|(i, part)| {
                let mut path = part.layout.path(pane)?;
                path.insert(0, i);
                Some(path)
            }),
        }
    }

    fn at(&mut self, path: &[usize]) -> &mut Layout {
        match (path.split_first(), self) {
            (Some((index, rest)), Split(_, parts)) => parts[*index].layout.at(rest),
            (_, part) => part,
        }
    }

    /// Put a panel on one side of all this.
    fn attach(&mut self, pane: Pane, side: Side) {
        let this = std::mem::replace(self, Layout::Pane(pane));
        let parts = match side {
            Side::Left | Side::Above => [pane.into(), this],
            Side::Right | Side::Below => [this, pane.into()],
        };
        *self = split(side.axis(), parts);
    }

    /// Take a panel out. Until things are tidied, that leaves an empty part, so that
    /// paths stay the same.
    fn remove(&mut self, pane: Pane) {
        if let Some(path) = self.path(pane) {
            *self.at(&path) = split(Down, []);
        }
    }

    /// Undo splits that have become pointless.
    fn tidy(&mut self) {
        let Split(axis, parts) = self else {
            return;
        };
        let mut tidied = Vec::new();
        let is_sized = parts.iter().any(|part| part.size.is_some());
        for mut part in std::mem::take(parts) {
            part.layout.tidy();
            match part.layout {
                Split(_, inner) if inner.is_empty() => {}
                Split(inner_axis, mut inner) if inner_axis == *axis => {
                    if is_sized {
                        divide_size(part.size, &mut inner);
                    }
                    tidied.extend(inner);
                }
                _ => tidied.push(part),
            }
        }
        *self = match tidied.len() {
            1 => tidied.remove(0).layout,
            _ => Split(*axis, tidied),
        };
    }

    /// Read a layout from a file, if there is one.
    pub fn load(path: &Path) -> io::Result<Option<Self>> {
        let text = match fs::read(path) {
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
            result => result?,
        };
        let mut layout: Self = serde_json::from_slice(&text)?;
        let panes = layout.panes();
        if panes.len() != Pane::ALL.len() || !Pane::ALL.iter().all(|pane| panes.contains(pane)) {
            let text = "every panel has to be there once";
            return Err(io::Error::new(ErrorKind::InvalidData, text));
        }
        layout.tidy();
        Ok(Some(layout))
    }

    pub fn save(&self, path: &Path) -> io::Result<()> {
        if let Some(folder) = path.parent() {
            fs::create_dir_all(folder)?;
        }
        fs::write(path, serde_json::to_vec(self)?)
    }
}

/// What is between two parts of a row or column.
#[derive(Debug, Clone, PartialEq)]
pub struct Divider {
    /// Which part to take on each level to get to the row or column.
    path: Vec<usize>,
    pub one: usize,
    pub other: usize,
}

/// Divide the size of something among its parts as they were, or else evenly.
fn divide_size(size: Option<u16>, parts: &mut [Part]) {
    let total: usize = parts
        .iter()
        .filter_map(|part| part.size)
        .map(usize::from)
        .sum();
    let (count, size) = (parts.len(), size.map(usize::from));
    for (i, part) in parts.iter_mut().enumerate() {
        let new = size.and_then(|size| match total {
            0 => Some((size + i) / count),
            _ => Some((usize::from(part.size?) * size).div_ceil(total)),
        });
        part.size = new.map(|size| size as u16); // No more than the whole
    }
}

#[cfg(test)]
mod tests {
    use super::Pane::{Code, Output, Registers, Stack, Watch};
    use super::Side::{Above, Below, Left, Right};
    use super::*;
    use proptest::prelude::*;

    /// "R/S" is a column and "R|S" a row of the panels with these first letters.
    /// Sizes come after them, if there are any.
    fn text(layout: &Layout) -> String {
        match layout {
            Layout::Pane(pane) => format!("{pane:?}")[..1].to_owned(),
            Split(axis, parts) => {
                let mark = if *axis == Down { "/" } else { "|" };
                let parts = parts.iter().map(|part| match part.size {
                    Some(size) => format!("{}{size}", text(&part.layout)),
                    None => text(&part.layout),
                });
                format!("({})", parts.collect::<Vec<_>>().join(mark))
            }
        }
    }

    #[test]
    fn panels_can_be_placed_anywhere() {
        let mut layout = Layout::default();
        assert_eq!(text(&layout), "(R/S/C/W/O)");
        for (pane, beside, side, expected) in [
            (Stack, Some(Registers), Right, "((R|S)/C/W/O)"),
            (Watch, Some(Stack), Below, "((R|(S/W))/C/O)"),
            (Output, None, Right, "(((R|(S/W))/C)|O)"),
            (Code, Some(Code), Left, "(((R|(S/W))/C)|O)"),
            (Registers, Some(Output), Above, "((S/W/C)|(R/O))"),
            (Output, None, Below, "(((S/W/C)|R)/O)"),
            (Registers, Some(Stack), Above, "(R/S/W/C/O)"),
        ] {
            layout.place(pane, beside, side);
            assert_eq!(text(&layout), expected);
        }
    }

    #[test]
    fn panels_move_step_by_step() {
        let mut layout = Layout::default();
        for (pane, side, expected) in [
            (Code, Above, "(R/C/S/W/O)"),
            (Code, Above, "(C/R/S/W/O)"),
            (Code, Above, "(C/R/S/W/O)"),
            (Code, Right, "((R|C)/S/W/O)"), // With the next one, as the first
            (Code, Right, "((R/S/W/O)|C)"),
            (Code, Right, "((R/S/W/O)|C)"),
            (Code, Left, "(C|(R/S/W/O))"),
            (Stack, Right, "(C|(R/W/O)|S)"), // Out of the column
            (Stack, Below, "(C|(R/W/O/S))"),
            (Stack, Above, "(C|(R/W/S/O))"),
        ] {
            layout.shift(pane, side, None);
            assert_eq!(text(&layout), expected);
        }
    }

    #[test]
    fn hidden_panels_do_not_get_in_the_way() {
        let mut layout = Layout::default();
        layout.shift(Code, Below, Some(Watch));
        assert_eq!(text(&layout), "(R/S/O/C/W)");
        layout.shift(Output, Above, Some(Watch));
        assert_eq!(text(&layout), "(R/O/S/C/W)");
    }

    #[test]
    fn ready_made_layouts_come_in_turn() {
        let first = Layout::default();
        let second = first.next();
        assert_eq!(text(&second), "((C|R)/(S|W)/O)");
        assert_eq!(text(&second.next()), "((C/W/O)|(R/S))");
        assert_eq!(second.next().next(), first);
        let mut own = first.clone();
        own.place(Code, None, Left);
        assert_eq!(own.next(), first);
    }

    /// Choose sizes for everything next to each other where two panels part.
    fn choose(layout: &mut Layout, one: Pane, other: Pane, sizes: &[(Pane, u16)]) {
        let divider = layout.between(one, other).unwrap();
        layout.choose_sizes(&divider, |part| {
            let size = sizes
                .iter()
                .find(|(pane, _)| *pane == part.layout.panes()[0]);
            size.map(|(_, size)| *size)
        });
    }

    #[test]
    fn sizes_stay_with_their_panels() {
        let mut layout = Layout::default();
        let sizes = [(Registers, 8), (Stack, 9), (Code, 10), (Output, 20)];
        choose(&mut layout, Code, Output, &sizes);
        assert_eq!(text(&layout), "(R8/S9/C10/W/O20)");
        assert_eq!(text(&layout.without(Watch)), "(R8/S9/C10/O20)");
        for (pane, beside, side, expected) in [
            // It shares the room of the one it is dropped on
            (Stack, Some(Output), Above, "(R8/C10/W/S10/O10)"),
            (Stack, Some(Registers), Right, "((R|S)8/C10/W/O10)"),
            (Stack, Some(Code), Below, "(R8/C5/S5/W/O10)"),
            (Stack, None, Right, "((R8/C5/W/O10)|S)"),
            (Stack, None, Below, "(R8/C5/W/O10/S)"),
        ] {
            layout.place(pane, beside, side);
            assert_eq!(text(&layout), expected);
        }
        layout.shift(Code, Above, Some(Watch));
        assert_eq!(text(&layout), "(C5/W/R8/O10/S)");
        assert_eq!(text(&layout.automatic()), "(C/W/R/O/S)");
    }

    #[test]
    fn a_hidden_panel_takes_no_room() {
        let mut layout = Layout::default();
        let sizes = [
            (Registers, 8),
            (Stack, 9),
            (Code, 10),
            (Watch, 3),
            (Output, 20),
        ];
        choose(&mut layout, Code, Output, &sizes);
        layout.shift(Code, Above, Some(Watch));
        assert_eq!(text(&layout), "(R8/C10/W/S9/O20)");

        // Without it, the two panels next to it would join the output
        let mut layout = Layout::default();
        layout.place(Stack, Some(Output), Right);
        layout.place(Output, None, Below);
        layout.place(Watch, Some(Registers), Left);
        layout.place(Code, Some(Registers), Below);
        layout.place(Stack, Some(Code), Below);
        assert_eq!(text(&layout), "((W|(R/C/S))/O)");
        layout.separate(Watch);
        assert_eq!(text(&layout), "((W|R)/C/S/O)");
        let before = layout.clone();
        layout.separate(Watch);
        assert_eq!(layout, before);
    }

    #[test]
    fn ready_made_layouts_come_after_automatic_sizes() {
        let mut layout = Layout::default();
        layout.place(Code, None, Left);
        let own = layout.clone();
        choose(&mut layout, Code, Output, &[(Code, 40), (Registers, 60)]);
        assert_eq!(text(&layout), "(C40|(R/S/W/O)60)");
        assert_eq!(layout.next(), own);
        assert_eq!(own.next(), Layout::default());
    }

    #[test]
    fn layouts_can_be_saved() {
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("new/layout.json");
        assert_eq!(Layout::load(&path).unwrap(), None);
        let mut layout = Layout::default().next();
        choose(&mut layout, Code, Registers, &[(Code, 70), (Registers, 0)]);
        layout.save(&path).unwrap();
        assert_eq!(Layout::load(&path).unwrap(), Some(layout));

        // Whatever is in the file
        let pane = |name: &str| format!(r#"{{"layout":{{"pane":"{name}"}},"size":null}}"#);
        let names = ["registers", "stack", "code", "watch", "output"].map(pane);
        let column = |parts: &[String]| format!(r#"{{"split":["down",[{}]]}}"#, parts.join(","));
        let wrapped = format!(r#"{{"layout":{},"size":65535}}"#, column(&names[..4]));
        fs::write(&path, column(&[wrapped, names[4].clone()])).unwrap();
        let sizes = "(R16383/S16384/C16384/W16384/O)";
        assert_eq!(text(&Layout::load(&path).unwrap().unwrap()), sizes);
        let twice = [&names[..], &names[..1]].concat();
        let big = column(&names).replacen("null", "65536", 1);
        let negative = column(&names).replacen("null", "-1", 1);
        let deep = "[".repeat(100_000);
        for wrong in [
            "",
            "{}",
            "null",
            "\u{0}",
            &column(&[]),
            &column(&names[..4]),
            &column(&twice),
            &column(&names).replace("stack", "stacks"),
            &big,
            &negative,
            &deep,
        ] {
            fs::write(&path, wrong).unwrap();
            assert!(Layout::load(&path).is_err(), "{wrong:.100}");
        }
        assert!(Layout::load(folder.path()).is_err());
    }

    fn is_tidy(layout: &Layout) -> bool {
        match layout {
            Layout::Pane(_) => true,
            Split(axis, parts) => {
                let mut parts = parts.iter().map(|part| &part.layout);
                let is_same = |part: &Layout| matches!(part, Split(other, _) if other == axis);
                parts.len() > 1 && parts.all(|part| is_tidy(part) && !is_same(part))
            }
        }
    }

    proptest! {
        #[test]
        fn no_panel_is_ever_lost(
            moves in prop::collection::vec((0..5usize, 0..6usize, 0..4usize, 0..5usize), 0..40),
            size in any::<u16>(),
        ) {
            let mut layout = Layout::default();
            for (pane, beside, side, how) in moves {
                let (pane, side) = (Pane::ALL[pane], [Left, Right, Above, Below][side]);
                match how {
                    0 => layout.place(pane, Pane::ALL.get(beside).copied(), side),
                    1 => layout.shift(pane, side, None),
                    2 => {
                        let other = Pane::ALL[beside % 5];
                        if let Some(divider) = layout.between(pane, other) {
                            let width = |part: &Part| size.checked_sub(part.layout.panes().len() as u16);
                            layout.choose_sizes(&divider, width);
                            layout.resize(&divider, i32::from(size) / 2, &[size; 5]);
                        }
                    }
                    3 => {
                        let rest = layout.without(pane).automatic();
                        layout.separate(pane);
                        prop_assert_eq!(layout.without(pane).automatic(), rest);
                    }
                    _ if pane != Watch => layout.shift(pane, side, Some(Watch)),
                    _ => layout = layout.next(),
                }
                let mut panes = layout.panes();
                panes.sort_by_key(|pane| Pane::ALL.iter().position(|other| other == pane));
                prop_assert_eq!(panes, Pane::ALL);
                prop_assert!(is_tidy(&layout), "{}", text(&layout));
                let saved = serde_json::to_vec(&layout).unwrap();
                prop_assert_eq!(serde_json::from_slice::<Layout>(&saved).unwrap(), layout.clone());
            }
        }
    }
}
