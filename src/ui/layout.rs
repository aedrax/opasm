//! How the panels are arranged: rows and columns, which may hold each other.

use ratatui::layout::Rect;

use super::select::Pane;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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

#[derive(Debug, Clone, PartialEq)]
pub enum Layout {
    Pane(Pane),
    /// At least two parts. None of them is split along the same axis.
    Split(Axis, Vec<Layout>),
}

use Axis::{Across, Down};
use Layout::Split;

fn split<const N: usize>(axis: Axis, parts: [Layout; N]) -> Layout {
    Split(axis, parts.into())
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
        let mut layout = Split(axis, parts);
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

    /// The ready-made layout after this one, or the first one if this is none.
    pub fn next(&self) -> Self {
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
            Split(_, parts) => parts.iter().flat_map(Layout::panes).collect(),
        }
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
    /// neighbor, but stays near its own.
    pub fn shift(&mut self, pane: Pane, side: Side, hidden: Option<Pane>) {
        let spot = hidden.and_then(|hidden| Some((hidden, self.neighbor(hidden)?)));
        if let Some((hidden, _)) = spot {
            *self = self.without(hidden);
        }
        self.shift_visible(pane, side);
        if let Some((hidden, (beside, side))) = spot {
            self.place(hidden, Some(beside), side);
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
        let is_along = |part: &Layout| matches!(part, Split(axis, _) if *axis == side.axis());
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
        // Rather one that is as long as this one
        let (part, side) = sides.min_by_key(|(part, _)| part.panes().len())?;
        Some((*part.panes().first()?, side))
    }

    /// Which part to take on each level to get to a panel.
    fn path(&self, pane: Pane) -> Option<Vec<usize>> {
        match self {
            Layout::Pane(found) => (*found == pane).then(Vec::new),
            Split(_, parts) => parts.iter().enumerate().find_map(|(i, part)| {
                let mut path = part.path(pane)?;
                path.insert(0, i);
                Some(path)
            }),
        }
    }

    fn at(&mut self, path: &[usize]) -> &mut Layout {
        match (path.split_first(), self) {
            (Some((index, rest)), Split(_, parts)) => parts[*index].at(rest),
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
        for mut part in std::mem::take(parts) {
            part.tidy();
            match part {
                Split(_, inner) if inner.is_empty() => {}
                Split(inner_axis, inner) if inner_axis == *axis => tidied.extend(inner),
                part => tidied.push(part),
            }
        }
        *self = match tidied.len() {
            1 => tidied.remove(0),
            _ => Split(*axis, tidied),
        };
    }
}

#[cfg(test)]
mod tests {
    use super::Pane::{Code, Output, Registers, Stack, Watch};
    use super::Side::{Above, Below, Left, Right};
    use super::*;
    use proptest::prelude::*;

    /// "R/S" is a column and "R|S" a row of the panels with these first letters.
    fn text(layout: &Layout) -> String {
        match layout {
            Layout::Pane(pane) => format!("{pane:?}")[..1].to_owned(),
            Split(axis, parts) => {
                let mark = if *axis == Down { "/" } else { "|" };
                let parts: Vec<_> = parts.iter().map(text).collect();
                format!("({})", parts.join(mark))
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

    fn is_tidy(layout: &Layout) -> bool {
        match layout {
            Layout::Pane(_) => true,
            Split(axis, parts) => {
                let is_same = |part: &Layout| matches!(part, Split(other, _) if other == axis);
                parts.len() > 1 && parts.iter().all(|part| is_tidy(part) && !is_same(part))
            }
        }
    }

    proptest! {
        #[test]
        fn no_panel_is_ever_lost(
            moves in prop::collection::vec((0..5usize, 0..6usize, 0..4usize, 0..3usize), 0..40),
        ) {
            let mut layout = Layout::default();
            for (pane, beside, side, how) in moves {
                let (pane, side) = (Pane::ALL[pane], [Left, Right, Above, Below][side]);
                match how {
                    0 => layout.place(pane, Pane::ALL.get(beside).copied(), side),
                    1 => layout.shift(pane, side, None),
                    _ if pane != Watch => layout.shift(pane, side, Some(Watch)),
                    _ => layout = layout.next(),
                }
                let mut panes = layout.panes();
                panes.sort_by_key(|pane| Pane::ALL.iter().position(|other| other == pane));
                prop_assert_eq!(panes, Pane::ALL);
                prop_assert!(is_tidy(&layout), "{}", text(&layout));
            }
        }
    }
}
