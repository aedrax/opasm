//! Changing the sizes of panels.

use ratatui::layout::Rect;

use super::App;
use super::context::{least_height, least_width};
use super::layout::{Axis, Divider, Layout, Part};
use super::select::Pane;

/// Moving the line between two parts of a row or column.
pub struct Resize {
    pub axis: Axis,
    /// What everything was like before.
    pub before: Layout,
    /// The same with the current sizes.
    layout: Layout,
    divider: Divider,
    /// The rows or columns that each part of the row or column can give to others.
    spare: Vec<u16>,
}

impl Resize {
    /// The layout once the first part has grown by this much.
    pub fn moved(&self, by: i32) -> Layout {
        let mut layout = self.layout.clone();
        layout.resize(&self.divider, by, &self.spare);
        layout
    }
}

impl App {
    /// Get ready to move the line between two panels. None if there is none, or if
    /// what is on the screen is not the layout as it was chosen.
    pub(super) fn resize_between(&self, axis: Axis, one: Pane, other: Pane) -> Option<Resize> {
        if self.zoomed.is_some() || self.is_stacked || !self.session.show_panels {
            return None;
        }
        let mut layout = self.layout.clone();
        if let Some(hidden) = self.hidden() {
            layout.separate(hidden);
        }
        let divider = layout.between(one, other)?;
        let (found, parts) = layout.around(&divider)?;
        // In a very short terminal, there may be columns with nothing in them
        let is_empty = |part: &Part| self.size_of(part, Axis::Across) == Some(0);
        if found != axis || axis == Axis::Across && parts.iter().any(is_empty) {
            return None;
        }
        let spare = |part: &Part| {
            let visible = match self.hidden() {
                Some(hidden) => part.layout.without(hidden),
                None => part.layout.clone(),
            };
            let least = match axis {
                Axis::Down => least_height(&visible),
                Axis::Across => least_width(&self.session, &visible, false),
            };
            let size = self.size_of(part, axis).unwrap_or(0);
            size.saturating_sub(least as u16)
        };
        let spare = parts.iter().map(spare).collect();
        // Some panels go on having the size of what they show, if they do so now and are
        // not next to the line. Those that want more would take it from the others
        let choose = |free: &[Pane]| {
            let mut layout = layout.clone();
            layout.choose_sizes(&divider, |part| {
                let panes = part.layout.panes();
                let has = |pane| panes.contains(&pane);
                let is_fixed = [one, other, Pane::Output].into_iter().any(has);
                let size = self.size_of(part, axis);
                let is_free = part.size.is_none() && !is_fixed && size != Some(0);
                size.filter(|_| !is_free || !free.iter().copied().any(has))
            });
            layout
        };
        let mut free = Vec::new();
        if axis == Axis::Down {
            let areas = self.arrange(&choose(&free)).areas;
            let has_enough = |pane: &Pane| {
                let mut panels = self.panels.iter();
                panels.any(|panel| panel.pane == *pane && panel.has_enough())
            };
            let panes = [Pane::Registers, Pane::Watch].into_iter();
            for pane in panes.filter(has_enough) {
                free.push(pane);
                if self.arrange(&choose(&free)).areas != areas {
                    free.pop();
                }
            }
        }
        let layout = choose(&free);
        Some(Resize {
            axis,
            before: self.layout.clone(),
            divider,
            spare,
            layout,
        })
    }

    /// The rows or columns that a part of the layout takes at the moment. None if it
    /// has nothing to show, and 0 if there is no room for it.
    fn size_of(&self, part: &Part, axis: Axis) -> Option<u16> {
        let mut panes = part.layout.panes();
        panes.retain(|pane| Some(*pane) != self.hidden());
        if panes.is_empty() {
            return None;
        }
        let areas = panes.into_iter().filter_map(|pane| self.area_of(pane));
        let area = areas.reduce(Rect::union).unwrap_or_default();
        Some(match axis {
            Axis::Down => area.height,
            Axis::Across => area.width,
        })
    }

    /// Where a panel is on the screen, if it is.
    fn area_of(&self, pane: Pane) -> Option<Rect> {
        if pane == Pane::Output {
            return Some(self.output);
        }
        let panel = self.panels.iter().find(|panel| panel.pane == pane);
        panel.map(|panel| panel.area)
    }

    /// Give the current panel more rows or columns, or fewer, at the cost of the one
    /// next to it.
    pub(super) fn grow(&mut self, axis: Axis, by: i32) {
        let pane = self.current();
        let is_there = |pane| self.area_of(pane).is_some();
        if let Some(other) = self.layout.closest(pane, axis, is_there)
            && let Some(resize) = self.resize_between(axis, pane, other)
        {
            // Other panels are only pushed to make this one larger
            let spare = resize.spare[resize.divider.one];
            self.layout = resize.moved(by.max(-i32::from(spare)));
            self.view.reveal = true;
            self.save_layout();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::Session;
    use crate::ui::layout::Side;
    use proptest::prelude::*;
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;

    fn areas(app: &mut App, terminal: &mut Terminal<TestBackend>) -> Vec<(Pane, Rect)> {
        terminal.draw(|frame| app.draw(frame)).unwrap();
        let panes = Pane::ALL.into_iter();
        panes
            .filter_map(|pane| Some((pane, app.area_of(pane)?)))
            .collect()
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(300))]

        /// Picking up a line and moving it changes only the sizes that are next to it. For a
        /// line between columns, rows may follow what then fits into them.
        #[test]
        fn lines_move_exactly(
            arch in prop::sample::select(vec!["x64", "arm", "ppc64", "mips32"]),
            moves in prop::collection::vec((0..5usize, 0..4usize), 0..12),
            (width, height) in (20..220u16, 3..90u16),
            selected in 0..5usize,
            has_watch in any::<bool>(),
            steps in prop::collection::vec((0..5usize, 0..5usize, any::<bool>(), -40..40i32), 1..6),
        ) {
            let mut session = Session::new().unwrap();
            session.exec(&format!("arch {arch}"));
            if has_watch {
                let sp = session.engine.sp();
                session.exec(&format!("watch {sp} 100"));
            }
            let mut app = App::new(session);
            for (pane, side) in moves {
                let side = [Side::Left, Side::Right, Side::Above, Side::Below][side];
                app.layout.shift(Pane::ALL[pane], side, None);
            }
            if let Some(pane) = Pane::ALL[..4].get(selected) {
                app.view.enter(*pane, &app.session);
                app.favor_selection();
            }
            let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
            let mut before = areas(&mut app, &mut terminal);
            for (one, other, is_row, by) in steps {
                let axis = if is_row { Axis::Across } else { Axis::Down };
                let (one, other) = (Pane::ALL[one], Pane::ALL[other]);
                if [one, other].iter().any(|pane| app.area_of(*pane).is_none()) {
                    continue;
                }
                let Some(resize) = app.resize_between(axis, one, other) else {
                    continue;
                };
                let found = |app: &App| -> Vec<_> {
                    let (_, parts) = app.layout.around(&resize.divider).unwrap();
                    parts.iter().map(|part| app.size_of(part, axis)).collect()
                };
                app.layout = resize.layout.clone();
                let start = found(&app);
                // Those without a chosen size keep the one they have
                let expected = |app: &App| -> Vec<_> {
                    let (_, parts) = app.layout.around(&resize.divider).unwrap();
                    parts.iter().zip(&start).map(|(part, old)| part.size.or(*old)).collect()
                };
                app.layout = resize.moved(0);
                let same = areas(&mut app, &mut terminal);
                prop_assert_eq!(found(&app), expected(&app), "{:?}", app.layout);
                prop_assert!(is_row || same == before, "{same:?} {before:?} {:?}", app.layout);

                app.layout = resize.moved(by);
                let after = areas(&mut app, &mut terminal);
                prop_assert_eq!(found(&app), expected(&app), "{:?}", app.layout);
                let (_, parts) = app.layout.around(&resize.divider).unwrap();
                // Other widths can change which heights are the best, but not the reverse
                let moved = parts.iter().flat_map(|part| part.layout.panes());
                let moved: Vec<_> = moved.collect();
                for (pane, area) in before {
                    let is_same = after.contains(&(pane, area));
                    prop_assert!(is_same || is_row || moved.contains(&pane), "{:?}", pane);
                }
                before = after;
            }
        }
    }
}
