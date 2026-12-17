//! Clicks, the wheel, and moving panels and the lines between them.

use ratatui::crossterm::event::{MouseButton, MouseEvent, MouseEventKind};
use ratatui::layout::{Position, Rect};

use super::context::is_rule;
use super::layout::{Axis, Side};
use super::resize::Resize;
use super::select::{self, Pane};
use super::{App, Status};
use crate::text::{Line, Style};

/// Rows that the wheel scrolls by.
const WHEEL_ROWS: usize = 3;
/// The columns before an address in the code panel, where breakpoints are drawn.
const GUTTER: u16 = 3;
/// Dropping a panel this close to the edge of the screen puts it beside all others.
const EDGE: u16 = 2;

/// Something that is being held.
pub struct Drag {
    /// Where it was picked up. It is only a click until the mouse has moved.
    start: Position,
    has_moved: bool,
    held: Held,
}

enum Held {
    /// A panel, and where it would go now.
    Panel(Pane, Option<Spot>),
    /// A line between panels, and the panel if it is in the title of one.
    Line(Resize, Option<Pane>),
}

#[derive(Clone, Copy)]
struct Spot {
    /// A panel, or all of them.
    beside: Option<Pane>,
    side: Side,
    area: Rect,
}

impl Drag {
    /// What dropping it now would do.
    pub fn explain(&self) -> Line {
        let name = |pane: Pane| format!("{pane:?}").to_lowercase();
        let (pane, to) = match &self.held {
            Held::Panel(pane, to) => (*pane, to),
            Held::Line(..) => {
                let line = Line::new(Style::Plain, "Move the line to change the sizes");
                return line.add(Style::Dim, "  (Esc cancels)");
            }
        };
        let Some(spot) = to else {
            return Line::new(Style::Dim, "Drag it over another panel, or to an edge");
        };
        let side = match spot.side {
            Side::Left => "to the left of",
            Side::Right => "to the right of",
            Side::Above => "above",
            Side::Below => "below",
        };
        let other = spot.beside.map_or("everything".to_owned(), name);
        Line::new(Style::Name, name(pane))
            .add(Style::Plain, format!(" goes {side} "))
            .add(Style::Name, other)
            .add(Style::Dim, "  (Esc cancels)")
    }
}

impl App {
    pub(super) fn mouse(&mut self, mouse: MouseEvent) {
        // While something is executing, things move before they can be clicked
        if self.status == Status::Busy {
            return;
        }
        let at = Position::new(mouse.column, mouse.row);
        match mouse.kind {
            MouseEventKind::ScrollUp => self.wheel(at, -(WHEEL_ROWS as isize)),
            MouseEventKind::ScrollDown => self.wheel(at, WHEEL_ROWS as isize),
            MouseEventKind::Down(MouseButton::Left) => self.press_mouse(at),
            MouseEventKind::Drag(MouseButton::Left) => self.drag_to(at),
            MouseEventKind::Up(MouseButton::Left) => self.release_mouse(),
            _ => {}
        }
    }

    fn wheel(&mut self, at: Position, rows: isize) {
        match self.panels.iter().find(|panel| panel.area.contains(at)) {
            Some(panel) => self.view.scroll(panel, rows, &self.session.engine),
            None => self.scroll = self.scroll.saturating_add_signed(-rows),
        }
    }

    fn drag_to(&mut self, at: Position) {
        let Some(mut drag) = self.drag.take() else {
            return;
        };
        drag.has_moved |= drag.start != at;
        if drag.has_moved {
            match &mut drag.held {
                Held::Panel(pane, to) => *to = self.spot(*pane, at),
                Held::Line(resize, _) => {
                    let by = match resize.axis {
                        Axis::Down => i32::from(at.y) - i32::from(drag.start.y),
                        Axis::Across => i32::from(at.x) - i32::from(drag.start.x),
                    };
                    self.layout = resize.moved(by);
                }
            }
        }
        self.drag = Some(drag);
    }

    fn release_mouse(&mut self) {
        let Some(drag) = self.drag.take() else {
            return;
        };
        match drag.held {
            Held::Panel(pane, _) | Held::Line(_, Some(pane)) if !drag.has_moved => {
                self.click_title(pane);
            }
            Held::Panel(pane, Some(spot)) => {
                let mut layout = self.layout.clone();
                layout.place(pane, spot.beside, spot.side);
                self.rearrange(layout);
            }
            Held::Line(..) if drag.has_moved => self.save_layout(),
            _ => {}
        }
    }

    /// Let go of what is being held, and leave everything as it was before. Returns
    /// whether there was anything.
    pub(super) fn cancel_drag(&mut self) -> bool {
        let drag = self.drag.take();
        let is_held = drag.is_some();
        if let Some(drag) = drag
            && let Held::Line(resize, _) = drag.held
        {
            self.layout = resize.before;
        }
        is_held
    }

    /// What can be picked up here: a panel by its name, or a line between panels.
    fn held_at(&self, at: Position) -> Option<Held> {
        let next_to = |x: Option<u16>, y: Option<u16>| {
            let (pane, _) = self.pane_at(Position::new(x?, y?))?;
            Some(pane)
        };
        let Some((pane, area)) = self.pane_at(at) else {
            let left = next_to(at.x.checked_sub(1), Some(at.y))?;
            let right = next_to(at.x.checked_add(1), Some(at.y))?;
            let resize = self.resize_between(Axis::Across, left, right)?;
            return Some(Held::Line(resize, None));
        };
        if area.y != at.y {
            return None;
        }
        let above = at.y.checked_sub(1);
        // There may be a line between columns right above
        let above = next_to(Some(at.x), above).or_else(|| next_to(at.x.checked_sub(1), above));
        let is_rule = is_rule(self.title_of(pane), usize::from(at.x - area.x));
        let resize = match above {
            Some(above) if is_rule => self.resize_between(Axis::Down, above, pane),
            _ => None,
        };
        Some(match resize {
            Some(resize) => Held::Line(resize, Some(pane)),
            None => Held::Panel(pane, None),
        })
    }

    fn press_mouse(&mut self, at: Position) {
        self.drag = self.held_at(at).map(|held| Drag {
            start: at,
            has_moved: false,
            held,
        });
        if self.drag.is_some() {
            return;
        }
        let Some(panel) = self.panels.iter().find(|panel| panel.area.contains(at)) else {
            if at.y != self.prompt_row {
                self.edit = None;
            }
            if self.edit.is_none() {
                self.view.leave();
            }
            return;
        };
        let (row, column) = (at.y - panel.area.y - 1, at.x - panel.area.x);
        let line = panel.lines().get(usize::from(row));
        let target = line.and_then(|line| select::clicked(line, usize::from(column)));
        let Some(target) = target else {
            return;
        };
        let is_gutter = panel.pane == Pane::Code && column < GUTTER;
        let was_selected = self.view.selected == Some(target);
        if was_selected && self.edit.is_some() {
            return;
        }
        self.edit = None;
        self.view.selected = Some(target);
        if was_selected || is_gutter {
            self.activate();
        }
    }

    /// Select a panel and return it to where it starts. If that was so already,
    /// toggle its zoom.
    fn click_title(&mut self, pane: Pane) {
        if self.current() == pane && !self.view.is_moved(pane) && self.edit.is_none() {
            return self.toggle_zoom();
        }
        self.edit = None;
        match pane {
            Pane::Output => self.view.leave(),
            _ => self.view.home(pane, &self.session),
        }
    }

    fn pane_at(&self, at: Position) -> Option<(Pane, Rect)> {
        let panels = self.panels.iter().map(|panel| (panel.pane, panel.area));
        let mut all = panels.chain([(Pane::Output, self.output)]);
        all.find(|(_, area)| area.contains(at))
    }

    /// Where the panel being dragged goes if it is dropped here.
    fn spot(&self, pane: Pane, at: Position) -> Option<Spot> {
        if self.zoomed.is_some() || self.panels.is_empty() {
            return None; // There is nothing to see it next to
        }
        let areas = self.panels.iter().map(|panel| panel.area);
        let all = areas.fold(self.output, Rect::union);
        let edge = match at {
            at if at.x < all.x + EDGE => Some(Side::Left),
            at if at.x + EDGE >= all.right() => Some(Side::Right),
            at if at.y >= all.bottom() => Some(Side::Below),
            _ => None,
        };
        if let Some(side) = edge {
            return Some(Spot {
                beside: None,
                side,
                area: side.half(all),
            });
        }
        let (other, area) = self.pane_at(at)?;
        let (column, row) = (at.x - area.x, at.y - area.y);
        let side = match column {
            _ if column < area.width / 4 => Side::Left,
            _ if column >= area.width - area.width / 4 => Side::Right,
            _ if row < area.height.div_ceil(2) => Side::Above,
            _ => Side::Below,
        };
        (other != pane).then(|| Spot {
            beside: Some(other),
            side,
            area: side.half(area),
        })
    }

    /// The part of the screen that a dragged panel would take.
    pub(super) fn drop_area(&self) -> Option<Rect> {
        match self.drag.as_ref()?.held {
            Held::Panel(_, to) => Some(to?.area),
            Held::Line(..) => None,
        }
    }
}
