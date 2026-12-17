//! Clicks, the wheel, and moving panels around.

use ratatui::crossterm::event::{MouseButton, MouseEvent, MouseEventKind};
use ratatui::layout::{Position, Rect};

use super::layout::Side;
use super::select::{self, Pane};
use super::{App, Status};
use crate::text::{Line, Style};

/// Rows that the wheel scrolls by.
const WHEEL_ROWS: usize = 3;
/// The columns before an address in the code panel, where breakpoints are drawn.
const GUTTER: u16 = 3;
/// Dropping a panel this close to the edge of the screen puts it beside all others.
const EDGE: u16 = 2;

/// A panel that is being held by its title.
pub struct Drag {
    pane: Pane,
    /// Where it was picked up. It is only a click until the mouse has moved.
    start: Position,
    has_moved: bool,
    /// Where it would go now.
    to: Option<Spot>,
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
        let Some(spot) = self.to else {
            return Line::new(Style::Dim, "Drag it over another panel, or to an edge");
        };
        let side = match spot.side {
            Side::Left => "to the left of",
            Side::Right => "to the right of",
            Side::Above => "above",
            Side::Below => "below",
        };
        let other = spot.beside.map_or("everything".to_owned(), name);
        Line::new(Style::Name, name(self.pane))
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
            MouseEventKind::Drag(MouseButton::Left) => {
                let is_start = self.drag.as_ref().is_some_and(|drag| drag.start == at);
                let to = self.spot(at);
                if let Some(drag) = &mut self.drag
                    && (drag.has_moved || !is_start)
                {
                    drag.has_moved = true;
                    drag.to = to;
                }
            }
            MouseEventKind::Up(MouseButton::Left) => {
                let Some(drag) = self.drag.take() else {
                    return;
                };
                if !drag.has_moved {
                    self.click_title(drag.pane);
                } else if let Some(spot) = drag.to {
                    let mut layout = self.layout.clone();
                    layout.place(drag.pane, spot.beside, spot.side);
                    self.rearrange(layout);
                }
            }
            _ => {}
        }
    }

    fn wheel(&mut self, at: Position, rows: isize) {
        match self.panels.iter().find(|panel| panel.area.contains(at)) {
            Some(panel) => self.view.scroll(panel, rows, &self.session.engine),
            None => self.scroll = self.scroll.saturating_add_signed(-rows),
        }
    }

    fn press_mouse(&mut self, at: Position) {
        self.drag = None;
        if let Some((pane, area)) = self.pane_at(at)
            && area.y == at.y
        {
            self.drag = Some(Drag {
                pane,
                start: at,
                has_moved: false,
                to: None,
            });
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
    fn spot(&self, at: Position) -> Option<Spot> {
        let pane = self.drag.as_ref()?.pane;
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
        Some(self.drag.as_ref()?.to?.area)
    }
}
