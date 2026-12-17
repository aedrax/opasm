//! What the panels show, what is selected in them, and how that moves.

use serde::{Deserialize, Serialize};

use super::context::Panel;
use crate::arch::Arch;
use crate::engine::Engine;
use crate::session::Session;
use crate::text::{Line, Target};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Pane {
    Registers,
    Stack,
    Code,
    Watch,
    /// What commands printed, and the prompt. Selecting it selects nothing in it.
    Output,
}

impl Pane {
    pub const ALL: [Pane; 5] = [
        Pane::Registers,
        Pane::Stack,
        Pane::Code,
        Pane::Watch,
        Pane::Output,
    ];

    pub fn of(target: Target) -> Self {
        match target {
            Target::Register(_) | Target::Flag(_) => Pane::Registers,
            Target::Word(_) => Pane::Stack,
            Target::Instruction(_) => Pane::Code,
            Target::Byte(..) => Pane::Watch,
        }
    }

    /// The register that the panel follows until it is moved.
    pub fn pointer(self, arch: &Arch) -> Option<&str> {
        let id = match self {
            Pane::Stack => arch.sp,
            Pane::Code => arch.ip,
            _ => return None,
        };
        let register = arch.registers.iter().find(|r| r.in_panel && r.id == id);
        register.map(|register| register.short_name())
    }
}

#[derive(Default)]
pub struct View {
    /// What keys act on. Without it, they go to the prompt.
    pub selected: Option<Target>,
    /// The panel that gets more room than the others. That moves things, so only
    /// keys change it: a second click should find what the first one did.
    pub favored: Option<Pane>,
    /// Whether to scroll to the selection at the next chance, rather than select
    /// something that is in view.
    pub reveal: bool,
    /// The first word in the stack panel, if that is not the stack pointer.
    pub stack: Option<u64>,
    /// Where distances in the stack panel count from, if not the stack pointer.
    pub origin: Option<u64>,
    /// The first instruction in the code panel, if it does not follow the
    /// instruction pointer.
    pub code: Option<u64>,
    /// Rows above the visible ones.
    pub registers: usize,
    pub watch: usize,
    /// The architecture and instruction pointer at the last call of `follow`.
    pub(super) seen: Option<(&'static str, u64)>,
}

impl View {
    pub fn pane(&self) -> Option<Pane> {
        self.selected.map(Pane::of)
    }

    /// Return to the program once it has gone on, or to the start on another
    /// architecture.
    pub fn follow(&mut self, engine: &Engine) {
        let now = (engine.arch().name, engine.ip());
        if self.seen.is_some_and(|seen| seen.0 != now.0) {
            *self = Self::default();
        } else if self.seen != Some(now) {
            self.code = None;
            if let Some(Target::Instruction(address)) = &mut self.selected {
                *address = now.1;
            }
        }
        self.seen = Some(now);
    }

    /// Go back to the prompt.
    pub fn leave(&mut self) {
        self.selected = None;
        self.favored = None;
    }

    /// Select the start of a panel as it is now.
    pub fn enter(&mut self, pane: Pane, session: &Session) {
        let engine = &session.engine;
        self.selected = match pane {
            Pane::Registers => {
                // The flags come last, wherever the architecture lists them
                let arch = engine.arch();
                let mut registers = arch.registers.iter();
                let first = registers.position(|r| r.in_panel && r.name != arch.flag_register);
                first.map(Target::Register)
            }
            Pane::Stack => Some(Target::Word(self.stack.unwrap_or(engine.sp()))),
            Pane::Code => Some(Target::Instruction(self.code.unwrap_or(engine.ip()))),
            Pane::Watch => {
                let watch = session.watches.first();
                watch.map(|watch| Target::Byte(0, watch.address))
            }
            Pane::Output => None,
        };
        self.reveal = false;
    }

    /// Whether a panel shows something other than where it starts.
    pub fn is_moved(&self, pane: Pane) -> bool {
        match pane {
            Pane::Registers => self.registers > 0,
            Pane::Stack => self.stack.is_some(),
            Pane::Code => self.code.is_some(),
            Pane::Watch => self.watch > 0,
            Pane::Output => false,
        }
    }

    /// Return a panel to where it starts, and select that.
    pub fn home(&mut self, pane: Pane, session: &Session) {
        match pane {
            Pane::Registers => self.registers = 0,
            Pane::Stack => (self.stack, self.origin) = (None, None),
            Pane::Code => self.code = None,
            Pane::Watch => self.watch = 0,
            Pane::Output => {}
        }
        self.enter(pane, session);
    }

    /// Show an address at the top of the stack or code panel.
    pub fn go_to(&mut self, pane: Pane, address: u64) {
        self.selected = Some(match pane {
            Pane::Code => {
                self.code = Some(address);
                Target::Instruction(address)
            }
            _ => {
                (self.stack, self.origin) = (Some(address), Some(address));
                Target::Word(address)
            }
        });
        self.favored = self.pane();
    }

    /// Move the selection down, or up if `rows` is negative.
    pub fn move_rows(&mut self, rows: isize, engine: &Engine, panels: &[Panel]) {
        self.change(|selected| match selected {
            Target::Word(address) => Some(Target::Word(words_away(engine, address, rows))),
            Target::Instruction(address) => {
                let address = instructions_away(engine, address, rows);
                Some(Target::Instruction(address))
            }
            _ => {
                let content = content_of(panels, selected)?;
                let (row, column) = find(content, selected)?;
                let row = row.saturating_add_signed(rows).min(content.len() - 1);
                nearest(&content[row], column)
            }
        });
    }

    /// Select the next thing in reading order, or the one before.
    pub fn move_along(&mut self, forward: bool, panels: &[Panel]) {
        self.change(|selected| {
            let lines = content_of(panels, selected)?.iter();
            let targets = lines
                .flat_map(|line| line.targets())
                .map(|(_, target)| target);
            let targets: Vec<_> = targets.collect();
            let here = targets.iter().position(|target| *target == selected)?;
            let next = here.checked_add_signed(if forward { 1 } else { -1 })?;
            targets.get(next).copied()
        });
    }

    fn change(&mut self, next: impl FnOnce(Target) -> Option<Target>) {
        if let Some(target) = self.selected.and_then(next) {
            self.selected = Some(target);
            self.reveal = true;
        }
    }

    /// Move what a panel shows down, or up if `rows` is negative.
    pub fn scroll(&mut self, panel: &Panel, rows: isize, engine: &Engine) {
        match panel.pane {
            Pane::Registers => self.registers = self.registers.saturating_add_signed(rows),
            Pane::Watch => self.watch = self.watch.saturating_add_signed(rows),
            Pane::Stack => {
                let top = self.stack.unwrap_or(engine.sp());
                self.stack = Some(words_away(engine, top, rows));
            }
            Pane::Code => {
                let first = panel.content.first().and_then(|line| line.targets().pop());
                if let Some((_, Target::Instruction(top))) = first {
                    self.code = Some(instructions_away(engine, top, rows));
                }
            }
            Pane::Output => {}
        }
        self.reveal = false;
    }

    /// Settle which rows of some content to show, given how many came before and
    /// how many rows fit. Either that or the selection has to give way.
    pub fn settle(&mut self, offset: usize, content: &[Line], rows: usize) -> usize {
        let mut offset = offset.min(content.len().saturating_sub(rows));
        let found = self.selected.and_then(|target| find(content, target));
        let Some((row, column)) = found else {
            return offset;
        };
        if self.reveal {
            offset = offset.clamp((row + 1).saturating_sub(rows), row);
        } else if !(offset..offset + rows).contains(&row) {
            let row = row.clamp(offset, offset + rows.max(1) - 1);
            self.selected = nearest(&content[row], column).or(self.selected);
        }
        offset
    }
}

/// The address of a word some rows further, within the same region.
fn words_away(engine: &Engine, address: u64, rows: isize) -> u64 {
    let Some(region) = engine.region_of(address) else {
        return address;
    };
    let size = engine.arch().word_size as u64;
    let offset = address - region.base;
    let count = rows.unsigned_abs() as u64;
    if rows < 0 {
        address - count.min(offset / size) * size
    } else {
        let left = (region.size - offset) / size;
        address + count.min(left.saturating_sub(1)) * size
    }
}

/// The address of an instruction some rows further, within the same region.
fn instructions_away(engine: &Engine, address: u64, rows: isize) -> u64 {
    let count = rows.unsigned_abs();
    let found = if rows < 0 {
        engine.code_around(address, count, 0).into_iter().next()
    } else {
        engine.code_around(address, 0, count).pop()
    };
    found.map_or(address, |instruction| instruction.address)
}

fn content_of(panels: &[Panel], target: Target) -> Option<&[Line]> {
    let panel = panels.iter().find(|panel| panel.pane == Pane::of(target))?;
    Some(&panel.content)
}

/// The row and column where something is.
fn find(content: &[Line], target: Target) -> Option<(usize, usize)> {
    content.iter().enumerate().find_map(|(row, line)| {
        let targets = line.targets();
        let (columns, _) = targets.into_iter().find(|(_, found)| *found == target)?;
        Some((row, columns.start))
    })
}

fn nearest(line: &Line, column: usize) -> Option<Target> {
    let targets = line.targets().into_iter();
    let closest = targets.min_by_key(|(columns, _)| distance(columns, column));
    closest.map(|(_, target)| target)
}

/// What a click on a line means: what is there or right next to it, or the only
/// thing on the line.
pub fn clicked(line: &Line, column: usize) -> Option<Target> {
    let targets = line.targets();
    let is_close = |columns| distance(columns, column) <= 1;
    let is_hit = targets.len() == 1 || targets.iter().any(|(columns, _)| is_close(columns));
    if is_hit { nearest(line, column) } else { None }
}

fn distance(columns: &std::ops::Range<usize>, column: usize) -> usize {
    let after = (column + 1).saturating_sub(columns.end);
    after.max(columns.start.saturating_sub(column))
}
