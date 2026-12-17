//! The full-screen interface.

mod context;
mod edit;
mod layout;
mod mouse;
mod prompt;
mod resize;
mod select;
mod theme;

use std::collections::VecDeque;
use std::io::{self, stdout};
use std::path::PathBuf;
use std::time::Duration;
use std::{env, iter};

use num_bigint::BigInt;
use num_traits::ToPrimitive;
use ratatui::Frame;
use ratatui::crossterm::event::{
    self, DisableBracketedPaste, EnableBracketedPaste, Event, KeyCode, KeyEvent, KeyEventKind,
    KeyModifiers,
};
use ratatui::crossterm::execute;
use ratatui::crossterm::style::Print;
use ratatui::layout::{Position, Rect};
use ratatui::text::Text;
use ratatui::widgets::{Clear, Paragraph};

use crate::error::{Error, Result};
use crate::session::{Session, Status};
use crate::text::{Line, Style, Target, columns};
use crate::view::word;
use context::{Panel, Sizes};
use edit::{Edit, Purpose};
use layout::{Axis, Layout, Side};
use mouse::Drag;
use prompt::Prompt;
use select::{Pane, View};

const MAX_LOG: usize = 10_000;
/// How long to execute between looking at the keyboard.
const SLICE: Duration = Duration::from_millis(30);
/// Report clicks, dragging and the wheel. What crossterm offers also reports every
/// movement.
const MOUSE_ON: Print<&str> = Print("\x1b[?1000h\x1b[?1002h\x1b[?1006h");
const MOUSE_OFF: Print<&str> = Print("\x1b[?1006l\x1b[?1002l\x1b[?1000l");

/// Take over the terminal until the user quits.
pub fn run(session: Session) -> io::Result<()> {
    // Runs after the one that ratatui adds, which restores everything else
    let report = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let _ = execute!(stdout(), MOUSE_OFF, DisableBracketedPaste);
        report(info);
    }));
    let mut terminal = ratatui::init();
    let result = execute!(stdout(), EnableBracketedPaste, MOUSE_ON).and_then(|()| {
        let mut app = App::new(session);
        if let Some(path) = layout_file() {
            app.remember_layout(path);
        }
        while !app.is_done() {
            terminal.draw(|frame| app.draw(frame))?;
            app.wait()?;
        }
        Ok(())
    });
    let _ = execute!(stdout(), MOUSE_OFF, DisableBracketedPaste);
    ratatui::restore();
    result
}

/// Where the layout is kept from one session to the next.
fn layout_file() -> Option<PathBuf> {
    let folder = env::var_os("XDG_STATE_HOME").map(PathBuf::from);
    let folder = folder.filter(|folder| folder.is_absolute());
    let folder = folder.or_else(|| Some(env::home_dir()?.join(".local/state")))?;
    let path = folder.join("opasm/layout.json");
    path.is_absolute().then_some(path)
}

pub struct App {
    pub session: Session,
    status: Status,
    prompt: Prompt,
    log: VecDeque<Line>,
    /// How many lines of the log belong to the last command.
    fresh: usize,
    /// How many rows below the bottom of the screen the log goes on.
    scroll: usize,
    /// Rows of the log that are visible.
    page: usize,
    /// What was typed while something was executing.
    queue: VecDeque<Event>,
    /// The step or run command that an empty line repeats.
    repeat: Option<String>,
    view: View,
    layout: Layout,
    /// The file to keep it in, if any.
    layout_file: Option<PathBuf>,
    /// The layout was just changed.
    is_rearranged: bool,
    /// The terminal is too narrow for the layout, so it looks different.
    is_stacked: bool,
    /// The panel that has the screen to itself, apart from a little output.
    zoomed: Option<Pane>,
    /// What was where when it was last drawn. The panels do not include the output.
    screen: Rect,
    panels: Vec<Panel>,
    output: Rect,
    output_title: Line,
    prompt_row: u16,
    drag: Option<Drag>,
    /// The value being entered, in place of the prompt.
    edit: Option<Edit>,
}

/// Where everything goes.
struct Arrangement {
    areas: Vec<(Pane, Rect)>,
    /// The lines between columns.
    borders: Vec<Rect>,
    /// The terminal is too narrow for the layout, so it looks different.
    is_stacked: bool,
}

impl App {
    pub fn new(session: Session) -> Self {
        let mut app = Self {
            session,
            status: Status::Ready,
            prompt: Prompt::default(),
            log: VecDeque::new(),
            fresh: 0,
            scroll: 0,
            page: 0,
            queue: VecDeque::new(),
            repeat: None,
            view: View::default(),
            layout: Layout::default(),
            layout_file: None,
            is_rearranged: false,
            is_stacked: false,
            zoomed: None,
            screen: Rect::default(),
            panels: Vec::new(),
            output: Rect::default(),
            output_title: Line::default(),
            prompt_row: 0,
            drag: None,
            edit: None,
        };
        let version = env!("CARGO_PKG_VERSION");
        app.print(Line::new(Style::Name, format!("opasm {version}")));
        app.print(Line::new(
            Style::Plain,
            "Type an instruction to execute it, or a command. F1 lists the commands.",
        ));
        app.print(Line::new(
            Style::Plain,
            "Click something in the panels or press Tab to look around and change it.",
        ));
        app
    }

    /// Use the layout from a file, and keep it there from now on.
    pub fn remember_layout(&mut self, path: PathBuf) {
        match Layout::load(&path) {
            Ok(Some(layout)) => self.rearrange(layout),
            Ok(None) => {}
            Err(error) => {
                let path = path.display();
                self.warn(format!("Cannot read the layout from '{path}': {error}"));
            }
        }
        self.layout_file = Some(path);
    }

    fn save_layout(&mut self) {
        if let Some(path) = &self.layout_file
            && let Err(error) = self.layout.save(path)
        {
            let text = format!("Cannot save the layout to '{}': {error}", path.display());
            self.layout_file = None; // Saying so once is enough
            self.warn(text);
        }
    }

    pub fn is_done(&self) -> bool {
        self.status == Status::Quit
    }

    /// Handle the next key, or execute for a moment.
    fn wait(&mut self) -> io::Result<()> {
        if self.status == Status::Busy {
            while event::poll(Duration::ZERO)? {
                self.handle(event::read()?);
            }
            self.work(SLICE);
        } else if let Some(event) = self.queue.pop_front() {
            self.handle(event);
        } else {
            self.handle(event::read()?);
        }
        Ok(())
    }

    /// Go on with what is being executed.
    pub fn work(&mut self, budget: Duration) {
        if self.status == Status::Busy {
            self.status = self.session.poll(budget);
            self.collect();
        }
    }

    /// Handle everything typed so far, each with this long to execute.
    pub fn catch_up(&mut self, budget: Duration) {
        self.work(budget);
        while self.status == Status::Ready
            && let Some(event) = self.queue.pop_front()
        {
            self.handle(event);
            self.work(budget);
        }
    }

    pub fn handle(&mut self, event: Event) {
        let key = match &event {
            Event::Key(key) if key.kind != KeyEventKind::Release => *key,
            Event::Mouse(mouse) => return self.mouse(*mouse),
            Event::Paste(_) if self.status == Status::Busy => return self.queue.push_back(event),
            Event::Paste(text) => match &mut self.edit {
                Some(edit) => return edit.handle(&event),
                None => return self.paste(text),
            },
            _ => return,
        };
        let is_control = key.modifiers == KeyModifiers::CONTROL;
        if self.status == Status::Busy {
            match key.code {
                KeyCode::Char('c') if is_control => {
                    self.queue.clear();
                    self.session.cancel();
                    self.status = Status::Ready;
                    self.collect();
                }
                _ => self.queue.push_back(event),
            }
            return;
        }
        if self.cancel_drag() && key.code == KeyCode::Esc {
            return;
        }
        if self.edit.is_some() {
            return self.press_in_edit(key, &event);
        }
        // Not every terminal reports both
        let is_move = [KeyModifiers::SHIFT, KeyModifiers::ALT].contains(&key.modifiers);
        match key.code {
            KeyCode::Left if is_move => self.shift_panel(Side::Left),
            KeyCode::Right if is_move => self.shift_panel(Side::Right),
            KeyCode::Up if is_move => self.shift_panel(Side::Above),
            KeyCode::Down if is_move => self.shift_panel(Side::Below),
            KeyCode::Char('g') if is_control => self.ask_for_address(),
            _ if self.view.selected.is_some() => self.press_in_panel(key, &event),
            KeyCode::Char(letter) if is_control => self.control(letter, &event),
            _ => self.press(key, &event),
        }
    }

    fn control(&mut self, letter: char, event: &Event) {
        match letter {
            'c' => self.prompt.clear(),
            'd' if self.prompt.input.value().is_empty() => self.status = Status::Quit,
            'j' | 'm' => self.enter(), // How some terminals paste the end of a line
            'p' => self.prompt.older(),
            'n' => self.prompt.newer(),
            _ => self.prompt.edit(event),
        }
    }

    fn press(&mut self, key: KeyEvent, event: &Event) {
        let page = self.page.saturating_sub(1).max(1);
        match key.code {
            KeyCode::Enter => self.enter(),
            KeyCode::Up => self.prompt.older(),
            KeyCode::Down => self.prompt.newer(),
            KeyCode::PageUp => self.scroll += page,
            KeyCode::PageDown => self.scroll = self.scroll.saturating_sub(page),
            KeyCode::BackTab => self.switch_panel(false),
            KeyCode::Tab if self.prompt.input.value().is_empty() && self.session.show_panels => {
                self.switch_panel(true);
            }
            KeyCode::Tab => {
                let choices = self.prompt.complete(self.session.engine.arch());
                let choices = choices.into_iter().map(|text| Line::new(Style::Name, text));
                let lines = columns(choices.collect(), self.session.width);
                if !lines.is_empty() {
                    self.fresh = 0;
                    self.scroll = 0;
                    lines.into_iter().for_each(|line| self.print(line));
                }
            }
            KeyCode::F(1) => self.submit("help"),
            KeyCode::F(2) => self.toggle_breakpoint(self.session.engine.ip()),
            KeyCode::F(3) if self.session.show_panels => self.rearrange(self.layout.next()),
            KeyCode::F(4) => self.toggle_zoom(),
            KeyCode::F(7) => self.submit("step"),
            KeyCode::F(9) => self.submit("run"),
            _ => self.prompt.edit(event),
        }
    }

    /// Enter each pasted line, and leave the unfinished one to be edited.
    fn paste(&mut self, text: &str) {
        self.view.leave();
        let text = text.replace("\r\n", "\n").replace('\r', "\n");
        let Some((line, rest)) = text.split_once('\n') else {
            return self.prompt.insert(&text);
        };
        self.prompt.insert(line);
        if !self.prompt.input.value().trim().is_empty() {
            self.enter();
        }
        // This line may take a while
        self.queue.push_front(Event::Paste(rest.to_owned()));
    }

    fn enter(&mut self) {
        let line = self.prompt.submit();
        match &self.repeat {
            Some(command) if line.trim().is_empty() => self.submit(&command.clone()),
            _ => self.submit(&line),
        }
    }

    fn submit(&mut self, line: &str) {
        let line = line.trim();
        self.fresh = 0;
        self.scroll = 0;
        if line.is_empty() {
            return;
        }
        let is_repeatable = ["step", "run"].contains(&line.split(' ').next().unwrap_or(""));
        self.repeat = is_repeatable.then(|| line.to_owned());
        self.print(Line::new(Style::Dim, "➤ ").add(Style::Plain, line));
        self.status = self.session.start(line);
        self.collect();
    }

    fn collect(&mut self) {
        for line in self.session.take_output() {
            self.print(line);
        }
    }

    fn warn(&mut self, text: impl std::fmt::Display) {
        self.fresh = 0;
        self.scroll = 0;
        self.print(Line::new(Style::Warning, format!("warning: {text}")));
    }

    fn print(&mut self, line: Line) {
        self.log.push_back(line);
        self.fresh += 1;
        if self.log.len() > MAX_LOG {
            self.log.pop_front();
        }
    }

    // ----- Panels ------------------------------------------------------------

    /// Select the next panel, or the one before. The prompt is one of them.
    fn switch_panel(&mut self, forward: bool) {
        if !self.session.show_panels {
            return;
        }
        let panes = self.layout.panes().into_iter();
        let panes = panes.filter(|pane| Some(*pane) != self.hidden());
        // The output has nothing to select, but the prompt
        let stops: Vec<_> = panes
            .map(|pane| Some(pane).filter(|pane| *pane != Pane::Output))
            .collect();
        let here = self.view.pane();
        let here = stops.iter().position(|pane| *pane == here).unwrap_or(0);
        let next = here + if forward { 1 } else { stops.len() - 1 };
        match stops[next % stops.len()] {
            Some(pane) => {
                self.view.enter(pane, &self.session);
                self.favor_selection();
            }
            None => self.view.leave(),
        }
    }

    /// The panel that has nothing to show.
    fn hidden(&self) -> Option<Pane> {
        let has_watch = !self.session.watches.is_empty();
        (!has_watch).then_some(Pane::Watch)
    }

    /// The first row of a panel.
    fn title_of(&self, pane: Pane) -> &Line {
        let panel = self.panels.iter().find(|panel| panel.pane == pane);
        panel.map_or(&self.output_title, |panel| &panel.title)
    }

    /// The panel that keys go to.
    fn current(&self) -> Pane {
        self.view.pane().unwrap_or(Pane::Output)
    }

    fn toggle_zoom(&mut self) {
        self.zoomed = match self.zoomed {
            None if self.session.show_panels => Some(self.current()),
            _ => None,
        };
    }

    /// Move the current panel one step.
    fn shift_panel(&mut self, side: Side) {
        if self.session.show_panels {
            let mut layout = self.layout.clone();
            layout.shift(self.current(), side, self.hidden());
            self.rearrange(layout);
        }
    }

    fn rearrange(&mut self, layout: Layout) {
        self.layout = layout;
        self.zoomed = None;
        self.is_rearranged = true;
        self.save_layout();
    }

    /// Give the selection the room it needs, even after long output.
    fn favor_selection(&mut self) {
        self.view.favored = self.view.pane();
        self.fresh = 0;
    }

    fn press_in_panel(&mut self, key: KeyEvent, event: &Event) {
        let Some(pane) = self.view.pane() else {
            return;
        };
        let rows = self.panels.iter().find(|panel| panel.pane == pane);
        let page = rows.map_or(1, |panel| panel.rows().saturating_sub(1).max(1)) as isize;
        let engine = &self.session.engine;
        match key.code {
            KeyCode::Char('c') if key.modifiers == KeyModifiers::CONTROL => {
                return self.view.leave();
            }
            KeyCode::Char('d') if key.modifiers == KeyModifiers::CONTROL => {
                return self.control('d', event);
            }
            KeyCode::Esc => return self.view.leave(),
            KeyCode::Tab => return self.switch_panel(true),
            KeyCode::BackTab => return self.switch_panel(false),
            KeyCode::F(2) if pane == Pane::Code => return self.activate(),
            KeyCode::F(_) => return self.press(key, event),
            KeyCode::Enter | KeyCode::Char(' ') => return self.activate(),
            // Nothing to execute starts with these
            KeyCode::Char('+' | '=') => return self.grow(Axis::Down, 1),
            KeyCode::Char('-') => return self.grow(Axis::Down, -1),
            KeyCode::Char('>') => return self.grow(Axis::Across, 2),
            KeyCode::Char('<') => return self.grow(Axis::Across, -2),
            // The start of something to execute
            KeyCode::Char(_) if (key.modifiers - KeyModifiers::SHIFT).is_empty() => {
                self.view.leave();
                return self.prompt.edit(event);
            }
            KeyCode::Up => self.view.move_rows(-1, engine, &self.panels),
            KeyCode::Down => self.view.move_rows(1, engine, &self.panels),
            KeyCode::PageUp => self.view.move_rows(-page, engine, &self.panels),
            KeyCode::PageDown => self.view.move_rows(page, engine, &self.panels),
            KeyCode::Left => self.view.move_along(false, &self.panels),
            KeyCode::Right => self.view.move_along(true, &self.panels),
            // Not every keyboard and terminal has a Home key
            KeyCode::Home | KeyCode::Backspace => self.view.home(pane, &self.session),
            _ => return,
        }
        self.favor_selection();
    }

    // ----- Changing things ---------------------------------------------------

    /// Change what is selected, or ask for its new value.
    fn activate(&mut self) {
        let engine = &self.session.engine;
        let word_size = engine.arch().word_size;
        let (purpose, value) = match self.view.selected {
            Some(Target::Flag(bit)) => {
                let name = engine.arch().flag_register;
                let value = engine.flags() ^ 1 << bit;
                return self.submit(&format!("set_reg {name} {value:#x}"));
            }
            Some(Target::Instruction(address)) => return self.toggle_breakpoint(address),
            Some(Target::Register(index)) => (Purpose::Register(index), engine.registers()[index]),
            Some(Target::Word(address)) => {
                let size = word_size;
                (Purpose::Memory { address, size }, self.read(address, size))
            }
            Some(Target::Byte(_, address)) => {
                let purpose = Purpose::Memory { address, size: 1 };
                (purpose, self.read(address, 1))
            }
            None => return,
        };
        self.edit = Some(Edit::new(purpose, format!("{value:#x}")));
    }

    /// A number in memory, or 0 if there is no memory.
    fn read(&self, address: u64, size: usize) -> u64 {
        let engine = &self.session.engine;
        let bytes = engine.read_memory(address, size).unwrap_or_default();
        engine.arch().word(&bytes)
    }

    fn toggle_breakpoint(&mut self, address: u64) {
        let is_set = self.session.engine.breakpoints.contains(&address);
        let command = if is_set { "clear_bp" } else { "breakpoint" };
        self.submit(&format!("{command} {address:#x}"));
    }

    /// Ask for an address to show, and suggest what the selection points to.
    fn ask_for_address(&mut self) {
        if !self.session.show_panels {
            return;
        }
        let engine = &self.session.engine;
        let address = match self.view.selected {
            Some(Target::Register(index)) => engine.registers()[index],
            Some(Target::Word(address)) => self.read(address, engine.arch().word_size),
            Some(Target::Instruction(address) | Target::Byte(_, address)) => address,
            Some(Target::Flag(_)) | None => engine.sp(),
        };
        self.edit = Some(Edit::new(Purpose::GoTo, word(engine, address)));
    }

    fn press_in_edit(&mut self, key: KeyEvent, event: &Event) {
        let is_control = key.modifiers == KeyModifiers::CONTROL;
        match key.code {
            KeyCode::Esc => self.edit = None,
            KeyCode::Char('c') if is_control => self.edit = None,
            KeyCode::Enter => self.finish_edit(),
            KeyCode::Char('j' | 'm') if is_control => self.finish_edit(),
            _ => {
                if let Some(edit) = &mut self.edit {
                    edit.handle(event);
                }
            }
        }
    }

    /// Use the entered value, unless there is something wrong with it.
    fn finish_edit(&mut self) {
        let Some(edit) = self.edit.take() else {
            return;
        };
        let text = edit.input.value().trim();
        if text.is_empty() {
            return;
        }
        let value = self.session.evaluate(text);
        if let Err(error) = value.and_then(|value| self.apply(edit.purpose, &value)) {
            self.edit = Some(edit);
            self.fresh = 0;
            self.scroll = 0;
            self.print(Line::new(Style::Error, format!("error: {error}")));
        }
    }

    fn apply(&mut self, purpose: Purpose, value: &BigInt) -> Result<()> {
        let engine = &self.session.engine;
        match purpose {
            Purpose::Register(index) => {
                let name = engine.arch().registers[index].short_name();
                self.submit(&format!("set_reg {name} {value:#x}"));
            }
            Purpose::Memory { address, size } => {
                let value = edit::fit(value, size)?;
                self.submit(&format!("set_mem {address:#x} {value:#x} {size}"));
            }
            Purpose::GoTo => {
                let region = value.to_u64().and_then(|address| {
                    let region = engine.region_of(address)?;
                    Some((address, region.name))
                });
                let unknown = || Error(format!("There is no memory at {value:#x}"));
                let (address, region) = region.ok_or_else(unknown)?;
                // Stay in the panel if it can show the address
                let pane = match self.view.pane() {
                    Some(pane @ (Pane::Code | Pane::Stack)) => pane,
                    _ if region == "code" => Pane::Code,
                    _ => Pane::Stack,
                };
                if pane == Pane::Stack {
                    engine.read_memory(address, engine.arch().word_size)?;
                }
                self.view.go_to(pane, address);
                self.favor_selection();
            }
        }
        Ok(())
    }

    // ----- Drawing -----------------------------------------------------------

    pub fn draw(&mut self, frame: &mut Frame) {
        let screen = frame.area();
        let has_keys = screen.height >= 2;
        self.view.follow(&self.session.engine);
        if self.zoomed.is_some() {
            self.zoomed = self.view.pane().or(self.zoomed);
        }

        self.screen = screen;
        let arrangement = self.arrange(&self.layout);
        self.is_stacked = arrangement.is_stacked;
        self.panels.clear();
        for (pane, area) in arrangement.areas {
            if pane == Pane::Output {
                self.output = area;
                continue;
            }
            let is_zoomed = self.zoomed == Some(pane);
            let panel = context::panel(&self.session, &mut self.view, pane, area, is_zoomed);
            self.panels.push(panel);
        }
        self.view.reveal = false;
        if std::mem::take(&mut self.is_rearranged) && self.is_stacked {
            self.warn("Too narrow for all these columns, so some are stacked for now");
        }
        let pane = self.view.pane();
        if self.panels.iter().all(|panel| Some(panel.pane) != pane) {
            self.view.leave(); // There was no room for it
        }

        for panel in &self.panels {
            let selected = self.view.selected;
            let lines = panel.lines().iter();
            let lines = lines.map(|line| theme::paint_selected(line, selected));
            let text: Text = iter::once(theme::paint(&panel.title))
                .chain(lines)
                .collect();
            frame.render_widget(text, panel.area);
        }
        for border in arrangement.borders {
            let line = Line::new(Style::Dim, "│");
            let rows = iter::repeat_n(theme::paint(&line), usize::from(border.height));
            frame.render_widget(rows.collect::<Text>(), border);
        }
        self.draw_output(frame);
        if has_keys {
            let keys = self.keys(usize::from(screen.width));
            let y = screen.height - 1;
            let height = 1;
            frame.render_widget(
                theme::paint(&keys),
                Rect {
                    y,
                    height,
                    ..screen
                },
            );
        }
        if let Some(area) = self.drop_area() {
            frame.buffer_mut().set_style(area, theme::DROP);
        }
    }

    /// Find out where everything in a layout goes.
    fn arrange(&self, layout: &Layout) -> Arrangement {
        let screen = self.screen;
        let height = screen.height - u16::from(screen.height >= 2); // The keys
        let rows = usize::from(height).saturating_sub(2);
        let sizes = Sizes {
            session: &self.session,
            view: &self.view,
            zoomed: self.zoomed,
            screen,
            printed: &|width| last_rows(&self.log, self.fresh, width, rows).len(),
        };
        let wanted = self.visible(layout);
        let layout = sizes.fit(&wanted, usize::from(screen.width));
        let (mut areas, mut borders) = (Vec::new(), Vec::new());
        let area = Rect { height, ..screen };
        sizes.arrange(&layout, area, &mut areas, &mut borders);
        Arrangement {
            areas,
            borders,
            is_stacked: layout != wanted,
        }
    }

    /// The part of a layout that can be seen, if there is enough room.
    fn visible(&self, layout: &Layout) -> Layout {
        let output = Layout::from(Pane::Output);
        match self.zoomed {
            _ if !self.session.show_panels => output,
            Some(Pane::Output) => output,
            Some(pane) => Layout::split(Axis::Down, vec![pane.into(), output]),
            None => match self.hidden() {
                Some(pane) => layout.without(pane),
                None => layout.clone(),
            },
        }
    }

    /// Draw the output, and the prompt right below it.
    fn draw_output(&mut self, frame: &mut Frame) {
        let area = self.output;
        let (width, height) = (usize::from(area.width), usize::from(area.height));
        self.session.width = width;
        self.page = height.saturating_sub(2);
        let mut output = last_rows(&self.log, usize::MAX, width, self.page + self.scroll);
        self.scroll = self.scroll.min(output.len().saturating_sub(self.page));
        output.truncate(output.len() - self.scroll);
        let output = output.split_off(output.len().saturating_sub(self.page));

        let mut name = Line::new(Style::Name, "output");
        if self.scroll > 0 {
            name = name.add(Style::Name, format!(", {} more below", self.scroll));
        }
        if self.zoomed == Some(Pane::Output) {
            name = name.add(Style::Plain, ", zoomed");
        }
        self.output_title = context::title(name, width);
        let lines: Text = iter::once(&self.output_title)
            .chain(&output)
            .map(theme::paint)
            .collect();
        frame.render_widget(lines, area);
        self.prompt_row = area.y + (output.len() + 1).min(height.saturating_sub(1)) as u16;
        let (y, height) = (self.prompt_row, 1);
        self.draw_prompt(frame, Rect { y, height, ..area }.intersection(area));
    }

    fn draw_prompt(&self, frame: &mut Frame, area: Rect) {
        // Nothing of the output may shine through
        frame.render_widget(Clear, area);
        if self.status == Status::Busy {
            let line = Line::new(Style::Warning, "Running, Ctrl+C stops");
            frame.render_widget(theme::paint(&line), area);
            return;
        }
        let (label, input) = match &self.edit {
            Some(edit) => (self.question(edit.purpose), &edit.input),
            None => (self.prompt_label(), &self.prompt.input),
        };
        let start = label.width() as u16;
        frame.render_widget(theme::paint(&label), area);

        let field = Rect {
            x: area.x + start.min(area.width),
            width: area.width.saturating_sub(start),
            ..area
        };
        // Leave a column for the cursor at the end
        let scroll = input.visual_scroll(usize::from(field.width).max(1) - 1);
        let mut text = Text::raw(input.value());
        if self.edit.as_ref().is_some_and(|edit| edit.is_untouched) {
            text = Text::styled(input.value(), theme::SELECTED);
        }
        frame.render_widget(Paragraph::new(text).scroll((0, scroll as u16)), field);
        let cursor = input.visual_cursor().saturating_sub(scroll) as u16;
        let is_typing = self.edit.is_some() || self.view.selected.is_none();
        if is_typing && cursor < field.width {
            frame.set_cursor_position(Position::new(field.x + cursor, field.y));
        }
    }

    fn prompt_label(&self) -> Line {
        let mode = if self.session.is_direct() {
            ":direct"
        } else {
            ""
        };
        let name = format!("opasm:{}{mode}", self.session.engine.arch().name);
        let style = match self.view.selected {
            Some(_) => Style::Dim, // Keys go elsewhere
            None => Style::Name,
        };
        Line::new(style, name).add(Style::Plain, " ➤ ")
    }

    /// What to write before the value being entered.
    fn question(&self, purpose: Purpose) -> Line {
        let engine = &self.session.engine;
        let name = match purpose {
            Purpose::Register(index) => {
                format!("${}", engine.arch().registers[index].short_name())
            }
            Purpose::Memory { address, size: 1 } => format!("byte at {}", word(engine, address)),
            Purpose::Memory { address, .. } => format!("word at {}", word(engine, address)),
            Purpose::GoTo => "go to address".to_owned(),
        };
        Line::new(Style::Current, name).add(Style::Plain, " ➤ ")
    }

    /// The keys that do something at the moment, as many as fit. The most useful
    /// ones come first.
    fn keys(&self, width: usize) -> Line {
        let arch = self.session.engine.arch();
        let home = self.view.pane().and_then(|pane| pane.pointer(arch));
        let home = home.map(|name| format!("to ${name}"));
        let zoom = if self.zoomed.is_some() {
            "unzoom"
        } else {
            "zoom"
        };
        let mut keys = Vec::new();
        if let Some(drag) = &self.drag {
            return drag.explain();
        } else if let Some(edit) = &self.edit {
            let action = match edit.purpose {
                Purpose::GoTo => "go",
                _ => "set",
            };
            keys.extend([("Enter", action), ("Esc", "cancel")]);
            keys.push(("1+$sp*2", "expressions work"));
        } else if let Some(target) = self.view.selected {
            let action = match target {
                Target::Flag(_) => "toggle",
                Target::Instruction(_) => "breakpoint",
                _ => "change",
            };
            keys.extend([("Enter", action), ("Arrows", "move")]);
            keys.extend(home.iter().map(|home| ("Home", home.as_str())));
            keys.extend([("Ctrl+G", "go to"), ("F4", zoom), ("Esc", "prompt")]);
            keys.extend([("Tab", "next"), ("Shift+Arrows", "arrange")]);
            keys.push(("+-<>", "resize"));
            keys.extend([("F3", "layout"), ("F7", "step"), ("F9", "run")]);
        } else {
            keys.extend([("F1", "help"), ("F2", "break"), ("F3", "layout")]);
            keys.extend([("F4", zoom), ("F7", "step"), ("F9", "run")]);
            keys.extend([("Tab", "panels"), ("Ctrl+D", "quit")]);
            keys.extend([("PgUp/Dn", "scroll"), ("Shift+Arrows", "arrange")]);
        }
        let mut line = Line::default();
        for (i, (key, action)) in keys.into_iter().enumerate() {
            let gap = if i == 0 { "" } else { "  " };
            let next = Line::new(Style::Name, format!("{gap}{key}"));
            let next = next.add(Style::Dim, format!(" {action}"));
            if line.width() + next.width() > width {
                break;
            }
            line = line.append(next);
        }
        line
    }
}

/// The end of the log, broken into rows: at most `rows` of them, from at most the
/// last `count` lines.
fn last_rows(log: &VecDeque<Line>, count: usize, width: usize, rows: usize) -> Vec<Line> {
    let mut result = Vec::new();
    for line in log.iter().rev().take(count) {
        if result.len() >= rows {
            break;
        }
        result.extend(line.wrap(width).into_iter().rev());
    }
    result.truncate(rows);
    result.reverse();
    result
}
