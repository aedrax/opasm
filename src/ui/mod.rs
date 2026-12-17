//! The full-screen interface.

mod context;
mod edit;
mod prompt;
mod select;
mod theme;

use std::collections::VecDeque;
use std::io::{self, stdout};
use std::time::Duration;

use num_bigint::BigInt;
use num_traits::ToPrimitive;
use ratatui::Frame;
use ratatui::crossterm::event::{
    self, DisableBracketedPaste, EnableBracketedPaste, Event, KeyCode, KeyEvent, KeyEventKind,
    KeyModifiers, MouseButton, MouseEvent, MouseEventKind,
};
use ratatui::crossterm::execute;
use ratatui::crossterm::style::Print;
use ratatui::layout::{Position, Rect};
use ratatui::text::Text;
use ratatui::widgets::Paragraph;

use crate::error::{Error, Result};
use crate::session::{Session, Status};
use crate::text::{Line, Style, Target, columns};
use crate::view::word;
use context::Panel;
use edit::{Edit, Purpose};
use prompt::Prompt;
use select::{Pane, View};

const MIN_OUTPUT_ROWS: usize = 5;
/// The same while a panel is in use, which then needs the room more.
const MIN_OUTPUT_ROWS_ASIDE: usize = 3;
/// The title of the output, the prompt and the list of keys.
const FIXED_ROWS: usize = 3;
const MAX_LOG: usize = 10_000;
/// How long to execute between looking at the keyboard.
const SLICE: Duration = Duration::from_millis(30);
/// Rows that the mouse wheel scrolls by.
const WHEEL_ROWS: usize = 3;
/// The columns before an address in the code panel, where breakpoints are drawn.
const GUTTER: usize = 3;
/// Report clicks and the wheel. What crossterm offers also reports every movement.
const MOUSE_ON: Print<&str> = Print("\x1b[?1000h\x1b[?1006h");
const MOUSE_OFF: Print<&str> = Print("\x1b[?1006l\x1b[?1000l");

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
    /// What the panels looked like when they were last drawn, and the row of the
    /// prompt below them.
    panels: Vec<Panel>,
    prompt_row: usize,
    /// The value being entered, in place of the prompt.
    edit: Option<Edit>,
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
            panels: Vec::new(),
            prompt_row: 0,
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
        if self.edit.is_some() {
            return self.press_in_edit(key, &event);
        }
        match key.code {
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
        let has_watch = !self.session.watches.is_empty();
        let all = Pane::ALL.into_iter();
        let mut stops: Vec<_> = all.map(Some).collect();
        stops.retain(|pane| *pane != Some(Pane::Watch) || has_watch);
        stops.push(None);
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
        let page = rows.map_or(1, |panel| panel.rows.saturating_sub(1).max(1)) as isize;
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

    fn mouse(&mut self, mouse: MouseEvent) {
        // While something is executing, things move before they can be clicked
        if self.status == Status::Busy {
            return;
        }
        let (row, column) = (usize::from(mouse.row), usize::from(mouse.column));
        let mut top = 0;
        let hit = self.panels.iter().find_map(|panel| {
            let inside = row.checked_sub(top).filter(|row| *row <= panel.rows);
            top += panel.rows + 1;
            Some((panel, inside?))
        });
        match (mouse.kind, hit) {
            (MouseEventKind::ScrollUp, Some((panel, _))) => {
                let rows = -(WHEEL_ROWS as isize);
                self.view.scroll(panel, rows, &self.session.engine);
            }
            (MouseEventKind::ScrollDown, Some((panel, _))) => {
                let rows = WHEEL_ROWS as isize;
                self.view.scroll(panel, rows, &self.session.engine);
            }
            (MouseEventKind::ScrollUp, None) => self.scroll += WHEEL_ROWS,
            (MouseEventKind::ScrollDown, None) => {
                self.scroll = self.scroll.saturating_sub(WHEEL_ROWS);
            }
            (MouseEventKind::Down(MouseButton::Left), Some((panel, 0))) => {
                let pane = panel.pane;
                self.edit = None;
                self.view.home(pane, &self.session);
            }
            (MouseEventKind::Down(MouseButton::Left), Some((panel, row))) => {
                let Some(target) = select::clicked(&panel.lines()[row - 1], column) else {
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
            (MouseEventKind::Down(MouseButton::Left), None) => {
                if row != self.prompt_row {
                    self.edit = None;
                }
                if self.edit.is_none() {
                    self.view.leave();
                }
            }
            _ => {}
        }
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
        let area = frame.area();
        let (width, height) = (usize::from(area.width), usize::from(area.height));
        self.session.width = width;

        // The panels make way for long output
        let available = height.saturating_sub(FIXED_ROWS);
        let printed = self.rows_from_end(self.fresh, width, available).len();
        let least = match self.view.favored {
            Some(_) => MIN_OUTPUT_ROWS_ASIDE,
            None => MIN_OUTPUT_ROWS,
        };
        let room = available.saturating_sub(printed.max(least));
        let comfortable = available.saturating_sub((height / 4).max(MIN_OUTPUT_ROWS));
        self.view.follow(&self.session.engine);
        self.panels = match self.session.show_panels {
            true => {
                let comfortable = comfortable.min(room);
                context::panels(&self.session, &mut self.view, width, room, comfortable)
            }
            false => Vec::new(),
        };
        let pane = self.view.pane();
        if self.panels.iter().all(|panel| Some(panel.pane) != pane) {
            self.view.leave(); // There was no room for it
        }
        let mut lines = Vec::new();
        for panel in &self.panels {
            lines.push(context::title(panel.title.clone(), width));
            lines.extend(panel.lines());
        }
        let panel_rows = lines.len();

        self.page = available.saturating_sub(lines.len());
        let mut output = self.rows_from_end(usize::MAX, width, self.page + self.scroll);
        self.scroll = self.scroll.min(output.len().saturating_sub(self.page));
        output.truncate(output.len() - self.scroll);
        let output = output.split_off(output.len().saturating_sub(self.page));

        let name = match self.scroll {
            0 => "output".to_owned(),
            rows => format!("output, {rows} more below"),
        };
        lines.push(context::title(Line::new(Style::Name, name), width));
        // The output starts right below the panels and the prompt follows it
        lines.extend(output);
        self.prompt_row = lines.len().min(height.saturating_sub(2));
        let selected = |row| self.view.selected.filter(|_| row < panel_rows);
        let text = lines.iter().enumerate();
        let text: Text = text
            .map(|(row, line)| theme::paint_selected(line, selected(row)))
            .collect();
        frame.render_widget(text, area);

        let row = |y: usize| Rect::new(0, y as u16, area.width, 1).intersection(area);
        self.draw_prompt(frame, row(self.prompt_row));
        if height >= 2 {
            let keys = self.keys().truncate(width);
            frame.render_widget(theme::paint(&keys), row(height - 1));
        }
    }

    fn draw_prompt(&self, frame: &mut Frame, area: Rect) {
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

    /// The keys that do something at the moment.
    fn keys(&self) -> Line {
        let arch = self.session.engine.arch();
        let home = self.view.pane().and_then(|pane| pane.pointer(arch));
        let home = home.map(|name| format!("to ${name}"));
        let mut keys = Vec::new();
        if let Some(edit) = &self.edit {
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
            keys.extend([("Ctrl+G", "go to"), ("Tab", "next"), ("Esc", "prompt")]);
        } else {
            keys.extend([("F1", "help"), ("F2", "break"), ("F7", "step")]);
            keys.extend([("F9", "run"), ("Tab", "panels")]);
            keys.extend([("PgUp/Dn", "scroll"), ("Ctrl+D", "quit")]);
        }
        let mut line = Line::default();
        for (i, (key, action)) in keys.into_iter().enumerate() {
            let gap = if i == 0 { "" } else { "  " };
            line = line
                .add(Style::Name, format!("{gap}{key}"))
                .add(Style::Dim, format!(" {action}"));
        }
        line
    }

    /// The end of the log, broken into rows: at most `rows` of them, from at most
    /// the last `count` lines.
    fn rows_from_end(&self, count: usize, width: usize, rows: usize) -> Vec<Line> {
        let mut result = Vec::new();
        for line in self.log.iter().rev().take(count) {
            if result.len() >= rows {
                break;
            }
            result.extend(line.wrap(width).into_iter().rev());
        }
        result.truncate(rows);
        result.reverse();
        result
    }
}
