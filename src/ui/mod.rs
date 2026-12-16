//! The full-screen interface.

pub mod context;
mod prompt;
mod theme;

use std::collections::VecDeque;
use std::io::{self, stdout};
use std::time::Duration;

use ratatui::Frame;
use ratatui::crossterm::event::{
    self, DisableBracketedPaste, EnableBracketedPaste, Event, KeyCode, KeyEvent, KeyEventKind,
    KeyModifiers,
};
use ratatui::crossterm::execute;
use ratatui::layout::{Position, Rect};
use ratatui::text::Text;

use crate::session::{Session, Status};
use crate::text::{Line, Style, columns};
use prompt::Prompt;

const MIN_OUTPUT_ROWS: usize = 5;
/// The title of the output, the prompt and the list of keys.
const FIXED_ROWS: usize = 3;
const MAX_LOG: usize = 10_000;
/// How long to execute between looking at the keyboard.
const SLICE: Duration = Duration::from_millis(30);
const KEYS: [(&str, &str); 7] = [
    ("F1", "help"),
    ("F2", "break"),
    ("F7", "step"),
    ("F9", "run"),
    ("PgUp/Dn", "scroll"),
    ("Ctrl+C", "stop"),
    ("Ctrl+D", "quit"),
];

/// Take over the terminal until the user quits.
pub fn run(session: Session) -> io::Result<()> {
    // Runs after the one that ratatui adds, which restores everything else
    let report = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let _ = execute!(stdout(), DisableBracketedPaste);
        report(info);
    }));
    let mut terminal = ratatui::init();
    let result = execute!(stdout(), EnableBracketedPaste).and_then(|()| {
        let mut app = App::new(session);
        while !app.is_done() {
            terminal.draw(|frame| app.draw(frame))?;
            app.wait()?;
        }
        Ok(())
    });
    let _ = execute!(stdout(), DisableBracketedPaste);
    ratatui::restore();
    result
}

pub struct App {
    session: Session,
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
        };
        let version = env!("CARGO_PKG_VERSION");
        app.print(Line::new(Style::Name, format!("opasm {version}")));
        app.print(Line::new(
            Style::Plain,
            "Type an instruction to execute it, or a command. F1 lists the commands.",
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
            Event::Paste(_) if self.status == Status::Busy => return self.queue.push_back(event),
            Event::Paste(text) => return self.paste(text),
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
        match key.code {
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
            KeyCode::F(2) => {
                let ip = self.session.engine.ip();
                let is_set = self.session.engine.breakpoints.contains(&ip);
                let command = if is_set { "clear_bp" } else { "breakpoint" };
                self.submit(&format!("{command} {ip:#x}"));
            }
            KeyCode::F(7) => self.submit("step"),
            KeyCode::F(9) => self.submit("run"),
            _ => self.prompt.edit(event),
        }
    }

    /// Enter each pasted line, and leave the unfinished one to be edited.
    fn paste(&mut self, text: &str) {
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

    // ----- Drawing -----------------------------------------------------------

    pub fn draw(&mut self, frame: &mut Frame) {
        let area = frame.area();
        let (width, height) = (usize::from(area.width), usize::from(area.height));
        self.session.width = width;

        // The panels make way for long output
        let available = height.saturating_sub(FIXED_ROWS);
        let printed = self.rows_from_end(self.fresh, width, available).len();
        let room = available.saturating_sub(printed.max(MIN_OUTPUT_ROWS));
        let comfortable = available.saturating_sub((height / 4).max(MIN_OUTPUT_ROWS));
        let mut lines = match self.session.show_panels {
            true => context::panels(&self.session, width, room, comfortable.min(room)),
            false => Vec::new(),
        };

        self.page = available.saturating_sub(lines.len());
        let mut output = self.rows_from_end(usize::MAX, width, self.page + self.scroll);
        self.scroll = self.scroll.min(output.len().saturating_sub(self.page));
        output.truncate(output.len() - self.scroll);
        let output = output.split_off(output.len().saturating_sub(self.page));

        let name = match self.scroll {
            0 => "output".to_owned(),
            rows => format!("output, {rows} more below"),
        };
        lines.push(context::title(&name, width));
        // The output starts right below the panels and the prompt follows it
        lines.extend(output);
        let prompt_row = lines.len().min(height.saturating_sub(2));
        let text: Text = lines.iter().map(theme::paint).collect();
        frame.render_widget(text, area);

        let row = |y: usize| Rect::new(0, y as u16, area.width, 1).intersection(area);
        self.draw_prompt(frame, row(prompt_row));
        if height >= 2 {
            frame.render_widget(theme::paint(&keys().truncate(width)), row(height - 1));
        }
    }

    fn draw_prompt(&self, frame: &mut Frame, area: Rect) {
        if self.status == Status::Busy {
            let line = Line::new(Style::Warning, "Running, Ctrl+C stops");
            frame.render_widget(theme::paint(&line), area);
            return;
        }
        let mode = if self.session.is_direct() {
            ":direct"
        } else {
            ""
        };
        let name = format!("opasm:{}{mode}", self.session.engine.arch().name);
        let label = Line::new(Style::Name, name).add(Style::Plain, " ➤ ");
        let start = label.width() as u16;
        frame.render_widget(theme::paint(&label), area);

        let field = Rect {
            x: area.x + start.min(area.width),
            width: area.width.saturating_sub(start),
            ..area
        };
        // Leave a column for the cursor at the end
        let scroll = self
            .prompt
            .input
            .visual_scroll(usize::from(field.width).max(1) - 1);
        let text = ratatui::widgets::Paragraph::new(self.prompt.input.value());
        frame.render_widget(text.scroll((0, scroll as u16)), field);
        let cursor = self.prompt.input.visual_cursor().saturating_sub(scroll) as u16;
        if cursor < field.width {
            frame.set_cursor_position(Position::new(field.x + cursor, field.y));
        }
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

fn keys() -> Line {
    KEYS.iter().fold(Line::default(), |line, (key, action)| {
        line.add(Style::Name, *key)
            .add(Style::Dim, format!(" {action}  "))
    })
}
