//! The interface, drawn to memory instead of a terminal.

mod common;

use std::time::Duration;

use common::{ARCHES, session};
use opasm::session::Session;
use opasm::ui::App;
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use ratatui::buffer::Buffer;
use ratatui::crossterm::event::{Event, KeyCode, KeyEvent, KeyModifiers};
use ratatui::style::{Color, Modifier};

struct Screen {
    app: App,
    terminal: Terminal<TestBackend>,
}

impl Screen {
    fn new(session: Session, width: u16, height: u16) -> Self {
        let terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
        let app = App::new(session);
        Self { app, terminal }
    }

    fn resize(&mut self, width: u16, height: u16) {
        self.terminal.backend_mut().resize(width, height);
    }

    fn buffer(&mut self) -> Buffer {
        self.terminal.draw(|frame| self.app.draw(frame)).unwrap();
        self.terminal.backend().buffer().clone()
    }

    fn rows(&mut self) -> Vec<String> {
        let buffer = self.buffer();
        let width = usize::from(buffer.area.width).max(1);
        let rows = buffer.content.chunks(width);
        let text = rows.map(|row| row.iter().map(|cell| cell.symbol()).collect::<String>());
        text.map(|row| row.trim_end().to_owned()).collect()
    }

    fn text(&mut self) -> String {
        self.rows().join("\n")
    }

    fn press(&mut self, code: KeyCode) {
        self.app
            .handle(Event::Key(KeyEvent::new(code, KeyModifiers::NONE)));
    }

    fn control(&mut self, letter: char) {
        let key = KeyEvent::new(KeyCode::Char(letter), KeyModifiers::CONTROL);
        self.app.handle(Event::Key(key));
    }

    fn write(&mut self, text: &str) {
        text.chars().for_each(|c| self.press(KeyCode::Char(c)));
    }

    /// Type a line and let it finish.
    fn enter(&mut self, line: &str) {
        self.write(line);
        self.press(KeyCode::Enter);
        self.app.work(Duration::from_secs(10));
    }

    fn paste(&mut self, text: &str) {
        self.app.handle(Event::Paste(text.to_owned()));
        self.app.catch_up(Duration::from_secs(10));
    }

    fn panels(&mut self) -> Vec<String> {
        let rows = self.rows();
        let titles = rows.iter().filter(|row| row.ends_with(" ────"));
        titles
            .map(|row| row.trim_matches(['─', ' ']).to_owned())
            .collect()
    }
}

#[test]
fn every_register_value_is_shown_in_full() {
    for arch in ARCHES {
        let mut session = session(arch);
        let registers = session.engine.arch().registers.iter();
        let registers: Vec<_> = registers.filter(|r| r.in_panel).cloned().collect();
        for (i, register) in registers.iter().enumerate() {
            let value = 0xFEDC_BA98_7654_3200 + i as u64;
            session
                .engine
                .write_register(&register.name, value)
                .unwrap();
        }
        let digits = session.engine.arch().word_size * 2;
        let flags = session.engine.arch().flag_register;
        let values = registers.iter().map(|register| {
            let value = session.engine.read_register(&register.name).unwrap();
            (register.short_name().to_owned(), value)
        });
        let values: Vec<_> = values.collect();

        let mut screen = Screen::new(session, 80, 60);
        for width in [60, 80, 100, 200] {
            screen.resize(width, 60);
            let text = screen.text();
            for (name, value) in &values {
                let found = text.match_indices(&format!("${name}")).any(|(i, name)| {
                    let rest = text[i + name.len()..].trim_start();
                    match name[1..] == *flags {
                        true => rest.starts_with(&format!(": {value:#x} [")),
                        false => rest.starts_with(&format!(": 0x{value:0digits$x}")),
                    }
                });
                let found = found || *name == flags; // It is in lowercase
                assert!(found, "{arch} at {width}: {name} = {value:x}\n{text}");
            }
        }
    }
}

#[test]
fn x64_has_three_register_columns_at_80_wide() {
    let mut screen = Screen::new(session("x64"), 80, 24);
    assert!(
        screen.rows()[1].matches(": 0x").count() == 3,
        "{}",
        screen.text()
    );
    assert_eq!(
        screen.panels(),
        ["registers:x64", "stack", "code:x64", "output"]
    );
}

#[test]
fn any_size_can_be_drawn() {
    for arch in ["x64", "mips64", "arm"] {
        let mut screen = Screen::new(session(arch), 80, 24);
        screen.enter("watch $sp 200");
        screen.enter("watch $pc 4096");
        for command in ["help", "registers", "nope", "é漢字"] {
            screen.enter(command);
            screen.write("mov 漢字");
            for height in 0..50 {
                for width in [0, 1, 2, 3, 5, 10, 17, 30, 47, 80, 133] {
                    screen.resize(width, height);
                    screen.press(KeyCode::PageUp);
                    screen.buffer();
                }
            }
            screen.control('c');
        }
    }
}

#[test]
fn prompt_and_five_lines_of_output_are_always_visible() {
    let mut screen = Screen::new(session("ppc64"), 80, 24);
    for i in 1..=5 {
        screen.enter(&format!("? {i}000 + $nope{i}")); // Two rows each
    }
    for height in 8..70 {
        screen.resize(80, height);
        let rows = screen.rows();
        let title = rows
            .iter()
            .position(|row| row.ends_with(" output ────"))
            .unwrap();
        let prompt = rows
            .iter()
            .position(|row| row.starts_with("opasm:ppc64 ➤"))
            .unwrap();
        assert!(prompt - title > 5, "{height}: {}", rows.join("\n"));
        assert!(rows[prompt - 1].contains("nope5"));
        assert!(rows[usize::from(height) - 1].starts_with("F1 help"));
    }
}

#[test]
fn panels_disappear_in_order_of_importance() {
    let mut screen = Screen::new(session("x64"), 80, 60);
    screen.enter("watch $rsp");
    let mut seen = Vec::new();
    for height in (8..60).rev() {
        screen.resize(80, height);
        let panels = screen.panels();
        if seen.last() != Some(&panels) {
            seen.push(panels);
        }
    }
    assert_eq!(
        seen,
        [
            &["registers:x64", "stack", "code:x64", "watch", "output"][..],
            &["registers:x64", "code:x64", "watch", "output"],
            &["registers:x64", "code:x64", "output"],
            &["registers:x64", "output"],
            &["output"],
        ]
    );
}

#[test]
fn changed_values_are_red() {
    let mut screen = Screen::new(session("x64"), 80, 40);
    screen.enter("mov rbx, 0x1234");
    let color = |screen: &mut Screen, text: &str| {
        let row = screen
            .rows()
            .iter()
            .position(|row| row.contains(text))
            .unwrap();
        let line = &screen.rows()[row];
        let column = line[..line.find(text).unwrap()].chars().count();
        let cell = screen.buffer()[(column as u16, row as u16)].clone();
        (cell.fg, cell.modifier)
    };
    let red = (Color::Red, Modifier::BOLD);
    assert_eq!(color(&mut screen, "0x0000000000001234"), red);
    screen.enter("endian"); // Only looks
    assert_eq!(color(&mut screen, "0x0000000000001234"), red);
    screen.enter("nop");
    assert_eq!(
        color(&mut screen, "0x0000000000001234"),
        (Color::Reset, Modifier::empty())
    );
}

#[test]
fn keys_step_run_and_set_breakpoints() {
    let mut x64 = session("x64");
    common::place(&mut x64, &["nop", "nop", "nop", "x: jmp x"]);
    let mut screen = Screen::new(x64, 80, 40);
    screen.press(KeyCode::F(7));
    assert!(screen.text().contains(" → 0x0000000000400001"));
    screen.press(KeyCode::Enter); // Again
    assert!(screen.text().contains(" → 0x0000000000400002"));
    screen.press(KeyCode::F(2));
    assert!(
        screen.text().contains("●→ 0x0000000000400002"),
        "{}",
        screen.text()
    );
    screen.press(KeyCode::Enter); // Only steps and runs are repeated
    assert!(screen.text().contains("●→ 0x0000000000400002"));
    screen.press(KeyCode::F(2));
    assert!(screen.text().contains("Breakpoint cleared"));
    screen.press(KeyCode::F(9));
    screen.app.work(Duration::from_secs(10));
    assert!(screen.text().contains("Executed 10 instructions"));
    screen.press(KeyCode::F(1));
    assert!(screen.text().contains("toggle_display"));
}

#[test]
fn branches_are_predicted() {
    let mut x64 = session("x64");
    common::place(&mut x64, &["x: jne x"]);
    let mut screen = Screen::new(x64, 80, 40);
    assert!(screen.text().contains("jne 0x400000   TAKEN [Reason: !Z]"));
    screen.enter("set_reg rflags 0x40");
    assert!(
        screen
            .text()
            .contains("jne 0x400000   NOT taken [Reason: Z]")
    );
    assert!(
        screen
            .text()
            .contains("$rflags: 0x42 [carry parity adjust ZERO sign")
    );
}

#[test]
fn long_runs_can_be_stopped() {
    let mut x64 = session("x64");
    common::place(&mut x64, &["x: inc rax; jmp x"]);
    let mut screen = Screen::new(x64, 80, 40);
    screen.write("run 0xffffffffffff");
    screen.press(KeyCode::Enter);
    screen.app.work(Duration::from_millis(5));
    assert!(screen.text().contains("Running, Ctrl+C stops"));
    screen.write("quit"); // Waits for its turn, which does not come
    screen.press(KeyCode::Enter);
    screen.control('c');
    screen.app.catch_up(Duration::from_secs(1));
    assert!(!screen.app.is_done());
    let text = screen.text();
    assert!(
        text.contains("warning: Interrupted") && text.contains("opasm:x64 ➤"),
        "{text}"
    );
}

#[test]
fn typing_ahead_works_while_running() {
    let mut x64 = session("x64");
    common::place(&mut x64, &["x: inc rax; jmp x"]);
    let mut screen = Screen::new(x64, 80, 40);
    screen.write("run 2000");
    screen.press(KeyCode::Enter);
    screen.write("set_reg rbx 0x777");
    screen.press(KeyCode::Enter);
    assert!(!screen.text().contains("0x777"));
    screen.app.catch_up(Duration::from_secs(10));
    let text = screen.text();
    assert!(
        text.contains("Executed 2000 instructions") && text.contains("Set RBX = 0x777"),
        "{text}"
    );
}

#[test]
fn pasted_lines_are_entered() {
    for end in ["\n", "\r\n", "\r"] {
        let mut screen = Screen::new(session("x64"), 80, 40);
        screen.write("mov rax");
        let lines = [", 1", "\tmov rbx, 2", "", "nop", "mov rcx, 3", "unfinished"];
        screen.paste(&lines.join(end));
        let text = screen.text();
        for line in ["mov rax, 1", "mov rbx, 2", "mov rcx, 3"] {
            assert!(text.contains(&format!("Executed: {line}")), "{text}");
        }
        assert!(text.contains("opasm:x64 ➤ unfinished"), "{text}");
    }
}

#[test]
fn long_output_gets_the_room_it_needs() {
    let mut screen = Screen::new(session("x64"), 80, 50);
    screen.enter("help");
    assert!(screen.text().contains("➤ help"), "{}", screen.text());
    screen.enter("nop");
    assert_eq!(screen.panels().len(), 4);

    // More than there is, so it can be scrolled
    screen.resize(80, 24);
    screen.enter("help");
    assert_eq!(screen.panels(), ["output"]);
    assert!(!screen.text().contains("➤ help"));
    for _ in 0..3 {
        screen.press(KeyCode::PageUp);
    }
    let text = screen.text();
    assert!(
        text.contains("opasm 2.") && text.contains("more below"),
        "{text}"
    );
    screen.press(KeyCode::PageDown);
    screen.press(KeyCode::PageDown);
    screen.press(KeyCode::PageDown);
    assert_eq!(screen.panels(), ["output"]);
}

#[test]
fn panels_can_be_hidden() {
    let mut screen = Screen::new(session("x64"), 80, 40);
    screen.enter("toggle_display");
    assert_eq!(screen.panels(), ["output"]);
    screen.enter("toggle_display");
    assert_eq!(screen.panels().len(), 4);
}

#[test]
fn tab_completes_and_lists_choices() {
    let mut screen = Screen::new(session("x64"), 80, 40);
    screen.write("toggle_");
    screen.press(KeyCode::Tab);
    screen.press(KeyCode::Tab);
    let text = screen.text();
    assert!(text.contains("toggle_direct    toggle_display") || text.contains("toggle_direct    "));
    screen.write("r");
    screen.press(KeyCode::Tab);
    assert!(screen.text().contains("opasm:x64 ➤ toggle_direct"));
    screen.press(KeyCode::Enter);
    assert!(screen.text().contains("opasm:x64:direct ➤"));
}

#[test]
fn control_d_quits_and_control_c_clears() {
    let mut screen = Screen::new(session("x64"), 80, 40);
    screen.write("abc");
    screen.control('d');
    assert!(!screen.app.is_done());
    screen.control('c');
    assert!(!screen.text().contains("abc"));
    screen.control('d');
    assert!(screen.app.is_done());
}
