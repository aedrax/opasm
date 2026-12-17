//! The interface, drawn to memory instead of a terminal.

mod common;

use std::time::Duration;

use common::{ARCHES, ok, session};
use opasm::session::Session;
use opasm::ui::App;
use proptest::prelude::*;
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use ratatui::buffer::Buffer;
use ratatui::crossterm::event::{
    Event, KeyCode, KeyEvent, KeyModifiers, MouseButton, MouseEvent, MouseEventKind,
};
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

    /// Press a key this often, with the screen drawn in between as always.
    fn tap(&mut self, code: KeyCode, times: usize) {
        for _ in 0..times {
            self.buffer();
            self.press(code);
        }
    }

    fn mouse(&mut self, kind: MouseEventKind, column: usize, row: usize) {
        self.buffer();
        self.app.handle(Event::Mouse(MouseEvent {
            kind,
            column: column as u16,
            row: row as u16,
            modifiers: KeyModifiers::NONE,
        }));
    }

    /// Hold the title of a panel and move it, without letting go yet.
    fn drag(&mut self, panel: &str, column: usize, row: usize) {
        let (x, y) = self.find(&format!(" {panel} ─"));
        self.mouse(MouseEventKind::Down(MouseButton::Left), x, y);
        self.mouse(MouseEventKind::Drag(MouseButton::Left), x - 1, y);
        self.mouse(MouseEventKind::Drag(MouseButton::Left), column, row);
    }

    fn drop(&mut self, column: usize, row: usize) {
        self.mouse(MouseEventKind::Up(MouseButton::Left), column, row);
    }

    /// Move the mouse from one place to another with the button held.
    fn pull(&mut self, from: (usize, usize), to: (usize, usize)) {
        self.mouse(MouseEventKind::Down(MouseButton::Left), from.0, from.1);
        self.mouse(MouseEventKind::Drag(MouseButton::Left), to.0, to.1);
    }

    /// The row of a panel's title.
    fn row_of(&mut self, panel: &str) -> usize {
        self.find(&format!(" {panel}")).1
    }

    /// Where the first line between columns is.
    fn border(&mut self) -> usize {
        let top = self.rows()[0].clone();
        top.chars().position(|c| c == '│').unwrap()
    }

    fn shift(&mut self, code: KeyCode) {
        self.buffer();
        let key = KeyEvent::new(code, KeyModifiers::SHIFT);
        self.app.handle(Event::Key(key));
    }

    /// The titles on each row that has any.
    fn titles(&mut self) -> Vec<Vec<String>> {
        let rows = self.rows().into_iter().map(|row| {
            let parts = row.split('│').filter(|part| part.ends_with(" ────"));
            let names = parts.map(|part| part.trim_matches(['─', ' ']).to_owned());
            names.collect::<Vec<_>>()
        });
        rows.filter(|names| !names.is_empty()).collect()
    }

    fn click(&mut self, column: usize, row: usize) {
        self.mouse(MouseEventKind::Down(MouseButton::Left), column, row);
        self.mouse(MouseEventKind::Up(MouseButton::Left), column, row);
    }

    /// The column and row where some text starts.
    fn find(&mut self, text: &str) -> (usize, usize) {
        let rows = self.rows();
        let found = rows.iter().enumerate().find_map(|(y, row)| {
            let start = row.find(text)?;
            Some((row[..start].chars().count(), y))
        });
        found.unwrap_or_else(|| panic!("no {text:?} in\n{}", rows.join("\n")))
    }

    fn click_on(&mut self, text: &str) {
        let (column, row) = self.find(text);
        self.click(column, row);
    }

    /// Everything drawn as selected.
    fn selected(&mut self) -> String {
        let buffer = self.buffer();
        let cells = buffer.content.iter();
        cells
            .filter(|cell| cell.modifier.contains(Modifier::REVERSED))
            .map(|cell| cell.symbol())
            .collect()
    }

    fn breakpoints(&self) -> Vec<u64> {
        let breakpoints = &self.app.session.engine.breakpoints;
        breakpoints.iter().copied().collect()
    }

    fn reg(&self, name: &str) -> u64 {
        common::reg(&self.app.session, name)
    }

    fn paste(&mut self, text: &str) {
        self.app.handle(Event::Paste(text.to_owned()));
        self.app.catch_up(Duration::from_secs(10));
    }

    fn panels(&mut self) -> Vec<String> {
        let rows = self.rows();
        let titles = rows.iter().filter(|row| row.ends_with(" ────"));
        titles
            .map(|row| {
                row.trim_matches(['─', ' '])
                    .split(',')
                    .next()
                    .unwrap()
                    .to_owned()
            })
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
            screen.press(KeyCode::F(3)); // To another layout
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

// ----- Selecting and changing things -----------------------------------------

/// Where a flag is in the register panel, which may have others beside it.
fn find_flag(screen: &mut Screen, label: &str) -> (usize, usize) {
    let register = screen.app.session.engine.arch().flag_register;
    let (left, top) = screen.find(&format!("${}: 0x", register.to_lowercase()));
    let rows = screen.rows();
    let found = rows.iter().enumerate().skip(top).find_map(|(y, row)| {
        let panel = row.chars().skip(left).take_while(|c| *c != '│');
        let text: String = panel.collect();
        let start = if y == top { text.find('[')? } else { 0 };
        let words = format!(" {} ", text[start..].replace(['[', ']'], " "));
        Some((left + start + words.find(&format!(" {label} "))?, y))
    });
    found.unwrap_or_else(|| panic!("no {label} in\n{}", rows.join("\n")))
}

#[test]
fn every_register_and_flag_can_be_changed_with_the_mouse() {
    for arch in ARCHES {
        let mut screen = Screen::new(session(arch), 80, 60);
        for width in [60, 80, 100, 200] {
            screen.resize(width, 60);
            change_everything(&mut screen, arch);
        }
        // With other panels to the left
        screen.resize(130, 60);
        for _ in 0..2 {
            screen.tap(KeyCode::F(3), 1);
            let (column, row) = screen.find(" registers:");
            assert!(column > 50 && row == 0, "{}", screen.text());
            change_everything(&mut screen, arch);
        }
    }
}

fn change_everything(screen: &mut Screen, arch: &str) {
    let machine = screen.app.session.engine.arch();
    let flag_register = machine.flag_register;
    for register in machine.registers.iter().filter(|r| r.in_panel) {
        let name = register.short_name();
        if name == flag_register || ["pc", "rip", "eip", "zero"].contains(&name) {
            continue;
        }
        let text = screen.text();
        let mut labels = (1..=4).map(|n| format!("${name:<n$}: 0x"));
        let label = labels.find(|label| text.contains(label.as_str()));
        let label = label.unwrap_or_else(|| panic!("{arch}: {name}\n{text}"));
        let before = screen.app.session.engine.registers();
        screen.click_on(&label);
        assert!(screen.selected().starts_with(&label), "{arch} {name}");
        screen.click_on(&label);
        screen.enter("0x1234 + 1");
        assert_eq!(screen.reg(name), 0x1235, "{arch} {name}\n{}", screen.text());

        // Nothing else changed, apart from other names for the same register
        let after = screen.app.session.engine.registers();
        let changes = machine.registers.iter().zip(before.iter().zip(&after));
        for (other, _) in changes.filter(|(_, (a, b))| a != b) {
            assert!(
                other.name == register.name || !other.in_panel,
                "{arch}: {name} changed {}",
                other.name
            );
        }
        ok(&mut screen.app.session, &format!("set_reg {name} 0"));
    }
    for flag in machine.flags.iter().filter(|flag| !flag.rare) {
        let is_set = |screen: &Screen| screen.app.session.engine.flags() >> flag.bit & 1 == 1;
        let before = is_set(screen);
        let label = match before {
            true => flag.label.to_uppercase(),
            false => flag.label.to_owned(),
        };
        let (column, row) = find_flag(screen, &label);
        screen.click(column, row);
        assert_eq!(screen.selected(), label, "{arch}");
        screen.click(column, row);
        assert_ne!(is_set(screen), before, "{arch} {label}");
    }
}

#[test]
fn keys_reach_every_register_and_flag() {
    for arch in ARCHES {
        // So small that not all of them fit at once
        let mut screen = Screen::new(session(arch), 60, 18);
        screen.tap(KeyCode::Tab, 1);
        let mut seen = vec![screen.selected()];
        loop {
            screen.tap(KeyCode::Right, 1);
            let selected = screen.selected();
            assert!(!selected.is_empty(), "{arch}\n{}", screen.text());
            if seen.last() == Some(&selected) {
                break;
            }
            seen.push(selected);
        }
        let machine = screen.app.session.engine.arch();
        let registers = machine.registers.iter().filter(|r| r.in_panel).count();
        let has_flags = machine
            .registers
            .iter()
            .any(|r| r.in_panel && r.name == machine.flag_register);
        let flags = machine.flags.iter().filter(|flag| !flag.rare).count();
        assert_eq!(
            seen.len(),
            registers + flags + usize::from(!has_flags),
            "{arch} {seen:?}"
        );
        for _ in 1..seen.len() {
            screen.tap(KeyCode::Left, 1);
        }
        assert_eq!(screen.selected(), seen[0], "{arch}");
        screen.tap(KeyCode::Down, 60);
        screen.tap(KeyCode::Up, 60);
        assert_eq!(screen.selected(), seen[0], "{arch}");
    }
}

#[test]
fn the_instruction_pointer_and_flags_can_be_entered() {
    for arch in ARCHES {
        let mut screen = Screen::new(session(arch), 80, 60);
        let machine = screen.app.session.engine.arch();
        let (start, flags) = (machine.code_base, machine.flag_register);
        let ip = machine.registers.iter().find(|r| r.id == machine.ip);
        screen.click_on(&format!("${}", ip.unwrap().short_name()));
        screen.press(KeyCode::Enter);
        screen.enter(&format!("{start:#x} + 0x40"));
        assert_eq!(screen.app.session.engine.ip(), start + 0x40, "{arch}");
        let digits = machine.word_size * 2;
        let current = format!("→ 0x{:0digits$x}", start + 0x40);
        assert!(screen.text().contains(&current), "{arch} {}", screen.text());

        let bit = 1 << machine.flags[0].bit;
        let value = screen.app.session.engine.flags() ^ bit;
        screen.click_on(&format!("${}: ", flags.to_lowercase()));
        screen.press(KeyCode::Enter);
        screen.enter(&format!("{value:#x}"));
        assert_eq!(screen.app.session.engine.flags(), value, "{arch}");
    }
}

#[test]
fn a_rare_flag_can_be_switched_back_on() {
    let mut screen = Screen::new(session("x64"), 80, 40);
    screen.enter("set_reg rflags 0x200002");
    screen.click_on("ID]");
    screen.press(KeyCode::Char(' '));
    assert_eq!(
        (screen.reg("rflags"), screen.selected()),
        (2, "id".to_owned())
    );
    screen.press(KeyCode::Enter);
    assert_eq!(screen.reg("rflags"), 0x200002);
    screen.press(KeyCode::Enter);
    screen.press(KeyCode::Esc);
    assert!(!screen.text().contains(" id]"));
}

#[test]
fn words_on_the_stack_can_be_changed() {
    for arch in ARCHES {
        let mut screen = Screen::new(session(arch), 80, 50);
        let engine = &screen.app.session.engine;
        let (sp, size) = (engine.sp(), engine.arch().word_size);
        let word = |screen: &Screen, address| {
            let engine = &screen.app.session.engine;
            engine
                .arch()
                .word(&engine.read_memory(address, size).unwrap())
        };
        screen.tap(KeyCode::Tab, 2);
        screen.tap(KeyCode::Down, 1);
        screen.tap(KeyCode::Enter, 1);
        screen.enter("0x123456");
        let next = sp + size as u64;
        assert_eq!(word(&screen, next), 0x12_3456, "{arch}");
        assert_eq!(
            (word(&screen, sp), word(&screen, next + size as u64)),
            (0, 0)
        );

        // Still selected, and with the old value to start from
        screen.tap(KeyCode::Enter, 1);
        screen.tap(KeyCode::Left, 1);
        screen.enter("0");
        assert_eq!(word(&screen, next), 0x123_4506, "{arch}");
        screen.tap(KeyCode::Enter, 1);
        screen.enter("-1");
        assert_eq!(word(&screen, next), u64::MAX >> (64 - size * 8), "{arch}");
    }
}

#[test]
fn the_stack_panel_moves_through_memory_and_back() {
    let mut screen = Screen::new(session("x64"), 80, 50);
    screen.tap(KeyCode::Tab, 2);
    screen.tap(KeyCode::Up, 2);
    let text = screen.text();
    assert!(text.contains("stack [back to $rsp] ────"), "{text}");
    assert!(text.contains("0x00007fff0007fff0│-0x0010: 0x"), "{text}");
    assert!(screen.selected().starts_with("0x00007fff0007fff0"));
    screen.tap(KeyCode::PageDown, 3);
    assert!(
        screen.selected().starts_with("0x00007fff00080098"),
        "{}",
        screen.selected()
    );
    screen.tap(KeyCode::Home, 1);
    assert!(screen.selected().starts_with("0x00007fff00080000"));
    assert!(screen.text().contains(" stack ────"));

    // It follows the stack pointer until it is moved
    screen.enter("push 0x55");
    assert_eq!(screen.selected(), "");
    assert!(
        screen
            .text()
            .contains("0x00007fff0007fff8│+0x0000: 0x0000000000000055  ← $rsp")
    );
    let (column, row) = screen.find("0x00007fff0007fff8│");
    screen.mouse(MouseEventKind::ScrollUp, column, row);
    screen.enter("push 0x66");
    assert!(
        screen.text().contains("0x00007fff0007ffe0│-0x0010: 0x"),
        "{}",
        screen.text()
    );
    screen.click_on("[back to $rsp]");
    assert!(
        screen
            .text()
            .contains("0x00007fff0007fff0│+0x0000: 0x0000000000000066  ← $rsp")
    );

    // It stops at the ends of the region
    screen.enter("set_reg rsp 0x7ffffffffff0");
    screen.tap(KeyCode::Tab, 1);
    screen.tap(KeyCode::Esc, 1);
    screen.enter("set_reg rsp 0x7fff00000008");
    screen.tap(KeyCode::Tab, 2);
    screen.tap(KeyCode::PageUp, 2);
    assert!(screen.selected().starts_with("0x00007fff00000000"));
    screen.tap(KeyCode::Esc, 1);
    screen.enter("set_reg rsp 0x7fff000ffff0");
    screen.tap(KeyCode::Tab, 2);
    screen.tap(KeyCode::Home, 1);
    screen.tap(KeyCode::PageDown, 2);
    assert!(screen.selected().starts_with("0x00007fff000ffff8"));
}

#[test]
fn addresses_can_be_entered_and_followed() {
    let mut screen = Screen::new(session("x64"), 80, 50);
    screen.enter("set_mem 0x10000010 0x4847464544434241 8");
    screen.enter("set_reg rbx 0x10000010");

    // What a register points to
    screen.click_on("$rbx");
    screen.control('g');
    screen.tap(KeyCode::Enter, 1);
    let text = screen.text();
    assert!(text.contains(" data [back to $rsp] ────"), "{text}");
    assert!(
        text.contains("0x0000000010000010│+0x0000: 0x4847464544434241"),
        "{text}"
    );

    // An expression, from the prompt. Code shows up in the code panel
    screen.tap(KeyCode::Esc, 1);
    screen.write("unfinished");
    screen.control('g');
    screen.enter("$rip + 0x20");
    assert!(screen.selected().starts_with("0x0000000000400020"));
    assert!(screen.text().contains("code:x64 [back to $rip] ────"));
    assert!(screen.text().contains("opasm:x64 ➤ unfinished"));

    // A mistake can be corrected
    screen.control('g');
    screen.enter("0x99");
    let text = screen.text();
    assert!(text.contains("error: There is no memory at 0x99"), "{text}");
    assert!(text.contains("go to address ➤ 0x99"), "{text}");
    screen.tap(KeyCode::Backspace, 4);
    screen.enter("0x400030");
    assert!(screen.selected().starts_with("0x0000000000400030"));
    screen.tap(KeyCode::Backspace, 1);
    assert!(screen.selected().starts_with("0x0000000000400000"));
    assert!(screen.text().contains(" code:x64 ────"));
}

#[test]
fn breakpoints_can_be_toggled_anywhere_in_the_code() {
    let mut x64 = session("x64");
    common::place(&mut x64, &["nop"; 40]);
    let mut screen = Screen::new(x64, 80, 50);
    screen.tap(KeyCode::Tab, 3);
    assert!(screen.selected().starts_with("0x0000000000400000"));
    screen.tap(KeyCode::Down, 20);
    screen.tap(KeyCode::F(2), 1);
    assert_eq!(screen.breakpoints(), [0x400014]);
    assert!(screen.text().contains("●  0x0000000000400014"));
    screen.tap(KeyCode::Down, 1);
    screen.tap(KeyCode::Enter, 1);
    assert_eq!(screen.breakpoints(), [0x400014, 0x400015]);
    screen.tap(KeyCode::Char(' '), 1);
    assert_eq!(screen.breakpoints(), [0x400014]);

    // Next to a line at once, on a line only with the second click
    let (column, row) = screen.find("0x0000000000400010");
    screen.click(column - 3, row);
    assert_eq!(screen.breakpoints(), [0x400010, 0x400014]);
    screen.click(column - 3, row);
    assert_eq!(screen.breakpoints(), [0x400014]);
    screen.click(column + 30, row + 1);
    assert_eq!(screen.breakpoints(), [0x400014]);
    screen.click(column + 30, row + 1);
    assert_eq!(screen.breakpoints(), [0x400011, 0x400014]);

    // Away with the wheel, and back with a click on the title
    screen.mouse(MouseEventKind::ScrollDown, column, row);
    assert!(!screen.text().contains("→ 0x0000000000400000"));
    screen.click_on("code:x64 [back to $rip]");
    assert!(screen.selected().starts_with("0x0000000000400000"));
    assert!(screen.text().contains(" code:x64 ────"));
    screen.mouse(MouseEventKind::ScrollDown, column, row);

    // The panel goes back to the program when that goes on
    screen.tap(KeyCode::F(7), 1);
    assert!(screen.selected().starts_with("0x0000000000400001"));
    assert!(screen.text().contains(" code:x64 ────"));
    screen.tap(KeyCode::Esc, 1);
    screen.press(KeyCode::F(2)); // At the instruction pointer, as before
    assert_eq!(screen.breakpoints(), [0x400001, 0x400011, 0x400014]);
}

#[test]
fn code_scrolls_the_same_way_up_and_down() {
    for arch in ARCHES {
        let mut machine = session(arch);
        if arch == "x64" {
            // Instructions of many lengths, in no particular order
            let choices = [
                "nop",
                "push rax",
                "mov rax, 0x1122334455667788",
                "add rax, rbx",
                "mov ecx, 5",
                "lea rdi, [rsp+rcx*8+0x1234]",
                "imul rbx, rbx, 2",
                "movaps xmm1, xmm2",
                "mov qword ptr [rax+0x7f], 0x1000",
                "ret",
                "xor r9, r9",
                "cmp byte ptr [rdi], 0",
            ];
            let mut seed = 1usize;
            let lines = (0..300).map(|_| {
                seed = (seed * 1_103_515_245 + 12_345) % (1 << 31);
                choices[(seed >> 16) % choices.len()]
            });
            let lines: Vec<_> = lines.collect();
            common::place(&mut machine, &lines);
        }
        let mut screen = Screen::new(machine, 80, 50);
        screen.tap(KeyCode::Tab, 3);
        let mut seen = Vec::new();
        for _ in 0..250 {
            seen.push(screen.selected());
            screen.tap(KeyCode::Down, 1);
        }
        for line in seen.iter().rev() {
            screen.tap(KeyCode::Up, 1);
            assert_eq!(screen.selected()[..20], line[..20], "{arch}");
        }
        screen.tap(KeyCode::PageDown, 10);
        screen.tap(KeyCode::PageUp, 10);
        assert_eq!(screen.selected()[..20], seen[0][..20], "{arch}");
    }
}

#[test]
fn bytes_never_hide_a_part_of_an_instruction() {
    let mut machine = session("x64");
    let lines = ["xor rcx, rcx", "mov rax, 0x1122334455667788"];
    common::place(&mut machine, &lines);
    let mut screen = Screen::new(machine, 100, 50);
    assert!(
        screen
            .text()
            .contains("  48 31 c9                       xor rcx, rcx")
    );
    for width in 60..100 {
        screen.resize(width, 50);
        let text = screen.text();
        assert!(text.contains("  xor rcx, rcx\n"), "{width}\n{text}");
        assert!(
            text.contains("  movabs rax, 0x1122334455667788\n"),
            "{width}\n{text}"
        );
        // Either all of them or none
        let has_bytes = width >= 3 + 18 + 3 + 30 + 30;
        assert_eq!(text.contains("  48 31 c9 "), has_bytes, "{width}\n{text}");
    }

    // They come back once the long one is out of sight, and a list in the output has them
    // anyway, because it continues on the next row
    screen.resize(70, 50);
    screen.enter("disasm 0x400000 2");
    assert!(screen.text().contains("48 31 c9"));
    screen.enter("reset");
    screen.enter("xor rcx, rcx");
    assert!(screen.text().contains("  48 31 c9  xor rcx, rcx"));
}

#[test]
fn watched_bytes_can_be_changed() {
    let mut screen = Screen::new(session("arm64"), 80, 60);
    screen.enter("watch $sp 12");
    screen.enter("watch $sp+8 100"); // They overlap
    let sp = screen.app.session.engine.sp();
    let byte = |screen: &Screen, address| {
        let engine = &screen.app.session.engine;
        engine.read_memory(address, 1).unwrap()[0]
    };
    screen.tap(KeyCode::BackTab, 1);
    screen.tap(KeyCode::Right, 3);
    screen.tap(KeyCode::Enter, 1);
    screen.enter("0x41");
    assert_eq!(byte(&screen, sp + 3), 0x41);
    assert_eq!(screen.selected(), "41");
    assert!(screen.text().contains("|...A....|"));

    // Down through the rest of the first one and into the second, to its end
    screen.tap(KeyCode::Down, 2);
    screen.tap(KeyCode::Enter, 1);
    screen.enter("-1");
    assert_eq!(byte(&screen, sp + 8 + 3), 0xFF);
    screen.tap(KeyCode::Down, 50);
    screen.tap(KeyCode::Right, 50);
    screen.tap(KeyCode::Enter, 1);
    screen.enter("0x100");
    assert!(
        screen
            .text()
            .contains("error: 0x100 does not fit in 1 byte")
    );
    screen.control('u');
    screen.enter("7");
    assert_eq!(byte(&screen, sp + 8 + 99), 7);

    screen.tap(KeyCode::Esc, 1);
    screen.enter("unwatch $sp");
    screen.enter("unwatch $sp+8");
    assert_eq!(screen.panels().len(), 4);
    screen.tap(KeyCode::BackTab, 1); // Not to a panel that is gone
    assert!(
        screen.selected().starts_with("0x0000000000400000"),
        "{}",
        screen.selected()
    );
}

#[test]
fn typing_always_returns_to_the_prompt() {
    let mut screen = Screen::new(session("x64"), 80, 40);
    for tabs in 1..=3 {
        screen.tap(KeyCode::Tab, tabs);
        assert!(!screen.selected().is_empty());
        screen.enter("mov rax, 5");
        assert_eq!((screen.reg("rax"), screen.selected()), (5, String::new()));
        screen.tap(KeyCode::Tab, tabs);
        screen.paste("mov rax, 6\n");
        assert_eq!((screen.reg("rax"), screen.selected()), (6, String::new()));
    }
    // Around once in both directions, and out with each of the keys for it
    for (key, times) in [(KeyCode::Tab, 4), (KeyCode::BackTab, 4)] {
        screen.tap(key, times);
        assert_eq!(screen.selected(), "");
    }
    screen.tap(KeyCode::Tab, 1);
    screen.control('c');
    assert_eq!(screen.selected(), "");
    screen.click_on("$rax");
    screen.click_on("opasm:x64 ➤");
    assert_eq!(screen.selected(), "");

    // Giving up on a value changes nothing
    for leave in [KeyCode::Esc, KeyCode::Enter] {
        screen.click_on("$rax");
        screen.press(KeyCode::Enter);
        screen.control('u');
        screen.press(leave);
        assert_eq!(screen.reg("rax"), 6);
        assert!(screen.selected().starts_with("$rax"));
    }
    screen.press(KeyCode::Enter);
    screen.click_on("$rbx");
    assert!(screen.selected().starts_with("$rbx"));
    assert!(screen.text().contains("opasm:x64 ➤"));
}

#[test]
fn the_wheel_scrolls_the_output() {
    let mut screen = Screen::new(session("x64"), 80, 24);
    screen.enter("help");
    screen.mouse(MouseEventKind::ScrollUp, 5, 10);
    assert!(screen.text().contains("output, 3 more below"));
    screen.mouse(MouseEventKind::ScrollDown, 5, 10);
    assert!(screen.text().contains(" output ────"));
}

#[test]
fn clicks_are_ignored_while_running() {
    let mut x64 = session("x64");
    common::place(&mut x64, &["x: inc rax; jmp x"]);
    let mut screen = Screen::new(x64, 80, 40);
    screen.write("run 0xffffffffffff");
    screen.press(KeyCode::Enter);
    screen.app.work(Duration::from_millis(5));
    screen.click_on("$rbx");
    screen.click_on("$rbx");
    screen.control('c');
    screen.app.catch_up(Duration::from_secs(1));
    assert_eq!(screen.selected(), "");
}

// ----- Arranging panels ------------------------------------------------------

#[test]
fn panels_can_be_dragged() {
    let mut screen = Screen::new(session("x64"), 120, 50);
    let start = [["registers:x64"], ["stack"], ["code:x64"], ["output"]];
    assert_eq!(screen.titles(), start);
    let before = screen.text();

    // Next to another one
    screen.drag("stack", 110, 5);
    assert!(
        screen
            .text()
            .contains("stack goes to the right of registers")
    );
    screen.drop(110, 5);
    let beside: [&[&str]; 3] = [&["registers:x64", "stack"], &["code:x64"], &["output"]];
    assert_eq!(screen.titles(), beside, "{}", screen.text());

    // Back below it
    let (_, code) = screen.find(" code:x64 ─");
    screen.drag("stack", 60, code + 1);
    assert!(screen.text().contains("stack goes above code"));
    screen.drop(60, code + 1);
    assert_eq!(screen.titles(), start);
    screen.tap(KeyCode::Esc, 1);
    assert_eq!(screen.text(), before);

    // The output too, beside everything
    screen.drag("output", 0, 20);
    assert!(
        screen
            .text()
            .contains("output goes to the left of everything")
    );
    screen.drop(0, 20);
    assert_eq!(screen.titles()[0], ["output", "registers:x64"]);
    screen.enter("mov rax, 5");
    assert!(screen.text().contains("Executed: mov rax, 5"));
    assert!(screen.find("Executed: mov").0 == 0);

    // Not onto itself, not after Esc, and not without moving
    let titles = screen.titles();
    let (column, row) = screen.find(" code:x64 ─");
    screen.drag("code:x64", column, row + 1);
    screen.drop(column, row + 1);
    screen.drag("code:x64", 0, 10);
    screen.press(KeyCode::Esc);
    screen.drop(0, 10);
    assert_eq!(screen.titles(), titles);
    screen.click_on(" code:x64 ─");
    assert_eq!(screen.titles(), titles);
    assert!(screen.selected().starts_with("0x0000000000400007"));
}

#[test]
fn a_drop_is_shown_before_it_happens() {
    let mut screen = Screen::new(session("x64"), 120, 50);
    let lit = |screen: &mut Screen| {
        let buffer = screen.buffer();
        let cells = buffer.content.iter().enumerate();
        let lit = cells.filter(|(_, cell)| cell.bg == Color::Blue);
        let places: Vec<_> = lit.map(|(i, _)| (i % 120, i / 120)).collect();
        (places.first().copied(), places.last().copied())
    };
    assert_eq!(lit(&mut screen), (None, None));
    let (_, output) = screen.find(" output ─");
    let (_, code) = screen.find(" code:x64 ─");
    screen.drag("stack", 5, code + 2);
    assert_eq!(lit(&mut screen), (Some((0, code)), Some((59, output - 1))));
    screen.drag("stack", 119, 3);
    assert_eq!(lit(&mut screen), (Some((60, 0)), Some((119, 48))));
    screen.drop(119, 3);
    assert_eq!(lit(&mut screen), (None, None));
}

#[test]
fn panels_can_be_moved_with_keys() {
    let mut screen = Screen::new(session("x64"), 120, 50);
    let before = screen.text();
    screen.tap(KeyCode::Tab, 3);
    screen.shift(KeyCode::Up);
    assert_eq!(
        screen.titles()[..3],
        [["registers:x64"], ["code:x64"], ["stack"]]
    );
    screen.shift(KeyCode::Right);
    assert_eq!(screen.titles()[0], ["registers:x64", "code:x64"]);
    assert!(screen.selected().starts_with("0x0000000000400000"));

    // Tab follows the new order
    screen.tap(KeyCode::Tab, 1);
    assert!(screen.selected().starts_with("0x00007fff00080000"));

    // The output, from the prompt. What was typed stays
    screen.tap(KeyCode::Esc, 1);
    screen.write("mov");
    screen.shift(KeyCode::Up);
    assert_eq!(screen.titles()[1..], [["output"], ["stack"]]);
    assert!(screen.text().contains("opasm:x64 ➤ mov"));

    // Back to the start, which is the next one after any own layout
    screen.control('c');
    screen.press(KeyCode::F(3));
    assert_eq!(screen.text(), before);
    screen.tap(KeyCode::F(3), 3);
    assert_eq!(screen.text(), before);
}

#[test]
fn the_layout_survives_everything_else() {
    let mut screen = Screen::new(session("x64"), 130, 50);
    screen.press(KeyCode::F(3));
    assert_eq!(screen.titles()[1], ["stack"]);
    screen.enter("watch $rsp 64");
    assert_eq!(screen.titles()[1], ["stack", "watch"]);
    // Output is made to fit
    assert_eq!(screen.app.session.width, 130);
    screen.press(KeyCode::F(3));
    screen.buffer();
    assert!((40..90).contains(&screen.app.session.width));
    screen.enter("help");
    assert_eq!(
        screen.titles()[0],
        ["code:x64", "registers:x64"],
        "{}",
        screen.text()
    );
    screen.enter("arch arm64");
    assert_eq!(screen.titles()[0], ["code:arm64", "registers:arm64"]);
    screen.enter("toggle_display");
    assert_eq!(screen.titles(), [["output"]]);
    screen.tap(KeyCode::F(3), 1);
    screen.tap(KeyCode::F(4), 1);
    screen.enter("toggle_display");
    assert_eq!(screen.titles()[0], ["code:arm64", "registers:arm64"]);

    // Panels only make way for each other when they have to
    screen.resize(106, 50);
    screen.tap(KeyCode::F(3), 1);
    screen.enter("arch x64");
    screen.drag("stack", 103, 3);
    screen.drop(103, 3);
    screen.drag("code:x64", 105, 3);
    screen.drop(105, 3);
    assert_eq!(screen.titles()[0], ["registers:x64", "stack", "code:x64"]);
    screen.tap(KeyCode::F(3), 3);
    screen.enter("arch arm64");

    // Without room side by side, they go below each other. That is only worth a
    // warning right after changing the layout
    screen.buffer();
    screen.resize(50, 60);
    assert!(screen.titles().iter().all(|names| names.len() == 1));
    assert!(!screen.text().contains("warning"), "{}", screen.text());
    screen.tap(KeyCode::F(3), 2);
    assert!(
        screen.text().contains("warning: Too narrow"),
        "{}",
        screen.text()
    );
    screen.tap(KeyCode::F(3), 1);
    screen.resize(130, 50);
    assert_eq!(screen.titles()[0], ["code:arm64", "registers:arm64"]);
}

#[test]
fn the_prompt_works_in_a_column_on_the_right() {
    let mut screen = Screen::new(session("x64"), 130, 40);
    screen.drag("output", 129, 20);
    screen.drop(129, 20);
    let (left, row) = screen.find("opasm:x64 ➤");
    assert!(left > 40, "{}", screen.text());
    let start = left + "opasm:x64 ➤ ".chars().count();
    let cursor = |screen: &mut Screen| {
        screen.buffer();
        let at = screen.terminal.get_cursor_position().unwrap();
        (usize::from(at.x), usize::from(at.y))
    };
    assert_eq!(cursor(&mut screen), (start, row));
    screen.write("nop");
    assert_eq!(cursor(&mut screen), (start + 3, row));

    // A long line scrolls within the panel
    screen.write(&"Z".repeat(200));
    assert_eq!(cursor(&mut screen), (129, row));
    let text = screen.rows()[row].clone();
    assert!(text.chars().take(left).all(|c| c != 'Z'), "{text}");
    screen.control('c');

    // Values are entered there too, and a panel in the same row can be clicked
    screen.click_on("$rbx: 0x");
    screen.click_on("$rbx: 0x");
    let (x, y) = cursor(&mut screen);
    assert!(x > left && y >= row, "{x} {y}\n{}", screen.text());
    screen.enter("0x77");
    assert_eq!(screen.reg("rbx"), 0x77);
    let (_, prompt) = screen.find("opasm:x64 ➤");
    let beside: String = screen.rows()[prompt].chars().take(18).collect();
    screen.click(0, prompt);
    assert!(screen.selected().starts_with(&beside), "{beside}");
}

#[test]
fn panels_on_the_right_work_with_the_mouse() {
    for (panel, text) in [
        ("code:x64", "0x0000000000400002"),
        ("stack", "0x00007fff00080008"),
        ("watch", "0x00007fff00080010"),
    ] {
        let mut screen = Screen::new(session("x64"), 130, 50);
        screen.enter("watch $rsp 64");
        screen.drag(panel, 129, 20);
        screen.drop(129, 20);
        let (left, top) = screen.find(&format!(" {panel} ─"));
        assert!(left > 60 && top == 0, "{panel}\n{}", screen.text());
        let rows = screen.rows();
        let start = rows[0].chars().position(|c| c == '│').unwrap() + 1;
        let found = rows.iter().enumerate().find_map(|(y, row)| {
            let right: String = row.chars().skip(start).collect();
            let at = right.find(text)?;
            Some((start + right[..at].chars().count(), y))
        });
        let (x, y) = found.unwrap_or_else(|| panic!("{panel}\n{}", screen.text()));
        match panel {
            "code:x64" => {
                screen.click(x - 2, y); // Left of the address
                assert_eq!(screen.breakpoints(), [0x400002]);
                screen.click(x - 2, y);
                assert!(screen.breakpoints().is_empty());
            }
            "stack" => {
                screen.click(x, y);
                screen.click(x, y);
                screen.enter("0x1234");
                let engine = &screen.app.session.engine;
                assert_eq!(
                    engine.read_memory(0x7fff_0008_0008, 2).unwrap(),
                    [0x34, 0x12]
                );
            }
            _ => {
                let first = x + text.len() + 2;
                screen.click(first, y);
                screen.click(first, y);
                screen.enter("0xAB");
                let engine = &screen.app.session.engine;
                assert_eq!(engine.read_memory(0x7fff_0008_0010, 1).unwrap(), [0xAB]);
            }
        }
        if panel != "watch" {
            let before = screen.text();
            screen.mouse(MouseEventKind::ScrollDown, x, y);
            assert_ne!(screen.text(), before, "{panel}");
            screen.mouse(MouseEventKind::ScrollUp, x, y);
        }
    }
}

#[test]
fn a_layout_that_fits_gives_no_warning() {
    let mut screen = Screen::new(session("x64"), 130, 50);
    for _ in 0..2 {
        for _ in 0..3 {
            screen.tap(KeyCode::F(3), 1);
            assert!(!screen.text().contains("Too narrow"), "{}", screen.text());
            assert!(!screen.text().contains("Too narrow"), "{}", screen.text());
        }
        screen.enter("watch $rsp 64");
    }
}

#[test]
fn values_are_whole_side_by_side() {
    for arch in ARCHES {
        for width in [80, 100, 130, 200] {
            let mut screen = Screen::new(session(arch), width, 60);
            let digits = screen.app.session.engine.arch().word_size * 2;
            let sp = screen.app.session.engine.sp();
            let engine = &mut screen.app.session.engine;
            let value = 0xFEDC_BA98_7654_3210u64 & (u64::MAX >> (64 - digits * 4));
            let (low, high) = (value.to_le_bytes(), value.to_be_bytes());
            let size = digits / 2;
            let bytes = if engine.arch().little_endian {
                &low[..size]
            } else {
                &high[8 - size..]
            };
            engine.write_memory(sp, bytes).unwrap();
            for _ in 0..2 {
                screen.tap(KeyCode::F(3), 1);
                let text = screen.text();
                assert!(
                    text.contains(&format!(": 0x{value:0digits$x}")),
                    "{arch} {width}\n{text}"
                );
                let ip = format!("→ 0x{:0digits$x}  ", screen.app.session.engine.ip());
                assert!(text.contains(&ip), "{arch} {width}\n{text}");
            }
        }
    }
}

#[test]
fn the_narrowest_stack_still_shows_whole_values() {
    for arch in ARCHES {
        let mut screen = Screen::new(session(arch), 200, 50);
        screen.drag("stack", 190, 3);
        screen.drop(190, 3);
        let border = screen.border();
        screen.pull((border, 3), (199, 3));
        screen.drop(199, 3);
        assert!(screen.border() > border);
        let digits = screen.app.session.engine.arch().word_size * 2;
        let sp = screen.app.session.engine.sp();
        let first = format!("│0x{sp:0digits$x}: 0x{:0digits$x}…", 0);
        let text = screen.text();
        assert!(text.contains(&first), "{arch}\n{text}");
    }
}

#[test]
fn lines_below_each_other_can_be_dragged() {
    let mut screen = Screen::new(session("x64"), 100, 50);
    let names = ["registers:x64", "stack", "code:x64", "output"];
    let rows = |screen: &mut Screen| names.map(|name| screen.row_of(name));
    let before = screen.text();
    let [_, stack, code, output] = rows(&mut screen);

    // It follows the mouse, and the panels that it is not between stay the same
    screen.pull((10, output), (12, output + 5));
    assert!(screen.text().contains("Move the line to change the sizes"));
    assert_eq!(rows(&mut screen), [0, stack, code, output + 5]);
    screen.mouse(MouseEventKind::Drag(MouseButton::Left), 3, output - 3);
    assert_eq!(rows(&mut screen), [0, stack, code, output - 3]);
    screen.drop(3, output - 3);
    assert_eq!(rows(&mut screen), [0, stack, code, output - 3]);

    // Not so far that a panel has nothing left to show
    screen.pull((10, code), (10, 0));
    assert_eq!(rows(&mut screen), [0, stack, stack + 2, output - 3]);
    screen.mouse(MouseEventKind::Drag(MouseButton::Left), 10, 49);
    assert_eq!(rows(&mut screen), [0, stack, 49 - 3 - 2, 49 - 3]);

    // Esc puts it back
    screen.press(KeyCode::Esc);
    screen.drop(10, 49);
    assert_eq!(rows(&mut screen), [0, stack, code, output - 3]);

    // What is chosen stays, whatever the output is
    screen.enter("help");
    assert_eq!(rows(&mut screen), [0, stack, code, output - 3]);

    // All of them get more in a larger terminal, and the same again in this one
    screen.resize(100, 100);
    let [_, large_stack, large_code, large_output] = rows(&mut screen);
    assert!(large_stack > stack && large_code - large_stack > code - stack);
    assert!(large_output - large_code > output - 3 - code && large_output < 70);
    screen.resize(100, 50);
    assert_eq!(rows(&mut screen), [0, stack, code, output - 3]);

    // Without being moved it is still a title to click, and F3 makes sizes automatic
    screen.click(10, code);
    assert!(screen.selected().starts_with("0x0000000000400000"));
    screen.tap(KeyCode::Esc, 1);
    screen.press(KeyCode::F(3));
    screen.control('c');
    screen.enter("toggle_display");
    screen.enter("toggle_display");
    assert_eq!(
        rows(&mut screen),
        [0, stack, code, output],
        "{before}\n{}",
        screen.text()
    );

    // The topmost panel has no line above it, so it is moved
    screen.pull((10, 0), (50, code + 1));
    assert!(screen.text().contains("registers goes above code"));
    screen.press(KeyCode::Esc);
}

#[test]
fn a_line_pushes_the_panels_that_have_nothing_left_to_give() {
    let mut screen = Screen::new(session("x64"), 100, 50);
    screen.enter("watch $rsp");
    let names = ["stack", "code:x64", "watch", "output"];
    let rows = |screen: &mut Screen| names.map(|name| screen.row_of(name));
    let [stack, code, watch, output] = rows(&mut screen);
    assert_eq!(output, watch + 2);

    // There is only one row of watched memory, so the code gives some
    screen.pull((10, output), (10, output - 4));
    assert_eq!(rows(&mut screen), [stack, code, watch - 4, output - 4]);
    assert!(screen.text().contains("0x00007fff00080000  00 00"));
    // Then the stack, but not the registers, which show no more than they need
    screen.mouse(MouseEventKind::Drag(MouseButton::Left), 10, 0);
    let pushed = [stack, stack + 2, stack + 4, stack + 6];
    assert_eq!(rows(&mut screen), pushed);
    assert!(!screen.text().contains("more below"));
    // They all return when the line does
    screen.mouse(MouseEventKind::Drag(MouseButton::Left), 10, output);
    assert_eq!(rows(&mut screen), [stack, code, watch, output]);
    screen.drop(10, output);

    // In the other direction too
    screen.pull((10, code), (10, 49));
    assert_eq!(rows(&mut screen), [stack, 49 - 3 - 4, 49 - 3 - 2, 49 - 3]);
    screen.press(KeyCode::Esc);
    assert_eq!(rows(&mut screen), [stack, code, watch, output]);

    // With keys, the current panel grows at the cost of the output, but does not push
    // when it has nothing left to give itself
    screen.tap(KeyCode::BackTab, 2);
    assert!(screen.selected().starts_with("0x0000000000400000"));
    screen.tap(KeyCode::Char('+'), 3);
    assert_eq!(rows(&mut screen), [stack, code, watch + 3, output + 3]);
    screen.tap(KeyCode::Char('-'), 40);
    assert_eq!(rows(&mut screen), [stack, code, code + 2, output + 3]);

    // Columns do the same
    let mut screen = Screen::new(session("x64"), 200, 50);
    screen.drag("stack", 190, 3);
    screen.drop(190, 3);
    screen.drag("code:x64", 190, 3);
    screen.drop(190, 3);
    assert_eq!(screen.titles()[0], ["registers:x64", "stack", "code:x64"]);
    let top = screen.rows()[0].clone();
    let last = top.chars().count() - top.chars().rev().position(|c| c == '│').unwrap() - 1;
    screen.pull((last, 3), (0, 3));
    screen.drop(0, 3);
    let widths: Vec<_> = screen.rows()[0]
        .split('│')
        .map(|part| part.chars().count())
        .collect();
    assert_eq!(widths, [24, 39, 200 - 24 - 39 - 2]);
}

#[test]
fn registers_without_enough_rows_do_not_take_those_of_others() {
    // Room for two columns of registers, until the stack gets wider
    let mut screen = Screen::new(session("x64"), 120, 28);
    screen.enter("watch $rsp 64");
    screen.drag("stack", 0, 10);
    screen.drop(0, 10);
    let code = screen.row_of("code:x64");
    let watch = screen.row_of("watch");
    screen.pull((80, watch), (80, watch - 1));
    screen.drop(80, watch - 1);
    assert_eq!(screen.row_of("code:x64"), code);
    let border = screen.border();
    screen.pull((border, 3), (border + 16, 3));
    screen.drop(border + 16, 3);
    assert!(screen.text().contains("registers:x64, "));

    let rows =
        |screen: &mut Screen| ["code:x64", "watch", "output"].map(|name| screen.row_of(name));
    let [code, watch, output] = rows(&mut screen);
    screen.pull((80, watch), (80, watch + 1));
    let text = screen.text();
    assert_eq!(rows(&mut screen), [code, watch + 1, output], "{text}");
    screen.drop(80, watch + 1);
    assert_eq!(rows(&mut screen), [code, watch + 1, output]);
}

#[test]
fn registers_and_watched_memory_keep_the_rows_they_need() {
    let check = |screen: &mut Screen| {
        let text = screen.text();
        assert!(!text.contains("more below"), "{text}");
    };
    for (layout, panel) in [(0, "code"), (1, "output")] {
        let mut screen = Screen::new(session("x64"), 100, 60);
        screen.tap(KeyCode::F(3), layout);
        let row = screen.row_of(panel);
        screen.pull((5, row), (5, row - 2));
        screen.drop(5, row - 2);
        assert_eq!(screen.row_of(panel), row - 2);

        // All of them can be seen, whatever the architecture
        for arch in ARCHES {
            screen.enter(&format!("arch {arch}"));
            check(&mut screen);
            screen.enter("help");
            check(&mut screen);
        }
        if layout > 0 {
            continue; // The line would be next to watched memory
        }
        screen.enter("arch x64");
        screen.enter("watch $rsp 32");
        check(&mut screen);
        screen.enter("watch $rip 64");
        check(&mut screen);
        assert!(
            screen.text().contains("0x0000000000400030  "),
            "{}",
            screen.text()
        );
    }

    // Unless the line is next to them
    let mut screen = Screen::new(session("x64"), 100, 60);
    let stack = screen.row_of("stack");
    screen.pull((5, stack), (5, 5));
    screen.drop(5, 5);
    assert!(screen.text().contains(" more below ────"));
    screen.enter("arch arm64");
    assert_eq!(screen.row_of("stack"), 5);
}

#[test]
fn lines_between_columns_can_be_dragged() {
    let mut screen = Screen::new(session("x64"), 140, 50);
    screen.press(KeyCode::F(3));
    let before = screen.text();
    let start = screen.border();
    for column in [start + 7, start - 4, start + 1] {
        screen.pull((start, 4), (column, 9));
        assert_eq!(screen.border(), column);
        screen.press(KeyCode::Esc);
        assert_eq!(screen.border(), start);
    }
    assert_eq!(screen.text(), before);

    // Values stay whole
    screen.pull((start, 0), (139, 0));
    screen.drop(139, 0);
    assert_eq!(screen.border(), 140 - 1 - 24);
    assert!(screen.text().contains("│$rax: 0x0000000000000000"));
    screen.pull((115, 2), (0, 2));
    screen.drop(0, 2);
    assert_eq!(screen.border(), 40);
    assert!(
        screen
            .text()
            .contains(" → 0x0000000000400000  add byte ptr")
    );

    // They scale with the terminal, and stack if it is too narrow
    screen.resize(200, 50);
    assert!((50..70).contains(&screen.border()));
    screen.resize(60, 50);
    assert!(screen.titles().iter().all(|names| names.len() == 1));
    let output = screen.row_of("output");
    screen.pull((5, output), (5, output - 2));
    assert!(screen.text().contains("output goes"), "{}", screen.text());
    screen.press(KeyCode::Esc);
    screen.resize(140, 50);
    assert_eq!(screen.border(), 40);

    // A click on it does nothing
    let text = screen.text();
    screen.click(40, 3);
    assert_eq!(screen.text(), text);
}

#[test]
fn panels_can_be_resized_with_keys() {
    let mut screen = Screen::new(session("x64"), 140, 50);
    screen.press(KeyCode::F(3));
    screen.tap(KeyCode::Tab, 1); // Code, to the left of the registers
    let (border, stack) = (screen.border(), screen.row_of("stack"));
    let output = screen.row_of("output");
    screen.tap(KeyCode::Char('>'), 3);
    assert_eq!(screen.border(), border + 6);
    screen.tap(KeyCode::Char('<'), 4);
    assert_eq!(screen.border(), border - 2);
    screen.tap(KeyCode::Char('>'), 1);
    screen.tap(KeyCode::Char('+'), 2);
    assert_eq!(screen.row_of("stack"), stack + 2);
    screen.tap(KeyCode::Char('-'), 3);
    assert_eq!(screen.row_of("stack"), stack - 1);
    screen.tap(KeyCode::Char('='), 1); // The same key as +
    assert_eq!(screen.row_of("stack"), stack);
    assert_eq!(screen.row_of("output"), output);

    // The registers are the last in their row, and take from the one before
    screen.tap(KeyCode::Tab, 1);
    screen.tap(KeyCode::Char('>'), 1);
    assert_eq!(screen.border(), border - 2);

    // The stack has nothing beside it
    screen.tap(KeyCode::Tab, 1);
    let before = screen.text();
    screen.tap(KeyCode::Char('>'), 2);
    assert_eq!(screen.text(), before);

    // At the prompt they are only letters, and a zoomed panel has its size
    screen.tap(KeyCode::F(4), 1);
    let before = screen.text();
    screen.tap(KeyCode::Char('-'), 2);
    assert_eq!(screen.text(), before);
    screen.tap(KeyCode::F(4), 1);
    screen.tap(KeyCode::Esc, 1);
    screen.write("+-<>=");
    assert!(screen.text().contains("opasm:x64 ➤ +-<>="));
}

#[test]
fn panels_without_room_stay_away_until_there_is_some() {
    let mut screen = Screen::new(session("x64"), 80, 22);
    let shown = |screen: &mut Screen| screen.titles().concat().join(" ");
    let before = shown(&mut screen);
    assert_eq!(before, "registers:x64 code:x64 output");
    let output = screen.row_of("output");
    for row in [output - 1, output + 3] {
        let from = screen.row_of("output");
        screen.pull((5, from), (5, row));
        screen.drop(5, row);
        assert_eq!(screen.row_of("output"), row);
        assert_eq!(shown(&mut screen), before, "{}", screen.text());
    }

    // It is there while it is used
    screen.tap(KeyCode::Tab, 1);
    screen.tap(KeyCode::Tab, 1);
    assert!(shown(&mut screen).contains("stack"), "{}", screen.text());
    screen.tap(KeyCode::Esc, 1);
    assert_eq!(shown(&mut screen), before);

    // And always in a larger terminal, as is memory that is watched later
    screen.resize(80, 40);
    assert!(shown(&mut screen).contains("stack"), "{}", screen.text());
    screen.enter("watch $rsp 32");
    assert!(shown(&mut screen).contains("watch"), "{}", screen.text());
    assert!(screen.text().contains("opasm:x64 ➤"));
}

#[test]
fn the_layout_is_remembered() {
    let folder = tempfile::tempdir().unwrap();
    let path = folder.path().join("opasm/layout.json");
    let start = || {
        let mut screen = Screen::new(session("x64"), 140, 50);
        screen.app.remember_layout(path.clone());
        screen
    };
    let mut screen = start();
    let usual = screen.text();
    assert!(!path.exists()); // Nothing has changed

    // Moved with the mouse, and resized with the mouse and keys
    screen.drag("stack", 135, 3);
    screen.drop(135, 3);
    assert_eq!(start().text(), screen.text());
    let border = screen.border();
    screen.pull((border, 3), (border + 9, 3));
    assert_ne!(start().border(), border + 9); // Not until it is released
    screen.drop(border + 9, 3);
    assert_eq!(start().text(), screen.text());
    screen.tap(KeyCode::Tab, 1);
    screen.tap(KeyCode::Char('>'), 1);
    screen.tap(KeyCode::Esc, 1);
    assert_eq!(screen.border(), border + 11);
    assert_eq!(start().text(), screen.text());

    // A panel that is zoomed or being moved is not part of it
    screen.tap(KeyCode::F(4), 1);
    assert_eq!(start().text(), {
        screen.tap(KeyCode::F(4), 1);
        screen.text()
    });
    screen.drag("output", 70, 20);
    assert_eq!(start().border(), border + 11);

    // A terminal that is too narrow says so, and leaves it as it is
    let mut narrow = Screen::new(session("x64"), 50, 60);
    narrow.app.remember_layout(path.clone());
    narrow.buffer();
    assert!(narrow.text().contains("warning: Too narrow"));
    assert_eq!(start().border(), border + 11);

    // Back to the usual one
    let mut screen = start();
    screen.tap(KeyCode::F(3), 2);
    assert_eq!(screen.text(), usual);
    assert_eq!(start().text(), usual);
}

#[test]
fn problems_with_the_layout_file_are_only_warnings() {
    let folder = tempfile::tempdir().unwrap();
    let path = folder.path().join("layout.json");
    std::fs::write(&path, "{\"split\":").unwrap();
    let mut screen = Screen::new(session("x64"), 140, 50);
    screen.app.remember_layout(path.clone());
    assert!(
        screen
            .text()
            .contains("warning: Cannot read the layout from '")
    );
    assert_eq!(screen.titles().len(), 4);
    screen.press(KeyCode::F(3));
    let mut next = Screen::new(session("x64"), 140, 50);
    next.app.remember_layout(path);
    assert!(!next.text().contains("warning"));
    assert_eq!(next.titles(), screen.titles());

    // A file in place of a folder
    let file = folder.path().join("file");
    std::fs::write(&file, "").unwrap();
    let mut screen = Screen::new(session("x64"), 200, 50);
    screen.app.remember_layout(file.join("layout.json"));
    screen.tap(KeyCode::F(3), 3);
    let text = screen.text();
    assert_eq!(
        text.matches("warning: Cannot save the layout to '").count(),
        1,
        "{text}"
    );
    screen.enter("mov rax, 5");
    assert_eq!(screen.reg("rax"), 5);
}

#[test]
fn a_panel_can_be_zoomed() {
    let mut x64 = session("x64");
    common::place(&mut x64, &["nop"; 60]);
    let mut screen = Screen::new(x64, 80, 50);
    let before = screen.text();
    let nops = |screen: &mut Screen| screen.text().matches(" 90  nop").count();
    assert_eq!(nops(&mut screen), 9);

    // With the key, and with a second click on the title
    screen.tap(KeyCode::Tab, 3);
    screen.press(KeyCode::F(4));
    assert_eq!(screen.titles(), [["code:x64, zoomed"], ["output"]]);
    assert!(nops(&mut screen) > 35, "{}", screen.text());
    screen.press(KeyCode::F(4));
    screen.press(KeyCode::Esc);
    assert_eq!(screen.text(), before);
    screen.click_on(" code:x64 ─");
    assert_eq!(screen.titles().len(), 4);
    screen.click_on(" code:x64 ─");
    assert_eq!(screen.titles(), [["code:x64, zoomed"], ["output"]]);

    // Everything works as usual, and commands can be seen
    screen.tap(KeyCode::PageDown, 1);
    assert!(
        screen.selected().starts_with("0x000000000040002a"),
        "{}",
        screen.selected()
    );
    screen.enter("mov rax, 5");
    assert_eq!(screen.titles(), [["code:x64, zoomed"], ["output"]]);
    assert!(screen.text().contains("Executed: mov rax, 5"));

    // The zoom goes along to other panels
    screen.tap(KeyCode::Tab, 1);
    assert_eq!(screen.titles()[0], ["registers:x64, zoomed"]);
    screen.control('g');
    screen.enter("$rsp");
    assert_eq!(screen.titles()[0], ["stack [back to $rsp], zoomed"]);
    screen.click_on(" stack [back");
    screen.click_on(" stack, zoomed");
    assert_eq!(screen.titles().len(), 4);

    // The output can have everything
    screen.tap(KeyCode::Esc, 1);
    screen.press(KeyCode::F(4));
    assert_eq!(screen.titles(), [["output, zoomed"]]);
    screen.click_on(" output, zoomed");
    assert_eq!(screen.titles().len(), 4);

    // All of watched memory fits
    screen.enter("watch $rip 280");
    let rows = |screen: &mut Screen| screen.text().matches("  |").count();
    assert_eq!(rows(&mut screen), 12);
    screen.tap(KeyCode::BackTab, 1);
    screen.press(KeyCode::F(4));
    assert_eq!(rows(&mut screen), 35);
}

fn event() -> impl Strategy<Value = Event> {
    let key = prop_oneof![
        Just(KeyCode::Up),
        Just(KeyCode::Down),
        Just(KeyCode::Left),
        Just(KeyCode::Right),
        Just(KeyCode::PageUp),
        Just(KeyCode::PageDown),
        Just(KeyCode::Home),
        Just(KeyCode::End),
        Just(KeyCode::Tab),
        Just(KeyCode::BackTab),
        Just(KeyCode::Enter),
        Just(KeyCode::Esc),
        Just(KeyCode::Backspace),
        Just(KeyCode::F(2)),
        Just(KeyCode::F(3)),
        Just(KeyCode::F(4)),
        Just(KeyCode::F(7)),
        Just(KeyCode::Char(' ')),
        Just(KeyCode::Char('7')),
        Just(KeyCode::Char('f')),
        Just(KeyCode::Char('-')),
        Just(KeyCode::Char('+')),
        Just(KeyCode::Char('<')),
        Just(KeyCode::Char('>')),
    ];
    let control = prop_oneof![Just('g'), Just('u'), Just('c')];
    let mouse = prop_oneof![
        4 => Just(MouseEventKind::Down(MouseButton::Left)),
        3 => Just(MouseEventKind::Drag(MouseButton::Left)),
        3 => Just(MouseEventKind::Up(MouseButton::Left)),
        1 => Just(MouseEventKind::ScrollUp),
        1 => Just(MouseEventKind::ScrollDown),
    ];
    let arrow = prop_oneof![
        Just(KeyCode::Up),
        Just(KeyCode::Down),
        Just(KeyCode::Left),
        Just(KeyCode::Right),
    ];
    let press = |code, modifiers| Event::Key(KeyEvent::new(code, modifiers));
    prop_oneof![
        6 => key.prop_map(move |code| press(code, KeyModifiers::NONE)),
        2 => arrow.prop_map(move |code| press(code, KeyModifiers::SHIFT)),
        1 => control.prop_map(move |c| press(KeyCode::Char(c), KeyModifiers::CONTROL)),
        5 => (mouse, 0..140u16, 0..45u16).prop_map(|(kind, column, row)| {
            Event::Mouse(MouseEvent { kind, column, row, modifiers: KeyModifiers::NONE })
        }),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(60))]

    /// No mix of keys and clicks ends the interface, at any size.
    #[test]
    fn odd_events_never_panic(
        arch in 0..ARCHES.len(),
        sizes in prop::collection::vec((0..140u16, 0..45u16), 1..4),
        events in prop::collection::vec(event(), 0..80),
    ) {
        let mut machine = session(ARCHES[arch]);
        let ip = machine.engine.ip();
        ok(&mut machine, &format!("watch {ip} 40"));
        let mut screen = Screen::new(machine, 80, 30);
        for (i, event) in events.into_iter().enumerate() {
            if i % 25 == 0 {
                let (width, height) = sizes[i / 25 % sizes.len()];
                screen.resize(width, height);
            }
            screen.buffer();
            screen.app.handle(event);
            screen.app.catch_up(Duration::from_millis(50));
        }
        screen.buffer();
    }
}
