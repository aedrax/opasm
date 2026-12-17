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

    fn click(&mut self, column: usize, row: usize) {
        self.mouse(MouseEventKind::Down(MouseButton::Left), column, row);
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

#[test]
fn every_register_and_flag_can_be_changed_with_the_mouse() {
    for arch in ARCHES {
        let mut screen = Screen::new(session(arch), 80, 60);
        let machine = screen.app.session.engine.arch();
        let flag_register = machine.flag_register;
        for width in [60, 80, 100, 200] {
            screen.resize(width, 60);
            for register in machine.registers.iter().filter(|r| r.in_panel) {
                let name = register.short_name();
                if name == flag_register || ["pc", "rip", "eip", "zero"].contains(&name) {
                    continue;
                }
                let longest = if machine.name.starts_with("ppc") {
                    3
                } else {
                    1
                };
                let label = (longest..=4)
                    .map(|n| format!("${name:<n$}: 0x"))
                    .find(|label| screen.text().contains(label.as_str()));
                let label = label.unwrap_or_else(|| panic!("{arch}: {name}"));
                let before = screen.app.session.engine.registers();
                screen.click_on(&label);
                assert!(screen.selected().starts_with(&label), "{arch} {name}");
                screen.click_on(&label);
                let value = 0x1230 + u64::from(width);
                screen.enter(&format!("{value:#x} + 1"));
                assert_eq!(
                    screen.reg(name),
                    value + 1,
                    "{arch} {name}\n{}",
                    screen.text()
                );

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
                let digits = machine.word_size * 2;
                let restored = format!("set_reg {name} {:#0digits$x}", 0);
                ok(&mut screen.app.session, &restored);
            }
            for flag in machine.flags.iter().filter(|flag| !flag.rare) {
                let find = |screen: &mut Screen| {
                    let set = screen.app.session.engine.flags() >> flag.bit & 1 == 1;
                    let label = if set {
                        flag.label.to_uppercase()
                    } else {
                        flag.label.to_owned()
                    };
                    (set, label)
                };
                let (before, label) = find(&mut screen);
                let (_, row) = screen.find(&format!("${}", flag_register.to_lowercase()));
                let words = screen.rows()[row..].to_vec();
                let (row, column) = words
                    .iter()
                    .enumerate()
                    .find_map(|(i, words)| {
                        let start = if i == 0 { words.find('[')? } else { 0 };
                        let text = words[start..].replace(['[', ']'], " ") + " ";
                        let found = text.find(&format!(" {label} ")).map(|at| at + 1);
                        let found = found.or(text.starts_with(&format!("{label} ")).then_some(0));
                        Some((row + i, start + found?))
                    })
                    .unwrap_or_else(|| panic!("{arch} {label}: {words:?}"));
                screen.click(column, row);
                assert_eq!(screen.selected(), label, "{arch}");
                screen.click(column, row);
                assert_ne!(find(&mut screen).0, before, "{arch} {label}");
            }
        }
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
        Just(KeyCode::F(7)),
        Just(KeyCode::Char(' ')),
        Just(KeyCode::Char('7')),
        Just(KeyCode::Char('f')),
        Just(KeyCode::Char('-')),
    ];
    let control = prop_oneof![Just('g'), Just('u'), Just('c')];
    let mouse = prop_oneof![
        4 => Just(MouseEventKind::Down(MouseButton::Left)),
        1 => Just(MouseEventKind::ScrollUp),
        1 => Just(MouseEventKind::ScrollDown),
    ];
    let press = |code, modifiers| Event::Key(KeyEvent::new(code, modifiers));
    prop_oneof![
        6 => key.prop_map(move |code| press(code, KeyModifiers::NONE)),
        1 => control.prop_map(move |c| press(KeyCode::Char(c), KeyModifiers::CONTROL)),
        3 => (mouse, 0..90u16, 0..45u16).prop_map(|(kind, column, row)| {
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
        sizes in prop::collection::vec((0..90u16, 0..45u16), 1..4),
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
