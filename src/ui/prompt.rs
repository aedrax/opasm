//! The line being typed: editing, history and completion.

use std::path::{Path, is_separator};

use ratatui::crossterm::event::Event;
use tui_input::backend::crossterm::EventHandler;
use tui_input::{Input, InputRequest};

use crate::arch::Arch;
use crate::session::{COMMANDS, find_command};

#[derive(Default)]
pub struct Prompt {
    pub input: Input,
    history: Vec<String>,
    /// The entry of the history being looked at. Past the end, it is a new line.
    position: usize,
    /// What was typed before looking at the history.
    draft: String,
}

impl Prompt {
    /// Take the line and remember it.
    pub fn submit(&mut self) -> String {
        let line = self.input.value_and_reset();
        if !line.trim().is_empty() && self.history.last() != Some(&line) {
            self.history.push(line.clone());
        }
        self.position = self.history.len();
        line
    }

    pub fn clear(&mut self) {
        self.input.reset();
        self.position = self.history.len();
    }

    pub fn edit(&mut self, event: &Event) {
        self.input.handle_event(event);
    }

    pub fn insert(&mut self, text: &str) {
        for character in text.chars() {
            let character = if character.is_control() {
                ' '
            } else {
                character
            };
            self.input.handle(InputRequest::InsertChar(character));
        }
    }

    pub fn older(&mut self) {
        if self.position == self.history.len() {
            self.draft = self.input.value().to_owned();
        }
        self.show(self.position.saturating_sub(1));
    }

    pub fn newer(&mut self) {
        self.show((self.position + 1).min(self.history.len()));
    }

    fn show(&mut self, position: usize) {
        if position != self.position {
            self.position = position;
            let text = self.history.get(position).unwrap_or(&self.draft);
            self.input = Input::new(text.clone());
        }
    }

    /// Complete the word before the cursor as far as it is certain. Returns the
    /// choices if there are several.
    pub fn complete(&mut self, arch: &Arch) -> Vec<String> {
        let before: String = self
            .input
            .value()
            .chars()
            .take(self.input.cursor())
            .collect();
        let (typed, choices) = completions(&before, arch);
        let Some(first) = choices.first() else {
            return Vec::new();
        };
        // What all choices start with
        let common = choices
            .iter()
            .skip(1)
            .fold(first.as_str(), |common, choice| {
                let same = common.char_indices().zip(choice.chars());
                let end = same.take_while(|((_, a), b)| a == b).last();
                &common[..end.map_or(0, |((i, c), _)| i + c.len_utf8())]
            });
        let rest: String = common.chars().skip(typed.chars().count()).collect();
        self.insert(&rest);
        if choices.len() > 1 {
            return if rest.is_empty() { choices } else { Vec::new() };
        }
        if !first.ends_with('/') {
            self.insert(" ");
        }
        Vec::new()
    }
}

/// The part that can be completed, and everything that starts with it.
fn completions<'a>(before: &'a str, arch: &Arch) -> (&'a str, Vec<String>) {
    let start = before.rfind(char::is_whitespace).map_or(0, |i| i + 1);
    let (earlier, word) = before.split_at(start);
    let is_name = |text: &str| text.chars().all(|c| c.is_alphanumeric() || c == '_');
    if let Some(i) = word.rfind('$')
        && is_name(&word[i + 1..])
    {
        return pick(&word[i + 1..], register_names(arch));
    }

    let mut earlier = earlier.split_whitespace();
    let Some(name) = earlier.next() else {
        let names = COMMANDS
            .iter()
            .flat_map(|c| [&[c.name], c.aliases].concat());
        return pick(word, names.map(str::to_owned));
    };
    // What the command takes at this place
    let mut arguments = find_command(name).map_or("", |c| c.arguments).split(' ');
    match arguments.nth(earlier.count()) {
        Some("<file>") => pick(word, files(word)),
        Some("<reg>") => pick(word, register_names(arch)),
        Some("[name]") => pick(word, Arch::names().into_iter().map(str::to_owned)),
        _ => (word, Vec::new()),
    }
}

fn pick(typed: &str, choices: impl IntoIterator<Item = String>) -> (&str, Vec<String>) {
    let choices = choices
        .into_iter()
        .filter(|choice| choice.starts_with(typed));
    let mut choices: Vec<_> = choices.collect();
    choices.sort();
    choices.dedup();
    (typed, choices)
}

fn register_names(arch: &Arch) -> Vec<String> {
    let names = arch.registers.iter().flat_map(|register| register.names());
    names.map(str::to_owned).collect()
}

/// Everything in the folder that a path is about.
fn files(typed: &str) -> Vec<String> {
    let folder = typed.rfind(is_separator).map_or("", |i| &typed[..=i]);
    let path = if folder.is_empty() { "." } else { folder };
    let entries = Path::new(path).read_dir().into_iter().flatten().flatten();
    let names = entries.map(|entry| {
        let end = if entry.path().is_dir() { "/" } else { "" };
        format!("{folder}{}{end}", entry.file_name().to_string_lossy())
    });
    // Arguments end at a space, and hidden files are rarely meant
    let is_hidden_wanted = typed[folder.len()..].starts_with('.');
    let is_hidden = |name: &String| name[folder.len()..].starts_with('.');
    names
        .filter(|name| {
            !name.contains(char::is_whitespace) && (is_hidden_wanted || !is_hidden(name))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Press Tab after some text, and return the new text and the choices.
    fn complete(arch: &str, text: &str) -> (String, Vec<String>) {
        let mut prompt = Prompt::default();
        prompt.insert(text);
        let choices = prompt.complete(Arch::get(arch).unwrap());
        (prompt.input.value().to_owned(), choices)
    }

    #[test]
    fn completes_commands_registers_and_architectures() {
        for (arch, text, expected) in [
            ("x64", "tele", "telescope "),
            ("x64", "regis", "registers "),
            ("x64", "to", "toggle_di"),
            ("x64", "memory $rs", "memory $rs"),
            ("x64", "memory $rsp", "memory $rsp "),
            ("x64", "? 1+$rfl", "? 1+$rflags "),
            ("x64", "set_reg rfl", "set_reg rflags "),
            ("x64", "set_reg rax rfl", "set_reg rax rfl"),
            ("x64", "arch mi", "arch mips"),
            ("x64", "arch arm64", "arch arm64 "),
            ("x64", "mov rfl", "mov rfl"),
            ("x64", "é", "é"),
            ("mips32", "addiu $zer", "addiu $zero "),
        ] {
            assert_eq!(complete(arch, text).0, expected, "{text}");
        }
        assert_eq!(
            complete("x64", "toggle_di").1,
            ["toggle_direct", "toggle_display"]
        );
        assert_eq!(complete("x64", "memory $rs").1, ["rsi", "rsp"]);
        assert!(complete("x64", "").1.len() > COMMANDS.len());
    }

    #[test]
    fn completes_files() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_str().unwrap();
        for name in ["demo.asm", "demo.bin", ".hidden", "two words"] {
            std::fs::write(dir.path().join(name), "").unwrap();
        }
        std::fs::create_dir(dir.path().join("sub")).unwrap();
        let run = |text: &str| {
            let (text, choices) = complete("x64", &format!("load_asm {root}/{text}"));
            let choices = choices
                .iter()
                .map(|c| c.replace(root, ""))
                .collect::<Vec<_>>();
            (text.replace(root, ""), choices)
        };
        assert_eq!(run("d").0, "load_asm /demo.");
        assert_eq!(run("demo.a").0, "load_asm /demo.asm ");
        assert_eq!(run("s").0, "load_asm /sub/");
        assert_eq!(run(".h").0, "load_asm /.hidden ");
        assert_eq!(run("").1, ["/demo.asm", "/demo.bin", "/sub/"]);
        assert_eq!(run("nope/").1, [""; 0]);
    }

    #[test]
    fn history_keeps_the_line_being_typed() {
        let mut prompt = Prompt::default();
        for line in ["one", "two", "two", "  "] {
            prompt.insert(line);
            prompt.submit();
        }
        prompt.insert("draft");
        let mut seen = Vec::new();
        for _ in 0..3 {
            prompt.older();
            seen.push(prompt.input.value().to_owned());
        }
        for _ in 0..3 {
            prompt.newer();
            seen.push(prompt.input.value().to_owned());
        }
        assert_eq!(seen, ["two", "one", "one", "two", "draft", "draft"]);
    }
}
