//! A session: one machine and the commands that work on it.

use std::fs;
use std::time::{Duration, Instant};

use num_bigint::BigInt;
use num_traits::ToPrimitive;

use crate::arch::Arch;
use crate::calc;
use crate::engine::{Engine, LineRun, Region};
use crate::error::{Error, Result};
use crate::source::split_statements;
use crate::text::{Line, Style};
use crate::{state, view};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// Waiting for the next command.
    Ready,
    /// Still executing. Call `poll` to go on.
    Busy,
    Quit,
}

pub struct Command {
    pub name: &'static str,
    pub aliases: &'static [&'static str],
    pub arguments: &'static str,
    pub help: &'static str,
    run: fn(&mut Session, &[&str]) -> Result<()>,
}

macro_rules! commands {
    ($($name:literal $aliases:expr, $arguments:literal, $help:literal, $run:expr;)*) => {
        &[$(Command { name: $name, aliases: &$aliases, arguments: $arguments, help: $help, run: $run }),*]
    };
}

/// All commands in alphabetical order. None of them may be named like an
/// instruction of any architecture, which is why there is no "b" for breakpoint.
pub const COMMANDS: &[Command] = commands! {
    "?" ["calc", "calculate"], "<expr>", "Evaluate an expression, such as $rsp + 0x10", Session::calculate;
    "arch" [], "[name]", "Show or switch architecture", Session::switch_arch;
    "assemble" ["asm"], "<instruction>", "Assemble and execute", Session::assemble;
    "breakpoint" ["bp"], "<addr>", "Add a breakpoint", Session::add_breakpoint;
    "clear_bp" [], "<addr>", "Remove a breakpoint", Session::clear_breakpoint;
    "disasm" [], "[addr] [count]", "Disassemble", Session::disassemble;
    "dump_asm" [], "<file>", "Write the executed instructions to a file", Session::dump_asm;
    "dump_mem" [], "<file> <addr> <size>", "Write memory to a file", Session::dump_memory;
    "endian" [], "", "Show the byte order", Session::show_endian;
    "fregs" [], "", "Show floating-point and vector registers", Session::show_float_registers;
    "help" [], "", "Show this list", Session::help;
    "list_bp" [], "", "List breakpoints", Session::list_breakpoints;
    "load" [], "<file>", "Restore a saved session", Session::load;
    "load_asm" [], "<file> [addr]", "Assemble a file into memory", Session::load_asm;
    "load_bin" [], "<file> [addr]", "Load raw bytes into memory", Session::load_binary;
    "memory" ["mem"], "<addr> [size]", "Show memory", Session::show_memory;
    "quit" ["exit"], "", "Leave opasm", Session::quit;
    "regions" [], "", "Show memory regions", Session::show_regions;
    "registers" ["reg"], "", "Show all registers and flags", Session::show_registers;
    "reset" [], "", "Start over with an empty machine", Session::reset;
    "run" [], "[count]", "Run up to 10 or count instructions, until a breakpoint", Session::run;
    "save" [], "<file>", "Save the session", Session::save;
    "set_mem" [], "<addr> <value> [size]", "Write memory, 4 bytes by default", Session::set_memory;
    "set_reg" [], "<reg> <value>", "Write a register", Session::set_register;
    "step" [], "", "Run one instruction", Session::step;
    "telescope" [], "[addr] [count]", "Show words of memory and what they point to", Session::telescope;
    "toggle_direct" [], "", "Run typed instructions without touching the program", Session::toggle_direct;
    "toggle_display" [], "", "Show or hide the panels", Session::toggle_display;
    "unwatch" [], "<addr>", "Stop watching memory", Session::unwatch;
    "watch" [], "<addr> [size]", "Keep memory in view, 16 bytes by default", Session::watch;
};

/// Find a command by its name or an alias, in any case.
pub fn find_command(name: &str) -> Option<&'static Command> {
    let name = name.to_lowercase();
    let matches = |c: &&Command| c.name == name || c.aliases.contains(&name.as_str());
    COMMANDS.iter().find(matches)
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Watch {
    pub address: u64,
    pub size: usize,
}

/// The whole machine at one moment, for finding what changed.
#[derive(PartialEq)]
struct Snapshot {
    arch: &'static str,
    registers: Vec<u64>,
    memory: Vec<(Region, Vec<u8>)>,
}

impl Snapshot {
    fn new(engine: &Engine) -> Self {
        let contents = |region: &Region| engine.read_memory(region.base, region.size as usize);
        let regions = engine.regions().iter();
        Self {
            arch: engine.arch().name,
            registers: engine.registers(),
            memory: regions
                .filter_map(|r| Some((*r, contents(r).ok()?)))
                .collect(),
        }
    }
}

/// Execution that is spread over several calls, to keep the interface alive.
enum Task {
    Run { left: u64, executed: u64 },
    Line(LineRun),
}

pub struct Session {
    pub engine: Engine,
    pub watches: Vec<Watch>,
    /// Whether the interface should show its panels.
    pub show_panels: bool,
    /// Columns that output may take up.
    pub width: usize,
    direct: bool,
    output: Vec<Line>,
    task: Option<Task>,
    /// The machine before the current command.
    before: Option<Snapshot>,
    /// The machine before the last command that changed something.
    previous: Option<Snapshot>,
    quit: bool,
}

impl Session {
    /// Start with an empty x64 machine.
    pub fn new() -> Result<Self> {
        let arch = Arch::get("x64").expect("x64 is built in");
        Ok(Self {
            engine: Engine::new(arch)?,
            watches: Vec::new(),
            show_panels: true,
            width: 100,
            direct: false,
            output: Vec::new(),
            task: None,
            before: None,
            previous: None,
            quit: false,
        })
    }

    /// Execute a command, or anything else as an instruction. The result is busy
    /// if that takes a while.
    pub fn start(&mut self, input: &str) -> Status {
        let input = input.trim();
        let words: Vec<&str> = input.split_whitespace().collect();
        let Some((name, arguments)) = words.split_first() else {
            return Status::Ready;
        };
        self.before = Some(Snapshot::new(&self.engine));
        let result = match find_command(name) {
            Some(command) => (command.run)(self, arguments),
            None => self.execute(input),
        };
        self.settle(result)
    }

    /// Go on executing for about this long.
    pub fn poll(&mut self, budget: Duration) -> Status {
        let Some(mut task) = self.task.take() else {
            return Status::Ready;
        };
        let deadline = Instant::now() + budget;
        let result = loop {
            match self.advance(&mut task) {
                Ok(false) if Instant::now() < deadline => {}
                Ok(false) => {
                    self.task = Some(task);
                    return Status::Busy;
                }
                Ok(true) => break Ok(()),
                Err(error) => break Err(error),
            }
        };
        self.report(&task, result.is_ok());
        self.settle(result)
    }

    /// Give up on what is being executed.
    pub fn cancel(&mut self) {
        if let Some(task) = self.task.take() {
            self.report(&task, false);
            self.warn("Interrupted");
            self.settle(Ok(()));
        }
    }

    /// Execute a command to the end and return what it printed.
    pub fn exec(&mut self, input: &str) -> (Status, Vec<Line>) {
        let mut status = self.start(input);
        while status == Status::Busy {
            status = self.poll(Duration::from_secs(1));
        }
        (status, self.take_output())
    }

    /// Everything printed since the last call.
    pub fn take_output(&mut self) -> Vec<Line> {
        std::mem::take(&mut self.output)
    }

    /// Whether typed instructions leave the program alone.
    pub fn is_direct(&self) -> bool {
        self.direct
    }

    /// Whether the last command that changed anything changed this register.
    pub fn is_register_changed(&self, index: usize, value: u64) -> bool {
        let previous = self.comparable();
        previous.is_some_and(|previous| previous.registers[index] != value)
    }

    /// Whether the last command that changed anything changed these bytes.
    pub fn is_memory_changed(&self, address: u64, now: &[u8]) -> bool {
        let Some(previous) = self.comparable() else {
            return false;
        };
        let mut memory = previous.memory.iter();
        let Some((region, bytes)) = memory.find(|(region, _)| region.contains(address)) else {
            return false;
        };
        let start = (address - region.base) as usize;
        let before = &bytes[start..bytes.len().min(start + now.len())];
        !now.starts_with(before)
    }

    fn comparable(&self) -> Option<&Snapshot> {
        let same = |previous: &&Snapshot| previous.arch == self.engine.arch().name;
        self.previous.as_ref().filter(same)
    }

    /// Finish a command, unless it left something to be executed.
    fn settle(&mut self, result: Result<()>) -> Status {
        if let Err(error) = result {
            self.print(Line::new(Style::Error, format!("error: {error}")));
        }
        if self.task.is_some() {
            return Status::Busy;
        }
        // Only looking at things keeps the highlights
        if self.before != Some(Snapshot::new(&self.engine)) {
            self.previous = self.before.take();
        }
        if self.quit {
            Status::Quit
        } else {
            Status::Ready
        }
    }

    fn print(&mut self, line: Line) {
        self.output.push(line);
    }

    fn info(&mut self, message: impl Into<String>) {
        self.print(Line::new(Style::Info, message));
    }

    fn warn(&mut self, message: impl std::fmt::Display) {
        self.print(Line::new(Style::Warning, format!("warning: {message}")));
    }

    // ----- Arguments ---------------------------------------------------------

    /// Evaluate an expression that may use registers.
    pub fn evaluate(&self, text: &str) -> Result<BigInt> {
        let register = |name: &str| self.engine.read_register(name).ok();
        calc::evaluate(text, &register)
    }

    /// Evaluate a number, register or expression without spaces.
    fn value(&mut self, text: &str) -> Result<BigInt> {
        let value = self
            .evaluate(text)
            .map_err(|error| Error(format!("Cannot parse value '{text}': {error}")))?;
        if text.starts_with('$') {
            self.info(format!("{text} = {value:#x}"));
        }
        Ok(value)
    }

    fn address(&mut self, text: &str) -> Result<u64> {
        let value = self.value(text)?;
        let error = || Error(format!("Not an address: {text}"));
        value.to_u64().ok_or_else(error)
    }

    /// An optional size or count.
    fn count(&mut self, text: Option<&&str>, default: usize) -> Result<usize> {
        let Some(text) = text else {
            return Ok(default);
        };
        let value = self.value(text)?;
        let error = || Error(format!("Not a valid size or count: {text}"));
        value.to_usize().ok_or_else(error)
    }

    // ----- Execution ---------------------------------------------------------

    /// Execute a line of assembly.
    fn execute(&mut self, text: &str) -> Result<()> {
        let line = self.engine.start_line(text, self.direct)?;
        self.task = Some(Task::Line(line));
        Ok(())
    }

    fn assemble(&mut self, arguments: &[&str]) -> Result<()> {
        if arguments.is_empty() {
            return usage("asm <instruction>");
        }
        self.execute(&arguments.join(" "))
    }

    fn step(&mut self, _: &[&str]) -> Result<()> {
        self.engine.step()?;
        self.info("Stepped one instruction");
        Ok(())
    }

    fn run(&mut self, arguments: &[&str]) -> Result<()> {
        let left = self.count(arguments.first(), 10)? as u64;
        self.task = Some(Task::Run { left, executed: 0 });
        Ok(())
    }

    /// Execute one instruction of a task. Returns true once it is done.
    fn advance(&mut self, task: &mut Task) -> Result<bool> {
        match task {
            Task::Line(line) => self.engine.continue_line(line),
            Task::Run { left, executed } => {
                // Ignore a breakpoint at the start, so that running again goes on
                // from the one that stopped the last run
                let stop = *executed > 0 && self.engine.breakpoints.contains(&self.engine.ip());
                if *left == 0 || stop {
                    return Ok(true);
                }
                self.engine.step()?;
                *left -= 1;
                *executed += 1;
                Ok(false)
            }
        }
    }

    /// Print what a task did, whether it is done or not.
    fn report(&mut self, task: &Task, is_done: bool) {
        match task {
            Task::Line(line) => {
                self.engine.end_line(line);
                if is_done {
                    let mode = if line.is_direct() { " (direct)" } else { "" };
                    self.info(format!("Executed{mode}: {}", line.text()));
                }
            }
            Task::Run { executed, .. } => {
                if is_done || *executed > 0 {
                    self.info(format!("Executed {executed} instructions"));
                }
                let ip = self.engine.ip();
                if is_done && *executed > 0 && self.engine.breakpoints.contains(&ip) {
                    self.info(format!("Hit breakpoint at 0x{ip:x}"));
                }
            }
        }
    }

    // ----- Looking at things -------------------------------------------------

    fn help(&mut self, _: &[&str]) -> Result<()> {
        let synopsis = |command: &Command| format!("{} {}", command.name, command.arguments);
        let longest = COMMANDS
            .iter()
            .map(|c| synopsis(c).len())
            .max()
            .unwrap_or(0);
        for command in COMMANDS {
            let arguments = format!("{:<1$}", command.arguments, longest - command.name.len());
            let line = Line::new(Style::Name, command.name)
                .add(Style::Plain, format!(" {arguments}"))
                .add(Style::Plain, command.help);
            self.print(match command.aliases {
                [] => line,
                aliases => line.add(Style::Dim, format!("  (or {})", aliases.join(", "))),
            });
        }
        self.info("Anything else is executed as an instruction.");
        Ok(())
    }

    fn show_endian(&mut self, _: &[&str]) -> Result<()> {
        let order = match self.engine.arch().little_endian {
            true => "Little-endian",
            false => "Big-endian",
        };
        self.info(format!("Current endianness: {order}"));
        Ok(())
    }

    fn show_registers(&mut self, _: &[&str]) -> Result<()> {
        let lines = view::registers(&self.engine, self.width);
        self.output.extend(lines);
        Ok(())
    }

    fn show_float_registers(&mut self, _: &[&str]) -> Result<()> {
        let lines = view::float_registers(&self.engine.float_registers());
        self.output.extend(lines);
        Ok(())
    }

    fn show_memory(&mut self, arguments: &[&str]) -> Result<()> {
        let Some(address) = arguments.first() else {
            return usage("memory <address> [size]");
        };
        let address = self.address(address)?;
        let size = self.count(arguments.get(1), 64)?;
        let data = self.engine.read_memory(address, size)?;
        let lines = view::memory(self, address, &data, self.width, None);
        self.output.extend(lines);
        Ok(())
    }

    fn telescope(&mut self, arguments: &[&str]) -> Result<()> {
        let address = match arguments.first() {
            Some(text) => self.address(text)?,
            None => self.engine.sp(),
        };
        let count = self.count(arguments.get(1), 10)?;
        self.engine
            .read_memory(address, self.engine.arch().word_size)?;
        let lines = view::telescope(self, address, count, address, self.width);
        self.output.extend(lines);
        Ok(())
    }

    fn show_regions(&mut self, _: &[&str]) -> Result<()> {
        let lines = view::regions(&self.engine);
        self.output.extend(lines);
        Ok(())
    }

    fn disassemble(&mut self, arguments: &[&str]) -> Result<()> {
        let address = match arguments.first() {
            Some(text) => self.address(text)?,
            None => self.engine.ip(),
        };
        let count = self.count(arguments.get(1), 10)?;
        let instructions = self.engine.disassemble(address, count)?;
        if instructions.is_empty() {
            self.warn(format!("No valid instruction found at 0x{address:x}"));
        }
        let lines = view::code(self, &instructions, self.width);
        self.output.extend(lines);
        Ok(())
    }

    fn calculate(&mut self, arguments: &[&str]) -> Result<()> {
        if arguments.is_empty() {
            self.info("Examples: ? 1+2*3, ? $rax+0x100, calculate $eax&0xFF");
            return usage("? <expression>");
        }
        let value = self.evaluate(&arguments.join(" "))?;
        let lines = view::calculation(&value, self.engine.arch().word_size);
        self.output.extend(lines);
        Ok(())
    }

    // ----- Changing things ---------------------------------------------------

    fn switch_arch(&mut self, arguments: &[&str]) -> Result<()> {
        let names = Arch::names().join(", ");
        let Some(name) = arguments.first() else {
            let current = self.engine.arch().name.to_uppercase();
            self.info(format!("Current architecture: {current}"));
            self.info(format!("Available: {names}"));
            return Ok(());
        };
        let name = name.to_lowercase();
        let unknown = || Error(format!("Unknown architecture: {name}. Available: {names}"));
        self.engine = Engine::new(Arch::get(&name).ok_or_else(unknown)?)?;
        self.watches.clear();
        self.info(format!("Switched to {} architecture", name.to_uppercase()));
        Ok(())
    }

    fn reset(&mut self, _: &[&str]) -> Result<()> {
        self.engine = Engine::new(self.engine.arch())?;
        self.info("CPU state reset");
        Ok(())
    }

    fn set_register(&mut self, arguments: &[&str]) -> Result<()> {
        let [name, value, ..] = arguments else {
            return usage("set_reg <register> <value>");
        };
        let value = self.value(value)?;
        self.engine.write_register(name, calc::low_bits(&value))?;
        // Read it back, because the register may be narrower than the value
        let value = self.engine.read_register(name)?;
        self.info(format!("Set {} = 0x{value:x}", name.to_uppercase()));
        Ok(())
    }

    fn set_memory(&mut self, arguments: &[&str]) -> Result<()> {
        let [address, value, ..] = arguments else {
            return usage("set_mem <address> <value> [size]");
        };
        let address = self.address(address)?;
        let value = self.value(value)?;
        let size = self.count(arguments.get(2), 4)?;
        // Make sure the size is sensible before setting aside room for it
        self.engine.read_memory(address, size)?;
        let error = || Error(format!("{value:#x} does not fit in {size} bytes"));
        let mut data = calc::to_bytes(&value, size).ok_or_else(error)?;
        if !self.engine.arch().little_endian {
            data.reverse();
        }
        self.engine.write_memory(address, &data)?;
        self.info(format!("Set memory[0x{address:x}] = {value:#x}"));
        Ok(())
    }

    fn add_breakpoint(&mut self, arguments: &[&str]) -> Result<()> {
        let Some(address) = arguments.first() else {
            return usage("bp <address>");
        };
        let address = self.address(address)?;
        self.engine.breakpoints.insert(address);
        self.info(format!("Breakpoint set at 0x{address:x}"));
        Ok(())
    }

    fn clear_breakpoint(&mut self, arguments: &[&str]) -> Result<()> {
        let Some(address) = arguments.first() else {
            return usage("clear_bp <address>");
        };
        let address = self.address(address)?;
        if !self.engine.breakpoints.remove(&address) {
            return Err(Error(format!("No breakpoint at 0x{address:x}")));
        }
        self.info(format!("Breakpoint cleared at 0x{address:x}"));
        Ok(())
    }

    fn list_breakpoints(&mut self, _: &[&str]) -> Result<()> {
        if self.engine.breakpoints.is_empty() {
            self.warn("No breakpoints set");
            return Ok(());
        }
        self.info("Breakpoints:");
        for address in self.engine.breakpoints.clone() {
            self.info(format!("  0x{address:x}"));
        }
        Ok(())
    }

    fn watch(&mut self, arguments: &[&str]) -> Result<()> {
        let Some(address) = arguments.first() else {
            return usage("watch <address> [size]");
        };
        let address = self.address(address)?;
        let size = self.count(arguments.get(1), 16)?;
        self.engine.read_memory(address, size)?;
        if size == 0 {
            return Err(Error::new("Nothing to watch in 0 bytes"));
        }
        self.watches.retain(|watch| watch.address != address);
        self.watches.push(Watch { address, size });
        self.info(format!("Watching {size} bytes at 0x{address:x}"));
        Ok(())
    }

    fn unwatch(&mut self, arguments: &[&str]) -> Result<()> {
        let Some(address) = arguments.first() else {
            return usage("unwatch <address>");
        };
        let address = self.address(address)?;
        let count = self.watches.len();
        self.watches.retain(|watch| watch.address != address);
        if self.watches.len() == count {
            return Err(Error(format!("Not watching 0x{address:x}")));
        }
        self.info(format!("Stopped watching 0x{address:x}"));
        Ok(())
    }

    fn toggle_display(&mut self, _: &[&str]) -> Result<()> {
        self.show_panels = !self.show_panels;
        let status = if self.show_panels { "shown" } else { "hidden" };
        self.info(format!("Panels {status}"));
        Ok(())
    }

    fn toggle_direct(&mut self, _: &[&str]) -> Result<()> {
        self.direct = !self.direct;
        self.info(match self.direct {
            true => "Direct mode: instructions run without being added to the program",
            false => "Normal mode: instructions are written to memory, then run",
        });
        Ok(())
    }

    fn quit(&mut self, _: &[&str]) -> Result<()> {
        self.quit = true;
        Ok(())
    }

    // ----- Files -------------------------------------------------------------

    fn save(&mut self, arguments: &[&str]) -> Result<()> {
        let Some(path) = arguments.first() else {
            return usage("save <filename>");
        };
        state::save(&self.engine, path)?;
        self.info(format!("State saved to {path}"));
        Ok(())
    }

    fn load(&mut self, arguments: &[&str]) -> Result<()> {
        let Some(path) = arguments.first() else {
            return usage("load <filename>");
        };
        let engine = state::load(path)?;
        if engine.arch().name != self.engine.arch().name {
            self.watches.clear();
        }
        self.engine = engine;
        self.info(format!("State loaded from {path}"));
        Ok(())
    }

    /// Where to load a file: the second argument, or the start of the code.
    fn target(&mut self, arguments: &[&str]) -> Result<u64> {
        match arguments.get(1) {
            Some(text) => self.address(text),
            None => Ok(self.engine.arch().code_base),
        }
    }

    fn load_asm(&mut self, arguments: &[&str]) -> Result<()> {
        let Some(path) = arguments.first() else {
            return usage("load_asm <filename> [address]");
        };
        let address = self.target(arguments)?;
        let source = fs::read_to_string(path).map_err(|error| cannot("read", path, error))?;
        let (lines, size) = self.engine.load_source(&source, address)?;
        if size == 0 {
            self.warn("No valid instructions found in file");
            return Ok(());
        }
        self.info(format!(
            "Loaded {lines} lines ({size} bytes) at 0x{address:x}"
        ));
        self.info(format!("Set instruction pointer to 0x{address:x}"));
        Ok(())
    }

    fn load_binary(&mut self, arguments: &[&str]) -> Result<()> {
        let Some(path) = arguments.first() else {
            return usage("load_bin <filename> [address]");
        };
        let address = self.target(arguments)?;
        let data = fs::read(path).map_err(|error| cannot("read", path, error))?;
        if data.is_empty() {
            self.warn("Binary file is empty");
            return Ok(());
        }
        self.engine.write_memory(address, &data)?;
        self.engine.set_ip(address);
        self.info(format!("Loaded {} bytes at 0x{address:x}", data.len()));
        self.info(format!("Set instruction pointer to 0x{address:x}"));
        Ok(())
    }

    fn dump_asm(&mut self, arguments: &[&str]) -> Result<()> {
        let Some(path) = arguments.first() else {
            return usage("dump_asm <filename>");
        };
        let name = self.engine.arch().name.to_uppercase();
        let mut text = format!("; Assembly History - {name}\n; Generated by Opasm\n\n");
        for entry in &self.engine.history {
            // load_asm reads ";" as a comment, so use separate lines
            let statements = entry.instruction.lines().flat_map(split_statements);
            text += &format!(
                "; Address: 0x{:x}\n; Machine Code: {}\n{}\n\n",
                entry.address,
                entry.machine_code,
                statements.collect::<Vec<_>>().join("\n"),
            );
        }
        fs::write(path, text).map_err(|error| cannot("write", path, error))?;
        self.info(format!("Assembly history dumped to {path}"));
        Ok(())
    }

    fn dump_memory(&mut self, arguments: &[&str]) -> Result<()> {
        let [path, address, size, ..] = arguments else {
            return usage("dump_mem <filename> <address> <size>");
        };
        let address = self.address(address)?;
        let size = self.count(Some(size), 0)?;
        let data = self.engine.read_memory(address, size)?;
        fs::write(path, data).map_err(|error| cannot("write", path, error))?;
        self.info(format!(
            "Memory dumped to {path} (0x{address:x}, {size} bytes)"
        ));
        Ok(())
    }
}

fn usage(text: &str) -> Result<()> {
    Err(Error(format!("Usage: {text}")))
}

fn cannot(action: &str, path: &str, error: std::io::Error) -> Error {
    Error(format!("Cannot {action} file '{path}': {error}"))
}
