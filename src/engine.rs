//! The emulated machine: its registers, memory and execution.

use std::collections::BTreeSet;

use capstone::{Capstone, Endian, Insn, NO_EXTRA_MODE};
use serde::{Deserialize, Serialize};
use unicorn_engine::{Prot, RegisterX86, TlbType, Unicorn, uc_error, uc_reg_read, uc_reg_write};

use crate::arch::{Arch, Family};
use crate::assembler::{AsmError, Assembler};
use crate::error::{Error, Result};
use crate::source::split_statements;

const REGION_SIZE: u64 = 0x10_0000;
/// Where the stack pointer starts within the stack region.
pub const STACK_OFFSET: u64 = 0x8_0000;
/// Direct mode runs code here, away from the program.
const DIRECT_BASE: u64 = 0x5000_0000;
const DIRECT_SIZE: u64 = 0x1000;
/// More than any instruction takes.
const MAX_INSTRUCTION: usize = 16;
/// How many instructions of this size to decode before the wanted ones.
const MIN_CONTEXT: usize = 8;

/// A disassembled instruction.
#[derive(Debug, Clone, PartialEq)]
pub struct Instruction {
    pub address: u64,
    pub bytes: Vec<u8>,
    pub mnemonic: String,
    pub operands: String,
}

impl Instruction {
    pub fn text(&self) -> String {
        format!("{} {}", self.mnemonic, self.operands)
            .trim_end()
            .to_owned()
    }

    /// A string instruction that repeats, such as "rep stosb".
    fn repeats(&self) -> bool {
        let names = ["movs", "stos", "lods", "cmps", "scas", "ins", "outs"];
        match self.mnemonic.split_once(' ') {
            Some((prefix, name)) => {
                prefix.starts_with("rep") && names.iter().any(|n| name.starts_with(n))
            }
            None => false,
        }
    }
}

impl From<&Insn<'_>> for Instruction {
    fn from(insn: &Insn) -> Self {
        Self {
            address: insn.address(),
            bytes: insn.bytes().to_vec(),
            mnemonic: insn.mnemonic().unwrap_or_default().to_owned(),
            operands: insn.op_str().unwrap_or_default().to_owned(),
        }
    }
}

/// A floating-point or vector register and the numbers it holds, lowest first.
#[derive(Debug, Clone, PartialEq)]
pub struct FloatRegister {
    pub name: String,
    /// The whole register in hex, or "empty" for an unused x87 slot.
    pub raw: String,
    pub doubles: Vec<f64>,
    pub floats: Vec<f32>,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Region {
    pub name: &'static str,
    pub base: u64,
    pub size: u64,
}

impl Region {
    pub fn contains(&self, address: u64) -> bool {
        address
            .checked_sub(self.base)
            .is_some_and(|offset| offset < self.size)
    }
}

/// Code that was typed or loaded. Also the format used in state files.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HistoryEntry {
    pub instruction: String,
    pub address: u64,
    pub machine_code: String,
    pub direct_execution: bool,
}

/// One typed line that is being executed. It may hold several instructions, and
/// even loop for a long time.
pub struct LineRun {
    instructions: Vec<Instruction>,
    entry: HistoryEntry,
    start: u64,
    end: u64,
    started: bool,
    /// Where to return to in direct mode.
    return_to: Option<u64>,
}

impl LineRun {
    pub fn text(&self) -> &str {
        &self.entry.instruction
    }

    pub fn is_direct(&self) -> bool {
        self.entry.direct_execution
    }
}

pub struct Engine {
    arch: &'static Arch,
    unicorn: Unicorn<'static, ()>,
    capstone: Capstone,
    /// Like `capstone`, but goes on after bytes that are not an instruction.
    browser: Capstone,
    assembler: Assembler,
    regions: Vec<Region>,
    pub history: Vec<HistoryEntry>,
    pub breakpoints: BTreeSet<u64>,
}

impl Engine {
    /// A machine in its initial state: empty memory, with the instruction
    /// pointer at the start of the code and the stack pointer mid-stack.
    pub fn new(arch: &'static Arch) -> Result<Self> {
        let failed = |engine: &str, why: &dyn std::fmt::Display| {
            Error(format!(
                "Failed to initialize {engine} for {}: {why}",
                arch.name
            ))
        };
        let mut unicorn = Unicorn::new(arch.uc.0, arch.uc.1).map_err(|e| failed("Unicorn", &e))?;
        if arch.flat_memory {
            unicorn
                .ctl_set_tlb_type(TlbType::VIRTUAL)
                .map_err(|e| failed("Unicorn", &e))?;
        }
        let endian = if arch.little_endian {
            Endian::Little
        } else {
            Endian::Big
        };
        let disassembler = || Capstone::new_raw(arch.cs.0, arch.cs.1, NO_EXTRA_MODE, Some(endian));
        let capstone = disassembler().map_err(|e| failed("Capstone", &e))?;
        let mut browser = disassembler().map_err(|e| failed("Capstone", &e))?;
        browser
            .set_skipdata(true)
            .map_err(|e| failed("Capstone", &e))?;
        let assembler = Assembler::new(arch.ks.0, arch.ks.1).map_err(|e| failed("Keystone", &e))?;

        let mut engine = Self {
            arch,
            unicorn,
            capstone,
            browser,
            assembler,
            regions: Vec::new(),
            history: Vec::new(),
            breakpoints: BTreeSet::new(),
        };
        for (name, base) in [
            ("code", arch.code_base),
            ("stack", arch.stack_base),
            ("data", arch.data_base),
        ] {
            engine
                .map(base, REGION_SIZE)
                .map_err(|e| failed("Unicorn", &e))?;
            engine.regions.push(Region {
                name,
                base,
                size: REGION_SIZE,
            });
        }
        engine.set_ip(arch.code_base);
        engine.write_id(arch.sp, u128::from(arch.stack_base + STACK_OFFSET));
        for &(id, bits) in &arch.startup_bits {
            engine.write_id(id, engine.read_id(id) | u128::from(bits));
        }
        Ok(engine)
    }

    pub fn arch(&self) -> &'static Arch {
        self.arch
    }

    /// The code, stack and data regions.
    pub fn regions(&self) -> &[Region] {
        &self.regions
    }

    pub fn region_of(&self, address: u64) -> Option<&Region> {
        self.regions.iter().find(|region| region.contains(address))
    }

    fn map(&mut self, base: u64, size: u64) -> std::result::Result<(), uc_error> {
        self.unicorn.mem_map(base, size, Prot::ALL)
    }

    // ----- Registers ---------------------------------------------------------

    /// Read any register as raw bits. The safe API cannot read all of them: it
    /// lacks the x87 registers, which are the mantissa with the sign and
    /// exponent above it.
    fn read_id(&self, id: i32) -> u128 {
        // Room for the widest register Unicorn has, and zero if it has none
        let mut buffer = [0u8; 64];
        unsafe { uc_reg_read(self.unicorn.get_handle(), id, buffer.as_mut_ptr().cast()) };
        u128::from_le_bytes(*buffer.first_chunk().expect("64 bytes hold 16"))
    }

    fn write_id(&mut self, id: i32, value: u128) {
        let mut buffer = [0u8; 64];
        buffer[..16].copy_from_slice(&value.to_le_bytes());
        unsafe { uc_reg_write(self.unicorn.get_handle(), id, buffer.as_ptr().cast()) };
    }

    /// The address of the next instruction to execute.
    pub fn ip(&self) -> u64 {
        self.read_id(self.arch.ip) as u64
    }

    pub fn set_ip(&mut self, address: u64) {
        self.write_id(self.arch.ip, u128::from(address));
    }

    pub fn sp(&self) -> u64 {
        self.read_id(self.arch.sp) as u64
    }

    /// Values of all general registers, in the order the architecture lists them.
    pub fn registers(&self) -> Vec<u64> {
        let registers = self.arch.registers.iter();
        registers.map(|r| self.read_id(r.id) as u64).collect()
    }

    pub fn read_register(&self, name: &str) -> Result<u64> {
        Ok(self.read_id(self.find(name)?) as u64)
    }

    pub fn write_register(&mut self, name: &str, value: u64) -> Result<()> {
        self.write_id(self.find(name)?, u128::from(value));
        Ok(())
    }

    fn find(&self, name: &str) -> Result<i32> {
        match self.arch.register(name) {
            Some(register) => Ok(register.id),
            None => Err(Error(format!(
                "Unknown register '{name}' for architecture '{}'",
                self.arch.name
            ))),
        }
    }

    /// The value of the flags register.
    pub fn flags(&self) -> u64 {
        self.read_register(self.arch.flag_register).unwrap_or(0)
    }

    // ----- Floating point ----------------------------------------------------

    /// All floating-point and vector registers, decoded.
    pub fn float_registers(&self) -> Vec<FloatRegister> {
        let size = self.arch.float_size;
        let registers = &self.arch.float_registers;
        let raw: Vec<_> = registers
            .iter()
            .map(|(_, id)| self.read_id(*id).to_le_bytes()[..size].to_vec())
            .collect();

        let mut result = match self.arch.family {
            Family::X86 => self.x87_stack(),
            _ => Vec::new(),
        };
        for (i, (name, _)) in registers.iter().enumerate() {
            let wide = match size {
                // A double takes up an even register and the one after it
                4 if i % 2 == 0 => [&raw[i][..], &raw[i + 1]].concat(),
                4 => Vec::new(),
                _ => raw[i].clone(),
            };
            result.push(FloatRegister {
                name: name.clone(),
                raw: format!("0x{}", hex(raw[i].iter().rev())),
                doubles: wide
                    .as_chunks()
                    .0
                    .iter()
                    .map(|bytes| f64::from_le_bytes(*bytes))
                    .collect(),
                floats: match self.arch.family {
                    Family::Ppc => Vec::new(), // It keeps 32-bit numbers as 64-bit ones
                    _ => {
                        let lanes = raw[i].as_chunks().0.iter();
                        lanes.map(|bytes| f32::from_le_bytes(*bytes)).collect()
                    }
                },
            });
        }
        result
    }

    /// ST0 to ST7, which are 80-bit numbers. Unicorn's own ST registers leave out
    /// the exponent, so use the physical registers and work out which one is the
    /// top of the stack.
    fn x87_stack(&self) -> Vec<FloatRegister> {
        let top = self.read_id(RegisterX86::FPSW as i32) as i32 >> 11 & 7;
        let tags = self.read_id(RegisterX86::FPTAG as i32) as i32;
        (0..8)
            .map(|i| {
                let slot = (top + i) % 8;
                let empty = tags >> (slot * 2) & 3 == 3;
                let bits = self.read_id(RegisterX86::FP0 as i32 + slot);
                FloatRegister {
                    name: format!("st{i}"),
                    raw: if empty {
                        "empty".to_owned()
                    } else {
                        format!("0x{bits:020x}")
                    },
                    doubles: if empty {
                        Vec::new()
                    } else {
                        vec![x87_to_double(bits)]
                    },
                    floats: Vec::new(),
                }
            })
            .collect()
    }

    /// Raw bits of all floating-point state that the general registers leave out.
    pub fn float_state(&self) -> Vec<(&'static str, u128)> {
        self.float_state_ids()
            .map(|(name, id)| (name, self.read_id(id)))
            .collect()
    }

    /// Restore what `float_state` returned. Unknown names are ignored.
    pub fn set_float_state(&mut self, name: &str, bits: u128) {
        if let Some((_, id)) = self.float_state_ids().find(|(known, _)| *known == name) {
            self.write_id(id, bits);
        }
    }

    fn float_state_ids(&self) -> impl Iterator<Item = (&'static str, i32)> + use<> {
        let arch = self.arch;
        let all = arch.float_registers.iter().chain(&arch.float_state);
        all.filter(|(name, _)| arch.registers.iter().all(|r| r.name != *name))
            .map(|(name, id)| (name.as_str(), *id))
    }

    // ----- Memory ------------------------------------------------------------

    pub fn read_memory(&self, address: u64, size: usize) -> Result<Vec<u8>> {
        let failed = |error| {
            let why = format!("Cannot read {size} bytes at address 0x{address:x}: {error}");
            Err(Error(why))
        };
        // Do not set aside room for more than there is
        if size as u64 > REGION_SIZE {
            return failed(uc_error::READ_UNMAPPED);
        }
        match self.unicorn.mem_read_as_vec(address, size) {
            Ok(data) => Ok(data),
            Err(error) => failed(error),
        }
    }

    pub fn write_memory(&mut self, address: u64, data: &[u8]) -> Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        self.unicorn
            .mem_write(address, data)
            // Unicorn caches translated code and would run the old bytes
            .and_then(|()| {
                self.unicorn
                    .ctl_remove_cache(address, address + data.len() as u64)
            })
            .map_err(|error| {
                Error(format!(
                    "Cannot write {} bytes at address 0x{address:x}: {error}",
                    data.len()
                ))
            })
    }

    /// Read up to `size` bytes, stopping at the end of mapped memory.
    fn read_code(&self, address: u64, size: usize) -> Result<Vec<u8>> {
        let regions = self.unicorn.mem_regions().unwrap_or_default();
        let available = regions
            .iter()
            .find(|region| (region.begin..=region.end).contains(&address))
            .map_or(size as u64, |region| region.end - address + 1);
        self.read_memory(address, size.min(available as usize))
    }

    // ----- Disassembly -------------------------------------------------------

    /// Up to `count` instructions from an address on.
    pub fn disassemble(&self, address: u64, count: usize) -> Result<Vec<Instruction>> {
        let data = self.read_code(address, count.saturating_mul(MAX_INSTRUCTION))?;
        Ok(self.decode(&data, address, count))
    }

    fn decode(&self, data: &[u8], address: u64, count: usize) -> Vec<Instruction> {
        decode(&self.capstone, data, address, count)
    }

    /// The instructions around an address, with ".byte" for what is not one.
    /// Empty if the address is not in any region.
    pub fn code_around(&self, address: u64, before: usize, after: usize) -> Vec<Instruction> {
        let Some(region) = self.region_of(address) else {
            return Vec::new();
        };
        // Where instructions start is unknown, but decoding from a wrong place
        // soon falls into step, so begin further back than necessary
        let back = match before {
            0 => 0,
            _ => (before + MIN_CONTEXT) * MAX_INSTRUCTION,
        };
        let first = address.saturating_sub(back as u64).max(region.base);
        let size = (address - first) as usize + (after + 1) * MAX_INSTRUCTION;
        let data = self.read_code(first, size).unwrap_or_default();
        for start in first..=address {
            let rest = data.get((start - first) as usize..).unwrap_or_default();
            let instructions = decode(&self.browser, rest, start, usize::MAX);
            if let Some(i) = instructions.iter().position(|insn| insn.address == address) {
                let end = instructions.len().min(i + after + 1);
                return instructions[i.saturating_sub(before)..end].to_vec();
            }
        }
        Vec::new()
    }

    // ----- Assembly ----------------------------------------------------------

    /// Assemble text for the address it will run at, which jumps and calls are
    /// encoded relative to.
    pub fn assemble(&self, text: &str, address: u64) -> Result<Vec<u8>> {
        match self.assembler.assemble(text, address) {
            Ok(code) if code.is_empty() => {
                Err(Error(format!("Failed to assemble instruction: {text}")))
            }
            Ok(code) => Ok(code),
            Err(error) => Err(Error(format!(
                "Assembly failed for '{text}': {}",
                error.message
            ))),
        }
    }

    /// Assemble a whole source file into memory and point the IP at it. Lines may
    /// use labels, and ";" starts a comment. Nothing changes if the file does not
    /// assemble.
    ///
    /// Returns the number of source lines and bytes, both 0 if there is no code.
    pub fn load_source(&mut self, source: &str, address: u64) -> Result<(usize, usize)> {
        let lines: Vec<(usize, &str)> = source
            .lines()
            .zip(1..)
            .filter_map(|(line, number)| Some((number, code_part(line)?)))
            .collect();
        let program = lines.iter().map(|(_, text)| *text).collect::<Vec<_>>();
        let program = program.join("\n");
        if program.is_empty() {
            return Ok((0, 0));
        }
        let code = self
            .assembler
            .assemble(&program, address)
            .map_err(|error| self.explain(error, &lines, address))?;
        if code.is_empty() {
            return Ok((0, 0));
        }
        self.write_memory(address, &code)?;
        self.set_ip(address);
        self.history.push(HistoryEntry {
            instruction: program,
            address,
            machine_code: hex(&code),
            direct_execution: false,
        });
        Ok((lines.len(), code.len()))
    }

    /// Find the line that broke a source file, which Keystone does not report.
    fn explain(&self, error: AsmError, lines: &[(usize, &str)], address: u64) -> Error {
        // A label defined on another line is missing here, so it proves nothing
        // unless the whole file had the same problem
        let is_bad = |result: &std::result::Result<_, AsmError>| matches!(result, Err(error) if !error.missing_symbol);
        let texts: Vec<&str> = lines.iter().map(|(_, text)| *text).collect();
        if let Ok(results) = self.assembler.assemble_each(&texts, address, is_bad)
            && let Some(((number, text), Err(bad))) = lines
                .iter()
                .zip(&results)
                .find(|(_, result)| is_bad(result))
        {
            return Error(format!("Line {number}: '{text}': {}", bad.message));
        }
        Error(format!("Assembly failed: {}", error.message))
    }

    // ----- Execution ---------------------------------------------------------

    /// Execute the instruction at the instruction pointer.
    pub fn step(&mut self) -> Result<()> {
        let ip = self.ip();
        match self.disassemble(ip, 1)?.first() {
            Some(instruction) => self.emulate_one(ip, Some(instruction)),
            None => Err(Error(format!("No valid instruction found at 0x{ip:x}"))),
        }
    }

    /// Get ready to execute a typed line, which `continue_line` then does.
    ///
    /// Normally the code is written at the instruction pointer. In direct mode it
    /// runs from a buffer elsewhere, and the instruction pointer stays put.
    pub fn start_line(&mut self, text: &str, direct: bool) -> Result<LineRun> {
        let ip = self.ip();
        let start = if direct { DIRECT_BASE } else { ip };
        let code = self.assemble(text, start)?;
        if direct {
            // Does nothing if it is there from an earlier line
            let _ = self.map(DIRECT_BASE, DIRECT_SIZE);
        }
        self.write_memory(start, &code)?;
        Ok(LineRun {
            instructions: self.decode(&code, start, usize::MAX),
            entry: HistoryEntry {
                instruction: text.to_owned(),
                address: start,
                machine_code: hex(&code),
                direct_execution: direct,
            },
            start,
            end: start + code.len() as u64,
            started: false,
            return_to: direct.then_some(ip),
        })
    }

    /// Execute the next instruction of a typed line. Returns true once control
    /// has left the line.
    ///
    /// A line may hold several instructions ("a; b", or a MIPS branch with the
    /// nop Keystone adds), so call this until it returns true, and then, or when
    /// giving up early, `end_line`.
    pub fn continue_line(&mut self, line: &mut LineRun) -> Result<bool> {
        let address = if line.started { self.ip() } else { line.start };
        line.started = true;
        let instruction = line.instructions.iter().find(|i| i.address == address);
        self.emulate_one(address, instruction)?;
        let done = line.instructions.len() <= 1 || !(line.start..line.end).contains(&self.ip());
        if done {
            self.history.push(line.entry.clone());
        }
        Ok(done)
    }

    /// Put the instruction pointer back after a line in direct mode.
    pub fn end_line(&mut self, line: &LineRun) {
        if let Some(address) = line.return_to {
            self.set_ip(address);
        }
    }

    /// Execute exactly one instruction, wherever it jumps to.
    fn emulate_one(&mut self, address: u64, instruction: Option<&Instruction>) -> Result<()> {
        // The count is what stops a jump. The end address keeps Unicorn from
        // reading ahead past the end of memory, but on MIPS stopping there would
        // leave the PC unchanged, so do without it.
        let mut end = 0;
        let mut count = 1;
        if let Some(instruction) = instruction
            && self.arch.family != Family::Mips
        {
            end = address.wrapping_add(instruction.bytes.len() as u64);
            if instruction.repeats() {
                count = 0; // Unicorn counts every repetition, so only use the end
            }
        }
        self.unicorn
            .emu_start(address, end, 0, count)
            .map_err(|error| {
                let text = error.to_string().to_uppercase();
                let access = ["UNMAPPED", "READ", "WRITE"];
                let kind = match access.iter().any(|word| text.contains(word)) {
                    true => "Memory access",
                    false => "Execution",
                };
                Error(format!("{kind} error at 0x{address:x}: {error}"))
            })
    }
}

fn decode(capstone: &Capstone, data: &[u8], address: u64, count: usize) -> Vec<Instruction> {
    match capstone.disasm_count(data, address, count) {
        Ok(instructions) => instructions.iter().map(Instruction::from).collect(),
        Err(_) => Vec::new(),
    }
}

/// The code on a source line, without its comment. None if there is none.
fn code_part(line: &str) -> Option<&str> {
    let starts_with_comment = line.trim_start().starts_with([';', '#']);
    if starts_with_comment {
        None
    } else {
        split_statements(line).first().copied()
    }
}

pub fn hex<'a>(bytes: impl IntoIterator<Item = &'a u8>) -> String {
    bytes
        .into_iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// Round an 80-bit number to a double.
fn x87_to_double(bits: u128) -> f64 {
    let mantissa = bits as u64;
    let exponent = (bits >> 64) as i32 & 0x7FFF;
    let sign = if bits >> 79 & 1 == 1 { -1.0 } else { 1.0 };
    if exponent == 0x7FFF {
        let infinite = mantissa == 1 << 63;
        return if infinite {
            sign * f64::INFINITY
        } else {
            f64::NAN
        };
    }
    // Scale in steps, because a double cannot hold the larger powers of two
    let mut number = mantissa as f64;
    let mut power = exponent - 16383 - 63;
    while power != 0 {
        let step = power.clamp(-1000, 1000);
        number *= 2f64.powi(step);
        power -= step;
    }
    sign * number
}
