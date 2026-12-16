//! The supported CPU architectures and their registers.

use std::sync::LazyLock;

use unicorn_engine::{
    Arch as UcArch, Mode as UcMode, RegisterARM as Arm, RegisterARM64 as Arm64,
    RegisterMIPS as Mips, RegisterPPC as Ppc, RegisterX86 as X86,
};

/// Architectures that share an instruction set and register names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    X86,
    Arm,
    Arm64,
    Mips,
    Ppc,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Register {
    /// Name as displayed, such as "rax" or "r2 (v0)".
    pub name: String,
    /// Unicorn's number for it.
    pub id: i32,
    /// Belongs in the panel that is always visible. Parts of other registers, and
    /// floating-point registers, do not.
    pub in_panel: bool,
}

impl Register {
    /// The names that a user may type: both "r2" and "v0" for "r2 (v0)".
    pub fn names(&self) -> impl DoubleEndedIterator<Item = &str> {
        let is_separator = |c| matches!(c, ' ' | '(' | ')');
        self.name
            .split(is_separator)
            .filter(|name| !name.is_empty())
    }

    /// The most telling of its names.
    pub fn short_name(&self) -> &str {
        self.names().next_back().unwrap_or(&self.name)
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Flag {
    pub name: &'static str,
    pub bit: u32,
    pub description: &'static str,
    /// Short lowercase word for the panel.
    pub label: &'static str,
    /// Rarely of interest, so the panel only lists it while it is set.
    pub rare: bool,
}

#[derive(Debug)]
pub struct Arch {
    pub name: &'static str,
    pub family: Family,
    pub uc: (UcArch, UcMode),
    pub cs: (capstone::Arch, capstone::Mode),
    pub ks: (keystone::Arch, keystone::Mode),
    pub little_endian: bool,
    /// Bytes in an address or general register.
    pub word_size: usize,
    pub registers: Vec<Register>,
    pub ip: i32,
    pub sp: i32,
    pub code_base: u64,
    pub stack_base: u64,
    pub data_base: u64,
    /// Skip address translation, so that every mapped address is usable as is.
    /// Without it, MIPS cannot reach its stack and PPC64 cannot even fetch its
    /// first instruction.
    pub flat_memory: bool,
    /// Bits to switch on in registers at startup, in order. Real CPUs start with
    /// floating point off and leave this to the system.
    pub startup_bits: Vec<(i32, u64)>,
    /// Floating-point and vector registers, without the x87 stack.
    pub float_registers: Vec<(String, i32)>,
    /// Bytes in each of those registers.
    pub float_size: usize,
    /// The rest of the floating-point state, such as the rounding mode. On x86
    /// and x64 this includes the x87 registers.
    pub float_state: Vec<(String, i32)>,
    pub flag_register: &'static str,
    pub flags: &'static [Flag],
}

impl Arch {
    /// Look up an architecture by its lowercase name.
    pub fn get(name: &str) -> Option<&'static Arch> {
        ARCHITECTURES.iter().find(|arch| arch.name == name)
    }

    /// Names of all architectures, in alphabetical order.
    pub fn names() -> Vec<&'static str> {
        ARCHITECTURES.iter().map(|arch| arch.name).collect()
    }

    /// Find a register by any of its names, in any case.
    pub fn register(&self, name: &str) -> Option<&Register> {
        let is_called = |known: &str| known.eq_ignore_ascii_case(name);
        self.registers
            .iter()
            .find(|register| is_called(&register.name) || register.names().any(is_called))
    }

    /// Cut a value down to the width of a register.
    pub fn truncate(&self, value: u64) -> u64 {
        if self.word_size == 8 {
            value
        } else {
            value & 0xFFFF_FFFF
        }
    }

    /// Decode a word from memory.
    pub fn word(&self, bytes: &[u8]) -> u64 {
        let add = |value: u64, byte: &u8| value << 8 | u64::from(*byte);
        if self.little_endian {
            bytes.iter().rev().fold(0, add)
        } else {
            bytes.iter().fold(0, add)
        }
    }
}

const fn flag(
    name: &'static str,
    bit: u32,
    description: &'static str,
    label: &'static str,
) -> Flag {
    Flag {
        name,
        bit,
        description,
        label,
        rare: false,
    }
}

const fn rare(
    name: &'static str,
    bit: u32,
    description: &'static str,
    label: &'static str,
) -> Flag {
    Flag {
        name,
        bit,
        description,
        label,
        rare: true,
    }
}

const X86_FLAGS: &[Flag] = &[
    flag("CF", 0, "Carry", "carry"),
    flag("PF", 2, "Parity", "parity"),
    flag("AF", 4, "Auxiliary Carry", "adjust"),
    flag("ZF", 6, "Zero", "zero"),
    flag("SF", 7, "Sign", "sign"),
    flag("TF", 8, "Trap", "trap"),
    flag("IF", 9, "Interrupt Enable", "interrupt"),
    flag("DF", 10, "Direction", "direction"),
    flag("OF", 11, "Overflow", "overflow"),
    rare("NT", 14, "Nested Task", "nested"),
    rare("MD", 15, "Mode", "mode"),
    rare("RF", 16, "Resume", "resume"),
    rare("VM", 17, "Virtual 8086", "virtual8086"),
    rare("AC", 18, "Alignment Check", "align"),
    rare("VIF", 19, "Virtual Interrupt", "vif"),
    rare("VIP", 20, "Virtual Interrupt Pending", "vip"),
    rare("ID", 21, "ID", "id"),
];

const ARM_FLAGS: &[Flag] = &[
    flag("N", 31, "Negative", "negative"),
    flag("Z", 30, "Zero", "zero"),
    flag("C", 29, "Carry", "carry"),
    flag("V", 28, "Overflow", "overflow"),
];

const MIPS_FLAGS: &[Flag] = &[
    flag("CU0", 28, "Coprocessor 0 Usable", "cu0"),
    flag("CU1", 29, "Coprocessor 1 Usable", "cu1"),
    flag("CU2", 30, "Coprocessor 2 Usable", "cu2"),
    flag("CU3", 31, "Coprocessor 3 Usable", "cu3"),
    flag("BEV", 22, "Bootstrap Exception Vector", "bev"),
    flag("TS", 21, "TLB Shutdown", "ts"),
    flag("ERL", 2, "Error Level", "erl"),
    flag("EXL", 1, "Exception Level", "exl"),
    flag("IE", 0, "Interrupt Enable", "ie"),
];

/// Field CR0, which compare instructions set by default.
const PPC_FLAGS: &[Flag] = &[
    flag("LT", 31, "Less Than", "less"),
    flag("GT", 30, "Greater Than", "greater"),
    flag("EQ", 29, "Equal", "equal"),
    flag("SO", 28, "Summary Overflow", "overflow"),
];

/// Registers for the panel.
fn main<const N: usize>(registers: [(&str, i32); N]) -> Vec<Register> {
    list(registers, true)
}

/// Registers that are only listed on request.
fn extra<const N: usize>(registers: [(&str, i32); N]) -> Vec<Register> {
    list(registers, false)
}

fn list<const N: usize>(registers: [(&str, i32); N], in_panel: bool) -> Vec<Register> {
    registers
        .into_iter()
        .map(|(name, id)| Register {
            name: name.to_owned(),
            id,
            in_panel,
        })
        .collect()
}

/// name0, name1, ... with ids that count up from `first`.
fn numbered(name: &str, first: i32, count: i32) -> Vec<(String, i32)> {
    (0..count)
        .map(|i| (format!("{name}{i}"), first + i))
        .collect()
}

fn numbered_registers(name: &str, first: i32, count: i32, in_panel: bool) -> Vec<Register> {
    numbered(name, first, count)
        .into_iter()
        .map(|(name, id)| Register { name, id, in_panel })
        .collect()
}

fn named<const N: usize>(registers: [(&str, i32); N]) -> Vec<(String, i32)> {
    registers.map(|(name, id)| (name.to_owned(), id)).to_vec()
}

fn x86_family(name: &'static str, is_64: bool, registers: Vec<Register>) -> Arch {
    let float_state = named([
        ("fpcw", X86::FPCW as i32),
        ("fpsw", X86::FPSW as i32),
        ("fptag", X86::FPTAG as i32),
        ("mxcsr", X86::MXCSR as i32),
    ]);
    Arch {
        name,
        family: Family::X86,
        uc: (
            UcArch::X86,
            if is_64 {
                UcMode::MODE_64
            } else {
                UcMode::MODE_32
            },
        ),
        cs: (
            capstone::Arch::X86,
            if is_64 {
                capstone::Mode::Mode64
            } else {
                capstone::Mode::Mode32
            },
        ),
        ks: (
            keystone::Arch::X86,
            if is_64 {
                keystone::Mode::MODE_64
            } else {
                keystone::Mode::MODE_32
            },
        ),
        little_endian: true,
        word_size: if is_64 { 8 } else { 4 },
        registers,
        ip: if is_64 { X86::RIP } else { X86::EIP } as i32,
        sp: if is_64 { X86::RSP } else { X86::ESP } as i32,
        code_base: 0x400000,
        stack_base: if is_64 { 0x7FFF_0000_0000 } else { 0x7FFF_0000 },
        data_base: 0x1000_0000,
        flat_memory: false,
        // What programs expect, as set by FNINIT: full precision and an empty x87
        // stack. Unicorn starts with zeros, which mean low precision as soon as
        // they are loaded.
        startup_bits: vec![
            (X86::FPCW as i32, 0x37F),
            (X86::FPTAG as i32, 0xFFFF),
            (X86::MXCSR as i32, 0x1F80),
        ],
        float_registers: numbered("xmm", X86::XMM0 as i32, if is_64 { 16 } else { 8 }),
        float_size: 16,
        float_state: [numbered("fp", X86::FP0 as i32, 8), float_state].concat(),
        flag_register: if is_64 { "rflags" } else { "eflags" },
        flags: X86_FLAGS,
    }
}

fn mips_family(name: &'static str, is_64: bool) -> Arch {
    let mut registers = main([("CP0_STATUS", Mips::CP0_STATUS as i32)]);
    let names = [
        "zero", "at", "v0", "v1", "a0", "a1", "a2", "a3", "t0", "t1", "t2", "t3", "t4", "t5", "t6",
        "t7", "s0", "s1", "s2", "s3", "s4", "s5", "s6", "s7", "t8", "t9", "k0", "k1", "gp", "sp",
        "fp", "ra",
    ];
    registers.extend(names.iter().zip(0..).map(|(alias, i)| Register {
        name: format!("r{i} ({alias})"),
        id: Mips::R0 as i32 + i,
        in_panel: true,
    }));
    registers.extend(main([("pc", Mips::PC as i32)]));
    // The same register as r29, kept for state files
    registers.extend(extra([("sp", Mips::R29 as i32)]));
    Arch {
        name,
        family: Family::Mips,
        uc: (
            UcArch::MIPS,
            if is_64 {
                UcMode::MIPS64
            } else {
                UcMode::MIPS32
            } | UcMode::BIG_ENDIAN,
        ),
        cs: (
            capstone::Arch::MIPS,
            if is_64 {
                capstone::Mode::Mips64
            } else {
                capstone::Mode::Mips32
            },
        ),
        ks: (
            keystone::Arch::MIPS,
            if is_64 {
                keystone::Mode::MIPS64
            } else {
                keystone::Mode::MIPS32
            } | keystone::Mode::BIG_ENDIAN,
        ),
        little_endian: false,
        word_size: if is_64 { 8 } else { 4 },
        registers,
        ip: Mips::PC as i32,
        sp: Mips::R29 as i32,
        code_base: 0x400000,
        stack_base: if is_64 { 0x7FFF_0000_0000 } else { 0x7FFF_0000 },
        data_base: 0x1000_0000,
        flat_memory: true,
        // 64-bit mode, so odd-numbered registers can hold doubles too
        startup_bits: if is_64 {
            vec![(Mips::CP0_STATUS as i32, 1 << 26)]
        } else {
            vec![]
        },
        float_registers: numbered("f", Mips::F0 as i32, 32),
        float_size: if is_64 { 8 } else { 4 },
        float_state: named([("fcsr", Mips::FCSR as i32)]),
        flag_register: "CP0_STATUS",
        flags: MIPS_FLAGS,
    }
}

fn ppc_family(name: &'static str, is_64: bool) -> Arch {
    let mut registers = numbered_registers("r", Ppc::R0 as i32, 32, true);
    registers.extend(numbered_registers("fpr", Ppc::FPR0 as i32, 32, false));
    registers.extend(main([
        ("pc", Ppc::PC as i32),
        ("lr", Ppc::LR as i32),
        ("ctr", Ppc::CTR as i32),
        ("xer", Ppc::XER as i32),
        ("cr", Ppc::CR as i32),
    ]));
    Arch {
        name,
        family: Family::Ppc,
        uc: (
            UcArch::PPC,
            if is_64 { UcMode::PPC64 } else { UcMode::PPC32 } | UcMode::BIG_ENDIAN,
        ),
        cs: (
            capstone::Arch::PPC,
            if is_64 {
                capstone::Mode::Mode64
            } else {
                capstone::Mode::Mode32
            },
        ),
        ks: (
            keystone::Arch::PPC,
            if is_64 {
                keystone::Mode::PPC64
            } else {
                keystone::Mode::PPC32
            } | keystone::Mode::BIG_ENDIAN,
        ),
        little_endian: false,
        word_size: if is_64 { 8 } else { 4 },
        registers,
        ip: Ppc::PC as i32,
        sp: Ppc::R1 as i32,
        code_base: 0x1000_0000,
        stack_base: if is_64 { 0x7FFF_0000_0000 } else { 0x7FFF_0000 },
        data_base: 0x2000_0000,
        flat_memory: is_64,
        // Floating point, AltiVec and VSX. PPC32 has no VSX and ignores that bit.
        startup_bits: vec![(Ppc::MSR as i32, 1 << 13 | 1 << 25 | 1 << 23)],
        float_registers: numbered("fpr", Ppc::FPR0 as i32, 32),
        float_size: 8,
        float_state: named([("fpscr", Ppc::FPSCR as i32)]),
        flag_register: "cr",
        flags: PPC_FLAGS,
    }
}

fn arm() -> Arch {
    let mut registers = numbered_registers("r", Arm::R0 as i32, 13, true);
    registers.extend(main([
        ("sp", Arm::SP as i32),
        ("lr", Arm::LR as i32),
        ("pc", Arm::PC as i32),
        ("cpsr", Arm::CPSR as i32),
    ]));
    Arch {
        name: "arm",
        family: Family::Arm,
        uc: (UcArch::ARM, UcMode::ARM),
        cs: (capstone::Arch::ARM, capstone::Mode::Arm),
        ks: (keystone::Arch::ARM, keystone::Mode::ARM),
        little_endian: true,
        word_size: 4,
        registers,
        ip: Arm::PC as i32,
        sp: Arm::SP as i32,
        code_base: 0x10000,
        stack_base: 0x7FFF_0000,
        data_base: 0x2000_0000,
        flat_memory: false,
        startup_bits: vec![
            (Arm::C1_C0_2 as i32, 0xF << 20), // Allow access to the unit
            (Arm::FPEXC as i32, 1 << 30),     // Switch it on
        ],
        float_registers: numbered("d", Arm::D0 as i32, 32),
        float_size: 8,
        float_state: named([("fpscr", Arm::FPSCR as i32)]),
        flag_register: "cpsr",
        flags: ARM_FLAGS,
    }
}

fn arm64() -> Arch {
    let mut registers = numbered_registers("x", Arm64::X0 as i32, 29, true);
    registers.extend(main([
        ("x29", Arm64::X29 as i32),
        ("x30", Arm64::X30 as i32),
        ("sp", Arm64::SP as i32),
        ("pc", Arm64::PC as i32),
        ("nzcv", Arm64::NZCV as i32),
    ]));
    Arch {
        name: "arm64",
        family: Family::Arm64,
        uc: (UcArch::ARM64, UcMode::ARM),
        cs: (capstone::Arch::ARM64, capstone::Mode::Arm),
        ks: (keystone::Arch::ARM64, keystone::Mode::LITTLE_ENDIAN),
        little_endian: true,
        word_size: 8,
        registers,
        ip: Arm64::PC as i32,
        sp: Arm64::SP as i32,
        code_base: 0x400000,
        stack_base: 0x7FFF_0000_0000,
        data_base: 0x1000_0000,
        flat_memory: false,
        startup_bits: vec![],
        float_registers: numbered("v", Arm64::V0 as i32, 32),
        float_size: 16,
        float_state: named([("fpcr", Arm64::FPCR as i32), ("fpsr", Arm64::FPSR as i32)]),
        flag_register: "nzcv",
        flags: ARM_FLAGS,
    }
}

fn x86() -> Arch {
    let mut registers = main([
        ("eax", X86::EAX as i32),
        ("ebx", X86::EBX as i32),
        ("ecx", X86::ECX as i32),
        ("edx", X86::EDX as i32),
        ("esi", X86::ESI as i32),
        ("edi", X86::EDI as i32),
        ("esp", X86::ESP as i32),
        ("ebp", X86::EBP as i32),
        ("eip", X86::EIP as i32),
        ("eflags", X86::EFLAGS as i32),
    ]);
    registers.extend(extra([
        ("ax", X86::AX as i32),
        ("bx", X86::BX as i32),
        ("cx", X86::CX as i32),
        ("dx", X86::DX as i32),
        ("al", X86::AL as i32),
        ("bl", X86::BL as i32),
        ("cl", X86::CL as i32),
        ("dl", X86::DL as i32),
        ("ah", X86::AH as i32),
        ("bh", X86::BH as i32),
        ("ch", X86::CH as i32),
        ("dh", X86::DH as i32),
    ]));
    x86_family("x86", false, registers)
}

fn x64() -> Arch {
    let mut registers = main([
        ("rax", X86::RAX as i32),
        ("rbx", X86::RBX as i32),
        ("rcx", X86::RCX as i32),
        ("rdx", X86::RDX as i32),
        ("rsi", X86::RSI as i32),
        ("rdi", X86::RDI as i32),
        ("rsp", X86::RSP as i32),
        ("rbp", X86::RBP as i32),
        ("rip", X86::RIP as i32),
        ("rflags", X86::EFLAGS as i32),
        ("r8", X86::R8 as i32),
        ("r9", X86::R9 as i32),
        ("r10", X86::R10 as i32),
        ("r11", X86::R11 as i32),
        ("r12", X86::R12 as i32),
        ("r13", X86::R13 as i32),
        ("r14", X86::R14 as i32),
        ("r15", X86::R15 as i32),
    ]);
    registers.extend(extra([
        ("eax", X86::EAX as i32),
        ("ebx", X86::EBX as i32),
        ("ecx", X86::ECX as i32),
        ("edx", X86::EDX as i32),
    ]));
    x86_family("x64", true, registers)
}

/// All architectures, in alphabetical order.
pub static ARCHITECTURES: LazyLock<[Arch; 8]> = LazyLock::new(|| {
    [
        arm(),
        arm64(),
        mips_family("mips32", false),
        mips_family("mips64", true),
        ppc_family("ppc32", false),
        ppc_family("ppc64", true),
        x64(),
        x86(),
    ]
});
