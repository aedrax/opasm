"""Engine lifecycle management for Opasm.

Manages Unicorn (emulation), Capstone (disassembly), and Keystone (assembly)
engine instances. Provides high-level methods for assembling, executing,
stepping, and inspecting CPU/memory state.

Public classes:
    EngineManager - Central engine lifecycle and execution manager.
    RegisterSnapshot - Structured register data for rendering.
    StackSnapshot - Structured stack data for rendering.
    CodeSnapshot - Structured code disassembly data for rendering.
    DisasmEntry - A single disassembled instruction.
"""

import math
import re
import struct
from dataclasses import dataclass, field
from typing import Dict, List, NoReturn, Optional, Set, Tuple

from capstone import CS_MODE_BIG_ENDIAN, CS_MODE_LITTLE_ENDIAN, Cs, CsInsn
from keystone import (
    KS_ERR_ASM_SYMBOL_MISSING,
    KS_MODE_BIG_ENDIAN,
    KS_MODE_LITTLE_ENDIAN,
    Ks,
    KsError,
)
from unicorn import (
    UC_ARCH_MIPS,
    UC_ARCH_PPC,
    UC_ARCH_X86,
    UC_MODE_BIG_ENDIAN,
    UC_MODE_LITTLE_ENDIAN,
    UC_TLB_VIRTUAL,
    Uc,
    UcError,
)
from unicorn.x86_const import UC_X86_REG_FP0, UC_X86_REG_FPSW, UC_X86_REG_FPTAG

from opasm.architectures import ArchConfig
from opasm.exceptions import AssemblyError, EngineInitError, MemoryAccessError


# ---------------------------------------------------------------------------
# Snapshot dataclasses - structured data transfer objects for display layer
# ---------------------------------------------------------------------------


@dataclass
class DisasmEntry:
    """A single disassembled instruction.

    Attributes:
        address: Memory address of the instruction.
        raw_bytes: Raw machine code bytes.
        mnemonic: Instruction mnemonic (e.g., "mov").
        operands: Operand string (e.g., "eax, 0x1").
    """

    address: int
    raw_bytes: bytes
    mnemonic: str
    operands: str


@dataclass
class RegisterSnapshot:
    """Structured register data for rendering.

    Attributes:
        arch_name: Architecture identifier (e.g., "x64").
        word_size: Word size in bytes (4 or 8).
        registers: Mapping of register name to current value.
        changed: Set of register names that changed since last snapshot.
        flag_register_name: Name of the flags register, or None.
        flags: Mapping of flag name to bit position, or None.
        flag_descriptions: Mapping of flag name to description, or None.
    """

    arch_name: str
    word_size: int
    registers: Dict[str, int]
    changed: Set[str] = field(default_factory=set)
    flag_register_name: Optional[str] = None
    flags: Optional[Dict[str, int]] = None
    flag_descriptions: Optional[Dict[str, str]] = None


@dataclass
class FloatRegister:
    """One floating-point or vector register, decoded for rendering.

    Attributes:
        name: Register name (e.g., "xmm0").
        raw: The whole register in hex, or "empty" for an unused x87 slot.
        doubles: The 64-bit numbers it holds, lowest first.
        floats: The 32-bit numbers it holds, lowest first.
    """

    name: str
    raw: str
    doubles: Tuple[float, ...] = ()
    floats: Tuple[float, ...] = ()


@dataclass
class StackSnapshot:
    """Structured stack data for rendering.

    Attributes:
        sp_value: Current stack pointer value.
        word_size: Word size in bytes (4 or 8).
        is_little_endian: True if architecture uses little-endian byte order.
        data: Raw bytes read from the stack region.
        changed_addresses: Set of stack addresses whose values changed.
    """

    sp_value: int
    word_size: int
    is_little_endian: bool
    data: bytes
    changed_addresses: Set[int] = field(default_factory=set)


@dataclass
class CodeSnapshot:
    """Structured code disassembly data for rendering.

    Attributes:
        instructions: List of disassembled instructions around the IP.
        current_ip: Current instruction pointer value.
    """

    instructions: List[DisasmEntry]
    current_ip: int


# ---------------------------------------------------------------------------
# Memory region constants
# ---------------------------------------------------------------------------

_REGION_SIZE = 0x100000  # 1 MB per region
_STACK_OFFSET = 0x80000  # Initial SP offset within the stack region
_DIRECT_EXEC_ADDR = 0x50000000  # Temporary address for direct execution
_DIRECT_EXEC_SIZE = 0x1000  # 4 KB for direct execution buffer

# x86 string instructions that repeat, as Capstone prints them ("rep stosb").
_REP_STRING = re.compile(r"rep\w* (movs|stos|lods|cmps|scas|ins|outs)")


# Text up to the first ";" that is not inside quotes.
_STATEMENT = re.compile(r"""(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^;])+""")


def split_statements(line: str) -> List[str]:
    """Split a typed line into statements at each ";" outside quotes."""
    return [part.strip() for part in _STATEMENT.findall(line) if part.strip()]


# ---------------------------------------------------------------------------
# EngineManager
# ---------------------------------------------------------------------------


def _x87_to_float(mantissa: int, exponent: int) -> float:
    """Round an 80-bit number to a double. The exponent's top bit is the sign."""
    sign = -1.0 if exponent & 0x8000 else 1.0
    exponent &= 0x7FFF
    if exponent == 0x7FFF:
        return sign * math.inf if mantissa == 1 << 63 else math.nan
    try:
        return sign * math.ldexp(mantissa, exponent - 16383 - 63)
    except OverflowError:
        return sign * math.inf


class EngineManager:
    """Manages Unicorn, Capstone, and Keystone engine lifecycle.

    Provides assembly, execution, register/memory access, disassembly,
    breakpoint management, and structured snapshot retrieval.

    Parameters:
        arch_config: Architecture configuration to initialize with.
    """

    def __init__(self, arch_config: ArchConfig) -> None:
        self._arch_config: ArchConfig = arch_config
        self._memory_regions: Dict[str, Tuple[int, int]] = {}
        self._code_history: List[Dict[str, object]] = []
        self._breakpoints: Set[int] = set()
        self.reset()

    # ------------------------------------------------------------------
    # Properties
    # ------------------------------------------------------------------

    @property
    def arch_config(self) -> ArchConfig:
        """Return the current architecture configuration."""
        return self._arch_config

    @property
    def current_arch_name(self) -> str:
        """Return the name of the current architecture."""
        return self._arch_config.name

    @property
    def code_history(self) -> List[Dict[str, object]]:
        """Return the list of executed instruction history entries."""
        return list(self._code_history)

    @code_history.setter
    def code_history(self, value: List[Dict[str, object]]) -> None:
        """Replace the code history with the given list."""
        self._code_history = list(value)

    @property
    def breakpoints(self) -> Set[int]:
        """Return the current set of breakpoint addresses."""
        return set(self._breakpoints)

    @property
    def instruction_pointer(self) -> int:
        """The address of the next instruction to execute."""
        address: int = self._uc.reg_read(
            self._arch_config.instruction_pointer_register
        )
        return address

    @instruction_pointer.setter
    def instruction_pointer(self, address: int) -> None:
        self._uc.reg_write(self._arch_config.instruction_pointer_register, address)

    # ------------------------------------------------------------------
    # Initialization and lifecycle
    # ------------------------------------------------------------------

    def switch_architecture(self, arch_config: ArchConfig) -> None:
        """Start over with a new architecture.

        Parameters:
            arch_config: The new architecture configuration to switch to.

        Raises:
            EngineInitError: If the new engines fail to initialize.
        """
        self._arch_config = arch_config
        self.reset()

    def reset(self) -> None:
        """Put the emulator in its initial state.

        Creates fresh Unicorn, Capstone, and Keystone engines with empty code,
        stack, and data regions (1 MB each). Sets IP to code_base and SP to
        stack_base + 0x80000, and clears code history and breakpoints.

        Raises:
            EngineInitError: If any engine fails to initialize.
        """
        self._memory_regions.clear()
        self._code_history.clear()
        self._breakpoints.clear()
        self._direct_exec_mapped = False
        self._create_engines()
        self._map_memory_regions()
        self._init_registers()

    # ------------------------------------------------------------------
    # Assembly
    # ------------------------------------------------------------------

    def assemble(self, instruction: str, address: int) -> bytes:
        """Assemble a single instruction into machine code bytes.

        Parameters:
            instruction: Assembly instruction text (e.g., "mov eax, 1").
            address: Where the code will run. Jumps and calls are encoded
                relative to it.

        Returns:
            The assembled machine code as bytes.

        Raises:
            AssemblyError: If the instruction cannot be assembled.
        """
        try:
            encoding, _count = self._ks.asm(instruction, address)
            if encoding is None:
                raise AssemblyError(f"Failed to assemble instruction: {instruction}")
            return bytes(encoding)
        except KsError as exc:
            raise AssemblyError(f"Assembly failed for '{instruction}': {exc}") from exc

    def load_source(self, source: str, address: int) -> Tuple[int, int]:
        """Assemble a whole source file into memory and point the IP at it.

        Lines may use labels, and ";" starts a comment. Nothing changes if the
        file does not assemble.

        Parameters:
            source: The text of the file.
            address: Where to load the code.

        Returns:
            Tuple of (source lines loaded, bytes written). Both are 0 if the
            file holds no code.

        Raises:
            AssemblyError: If the source cannot be assembled.
            MemoryAccessError: If the code does not fit in mapped memory.
        """
        lines: List[Tuple[int, str]] = []
        for number, line in enumerate(source.splitlines(), 1):
            match = _STATEMENT.match(line)
            text = match.group().strip() if match else ""
            if text and not text.startswith("#"):
                lines.append((number, text))
        if not lines:
            return (0, 0)

        program = "\n".join(text for _, text in lines)
        try:
            encoding, _count = self._ks.asm(program, address)
        except KsError as exc:
            raise self._explain_source_error(exc, lines, address) from exc
        if not encoding:
            return (0, 0)
        machine_code = bytes(encoding)

        self.write_memory(address, machine_code)
        self.instruction_pointer = address
        self._code_history.append(
            {
                "instruction": program,
                "address": address,
                "machine_code": machine_code.hex(),
                "direct_execution": False,
            }
        )
        return (len(lines), len(machine_code))

    def _explain_source_error(
        self, error: KsError, lines: List[Tuple[int, str]], address: int
    ) -> AssemblyError:
        """Find the line that broke a source file, which Keystone does not report."""
        for number, text in lines:
            try:
                self._ks.asm(text, address)
            except KsError as exc:
                # A label defined on another line is missing here, so it proves
                # nothing unless the whole file had the same problem.
                if exc.errno != KS_ERR_ASM_SYMBOL_MISSING:
                    return AssemblyError(f"Line {number}: '{text}': {exc}")
        return AssemblyError(f"Assembly failed: {error}")

    def assemble_and_execute(self, instruction: str, direct: bool = False) -> None:
        """Assemble an instruction and execute it.

        In normal mode, writes machine code at the current IP and emulates
        one instruction, advancing IP. In direct mode, executes from a
        temporary buffer without advancing the main IP.

        Parameters:
            instruction: Assembly instruction text.
            direct: If True, use direct execution mode.

        Raises:
            AssemblyError: If the instruction cannot be assembled.
            MemoryAccessError: If memory access fails during execution.
        """
        if direct:
            machine_code = self.assemble(instruction, _DIRECT_EXEC_ADDR)
            self._execute_direct(instruction, machine_code)
        else:
            machine_code = self.assemble(instruction, self.instruction_pointer)
            self._execute_from_memory(instruction, machine_code)

    # ------------------------------------------------------------------
    # Execution
    # ------------------------------------------------------------------

    def step(self) -> None:
        """Execute one instruction at the current IP.

        Raises:
            MemoryAccessError: If the IP points to unmapped memory.
            AssemblyError: If no valid instruction is found at the current IP.
        """
        current_ip = self.instruction_pointer
        self._emulate_one(current_ip, self._decode(current_ip))

    def run(self, count: int = 10) -> int:
        """Execute up to *count* instructions, stopping at breakpoints.

        A breakpoint on the starting address is ignored, so that running again
        continues from the breakpoint that stopped the previous run.

        Parameters:
            count: Maximum number of instructions to execute.

        Returns:
            The number of instructions actually executed.

        Raises:
            MemoryAccessError: If execution hits unmapped memory.
            AssemblyError: If no valid instruction is found.
        """
        executed = 0

        for _ in range(count):
            if executed and self.instruction_pointer in self._breakpoints:
                break
            self.step()
            executed += 1

        return executed

    # ------------------------------------------------------------------
    # Register access
    # ------------------------------------------------------------------

    def read_register(self, name: str) -> int:
        """Read a register value by name.

        Parameters:
            name: Register name (case-insensitive).

        Returns:
            The current integer value of the register.

        Raises:
            KeyError: If the register name is not valid for this architecture.
        """
        reg_name = name.lower()
        if reg_name not in self._arch_config.register_ids:
            raise KeyError(
                f"Unknown register '{name}' for architecture "
                f"'{self._arch_config.name}'"
            )
        reg_id = self._arch_config.register_ids[reg_name]
        value: int = self._uc.reg_read(reg_id)
        return value

    def write_register(self, name: str, value: int) -> None:
        """Write a value to a register by name.

        Parameters:
            name: Register name (case-insensitive).
            value: Integer value to write.

        Raises:
            KeyError: If the register name is not valid for this architecture.
        """
        reg_name = name.lower()
        if reg_name not in self._arch_config.register_ids:
            raise KeyError(
                f"Unknown register '{name}' for architecture "
                f"'{self._arch_config.name}'"
            )
        reg_id = self._arch_config.register_ids[reg_name]
        self._uc.reg_write(reg_id, value)

    # ------------------------------------------------------------------
    # Memory access
    # ------------------------------------------------------------------

    def read_memory(self, address: int, size: int) -> bytes:
        """Read bytes from memory.

        Parameters:
            address: Start address to read from.
            size: Number of bytes to read.

        Returns:
            The memory contents as bytes.

        Raises:
            MemoryAccessError: If the address is unmapped.
        """
        try:
            return bytes(self._uc.mem_read(address, size))
        except UcError as exc:
            nearest_base, nearest_size = self._find_nearest_region(address)
            raise MemoryAccessError(
                f"Cannot read {size} bytes at address 0x{address:x}: {exc}",
                address=address,
                nearest_base=nearest_base,
                nearest_size=nearest_size,
            ) from exc

    def write_memory(self, address: int, data: bytes) -> None:
        """Write bytes to memory.

        Parameters:
            address: Start address to write to.
            data: Bytes to write.

        Raises:
            MemoryAccessError: If the address is unmapped.
        """
        try:
            self._uc.mem_write(address, data)
            if data:
                # Unicorn caches translated code and would run the old bytes.
                self._uc.ctl_remove_cache(address, address + len(data))
        except UcError as exc:
            nearest_base, nearest_size = self._find_nearest_region(address)
            raise MemoryAccessError(
                f"Cannot write {len(data)} bytes at address 0x{address:x}: {exc}",
                address=address,
                nearest_base=nearest_base,
                nearest_size=nearest_size,
            ) from exc

    # ------------------------------------------------------------------
    # Snapshots
    # ------------------------------------------------------------------

    def get_register_snapshot(self) -> RegisterSnapshot:
        """Capture a snapshot of all register values.

        Returns:
            A RegisterSnapshot containing all register values for the
            current architecture.
        """
        registers: Dict[str, int] = {}
        for reg_name, reg_id in self._arch_config.registers.items():
            try:
                registers[reg_name] = self._uc.reg_read(reg_id)
            except UcError:
                registers[reg_name] = 0

        flag_reg_name, flags, flag_descriptions = self._get_flags_info()

        return RegisterSnapshot(
            arch_name=self._arch_config.name,
            word_size=self._arch_config.word_size,
            registers=registers,
            flag_register_name=flag_reg_name,
            flags=flags,
            flag_descriptions=flag_descriptions,
        )

    def get_float_registers(self) -> List[FloatRegister]:
        """Read and decode all floating-point and vector registers."""
        config = self._arch_config
        size = config.float_register_size
        values = [self._uc.reg_read(reg) for reg in config.float_registers.values()]
        raw = [value.to_bytes(size, "little") for value in values]

        result = self._get_x87_stack() if config.uc_arch == UC_ARCH_X86 else []
        for i, name in enumerate(config.float_registers):
            data = raw[i]
            if size == 4:
                # A double takes up an even register and the one after it
                data = raw[i] + raw[i + 1] if i % 2 == 0 else b""
            result.append(
                FloatRegister(
                    name=name,
                    raw=f"0x{values[i]:0{size * 2}x}",
                    doubles=struct.unpack(f"<{len(data) // 8}d", data),
                    # PPC keeps 32-bit numbers as 64-bit ones
                    floats=()
                    if config.uc_arch == UC_ARCH_PPC
                    else struct.unpack(f"<{size // 4}f", raw[i]),
                )
            )
        return result

    def read_float_state(self) -> Dict[str, int]:
        """Read all floating-point state that read_register does not cover.

        Returns:
            Mapping of name to raw bits, to give back to write_float_state.
        """
        state: Dict[str, int] = {}
        for name, reg_id in self._float_state_ids().items():
            value = self._uc.reg_read(reg_id)
            if isinstance(value, tuple):  # x87 registers
                mantissa, exponent = value
                value = exponent << 64 | mantissa
            state[name] = value
        return state

    def write_float_state(self, state: Dict[str, int]) -> None:
        """Restore what read_float_state returned. Unknown names are ignored."""
        for name, reg_id in self._float_state_ids().items():
            if name in state:
                value = state[name]
                if isinstance(self._uc.reg_read(reg_id), tuple):  # x87 registers
                    self._uc.reg_write(reg_id, (value & (1 << 64) - 1, value >> 64))
                else:
                    self._uc.reg_write(reg_id, value)

    def _float_state_ids(self) -> Dict[str, int]:
        """Map the names used by read_float_state to engine constants."""
        config = self._arch_config
        ids = {**config.float_registers, **config.float_state}
        return {name: ids[name] for name in ids if name not in config.registers}

    def _get_x87_stack(self) -> List[FloatRegister]:
        """Read ST0 to ST7, which are 80-bit numbers.

        Unicorn's own ST registers leave out the exponent, so use the physical
        registers and work out which one is the top of the stack.
        """
        top = self._uc.reg_read(UC_X86_REG_FPSW) >> 11 & 7
        tags = self._uc.reg_read(UC_X86_REG_FPTAG)
        result: List[FloatRegister] = []
        for i in range(8):
            slot = (top + i) % 8
            if tags >> slot * 2 & 3 == 3:
                result.append(FloatRegister(name=f"st{i}", raw="empty"))
                continue
            mantissa, exponent = self._uc.reg_read(UC_X86_REG_FP0 + slot)
            result.append(
                FloatRegister(
                    name=f"st{i}",
                    raw=f"0x{exponent:04x}{mantissa:016x}",
                    doubles=(_x87_to_float(mantissa, exponent),),
                )
            )
        return result

    def get_stack_snapshot(self, size: int = 64) -> StackSnapshot:
        """Capture a snapshot of stack memory.

        Parameters:
            size: Number of bytes to read from the stack pointer.

        Returns:
            A StackSnapshot containing the raw stack bytes.

        Raises:
            MemoryAccessError: If the stack region is not accessible.
        """
        sp_value = self._uc.reg_read(self._arch_config.stack_pointer_register)

        try:
            data = bytes(self._uc.mem_read(sp_value, size))
        except UcError as exc:
            raise MemoryAccessError(
                f"Cannot read stack at SP=0x{sp_value:x}: {exc}",
                address=sp_value,
                nearest_base=self._arch_config.stack_base,
                nearest_size=_REGION_SIZE,
            ) from exc

        return StackSnapshot(
            sp_value=sp_value,
            word_size=self._arch_config.word_size,
            is_little_endian=self._arch_config.is_little_endian,
            data=data,
        )

    def get_code_snapshot(self, context: int = 3) -> CodeSnapshot:
        """Capture a disassembly snapshot around the current IP.

        Disassembles instructions before and after the current instruction
        pointer for context display.

        Parameters:
            context: Number of instructions to show before and after IP.

        Returns:
            A CodeSnapshot with disassembled instructions and the current IP.
        """
        current_ip = self.instruction_pointer

        # Scan backwards for context. That can start in the middle of an
        # instruction and skip over the IP, so fall back to the IP itself.
        scan_start = min(max(current_ip - 64, self._arch_config.code_base), current_ip)
        for start in (scan_start, current_ip):
            try:
                data = self._read_code(start, current_ip + 64 - start)
            except MemoryAccessError:
                continue
            insns = list(self._cs.disasm(data, start))
            for i, insn in enumerate(insns):
                if insn.address == current_ip:
                    window = insns[max(0, i - context) : i + context]
                    return CodeSnapshot(
                        instructions=[self._to_entry(insn) for insn in window],
                        current_ip=current_ip,
                    )

        return CodeSnapshot(instructions=[], current_ip=current_ip)

    # ------------------------------------------------------------------
    # Disassembly
    # ------------------------------------------------------------------

    def disassemble(self, address: int, count: int = 10) -> List[DisasmEntry]:
        """Disassemble instructions at a given address.

        Parameters:
            address: Memory address to start disassembling from.
            count: Number of instructions to disassemble.

        Returns:
            List of DisasmEntry objects.

        Raises:
            MemoryAccessError: If the address is unmapped.
        """
        data = self._read_code(address, count * 16)
        return [self._to_entry(insn) for insn in self._cs.disasm(data, address, count)]

    @staticmethod
    def _to_entry(insn: CsInsn) -> DisasmEntry:
        """Convert a Capstone instruction for the display layer."""
        return DisasmEntry(
            address=insn.address,
            raw_bytes=bytes(insn.bytes),
            mnemonic=insn.mnemonic,
            operands=insn.op_str,
        )

    def _read_code(self, address: int, size: int) -> bytes:
        """Read up to *size* bytes, stopping at the end of mapped memory."""
        for begin, end, _permissions in self._uc.mem_regions():
            if begin <= address <= end:
                size = min(size, end + 1 - address)
        return self.read_memory(address, size)

    # ------------------------------------------------------------------
    # Memory regions
    # ------------------------------------------------------------------

    def get_memory_regions(self) -> Dict[str, Tuple[int, int]]:
        """Return the mapped memory regions.

        Returns:
            Dict mapping region name (code, stack, data) to (base, size).
        """
        return dict(self._memory_regions)

    # ------------------------------------------------------------------
    # Breakpoint management
    # ------------------------------------------------------------------

    def add_breakpoint(self, address: int) -> None:
        """Add a breakpoint at the specified address.

        Parameters:
            address: Memory address to set the breakpoint at.
        """
        self._breakpoints.add(address)

    def remove_breakpoint(self, address: int) -> None:
        """Remove a breakpoint at the specified address.

        Parameters:
            address: Memory address to remove the breakpoint from.

        Raises:
            KeyError: If no breakpoint exists at the address.
        """
        if address not in self._breakpoints:
            raise KeyError(f"No breakpoint at 0x{address:x}")
        self._breakpoints.discard(address)

    # ------------------------------------------------------------------
    # Private helpers
    # ------------------------------------------------------------------

    def _create_engines(self) -> None:
        """Create Unicorn, Capstone, and Keystone engine instances."""
        config = self._arch_config

        # Determine endianness mode bits
        if config.is_little_endian:
            uc_endian = UC_MODE_LITTLE_ENDIAN
            cs_endian = CS_MODE_LITTLE_ENDIAN
            ks_endian = KS_MODE_LITTLE_ENDIAN
        else:
            uc_endian = UC_MODE_BIG_ENDIAN
            cs_endian = CS_MODE_BIG_ENDIAN
            ks_endian = KS_MODE_BIG_ENDIAN

        # Unicorn
        try:
            self._uc = Uc(config.uc_arch, config.uc_mode | uc_endian)
            if config.flat_memory:
                self._uc.ctl_set_tlb_mode(UC_TLB_VIRTUAL)
        except (UcError, Exception) as exc:
            raise EngineInitError(
                f"Failed to initialize Unicorn for {config.name}: {exc}",
                engine_name="unicorn",
                arch_config_name=config.name,
            ) from exc

        # Capstone
        try:
            self._cs = Cs(config.cs_arch, config.cs_mode | cs_endian)
        except Exception as exc:
            raise EngineInitError(
                f"Failed to initialize Capstone for {config.name}: {exc}",
                engine_name="capstone",
                arch_config_name=config.name,
            ) from exc

        # Keystone
        try:
            self._ks = Ks(config.ks_arch, config.ks_mode | ks_endian)
        except (KsError, Exception) as exc:
            raise EngineInitError(
                f"Failed to initialize Keystone for {config.name}: {exc}",
                engine_name="keystone",
                arch_config_name=config.name,
            ) from exc

    def _map_memory_regions(self) -> None:
        """Map code, stack, and data memory regions in Unicorn."""
        regions = [
            ("code", self._arch_config.code_base, _REGION_SIZE),
            ("stack", self._arch_config.stack_base, _REGION_SIZE),
            ("data", self._arch_config.data_base, _REGION_SIZE),
        ]

        for name, base, size in regions:
            try:
                self._uc.mem_map(base, size)
                self._memory_regions[name] = (base, size)
            except UcError as exc:
                raise EngineInitError(
                    f"Failed to map {name} memory at 0x{base:x}: {exc}",
                    engine_name="unicorn",
                    arch_config_name=self._arch_config.name,
                ) from exc

    def _init_registers(self) -> None:
        """Set IP to code_base and SP to stack_base + offset."""
        self.instruction_pointer = self._arch_config.code_base
        self._uc.reg_write(
            self._arch_config.stack_pointer_register,
            self._arch_config.stack_base + _STACK_OFFSET,
        )
        for reg_id, bits in self._arch_config.startup_bits.items():
            self._uc.reg_write(reg_id, self._uc.reg_read(reg_id) | bits)

    def _decode(self, address: int) -> CsInsn:
        """Disassemble the single instruction at an address."""
        data = self._read_code(address, 16)
        for insn in self._cs.disasm(data, address, 1):
            return insn
        raise AssemblyError(f"No valid instruction found at 0x{address:x}")

    def _emulate_one(self, address: int, insn: Optional[CsInsn]) -> None:
        """Execute exactly one instruction, wherever it jumps to."""
        # The count is what stops a jump. The end address keeps Unicorn from
        # reading ahead past the end of memory, but on MIPS stopping there would
        # leave the PC unchanged, so do without it.
        end = 0
        count = 1
        if insn is not None and self._arch_config.uc_arch != UC_ARCH_MIPS:
            end = address + insn.size
            if _REP_STRING.match(insn.mnemonic):
                count = 0  # Unicorn counts every repetition, so only use the end
        try:
            self._uc.emu_start(address, end, count=count)
        except UcError as exc:
            self._handle_uc_error(exc, address)

    def _emulate_line(self, address: int, machine_code: bytes) -> None:
        """Execute code assembled from one typed line.

        A line may hold several instructions ("a; b", or a MIPS branch with the
        nop Keystone adds), so keep going until control leaves the line.
        """
        insns = {insn.address: insn for insn in self._cs.disasm(machine_code, address)}
        self._emulate_one(address, insns.get(address))
        if len(insns) > 1:
            while address <= (ip := self.instruction_pointer) < address + len(machine_code):
                self._emulate_one(ip, insns.get(ip))

    def _execute_direct(self, instruction: str, machine_code: bytes) -> None:
        """Execute machine code in direct mode (temporary buffer)."""
        # Ensure the direct execution buffer is mapped
        if not self._direct_exec_mapped:
            try:
                self._uc.mem_map(_DIRECT_EXEC_ADDR, _DIRECT_EXEC_SIZE)
                self._direct_exec_mapped = True
            except UcError:
                # Already mapped (from a previous session); that's fine
                self._direct_exec_mapped = True

        # Write and execute
        self.write_memory(_DIRECT_EXEC_ADDR, machine_code)
        original_ip = self.instruction_pointer

        try:
            self._emulate_line(_DIRECT_EXEC_ADDR, machine_code)
        finally:
            # Direct mode doesn't advance IP
            self.instruction_pointer = original_ip

        self._code_history.append(
            {
                "instruction": instruction,
                "address": _DIRECT_EXEC_ADDR,
                "machine_code": machine_code.hex(),
                "direct_execution": True,
            }
        )

    def _execute_from_memory(self, instruction: str, machine_code: bytes) -> None:
        """Execute machine code from the code region (normal mode)."""
        current_ip = self.instruction_pointer

        self.write_memory(current_ip, machine_code)
        self._emulate_line(current_ip, machine_code)

        self._code_history.append(
            {
                "instruction": instruction,
                "address": current_ip,
                "machine_code": machine_code.hex(),
                "direct_execution": False,
            }
        )

    def _handle_uc_error(self, exc: UcError, address: int) -> NoReturn:
        """Convert a UcError to the appropriate domain exception."""
        msg = str(exc).upper()
        is_access = any(word in msg for word in ("UNMAPPED", "READ", "WRITE"))
        kind = "Memory access" if is_access else "Execution"
        nearest_base, nearest_size = self._find_nearest_region(address)
        raise MemoryAccessError(
            f"{kind} error at 0x{address:x}: {exc}",
            address=address,
            nearest_base=nearest_base,
            nearest_size=nearest_size,
        ) from exc

    def _find_nearest_region(self, address: int) -> Tuple[int, int]:
        """Find the nearest mapped memory region to an address.

        Returns:
            Tuple of (base, size) for the nearest region, or (0, 0) if
            no regions are mapped.
        """
        if not self._memory_regions:
            return (0, 0)

        nearest_base = 0
        nearest_size = 0
        nearest_dist = float("inf")

        for _name, (base, size) in self._memory_regions.items():
            # Distance is minimum of distance to start or end of region
            dist = min(abs(address - base), abs(address - (base + size)))
            if dist < nearest_dist:
                nearest_dist = dist
                nearest_base = base
                nearest_size = size

        return (nearest_base, nearest_size)

    def _get_flags_info(
        self,
    ) -> Tuple[Optional[str], Optional[Dict[str, int]], Optional[Dict[str, str]]]:
        """Return flag register info for the current architecture.

        Returns:
            Tuple of (flag_register_name, flags_dict, descriptions_dict).
            Any element may be None if the architecture has no flag info.
        """
        arch = self._arch_config.name

        if arch in ("x86", "x64"):
            flag_reg = "eflags" if arch == "x86" else "rflags"
            flags = {
                "CF": 0,
                "PF": 2,
                "AF": 4,
                "ZF": 6,
                "SF": 7,
                "TF": 8,
                "IF": 9,
                "DF": 10,
                "OF": 11,
                "NT": 14,
                "MD": 15,
                "RF": 16,
                "VM": 17,
                "AC": 18,
                "VIF": 19,
                "VIP": 20,
                "ID": 21,
            }
            descriptions = {
                "CF": "Carry",
                "PF": "Parity",
                "AF": "Auxiliary Carry",
                "ZF": "Zero",
                "SF": "Sign",
                "TF": "Trap",
                "IF": "Interrupt Enable",
                "DF": "Direction",
                "OF": "Overflow",
                "NT": "Nested Task",
                "MD": "Mode",
                "RF": "Resume",
                "VM": "Virtual 8086",
                "AC": "Alignment Check",
                "VIF": "Virtual Interrupt",
                "VIP": "Virtual Interrupt Pending",
                "ID": "ID",
            }
            return flag_reg, flags, descriptions

        if arch in ("arm", "arm64"):
            flag_reg = "cpsr" if arch == "arm" else "nzcv"
            flags = {"N": 31, "Z": 30, "C": 29, "V": 28}
            descriptions = {"N": "Negative", "Z": "Zero", "C": "Carry", "V": "Overflow"}
            return flag_reg, flags, descriptions

        if arch in ("mips32", "mips64"):
            flags = {
                "CU0": 28,
                "CU1": 29,
                "CU2": 30,
                "CU3": 31,
                "BEV": 22,
                "TS": 21,
                "ERL": 2,
                "EXL": 1,
                "IE": 0,
            }
            descriptions = {
                "CU0": "Coprocessor 0 Usable",
                "CU1": "Coprocessor 1 Usable",
                "CU2": "Coprocessor 2 Usable",
                "CU3": "Coprocessor 3 Usable",
                "BEV": "Bootstrap Exception Vector",
                "TS": "TLB Shutdown",
                "ERL": "Error Level",
                "EXL": "Exception Level",
                "IE": "Interrupt Enable",
            }
            return "CP0_STATUS", flags, descriptions

        if arch in ("ppc32", "ppc64"):
            # Field CR0, which compare instructions set by default
            flags = {"LT": 31, "GT": 30, "EQ": 29, "SO": 28}
            descriptions = {
                "LT": "Less Than",
                "GT": "Greater Than",
                "EQ": "Equal",
                "SO": "Summary Overflow",
            }
            return "cr", flags, descriptions

        return None, None, None
