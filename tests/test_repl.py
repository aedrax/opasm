"""End-to-end tests that type commands into a real OpasmREPL."""

import json
import re
import struct
from io import StringIO
from pathlib import Path
from typing import Any

import pytest
from rich.console import Console

from opasm.architectures import ARCHITECTURES
from opasm.display import DisplayRenderer
from opasm.engine import _STACK_OFFSET, FloatRegister
from opasm.repl import OpasmREPL


class Session:
    """A REPL whose output is captured instead of printed."""

    def __init__(self, arch: str = "x64", height: int = 20) -> None:
        self.repl = OpasmREPL()
        self.engine = self.repl.engine
        self.height = height
        self.type(f"arch {arch}")

    def type(self, line: str) -> str:
        """Enter one line and return what it printed."""
        out = StringIO()
        self.repl._display = DisplayRenderer(
            Console(file=out, width=200, height=self.height)
        )
        assert self.repl._dispatcher.dispatch(line) is True
        return out.getvalue()

    def reg(self, name: str) -> int:
        return self.engine.read_register(name)


@pytest.fixture
def x64() -> Session:
    return Session()


# ---------------------------------------------------------------------------
# Square brackets are text, not Rich markup
# ---------------------------------------------------------------------------


def test_memory_operands_are_printed(x64: Session) -> None:
    assert "mov rax, qword ptr [rsp+8]" in x64.type("mov rax, qword ptr [rsp+8]")
    assert "mov rax, qword ptr [rsp + 8]" in x64.type("disasm 0x400000 1")


def test_markup_like_input_does_not_crash(x64: Session) -> None:
    assert "[/rbx]" in x64.type("mov rax, [/rbx]")
    assert "[/nope]" in x64.type("load_bin [/nope]")


def test_help_shows_optional_arguments(x64: Session) -> None:
    output = x64.type("help")
    assert "arch [name]" in output
    assert "memory <addr> [size]" in output


def test_memory_contents_are_printed_literally(x64: Session) -> None:
    x64.engine.write_memory(0x10000000, b"[/b][red]:x:hi")
    assert "|[/b][red]:x:hi..|" in x64.type("memory 0x10000000 16")

    x64.engine.write_memory(x64.reg("rsp"), b"[/red]:x")
    out = StringIO()
    DisplayRenderer(Console(file=out, width=200)).render_stack(
        x64.engine.get_stack_snapshot()
    )
    assert "[/red]:x" in out.getvalue()


# ---------------------------------------------------------------------------
# Jumps are encoded for the address they run at
# ---------------------------------------------------------------------------

JUMPS = {
    "x86": "jmp {}",
    "x64": "jmp {}",
    "arm": "b {}",
    "arm64": "b {}",
    "mips32": "j {}",
    "mips64": "j {}",
    "ppc32": "b {}",
    "ppc64": "b {}",
}


@pytest.mark.parametrize("arch", sorted(ARCHITECTURES))
def test_jump_target_is_encoded_from_its_own_address(arch: str) -> None:
    session = Session(arch)
    source = session.engine.arch_config.code_base + 0x20
    target = session.engine.arch_config.code_base + 0x40

    code = session.engine.assemble(JUMPS[arch].format(hex(target)), source)
    session.engine.write_memory(source, code)

    assert f"{target:x}" in session.engine.disassemble(source, 1)[0].operands


# ---------------------------------------------------------------------------
# One step runs one instruction
# ---------------------------------------------------------------------------

TWO_MOVES = {
    "x86": ("mov eax, 1", "mov ebx, 2", "eax", "ebx"),
    "x64": ("mov rax, 1", "mov rbx, 2", "rax", "rbx"),
    "arm": ("mov r0, #1", "mov r1, #2", "r0", "r1"),
    "arm64": ("mov x0, #1", "mov x1, #2", "x0", "x1"),
    "mips32": ("addiu $v0, $zero, 1", "addiu $v1, $zero, 2", "r2 (v0)", "r3 (v1)"),
    "mips64": ("addiu $v0, $zero, 1", "addiu $v1, $zero, 2", "r2 (v0)", "r3 (v1)"),
    "ppc32": ("li 3, 1", "li 4, 2", "r3", "r4"),
    "ppc64": ("li 3, 1", "li 4, 2", "r3", "r4"),
}


def load(session: Session, *lines: str) -> None:
    """Write assembled lines to the code region without running them."""
    address = session.engine.arch_config.code_base
    for line in lines:
        code = session.engine.assemble(line, address)
        session.engine.write_memory(address, code)
        address += len(code)


@pytest.mark.parametrize("arch", sorted(ARCHITECTURES))
def test_typed_instructions_run_and_advance(arch: str) -> None:
    first, second, reg1, reg2 = TWO_MOVES[arch]
    session = Session(arch)
    start = session.engine.instruction_pointer

    session.type(first)
    middle = session.engine.instruction_pointer
    session.type(second)

    assert start < middle < session.engine.instruction_pointer
    assert (session.reg(reg1), session.reg(reg2)) == (1, 2)


@pytest.mark.parametrize("arch", sorted(ARCHITECTURES))
def test_step_runs_loaded_instructions_in_turn(arch: str) -> None:
    first, second, reg1, reg2 = TWO_MOVES[arch]
    session = Session(arch)
    load(session, first, second)

    session.type("step")
    assert (session.reg(reg1), session.reg(reg2)) == (1, 0)
    session.type("step")
    assert (session.reg(reg1), session.reg(reg2)) == (1, 2)


@pytest.mark.parametrize("arch", sorted(ARCHITECTURES))
def test_step_stops_at_the_jump_target(arch: str) -> None:
    session = Session(arch)
    target = session.engine.arch_config.code_base + 0x40
    load(session, JUMPS[arch].format(hex(target)))

    assert "error" not in session.type("step")
    assert session.engine.instruction_pointer == target


def test_run_counts_instructions_inside_a_loop(x64: Session) -> None:
    load(x64, "mov rcx, 3", "x: dec rcx; jnz x")
    x64.type("run 3")
    assert (x64.reg("rcx"), x64.reg("rip")) == (2, 0x400007)


def test_breakpoint_inside_a_loop_is_hit(x64: Session) -> None:
    load(x64, "mov rcx, 3", "x: dec rcx; jnz x")
    x64.type("bp 0x40000a")
    x64.type("run 100")
    assert (x64.reg("rcx"), x64.reg("rip")) == (2, 0x40000A)


def test_jump_to_itself_returns(x64: Session) -> None:
    assert "error" not in x64.type("jmp 0x400000")
    x64.type("step")
    assert x64.reg("rip") == 0x400000


def test_rep_prefix_finishes_in_one_step(x64: Session) -> None:
    x64.type("set_reg rdi 0x10000000")
    x64.type("mov al, 0x41")
    x64.type("mov rcx, 5")
    x64.type("rep stosb")
    assert x64.reg("rcx") == 0
    assert x64.engine.read_memory(0x10000000, 6) == b"AAAAA\x00"

    x64.type("reset")
    load(x64, "mov rcx, 5", "lea rdi, [rsp]", "rep stosb", "nop")
    x64.type("run 3")
    assert x64.reg("rcx") == 0
    assert x64.engine.disassemble(x64.reg("rip"), 1)[0].mnemonic == "nop"


def test_every_instruction_on_a_typed_line_runs(x64: Session) -> None:
    x64.type("mov rax, 1; mov rbx, 2")
    assert (x64.reg("rax"), x64.reg("rbx")) == (1, 2)
    x64.type("mov rcx, 3; x: inc rdx; dec rcx; jnz x")
    assert (x64.reg("rcx"), x64.reg("rdx")) == (0, 3)


@pytest.mark.parametrize(
    "branch, landing", [("beq $v0, $v0, 16", 0x10), ("bne $v0, $v0, 16", 0x8)]
)
def test_mips_branch_includes_its_delay_slot(branch: str, landing: int) -> None:
    session = Session("mips32")
    session.type(branch)
    assert session.engine.instruction_pointer == 0x400000 + landing


def test_direct_mode_keeps_ip_even_for_jumps(x64: Session) -> None:
    x64.type("toggle_direct")
    assert "error" not in x64.type("jmp 0x400040")
    x64.type("mov rax, 7")
    assert (x64.reg("rip"), x64.reg("rax")) == (0x400000, 7)


@pytest.mark.parametrize("arch", sorted(ARCHITECTURES))
def test_rewritten_code_is_not_run_from_cache(arch: str) -> None:
    first, second, reg1, reg2 = TWO_MOVES[arch]
    session = Session(arch)
    session.type("toggle_direct")
    session.type(first)
    session.type(second)
    assert (session.reg(reg1), session.reg(reg2)) == (1, 2)


def test_patching_part_of_an_instruction_takes_effect(x64: Session) -> None:
    x64.type("mov rax, 1")
    x64.type("set_mem 0x400003 9 1")
    x64.type("set_reg rip 0x400000")
    x64.type("step")
    assert x64.reg("rax") == 9


# ---------------------------------------------------------------------------
# Every architecture can use its stack
# ---------------------------------------------------------------------------

STORE_AND_LOAD = {
    "x86": ("mov eax, 5", "push eax", "pop ebx", "ebx"),
    "x64": ("mov rax, 5", "push rax", "pop rbx", "rbx"),
    "arm": ("mov r0, #5", "push {r0}", "pop {r1}", "r1"),
    "arm64": ("mov x0, #5", "str x0, [sp, #-16]!", "ldr x1, [sp], #16", "x1"),
    "mips32": ("addiu $v0, $zero, 5", "sw $v0, 0($sp)", "lw $v1, 0($sp)", "r3 (v1)"),
    "mips64": ("daddiu $v0, $zero, 5", "sd $v0, 0($sp)", "ld $v1, 0($sp)", "r3 (v1)"),
    "ppc32": ("li 3, 5", "stw 3, 0(1)", "lwz 4, 0(1)", "r4"),
    "ppc64": ("li 3, 5", "std 3, 0(1)", "ld 4, 0(1)", "r4"),
}


@pytest.mark.parametrize("arch", sorted(ARCHITECTURES))
def test_stack_store_and_load(arch: str) -> None:
    *lines, register = STORE_AND_LOAD[arch]
    session = Session(arch)
    for line in lines:
        assert "error" not in session.type(line)
    assert session.reg(register) == 5


def test_ppc64_runs_64_bit_instructions() -> None:
    session = Session("ppc64")
    for line in (
        "li 3, 5",
        "sldi 4, 3, 32",
        "mulld 5, 4, 3",
        "divd 6, 5, 3",
        "bl 0x10000040",
        "mflr 7",
    ):
        assert "error" not in session.type(line)
    assert session.reg("r4") == session.reg("r6") == 5 << 32
    assert session.reg("r5") == 25 << 32
    assert session.reg("r7") == 0x10000014


# ---------------------------------------------------------------------------
# Mistakes are reported, not fatal
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "line, expected",
    [
        ("set_reg nope 1", "error: Unknown register 'nope'"),
        ("set_mem $rsp -1", "error: "),
        ("set_mem $rsp 0x1122334455667788", "error: "),
        ("memory $rsp -1", "error: "),
        ("disasm $rsp -1", "error: "),
    ],
)
def test_bad_input_prints_an_error(x64: Session, line: str, expected: str) -> None:
    assert expected in x64.type(line)
    assert "error" not in x64.type("nop")


GOOD_STATE: dict[str, Any] = {
    "version": 1,
    "architecture": "arm",
    "registers": {},
    "memory_regions": {},
    "code_history": [],
    "breakpoints": [],
}


@pytest.mark.parametrize(
    "content",
    [
        b"[]",
        b"\xff\xfe\x00",
        json.dumps({**GOOD_STATE, "architecture": "z80"}).encode(),
        json.dumps({**GOOD_STATE, "architecture": ["arm"]}).encode(),
        json.dumps({**GOOD_STATE, "registers": []}).encode(),
        json.dumps({**GOOD_STATE, "memory_regions": []}).encode(),
        json.dumps({**GOOD_STATE, "memory_regions": {"code": {}}}).encode(),
        json.dumps({**GOOD_STATE, "breakpoints": {}}).encode(),
        json.dumps({**GOOD_STATE, "code_history": 3}).encode(),
        json.dumps({**GOOD_STATE, "float_registers": []}).encode(),
        json.dumps({**GOOD_STATE, "float_registers": {"d0": "1"}}).encode(),
        json.dumps({**GOOD_STATE, "float_registers": {"d0": -1}}).encode(),
        json.dumps({**GOOD_STATE, "float_registers": {"d0": 1 << 128}}).encode(),
    ],
)
def test_bad_state_file_leaves_the_session_alone(
    x64: Session, tmp_path: Path, content: bytes
) -> None:
    path = tmp_path / "state.json"
    path.write_bytes(content)
    x64.type("mov rax, 5")

    assert "error: " in x64.type(f"load {path}")

    assert x64.engine.current_arch_name == "x64"
    assert x64.reg("rax") == 5


# ---------------------------------------------------------------------------
# Breakpoints
# ---------------------------------------------------------------------------


def test_run_continues_past_a_breakpoint(x64: Session) -> None:
    load(x64, "mov rax, 1", "mov rbx, 2", "mov rcx, 3")
    x64.type("bp 0x400007")

    output = x64.type("run 3")
    assert "Executed 1 instructions" in output
    assert "Hit breakpoint at 0x400007" in output

    output = x64.type("run 2")
    assert "Executed 2 instructions" in output
    assert "Hit breakpoint" not in output
    assert (x64.reg("rbx"), x64.reg("rcx")) == (2, 3)


def test_run_stops_each_time_round_a_loop(x64: Session) -> None:
    load(x64, "mov rcx, 3", "x: dec rcx; jnz x")
    x64.type("bp 0x400007")
    for remaining in (3, 2, 1):
        assert "Hit breakpoint" in x64.type("run 100")
        assert x64.reg("rcx") == remaining


# ---------------------------------------------------------------------------
# Flags panel
# ---------------------------------------------------------------------------


def flags_set(session: Session) -> set[str]:
    snapshot = session.engine.get_register_snapshot()
    assert snapshot.flags is not None and snapshot.flag_register_name is not None
    value = snapshot.registers[snapshot.flag_register_name]
    return {flag for flag, bit in snapshot.flags.items() if value >> bit & 1}


@pytest.mark.parametrize("arch", ["ppc32", "ppc64"])
@pytest.mark.parametrize("value, flag", [(4, "GT"), (5, "EQ"), (6, "LT")])
def test_ppc_compare_flags(arch: str, value: int, flag: str) -> None:
    session = Session(arch)
    session.type("li 3, 5")
    session.type(f"cmpwi 3, {value}")
    assert flags_set(session) == {flag}


@pytest.mark.parametrize("arch", sorted(ARCHITECTURES))
def test_flags_are_shown_with_registers(arch: str) -> None:
    assert "Flags (" in Session(arch).type("registers")


def test_flags_are_shown_after_each_instruction() -> None:
    session = Session(height=50)
    output = session.type("xor eax, eax")
    assert "Flags (RFLAGS) = 0x46" in output
    assert "Zero" in output


# ---------------------------------------------------------------------------
# MIPS register names
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("arch", ["mips32", "mips64"])
def test_mips_registers_answer_to_both_names(arch: str) -> None:
    session = Session(arch)
    session.type("set_reg v0 0x12")
    session.type("set_reg R3 0x34")
    assert (session.reg("r2"), session.reg("v1")) == (0x12, 0x34)
    assert "0x46" in session.type("? $v0 + $r3")
    assert "error" not in session.type("? $CP0_STATUS")


def test_mips_state_file_keeps_every_register(tmp_path: Path) -> None:
    session = Session("mips32")
    session.type("addiu $v0, $zero, 5")
    before = session.engine.get_register_snapshot().registers
    session.type(f"save {tmp_path}/state.json")
    assert json.loads((tmp_path / "state.json").read_text())["registers"] == before

    session.type("arch x64")
    session.type(f"load {tmp_path}/state.json")
    assert session.engine.get_register_snapshot().registers == before


# ---------------------------------------------------------------------------
# Assembly files
# ---------------------------------------------------------------------------


def test_load_asm_supports_labels_and_comments(x64: Session, tmp_path: Path) -> None:
    source = tmp_path / "loop.asm"
    source.write_text(
        "; counts to three\n"
        "mov rcx, 3 ; don't panic\n"
        "again:\n"
        "  inc rax\n"
        "  dec rcx\n"
        "  jnz again\n"
        "mov bl, ';'\n"
    )
    assert "error" not in x64.type(f"load_asm {source}")
    x64.type("run 11")
    assert (x64.reg("rax"), x64.reg("rcx"), x64.reg("rbx")) == (3, 0, ord(";"))


def test_load_asm_at_an_address(x64: Session, tmp_path: Path) -> None:
    source = tmp_path / "jump.asm"
    source.write_text("jmp 0x400200\n")
    x64.type(f"load_asm {source} 0x400100")
    x64.type("step")
    assert x64.reg("rip") == 0x400200


@pytest.mark.parametrize(
    "text, expected",
    [
        ("mov rax, 1\n\nbadinsn foo\njnz later\n", "Line 3: 'badinsn foo'"),
        ("mov rax, 1\njmp nowhere\n", "Cannot find a symbol"),
    ],
)
def test_failed_load_asm_changes_nothing(
    x64: Session, tmp_path: Path, text: str, expected: str
) -> None:
    source = tmp_path / "bad.asm"
    source.write_text(text)
    assert expected in x64.type(f"load_asm {source}")
    assert x64.engine.code_history == []
    assert x64.engine.read_memory(0x400000, 8) == bytes(8)


def test_dumped_assembly_can_be_loaded_again(x64: Session, tmp_path: Path) -> None:
    source = tmp_path / "source.asm"
    source.write_text("mov rcx, 2\nagain: dec rcx\njnz again\n")
    x64.type(f"load_asm {source}")
    x64.type("run 5")
    x64.type("mov rax, 1; mov rbx, 2")
    code = x64.engine.read_memory(0x400000, 64)

    x64.type(f"dump_asm {tmp_path}/dump.asm")
    x64.type("reset")
    assert "error" not in x64.type(f"load_asm {tmp_path}/dump.asm")
    assert x64.engine.read_memory(0x400000, 64) == code


# ---------------------------------------------------------------------------
# Change highlighting
# ---------------------------------------------------------------------------


def test_snapshot_reports_what_changed(x64: Session) -> None:
    before = x64.repl.state_mgr.snapshot()
    x64.type("push 5")

    registers = x64.engine.get_register_snapshot().registers
    assert before.changed_registers(registers) == {"rsp", "rip"}
    stack = x64.engine.get_stack_snapshot(size=32)
    assert before.changed_stack(stack) == {x64.reg("rsp")}


def test_snapshot_ignores_a_stack_pointer_outside_the_stack(x64: Session) -> None:
    before = x64.repl.state_mgr.snapshot()
    x64.type("set_reg rsp 0x10000000")
    assert before.changed_stack(x64.engine.get_stack_snapshot(size=32)) == set()


# ---------------------------------------------------------------------------
# State files
# ---------------------------------------------------------------------------


def test_state_file_is_small_and_restores_all_memory(
    x64: Session, tmp_path: Path
) -> None:
    regions = x64.engine.get_memory_regions()

    def memory() -> list[bytes]:
        return [x64.engine.read_memory(*region) for region in regions.values()]

    x64.type("mov rax, 5")
    x64.type("push rax")
    x64.type("set_mem 0x10000010 0xff")
    saved = memory()
    path = tmp_path / "state.json"
    x64.type(f"save {path}")
    assert path.stat().st_size < 10_000

    # Dirty places the file does not mention
    for base, size in regions.values():
        x64.engine.write_memory(base, b"\xaa")
        x64.engine.write_memory(base + size - 1, b"\xaa")
    x64.type(f"load {path}")
    assert memory() == saved


# ---------------------------------------------------------------------------
# Edges
# ---------------------------------------------------------------------------


def test_last_instruction_in_a_region_can_be_used(x64: Session) -> None:
    x64.engine.write_memory(0x4FFFFE, b"\x90\x90")
    x64.type("set_reg rip 0x4ffffe")
    assert "nop" in x64.type("disasm 0x4ffffe")
    assert "error" not in x64.type("step")
    entries = x64.engine.get_code_snapshot().instructions
    assert entries[-1].address == 0x4FFFFF
    assert "error" not in x64.type("run 1")
    assert "error: Cannot read" in x64.type("step")


def test_set_reg_shows_the_stored_value(x64: Session) -> None:
    assert "RAX = 0xffffffffffffffff" in x64.type("set_reg rax -1")
    assert "EBX = 0x2\n" in x64.type("set_reg ebx 0x100000002")


# ---------------------------------------------------------------------------
# PPC floating point
# ---------------------------------------------------------------------------


def double_bits(value: float) -> int:
    return int.from_bytes(struct.pack(">d", value), "big")


@pytest.mark.parametrize("arch", ["ppc32", "ppc64"])
def test_ppc_floating_point(arch: str) -> None:
    session = Session(arch)
    session.type(f"set_reg fpr2 {double_bits(1.5)}")
    session.type(f"set_reg fpr3 {double_bits(2.25)}")
    for line in ("fadd 1, 2, 3", "stfd 1, 0(1)", "lfd 4, 0(1)", "fcmpu 0, 4, 2"):
        assert "error" not in session.type(line)
    assert session.reg("fpr4") == double_bits(3.75)
    assert flags_set(session) == {"GT"}


@pytest.mark.parametrize("arch", ["ppc32", "ppc64"])
def test_ppc_floating_point_survives_faults_and_reset(arch: str) -> None:
    session = Session(arch)
    assert "error" in session.type("lwz 3, 0(0)")
    assert "error" not in session.type("fadd 1, 2, 3")
    session.type("reset")
    assert "error" not in session.type("fadd 1, 2, 3")


# ---------------------------------------------------------------------------
# Register panels fit the terminal
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("width", [60, 80, 100, 200])
@pytest.mark.parametrize("compact", [True, False])
@pytest.mark.parametrize("arch", sorted(ARCHITECTURES))
def test_every_register_is_shown_in_full(arch: str, compact: bool, width: int) -> None:
    snapshot = Session(arch).engine.get_register_snapshot()
    digits = snapshot.word_size * 2
    # Widest possible values, each different
    for i, name in enumerate(snapshot.registers):
        snapshot.registers[name] = (1 << digits * 4) - 1 - i
    snapshot.changed = set(snapshot.registers)

    out = StringIO()
    renderer = DisplayRenderer(Console(file=out, width=width))
    renderer.render_registers(snapshot, compact=compact)

    for name, value in snapshot.registers.items():
        cells = [name.upper(), f"0x{value:0{digits}x}"]
        if not compact:
            cells.append(str(value))
        pattern = r"│\s*" + r"\s*│\s*".join(map(re.escape, cells)) + r"\s*│"
        assert re.search(pattern, out.getvalue()), cells


def test_x64_keeps_three_register_columns_at_80_wide(x64: Session) -> None:
    """Fewer columns would push the typed line off a short terminal."""
    out = StringIO()
    snapshot = x64.engine.get_register_snapshot()
    DisplayRenderer(Console(file=out, width=80)).render_registers(snapshot, compact=True)
    assert any(line.count("0x") == 3 for line in out.getvalue().splitlines())


# ---------------------------------------------------------------------------
# Floating-point and vector units are switched on
# ---------------------------------------------------------------------------

# Each program loads two values from the stack and stores their sum after them
DOUBLE_SUMS = {
    "x86": [
        "fld qword ptr [esp]",
        "fadd qword ptr [esp+8]",
        "fstp qword ptr [esp+16]",
    ],
    "x64": [
        "movsd xmm0, [rsp]",
        "addsd xmm0, [rsp+8]",
        "movsd [rsp+16], xmm0",
    ],
    "arm": [
        "vldr d1, [sp]",
        "vldr d2, [sp, #8]",
        "vadd.f64 d0, d1, d2",
        "vstr d0, [sp, #16]",
    ],
    "arm64": [
        "ldr d1, [sp]",
        "ldr d2, [sp, #8]",
        "fadd d0, d1, d2",
        "str d0, [sp, #16]",
    ],
    "mips32": [
        "ldc1 $f2, 0($sp)",
        "ldc1 $f4, 8($sp)",
        "add.d $f0, $f2, $f4",
        "sdc1 $f0, 16($sp)",
    ],
    # Odd registers only hold doubles in 64-bit mode
    "mips64": [
        "ldc1 $f1, 0($sp)",
        "ldc1 $f2, 8($sp)",
        "add.d $f3, $f1, $f2",
        "sdc1 $f3, 16($sp)",
    ],
    "ppc32": [
        "lfd 1, 0(1)",
        "lfd 2, 8(1)",
        "fadd 3, 1, 2",
        "stfd 3, 16(1)",
    ],
    "ppc64": [
        "lfd 1, 0(1)",
        "lfd 2, 8(1)",
        "xsadddp 3, 1, 2",
        "stfd 3, 16(1)",
    ],
}
PPC_VECTOR_SUM = [
    "li 5, 16",
    "li 6, 32",
    "lvx 1, 0, 1",
    "lvx 2, 5, 1",
    "vadduwm 3, 1, 2",
    "stvx 3, 6, 1",
]
VECTOR_SUMS = {
    "x86": [
        "movups xmm0, [esp]",
        "movups xmm1, [esp+16]",
        "paddd xmm0, xmm1",
        "movups [esp+32], xmm0",
    ],
    "x64": [
        "movups xmm0, [rsp]",
        "movups xmm1, [rsp+16]",
        "paddd xmm0, xmm1",
        "movups [rsp+32], xmm0",
    ],
    "arm": [
        "vldmia sp, {d0, d1, d2, d3}",
        "vadd.i32 q2, q0, q1",
        "add r0, sp, #32",
        "vstmia r0, {d4, d5}",
    ],
    "arm64": [
        "ldp q0, q1, [sp]",
        "add v2.4s, v0.4s, v1.4s",
        "str q2, [sp, #32]",
    ],
    "ppc32": PPC_VECTOR_SUM,
    "ppc64": PPC_VECTOR_SUM,
}


def run_on_stack(arch: str, program: list[str], layout: str, *values: Any) -> Any:
    """Put values on the stack, run the program, and read what it stored after them."""
    session = Session(arch)
    config = session.engine.arch_config
    endian = "<" if config.is_little_endian else ">"
    stack = config.stack_base + _STACK_OFFSET
    data = struct.pack(endian + layout * 2, *values)
    session.engine.write_memory(stack, data)
    for line in program:
        assert "error" not in session.type(line)
    result = session.engine.read_memory(stack + len(data), struct.calcsize(layout))
    return struct.unpack(endian + layout, result)


@pytest.mark.parametrize("arch", sorted(ARCHITECTURES))
def test_floating_point_add(arch: str) -> None:
    assert run_on_stack(arch, DOUBLE_SUMS[arch], "d", 1.5, 2.25) == (3.75,)


@pytest.mark.parametrize("arch", sorted(VECTOR_SUMS))
def test_vector_add(arch: str) -> None:
    result = run_on_stack(arch, VECTOR_SUMS[arch], "4I", 1, 2, 3, 4, 10, 20, 30, 40)
    assert result == (11, 22, 33, 44)


def test_arm_floating_point_survives_faults_and_reset() -> None:
    session = Session("arm")
    assert "error" in session.type("mov r0, #0; ldr r0, [r0]")
    assert "error" not in session.type("vadd.f64 d0, d1, d2")
    session.type("reset")
    assert "error" not in session.type("vadd.f64 d0, d1, d2")


# ---------------------------------------------------------------------------
# Memory dumps and the calculator fit the terminal
# ---------------------------------------------------------------------------


def render(width: int, method: str, *args: Any) -> str:
    out = StringIO()
    getattr(DisplayRenderer(Console(file=out, width=width)), method)(*args)
    return out.getvalue()


@pytest.mark.parametrize("address", [0x400000, 0x7FFF00080000])
@pytest.mark.parametrize("width", [60, 80, 100, 200])
def test_memory_dump_is_shown_in_full(address: int, width: int) -> None:
    data = bytes(range(0x41, 0x41 + 36))
    output = render(width, "render_memory", address, data)
    step = 16 if width >= 100 else 8
    for i in range(0, len(data), step):
        chunk = data[i : i + step]
        pattern = rf"0x{address + i:08x}:\s*│\s*{chunk.hex(' ')}\s*│\s*"
        assert re.search(pattern + re.escape(f"|{chunk.decode()}|"), output)


@pytest.mark.parametrize("value", [1, 0xFEDCBA98, 0xFEDCBA9876543210])
@pytest.mark.parametrize("width", [80, 100, 200])
def test_calculator_values_are_shown_in_full(value: int, width: int) -> None:
    output = render(width, "render_calculation", value, "x", 8)
    for text in (str(value), hex(value), oct(value), bin(value)):
        assert re.search(rf"│\s*{text}\s*│", output), text


def test_calculator_wraps_values_wider_than_the_terminal() -> None:
    value = 0xFEDCBA9876543210
    output = render(60, "render_calculation", value, "x", 8)
    assert bin(value) in re.sub(r"[\s│]", "", output)


def test_bit_breakdown_lists_every_bit() -> None:
    output = render(80, "render_calculation", 0xFFFFFFFF, "x", 8)
    assert [int(n) for n in re.findall(r"2\^(\d+)", output)] == list(range(32))
    assert [int(n) for n in re.findall(r"bit(\d+)", output)] == list(range(32))


# ---------------------------------------------------------------------------
# fregs
# ---------------------------------------------------------------------------


def fregs(session: Session) -> dict[str, list[str]]:
    """Run fregs and return the cells after each register's name."""
    rows: dict[str, list[str]] = {}
    for line in session.type("fregs").splitlines():
        cells = [cell.strip() for cell in line.strip("│").split("│")]
        # One or two registers per line
        for half in (cells[: len(cells) // 2], cells[len(cells) // 2 :], cells):
            if len(half) in (3, 4) and re.fullmatch(r"[A-Z]+\d+", half[0]):
                rows[half[0]] = half[1:]
    return rows


@pytest.mark.parametrize(
    "arch, names",
    [
        ("x86", [f"ST{i}" for i in range(8)] + [f"XMM{i}" for i in range(8)]),
        ("x64", [f"ST{i}" for i in range(8)] + [f"XMM{i}" for i in range(16)]),
        ("arm", [f"D{i}" for i in range(32)]),
        ("arm64", [f"V{i}" for i in range(32)]),
        ("mips32", [f"F{i}" for i in range(32)]),
        ("mips64", [f"F{i}" for i in range(32)]),
        ("ppc32", [f"FPR{i}" for i in range(32)]),
        ("ppc64", [f"FPR{i}" for i in range(32)]),
    ],
)
def test_fregs_lists_every_register(arch: str, names: list[str]) -> None:
    rows = fregs(Session(arch))
    assert sorted(rows) == sorted(names)
    for name, cells in rows.items():
        if name.startswith("ST"):
            assert cells[0] == "empty"
        else:
            assert set(cells[0]) <= set("0x")


@pytest.mark.parametrize("arch", ["x86", "x64"])
def test_fregs_follows_the_x87_stack(arch: str) -> None:
    session = Session(arch)
    for line in ("fldpi", "fld1", "fchs"):
        session.type(line)
    rows = fregs(session)
    assert rows["ST0"] == ["0xbfff8000000000000000", "-1", ""]
    assert rows["ST1"] == ["0x4000c90fdaa22168c235", "3.141592653589793", ""]

    session.type("fstp st(0)")
    rows = fregs(session)
    assert rows["ST0"][1] == "3.141592653589793"
    assert rows["ST7"] == ["empty", "", ""]


def test_fregs_shows_x87_infinity_and_nan(x64: Session) -> None:
    for line in ("fld1", "fldz", "fdivp st(1), st(0)", "fldz", "fldz", "fdivp st(1), st(0)"):
        assert "error" not in x64.type(line)
    rows = fregs(x64)
    assert rows["ST0"][1] == "nan"
    assert rows["ST1"][1] == "inf"


@pytest.mark.parametrize("arch", ["x86", "x64"])
def test_fregs_shows_every_vector_lane(arch: str) -> None:
    session = Session(arch)
    stack = session.engine.arch_config.stack_base + _STACK_OFFSET
    session.engine.write_memory(stack, struct.pack("<4f", 1.5, -2, 0, 0.1))
    session.type("movups xmm3, [esp]" if arch == "x86" else "movups xmm3, [rsp]")
    cells = fregs(session)["XMM3"]
    assert cells[0] == "0x3dcccccd00000000c00000003fc00000"
    assert cells[2] == "1.5, -2, 0, 0.1"


def test_fregs_shows_both_halves_of_arm_registers() -> None:
    session = Session("arm")
    session.type("vmov.f32 s0, #1.5")
    session.type("vmov.f32 s1, #3.0")
    session.type("vmov.f64 d20, #0.25")
    rows = fregs(session)
    assert rows["D0"][0] == "0x404000003fc00000"
    assert rows["D0"][2] == "1.5, 3"
    assert rows["D20"][1] == "0.25"


def test_fregs_on_arm64() -> None:
    session = Session("arm64")
    session.type("fmov d1, #1.5")
    session.type("fmov v2.2d, #2.0")
    rows = fregs(session)
    assert rows["V1"][:2] == ["0x" + "0" * 16 + "3ff8000000000000", "1.5"]
    assert rows["V2"][1] == "2, 2"


@pytest.mark.parametrize("arch", ["mips32", "mips64"])
def test_fregs_on_mips(arch: str) -> None:
    session = Session(arch)
    stack = session.engine.arch_config.stack_base + _STACK_OFFSET
    session.engine.write_memory(stack, struct.pack(">df", -1.1, 2.5))
    session.type("ldc1 $f2, 0($sp)")
    session.type("lwc1 $f5, 8($sp)")
    rows = fregs(session)
    assert rows["F2"][1] == "-1.1"
    assert rows["F5"][2] == "2.5"
    if arch == "mips32":  # A double takes an even register and the next one
        assert rows["F3"][:2] == ["0xbff19999", ""]


@pytest.mark.parametrize("arch", ["ppc32", "ppc64"])
def test_fregs_on_ppc(arch: str) -> None:
    session = Session(arch)
    stack = session.engine.arch_config.stack_base + _STACK_OFFSET
    session.engine.write_memory(stack, struct.pack(">f", 2.5))
    session.type("lfs 1, 0(1)")
    # PPC keeps singles as doubles, so there is no float column
    assert fregs(session)["FPR1"] == ["0x4004000000000000", "2.5"]


@pytest.mark.parametrize("width", [80, 100, 120, 200])
def test_fregs_never_splits_a_number(width: int) -> None:
    """The longest numbers there are, in the widest registers with the longest name."""
    raw = "0x" + "f" * 32
    doubles = (-2.2250738585072014e-308, -1.7976931348623157e308)
    floats = struct.unpack("<4f", struct.pack("<4f", *(-1.16638425e-07,) * 3, 0.1))
    registers = [FloatRegister(f"xmm{i}", raw, doubles, floats) for i in (14, 15)]
    output = render(width, "render_float_registers", "x64", registers)

    assert max(map(len, output.splitlines())) <= width
    numbers = re.findall(r"[^\s│,]+", output)
    for text, count in {
        raw[2:]: 2,
        "-2.2250738585072014e-308": 2,
        "-1.7976931348623157e+308": 2,
        "-1.16638425e-07": 6,
        "0.1": 2,
    }.items():
        assert [n.removeprefix("0x") for n in numbers].count(text) == count, text


@pytest.mark.parametrize("arch", ["x86", "x64"])
def test_x87_and_sse_start_like_after_fninit(arch: str) -> None:
    session = Session(arch)
    stack = session.engine.arch_config.stack_base + _STACK_OFFSET
    pointer = "esp" if arch == "x86" else "rsp"
    session.type(f"fnstcw word ptr [{pointer}]")
    session.type(f"stmxcsr dword ptr [{pointer}+4]")
    data = session.engine.read_memory(stack, 8)
    assert struct.unpack("<H2xI", data) == (0x37F, 0x1F80)


# ---------------------------------------------------------------------------
# save and load keep the floating-point state
# ---------------------------------------------------------------------------

# Each program divides 1 by the 3.0 on the stack and stores the result after it
DIVISIONS = {
    "x86": ["fld1", "fdiv qword ptr [esp]", "fstp qword ptr [esp+8]"],
    "x64": ["fld1", "fdiv qword ptr [rsp]", "fstp qword ptr [rsp+8]"],
    "arm": [
        "vldr d1, [sp]",
        "vdiv.f64 d2, d1, d1",
        "vdiv.f64 d2, d2, d1",
        "vstr d2, [sp, #8]",
    ],
    "arm64": [
        "ldr d1, [sp]",
        "fdiv d2, d1, d1",
        "fdiv d2, d2, d1",
        "str d2, [sp, #8]",
    ],
    "mips": [
        "ldc1 $f2, 0($sp)",
        "div.d $f4, $f2, $f2",
        "div.d $f4, $f4, $f2",
        "sdc1 $f4, 8($sp)",
    ],
    "ppc": ["lfd 1, 0(1)", "fdiv 2, 1, 1", "fdiv 2, 2, 1", "stfd 2, 8(1)"],
}
ROUND_UP = {
    "x86": {"fpcw": 0xB7F},
    "x64": {"fpcw": 0xB7F},
    "arm": {"fpscr": 1 << 22},
    "arm64": {"fpcr": 1 << 22},
    "mips": {"fcsr": 2},
    "ppc": {"fpscr": 2},
}


def save_reset_load(session: Session, path: Path) -> None:
    for line in (f"save {path}", "reset", f"load {path}"):
        assert "error" not in session.type(line)


@pytest.mark.parametrize("arch", sorted(ARCHITECTURES))
def test_load_restores_every_float_register(arch: str, tmp_path: Path) -> None:
    session = Session(arch)
    size = session.engine.arch_config.float_register_size
    for i, reg_id in enumerate(session.engine.arch_config.float_registers.values()):
        session.engine._uc.reg_write(
            reg_id, int.from_bytes(bytes(range(i + 1, i + 1 + size)), "little")
        )
    before = fregs(session)
    save_reset_load(session, tmp_path / "state.json")
    assert fregs(session) == before
    assert len({cells[0] for cells in before.values()} - {"empty"}) >= 8


@pytest.mark.parametrize("round_up", [False, True])
@pytest.mark.parametrize("arch", sorted(ARCHITECTURES))
def test_load_restores_precision_and_rounding(
    arch: str, round_up: bool, tmp_path: Path
) -> None:
    session = Session(arch)
    config = session.engine.arch_config
    family = re.sub(r"^(mips|ppc)\d+", r"\1", arch)
    if round_up:
        session.engine.write_float_state(ROUND_UP[family])
    stack = config.stack_base + _STACK_OFFSET
    layout = "<d" if config.is_little_endian else ">d"
    session.engine.write_memory(stack, struct.pack(layout, 3.0))

    save_reset_load(session, tmp_path / "state.json")
    for line in DIVISIONS[family]:
        assert "error" not in session.type(line)
    (result,) = struct.unpack(layout, session.engine.read_memory(stack + 8, 8))
    assert result == (0.33333333333333337 if round_up else 1 / 3)


@pytest.mark.parametrize("arch", ["x86", "x64"])
def test_load_restores_the_x87_stack(arch: str, tmp_path: Path) -> None:
    session = Session(arch)
    for line in ("fldpi", "fld1", "fchs"):
        session.type(line)
    before = fregs(session)
    save_reset_load(session, tmp_path / "state.json")
    assert fregs(session) == before

    session.type("faddp")
    rows = fregs(session)
    assert rows["ST0"][1] == "2.141592653589793"
    assert rows["ST1"][0] == "empty"


def test_load_restores_floats_for_another_architecture(tmp_path: Path) -> None:
    arm = Session("arm")
    arm.type("vmov.f64 d3, #1.5")
    arm.type(f"save {tmp_path / 'state.json'}")
    x64 = Session()
    x64.type(f"load {tmp_path / 'state.json'}")
    assert fregs(x64) == fregs(arm)


def test_state_file_without_float_registers_still_loads(
    x64: Session, tmp_path: Path
) -> None:
    path = tmp_path / "state.json"
    path.write_text(json.dumps({**GOOD_STATE, "registers": {"r1": 7}}))
    assert "error" not in x64.type(f"load {path}")
    assert x64.reg("r1") == 7
