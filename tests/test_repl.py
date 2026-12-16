"""End-to-end tests that type commands into a real OpasmREPL."""

from io import StringIO
from pathlib import Path
from typing import Any

import pytest
from rich.console import Console

from opasm.architectures import ARCHITECTURES
from opasm.display import DisplayRenderer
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
