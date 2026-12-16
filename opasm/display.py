"""Display rendering for Opasm.

Rich-based terminal renderer that produces register tables, memory hex dumps,
stack panels, code disassembly, banner output, and help listings. This module
consumes structured snapshot dataclasses from the engine layer and has no
direct Unicorn, Capstone, or Keystone imports.

Public classes:
    DisplayRenderer - Rich-based terminal renderer.

Re-exported from opasm.engine for convenience:
    RegisterSnapshot, StackSnapshot, CodeSnapshot, DisasmEntry
"""

from __future__ import annotations

import struct
from typing import Dict, Iterable, List, Optional, Tuple

from rich import box
from rich.columns import Columns
from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from opasm import __version__
from opasm.dispatcher import CommandEntry
from opasm.engine import (
    CodeSnapshot,
    DisasmEntry,
    FloatRegister,
    RegisterSnapshot,
    StackSnapshot,
)


# Re-export snapshot dataclasses for convenience
__all__ = [
    "DisplayRenderer",
    "RegisterSnapshot",
    "StackSnapshot",
    "CodeSnapshot",
    "DisasmEntry",
]


def _format_double(value: float) -> str:
    """Write a 64-bit number with as few digits as identify it."""
    return repr(value).removesuffix(".0")


def _format_float(value: float) -> str:
    """Write a 32-bit number with as few digits as identify it."""
    for digits in range(6, 9):
        text = f"{value:.{digits}g}"
        if struct.pack("f", float(text)) == struct.pack("f", value):
            return text
    return f"{value:.9g}"


def _join_numbers(numbers: Iterable[str], separator: str) -> str:
    """Join the numbers in a register, leaving out zeros at the end."""
    kept = list(numbers)
    while len(kept) > 1 and kept[-1] == "0":
        kept.pop()
    return separator.join(kept)


class DisplayRenderer:
    """Rich-based terminal renderer. No engine imports.

    Produces formatted terminal output for registers, stack, code disassembly,
    memory dumps, memory regions, calculations, banners, and help listings.

    Parameters:
        console: Optional Rich Console instance. If not provided, a default
                 Console is created.
    """

    def __init__(self, console: Optional[Console] = None) -> None:
        """Initialize the display renderer.

        Args:
            console: Optional Rich Console instance for output. If None,
                     a default Console is created.
        """
        self._console: Console = console if console is not None else Console()

    # ------------------------------------------------------------------
    # Banner and help
    # ------------------------------------------------------------------

    def render_banner(self, arch_name: str) -> None:
        """Render the Opasm banner with architecture info.

        Args:
            arch_name: Name of the current architecture (e.g., "x64").
        """
        banner_panel = Panel.fit(
            f"[bold cyan]Opasm Assembly REPL v{__version__}[/bold cyan]\n"
            "[dim]Powered by Capstone & Unicorn[/dim]",
            border_style="cyan",
            padding=(1, 2),
        )
        self._console.print(banner_panel)
        self._console.print(
            f"\n[yellow]Current Architecture: {arch_name.upper()}[/yellow]"
        )
        self._console.print(
            "[dim]Type assembly instructions directly or 'help' for commands, "
            "'quit' to exit[/dim]"
        )

    def render_help(self, entries: List[CommandEntry]) -> None:
        """Render the help table with command names, aliases, and usage.

        Args:
            entries: List of CommandEntry objects describing available commands.
        """
        table = Table(title="Available Commands", box=box.ROUNDED)
        table.add_column("Command", style="cyan", min_width=15)
        table.add_column("Aliases", style="yellow", min_width=15)
        table.add_column("Usage", style="white", min_width=40)

        for entry in entries:
            aliases_str = ", ".join(entry.aliases) if entry.aliases else ""
            table.add_row(entry.name, aliases_str, escape(entry.usage))

        self._console.print(table)

    # ------------------------------------------------------------------
    # Registers
    # ------------------------------------------------------------------

    def render_registers(
        self, snapshot: RegisterSnapshot, compact: bool = False
    ) -> None:
        """Render register and flag tables, highlighting changed registers.

        The flags go beside the registers if the terminal is wide enough,
        otherwise below them.

        Args:
            snapshot: RegisterSnapshot containing register values and change info.
            compact: If True, render in compact multi-column mode without headers.
        """
        # Side by side if they fit, but never so many that a value is cut off
        for groups in range(3 if compact else 2, 0, -1):
            table = self._registers_table(snapshot, compact, groups)
            if self._fits(table):
                break

        flags_table = self._flags_table(snapshot)
        if flags_table is None:
            self._console.print(table)
        else:
            self._console.print(Columns([table, flags_table]))

    def _registers_table(
        self, snapshot: RegisterSnapshot, compact: bool, groups: int
    ) -> Table:
        """Build the registers table.

        Args:
            snapshot: RegisterSnapshot containing register values and change info.
            compact: If True, leave out the headers, padding and decimal values.
            groups: How many registers to put side by side.
        """
        table = Table(
            title=f"Registers ({snapshot.arch_name.upper()})",
            box=box.ROUNDED,
            show_header=not compact,
            padding=0 if compact else (0, 1),
        )
        for _ in range(groups):
            table.add_column("Register", style="cyan", overflow="fold")
            table.add_column("Hex Value", style="yellow", overflow="fold")
            if not compact:
                table.add_column("Decimal", style="green", overflow="fold")

        cells: List[List[Text]] = []
        for name, value in snapshot.registers.items():
            style = "bold" if name in snapshot.changed else ""
            row = [name.upper(), f"0x{value:0{snapshot.word_size * 2}x}"]
            if not compact:
                row.append(str(value))
            cells.append([Text(cell, style=style) for cell in row])

        # Fill each group from top to bottom
        height = -(-len(cells) // groups)
        for i in range(height):
            table.add_row(*(cell for row in cells[i::height] for cell in row))
        return table

    def render_float_registers(
        self, arch_name: str, registers: List[FloatRegister]
    ) -> None:
        """Render floating-point and vector registers with the numbers they hold.

        Args:
            arch_name: Architecture identifier (e.g., "x64").
            registers: The decoded registers.
        """
        has_floats = any(reg.floats for reg in registers)

        # As compact as needed for the terminal: registers side by side, then one
        # per line, then each number on its own line. The last one is just tight
        # enough for the longest numbers at 80 columns.
        for groups, padding, separator in ((2, 1, ", "), (1, 1, ", "), (1, 0, "\n")):
            table = Table(
                title=f"Floating-Point Registers ({arch_name.upper()})",
                box=box.ROUNDED,
                padding=(0, padding),
                show_edge=padding > 0,
            )
            for _ in range(groups):
                table.add_column("Reg", style="cyan", no_wrap=True)
                table.add_column("Hex Value", style="yellow", no_wrap=True)
                table.add_column("Double", style="green", overflow="fold")
                if has_floats:
                    table.add_column("Float", style="magenta", overflow="fold")

            cells: List[List[str]] = []
            for reg in registers:
                raw = reg.raw if padding else reg.raw.removeprefix("0x")
                row = [reg.name.upper(), raw]
                row.append(_join_numbers(map(_format_double, reg.doubles), separator))
                if has_floats:
                    row.append(_join_numbers(map(_format_float, reg.floats), separator))
                cells.append(row)

            # Fill each group from top to bottom
            height = -(-len(cells) // groups)
            for i in range(height):
                table.add_row(*(cell for row in cells[i::height] for cell in row))
            if self._fits(table):
                break

        self._console.print(table)

    def _fits(self, table: Table) -> bool:
        """Tell whether a table fits the terminal without cutting anything off."""
        unlimited = self._console.options.update(width=1000)
        width = self._console.measure(table, options=unlimited).maximum
        return width <= self._console.width

    def _flags_table(self, snapshot: RegisterSnapshot) -> Optional[Table]:
        """Build the decoded flags table, or None if there are no flags.

        Args:
            snapshot: RegisterSnapshot with the flag register's value and layout.
        """
        name = snapshot.flag_register_name
        if name is None or name not in snapshot.registers or not snapshot.flags:
            return None
        value = snapshot.registers[name]
        descriptions = snapshot.flag_descriptions or {}

        table = Table(
            title=f"Flags ({name.upper()}) = 0x{value:x}",
            box=box.ROUNDED,
            show_header=False,
            padding=0,
        )
        cells: List[Tuple[Text, Text, Text]] = []
        for flag, bit in snapshot.flags.items():
            is_set = (value >> bit) & 1
            style = "bold green" if is_set else "dim"
            cells.append(
                (
                    Text(flag, style=style),
                    Text(str(is_set), style=style),
                    Text(descriptions.get(flag, ""), style=style),
                )
            )

        # Split into two halves side by side
        half = (len(cells) + 1) // 2
        blank = (Text(), Text(), Text())
        for i in range(half):
            right = cells[half + i] if half + i < len(cells) else blank
            table.add_row(*cells[i], *right)
        return table

    # ------------------------------------------------------------------
    # Stack
    # ------------------------------------------------------------------

    def render_stack(self, snapshot: StackSnapshot, compact: bool = False) -> None:
        """Render stack hex dump.

        Args:
            snapshot: StackSnapshot containing stack memory data.
            compact: If True, render in compact mode without headers.
        """
        if compact:
            table = Table(title="Stack", box=box.ROUNDED, show_header=False, padding=0)
            table.add_column("", style="yellow", min_width=12)
            table.add_column("", style="white", min_width=24)
            table.add_column("", style="green", min_width=8)

            for i in range(0, len(snapshot.data), snapshot.word_size):
                addr = snapshot.sp_value + i
                chunk = snapshot.data[i : i + snapshot.word_size]
                if len(chunk) >= snapshot.word_size:
                    value = int.from_bytes(
                        chunk, "little" if snapshot.is_little_endian else "big"
                    )
                    hex_val = f"0x{value:0{snapshot.word_size * 2}x}"

                    if addr in snapshot.changed_addresses:
                        hex_val_display = f"[bold]{hex_val}[/bold]"
                        addr_display = f"[bold]0x{addr:08x}:[/bold]"
                    else:
                        hex_val_display = hex_val
                        addr_display = f"0x{addr:08x}:"

                    marker = "<-- SP" if i == 0 else ""
                    table.add_row(addr_display, hex_val_display, marker)
        else:
            table = Table(title="Stack", box=box.ROUNDED)
            table.add_column("Address", style="yellow", min_width=12)
            table.add_column("Value", style="white", min_width=18)
            table.add_column("ASCII", style="green", min_width=8)
            table.add_column("", style="cyan", min_width=8)

            for i in range(0, len(snapshot.data), snapshot.word_size):
                addr = snapshot.sp_value + i
                chunk = snapshot.data[i : i + snapshot.word_size]
                if len(chunk) >= snapshot.word_size:
                    value = int.from_bytes(
                        chunk, "little" if snapshot.is_little_endian else "big"
                    )
                    hex_val = f"0x{value:0{snapshot.word_size * 2}x}"
                    ascii_str = "".join(
                        chr(b) if 32 <= b <= 126 else "." for b in chunk
                    )

                    if addr in snapshot.changed_addresses:
                        addr_display = f"[bold]0x{addr:08x}[/bold]"
                        hex_val_display = f"[bold]{hex_val}[/bold]"
                        ascii_display = Text(ascii_str, style="bold")
                    else:
                        addr_display = f"0x{addr:08x}"
                        hex_val_display = hex_val
                        ascii_display = Text(ascii_str)

                    marker = "<-- SP" if i == 0 else ""
                    table.add_row(addr_display, hex_val_display, ascii_display, marker)

        self._console.print(table)

    # ------------------------------------------------------------------
    # Code disassembly
    # ------------------------------------------------------------------

    def render_code(self, snapshot: CodeSnapshot, compact: bool = False) -> None:
        """Render disassembly with current IP highlighted.

        Args:
            snapshot: CodeSnapshot containing disassembled instructions.
            compact: If True, render in compact mode without headers.
        """
        if not snapshot.instructions:
            return

        if compact:
            table = Table(title="Code", box=box.ROUNDED, show_header=False, padding=0)
            table.add_column("", style="yellow", min_width=12)
            table.add_column("", style="cyan", min_width=16)
            table.add_column("", style="white", min_width=20)
            table.add_column("", style="green", min_width=3)
        else:
            table = Table(title="Code Disassembly", box=box.ROUNDED)
            table.add_column("Address", style="yellow", min_width=12)
            table.add_column("Bytes", style="cyan", min_width=16)
            table.add_column("Instruction", style="white", min_width=20)
            table.add_column("", style="green", min_width=5)

        for entry in snapshot.instructions:
            addr_str = f"0x{entry.address:08x}:"
            bytes_str = " ".join(f"{b:02x}" for b in entry.raw_bytes)
            insn_str = escape(f"{entry.mnemonic} {entry.operands}")

            if entry.address == snapshot.current_ip:
                if compact:
                    addr_display = f"[bold green]{addr_str}[/bold green]"
                    bytes_display = f"[bold green]{bytes_str}[/bold green]"
                    insn_display = f"[bold green]{insn_str}[/bold green]"
                    marker = "[bold green]<--[/bold green]"
                else:
                    addr_display = f"[bold green]{addr_str}[/bold green]"
                    bytes_display = f"[bold green]{bytes_str}[/bold green]"
                    insn_display = f"[bold green]{insn_str}[/bold green]"
                    marker = "[bold green]<-- IP[/bold green]"
            else:
                addr_display = addr_str
                bytes_display = bytes_str
                insn_display = insn_str
                marker = ""

            table.add_row(addr_display, bytes_display, insn_display, marker)

        self._console.print(table)

    # ------------------------------------------------------------------
    # Memory
    # ------------------------------------------------------------------

    def render_memory(self, address: int, data: bytes) -> None:
        """Render memory hex dump.

        Args:
            address: Starting address of the memory region.
            data: Raw bytes to display.
        """
        self._console.print(
            f"\n[cyan]Memory at 0x{address:x} ({len(data)} bytes):[/cyan]"
        )

        for row_size in (16, 8):
            table = Table(box=box.ROUNDED)
            table.add_column("Address", style="yellow", min_width=12)
            table.add_column("Hex", style="white")
            table.add_column("ASCII", style="green")

            for i in range(0, len(data), row_size):
                addr = address + i
                chunk = data[i : i + row_size]
                hex_str = " ".join(f"{b:02x}" for b in chunk)
                ascii_str = "".join(chr(b) if 32 <= b <= 126 else "." for b in chunk)
                table.add_row(f"0x{addr:08x}:", hex_str, Text(f"|{ascii_str}|"))
            if self._fits(table):
                break

        self._console.print(table)

    def render_memory_regions(self, regions: Dict[str, Tuple[int, int]]) -> None:
        """Render memory region table.

        Args:
            regions: Mapping of region name to (base_address, size) tuple.
        """
        table = Table(title="Memory Regions", box=box.ROUNDED)
        table.add_column("Region", style="cyan", min_width=10)
        table.add_column("Start Address", style="yellow", min_width=15)
        table.add_column("End Address", style="yellow", min_width=15)
        table.add_column("Size", style="green", min_width=10)
        table.add_column("Purpose", style="white", min_width=20)

        for name, (base, size) in regions.items():
            end_addr = base + size - 1
            size_str = f"{size // 1024}KB" if size >= 1024 else f"{size}B"

            if name == "code":
                purpose = "Executable code region"
            elif name == "stack":
                purpose = "Stack memory region"
            elif name == "data":
                purpose = "Data storage region"
            else:
                purpose = "Memory region"

            table.add_row(
                name.upper(),
                f"0x{base:08x}",
                f"0x{end_addr:08x}",
                size_str,
                purpose,
            )

        self._console.print(table)

    # ------------------------------------------------------------------
    # Calculator
    # ------------------------------------------------------------------

    def render_calculation(self, result: int, expression: str, word_size: int) -> None:
        """Render calculation result in WinDbg style.

        Args:
            result: The computed integer result.
            expression: The original expression string.
            word_size: Architecture word size in bytes (4 or 8).
        """
        # Format in various representations
        hex_val = f"0x{result:x}" if result >= 0 else f"-0x{abs(result):x}"
        decimal_val = str(result)

        # Handle signed/unsigned representations
        max_val = (1 << (word_size * 8)) - 1

        if result < 0:
            unsigned_val = result + (1 << (word_size * 8))
            if unsigned_val > max_val:
                unsigned_val = result
        else:
            unsigned_val = result

        # Binary representation
        if result >= 0 and result <= max_val:
            binary_val = f"0b{result:b}"
        else:
            binary_val = f"0b{result & ((1 << (word_size * 8)) - 1):b}"

        # Octal representation
        octal_val = f"0o{result:o}" if result >= 0 else f"-0o{abs(result):o}"

        # ASCII representation
        ascii_val = ""
        if 0 <= result <= 127:
            if 32 <= result <= 126:
                ascii_val = f"'{chr(result)}'"
            else:
                ascii_val = f"'\\x{result:02x}'"

        rows = [("Decimal", decimal_val), ("Hexadecimal", hex_val)]
        if result != unsigned_val:
            rows.append(("Unsigned", str(unsigned_val)))
        else:
            rows.append(("Octal", octal_val))
        rows.append(("Binary", binary_val))
        if ascii_val:
            rows.append(("ASCII", ascii_val))

        # Two formats side by side if they fit, otherwise one per line
        for groups in (2, 1):
            table = Table(
                title=f"Calculator: {escape(expression)}",
                box=box.ROUNDED,
                padding=(0, groups - 1),
            )
            for _ in range(groups):
                table.add_column("Format", style="cyan")
                table.add_column("Value", style="yellow", overflow="fold")
            for i in range(0, len(rows), groups):
                table.add_row(*(cell for row in rows[i : i + groups] for cell in row))
            if self._fits(table):
                break

        self._console.print(table)

        # Show bit breakdown for interesting values
        if result != 0 and 0 < result <= 0xFFFFFFFF:
            self._render_bit_breakdown(result)

    # ------------------------------------------------------------------
    # Panel suppression logic
    # ------------------------------------------------------------------

    def should_show_panels(self, auto_display: bool) -> Tuple[bool, bool, bool]:
        """Determine which panels to show based on terminal height.

        Returns a tuple of (show_registers, show_stack, show_code) based
        on terminal height thresholds:
        - < 25 lines: (False, False, False) - no panels
        - 25-34 lines: (True, False, False) - registers only
        - 35-44 lines: (True, True, False) - registers + stack
        - >= 45 lines: (True, True, True) - all panels

        Args:
            auto_display: If False, returns (False, False, False) regardless.

        Returns:
            Tuple of three booleans indicating which panels to render.
        """
        if not auto_display:
            return (False, False, False)

        try:
            size = self._console.size
            height = size.height
        except Exception:
            height = 24  # Default fallback

        show_registers = height >= 25
        show_stack = height >= 35
        show_code = height >= 45

        return (show_registers, show_stack, show_code)

    # ------------------------------------------------------------------
    # Message output
    # ------------------------------------------------------------------

    def print_info(self, message: str) -> None:
        """Print informational message in green.

        Args:
            message: The message text to display.
        """
        self._console.print(f"[green]{escape(message)}[/green]")

    def print_error(self, message: str) -> None:
        """Print error message in red with 'error: ' prefix.

        Args:
            message: The error description to display.
        """
        self._console.print(f"[red]error: {escape(message)}[/red]")

    def print_warning(self, message: str) -> None:
        """Print warning message in yellow.

        Args:
            message: The warning text to display.
        """
        self._console.print(f"[yellow]warning: {escape(message)}[/yellow]")

    # ------------------------------------------------------------------
    # Private helpers
    # ------------------------------------------------------------------

    def _render_bit_breakdown(self, value: int) -> None:
        """Render bit-by-bit breakdown of a value.

        Args:
            value: The integer value to break down into bits.
        """
        table = Table(title="Bit Breakdown", box=box.ROUNDED, show_header=False)
        table.add_column("", style="cyan")
        table.add_column("", style="yellow")

        set_bits: List[int] = []
        for i in range(32):
            if (value >> i) & 1:
                set_bits.append(i)

        if set_bits:
            bits_str = " + ".join([f"2^{bit}" for bit in set_bits])
            table.add_row("Powers", bits_str)

            positions_str = " + ".join([f"bit{bit}" for bit in set_bits])
            table.add_row("Positions", positions_str)

        self._console.print(table)
