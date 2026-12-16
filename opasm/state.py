"""State capture, change detection, and serialization for Opasm.

Provides the Snapshot class for finding what an instruction changed, and the
StateManager class for serializing/deserializing state to/from JSON files with
schema validation.

Public constants:
    STATE_SCHEMA_VERSION - Current schema version for state files.
    REQUIRED_KEYS - Set of required top-level keys in a state file.

Public classes:
    Snapshot - Registers and stack at one moment, for finding what changed.
    StateManager - Captures, serializes, and deserializes CPU/memory state.
"""

import json
from dataclasses import dataclass
from typing import Any, Dict, Set

from opasm.architectures import get_architecture, list_architectures
from opasm.engine import EngineManager, StackSnapshot
from opasm.exceptions import FileOperationError

STATE_SCHEMA_VERSION: int = 1
"""Current schema version for state serialization files."""

REQUIRED_KEYS: Set[str] = {
    "version",
    "architecture",
    "registers",
    "memory_regions",
    "code_history",
    "breakpoints",
}
"""Set of required top-level keys in a valid state file."""


@dataclass
class Snapshot:
    """The registers and stack at one moment, for finding what changed.

    Attributes:
        registers: Mapping of register name to value.
        stack_base: Address of the first byte of the stack region.
        stack: Contents of the whole stack region.
    """

    registers: Dict[str, int]
    stack_base: int
    stack: bytes

    def changed_registers(self, current: Dict[str, int]) -> Set[str]:
        """Return the names of registers whose value is now different."""
        return {n for n, value in current.items() if self.registers.get(n) != value}

    def changed_stack(self, current: StackSnapshot) -> Set[int]:
        """Return the addresses of words in *current* that are now different."""
        start = current.sp_value - self.stack_base
        if not 0 <= start < len(self.stack):
            return set()  # the stack pointer is outside the stack region
        before = self.stack[start : start + len(current.data)]
        size = current.word_size
        return {
            current.sp_value + i
            for i in range(0, len(before), size)
            if before[i : i + size] != current.data[i : i + size]
        }


class StateManager:
    """Captures, serializes, and deserializes CPU/memory state.

    Provides methods to snapshot the current engine state for detecting
    changes, and to persist/restore state via JSON files with schema
    validation.

    Parameters:
        engine: The EngineManager instance to capture state from and restore to.
    """

    def __init__(self, engine: EngineManager) -> None:
        self._engine = engine

    def capture(self) -> Dict[str, Any]:
        """Capture the current engine state as a dictionary.

        Returns a dict containing the schema version, architecture name,
        all register values, the floating-point state, memory region
        contents (hex-encoded), code history, and breakpoints.

        Returns:
            A dictionary representing the full engine state.
        """
        state: Dict[str, Any] = {
            "version": STATE_SCHEMA_VERSION,
            "architecture": self._engine.current_arch_name,
            "registers": {},
            "memory_regions": {},
            "code_history": self._engine.code_history,
            "breakpoints": list(self._engine.breakpoints),
        }

        # Capture register values
        for reg_name in self._engine.arch_config.registers:
            try:
                state["registers"][reg_name] = self._engine.read_register(reg_name)
            except (KeyError, Exception):
                pass

        state["float_registers"] = self._engine.read_float_state()

        # Capture memory region contents, without the zeros at either end
        for name, (base, size) in self._engine.get_memory_regions().items():
            data = self._engine.read_memory(base, size).rstrip(b"\0")
            used = data.lstrip(b"\0")
            state["memory_regions"][name] = {
                "base": base + len(data) - len(used),
                "size": len(used),
                "data": used.hex(),
            }

        return state

    def snapshot(self) -> Snapshot:
        """Copy the registers and stack, to find out later what changed."""
        stack_base, stack_size = self._engine.get_memory_regions()["stack"]
        return Snapshot(
            registers=self._engine.get_register_snapshot().registers,
            stack_base=stack_base,
            stack=self._engine.read_memory(stack_base, stack_size),
        )

    def save(self, filepath: str) -> None:
        """Capture state and write it to a JSON file.

        Parameters:
            filepath: Path to the output JSON file.

        Raises:
            FileOperationError: If the file cannot be written.
        """
        state = self.capture()
        try:
            with open(filepath, "w") as f:
                json.dump(state, f, indent=2)
        except OSError as exc:
            raise FileOperationError(
                f"Cannot write state file '{filepath}': {exc}"
            ) from exc

    def load(self, filepath: str) -> None:
        """Read a JSON state file, validate it, and restore state to the engine.

        Switches architecture if needed, restores register values, memory
        contents, breakpoints, and code history.

        Parameters:
            filepath: Path to the JSON state file to load.

        Raises:
            FileOperationError: If the file contains invalid JSON, is missing
                required keys, or has an unsupported schema version.
        """
        # Read and parse JSON
        try:
            with open(filepath, "r", encoding="utf-8") as f:
                data = json.load(f)
        except ValueError as exc:  # bad JSON or bad UTF-8
            raise FileOperationError(f"Invalid JSON: {exc}") from exc
        except OSError as exc:
            raise FileOperationError(
                f"Cannot read state file '{filepath}': {exc}"
            ) from exc

        # Check everything before touching the engine, so a bad file cannot
        # wipe the current session
        self.validate_state_file(data)
        try:
            memory = {
                name: (int(info["base"]), bytes.fromhex(info["data"]))
                for name, info in data["memory_regions"].items()
            }
        except (KeyError, TypeError, ValueError) as exc:
            raise FileOperationError(f"Invalid memory region: {exc!r}") from exc

        # Switch architecture if needed
        arch_name = data["architecture"]
        if arch_name != self._engine.current_arch_name:
            arch_config = get_architecture(arch_name)
            self._engine.switch_architecture(arch_config)

        # Restore memory. The file may leave out zeros, so clear each region first
        regions = self._engine.get_memory_regions()
        for name, (base, contents) in memory.items():
            if name in regions:
                region_base, region_size = regions[name]
                self._engine.write_memory(region_base, bytes(region_size))
                self._engine.write_memory(base, contents)

        # Restore registers
        for reg_name, value in data["registers"].items():
            try:
                self._engine.write_register(reg_name, value)
            except (KeyError, Exception):
                pass

        # Files from older versions do not have this
        self._engine.write_float_state(data.get("float_registers", {}))

        # Restore breakpoints
        # Clear existing breakpoints first
        for bp in list(self._engine.breakpoints):
            try:
                self._engine.remove_breakpoint(bp)
            except KeyError:
                pass

        for bp in data.get("breakpoints", []):
            self._engine.add_breakpoint(bp)

        # Restore code history via public setter
        self._engine.code_history = list(data.get("code_history", []))

    def validate_state_file(self, data: Any) -> None:
        """Validate the structure of a parsed state file.

        Checks that all required top-level keys are present with the right
        type, and that the schema version and architecture are supported.

        Parameters:
            data: The parsed state file to validate.

        Raises:
            FileOperationError: If any of these checks fail.
        """
        if not isinstance(data, dict):
            raise FileOperationError("State file must contain a JSON object")

        # Check required keys
        missing = REQUIRED_KEYS - set(data.keys())
        if missing:
            raise FileOperationError(
                f"Missing required keys: {', '.join(sorted(missing))}"
            )

        # Check schema version
        version = data["version"]
        if version != STATE_SCHEMA_VERSION:
            raise FileOperationError(
                f"Unsupported schema version: {version} (supported: {STATE_SCHEMA_VERSION})"
            )

        # Check architecture and value types
        if data["architecture"] not in list_architectures():
            raise FileOperationError(f"Unknown architecture: {data['architecture']}")
        for key, expected in (
            ("registers", dict),
            ("memory_regions", dict),
            ("code_history", list),
            ("breakpoints", list),
            ("float_registers", dict),  # optional
        ):
            if not isinstance(data.get(key, expected()), expected):
                kind = "object" if expected is dict else "array"
                raise FileOperationError(f"'{key}' must be a JSON {kind}")
        for name, value in data.get("float_registers", {}).items():
            if not isinstance(value, int) or not 0 <= value < 1 << 128:
                raise FileOperationError(f"Invalid value for '{name}': {value!r}")
