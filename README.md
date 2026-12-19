# OpAsm

<img src="https://github.com/user-attachments/assets/08428fb0-c8f0-4ff6-a253-abd5913b9647" width="200" alt="An opossum curled into a loop">

An interactive assembly REPL. Type instructions, watch them execute, see registers change. Supports x86, x64, ARM, ARM64, MIPS32, MIPS64, PPC32 and PPC64.

<p align="center">
  <img src="assets/readme/demo.gif" width="100%" alt="opasm runs mov rbx, 0x2a and the changed register turns red. Then it loads a small program, steps through it and stops at a breakpoint on a jump. Clicking the zero flag changes the prediction next to the jump from TAKEN to NOT taken, and the next step leaves the loop.">
</p>

## Install

Download, unpack, and run `opasm` in a terminal:

- [macOS 11+](https://github.com/aedrax/opasm/releases/latest/download/opasm-macos-universal.zip) (Apple Silicon and Intel)
- [Linux x86-64](https://github.com/aedrax/opasm/releases/latest/download/opasm-linux-x86_64.tar.gz) (glibc 2.34+, e.g. Ubuntu 22.04, Debian 12)
- [Windows 10+ x64](https://github.com/aedrax/opasm/releases/latest/download/opasm-windows-x64.zip)

Or build from source with [Rust](https://rustup.rs) 1.88+ and these tools:

```bash
sudo apt install build-essential cmake python3 libclang-dev pkg-config    # Debian, Ubuntu
xcode-select --install && brew install cmake pkg-config                   # macOS
cargo install --git https://github.com/aedrax/opasm
```

## Features

- Anything that isn't a command runs as an instruction.
- Changed values are highlighted, and pointers show what they point to.
- The next branch shows whether it will be taken, and why.
- Edit registers, flags, memory and breakpoints right in the panels with the keyboard or mouse.
- Drag, resize and zoom panels. Your layout is remembered.

<p align="center">
  <img src="assets/readme/panels.gif" width="100%" alt="The stack panel is dragged next to the code panel, the lines between panels are dragged to resize them, the code panel is zoomed and back, and F3 goes through the ready-made layouts.">
</p>

## Keys

| Key | |
|---|---|
| F1 | list commands |
| F2 | toggle a breakpoint |
| F3 | cycle layouts |
| F4 | zoom the current panel |
| F7 | step |
| F9 | run |
| Tab | complete, or go to the panels |
| Esc | back to the prompt |
| Ctrl+C | stop a run, or clear the line |
| Ctrl+D | quit |

To select text with the mouse, hold Shift (Option in iTerm2, Fn in the macOS Terminal).

## Commands

```
arch [name]             switch or show architecture
registers / reg         dump all registers
fregs                   dump floating-point and vector registers
memory <addr> [size]    hex dump
telescope [addr] [n]    follow pointers (default $sp)
disasm [addr] [count]   disassemble
watch <addr> [size]     keep memory on screen
bp <addr>               set breakpoint
clear_bp <addr>         remove breakpoint
step                    single-step
run [count]             run until a breakpoint
set_reg <reg> <val>     write a register
set_mem <addr> <val>    write memory
load_asm <file> [addr]  assemble a file into memory
load_bin <file> [addr]  load raw bytes
save / load <file>      save or restore state
toggle_direct           run without advancing the instruction pointer
? <expr>                calculator
reset                   wipe state
quit                    exit
```

Registers and expressions work anywhere an address does: `memory $rsp`, `bp $rax+0x10`. Press F1 for the full list.

Commands can also be piped in:

```bash
printf 'arch arm64\nmov x0, #5\nregisters\n' | opasm
```

## License

GPL-2.0
