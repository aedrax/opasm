# OpAsm

<img src="https://github.com/user-attachments/assets/08428fb0-c8f0-4ff6-a253-abd5913b9647" width="200" alt="An opossum curled into a loop">

An interactive assembly REPL built on Unicorn, Capstone, and Keystone, with a full-screen terminal interface. Type instructions, watch them execute, see registers change. Supports x86, x64, ARM, ARM64, MIPS32, MIPS64, PPC32, and PPC64.

<p align="center">
  <img src="assets/readme/demo.gif" width="100%" alt="opasm runs mov rbx, 0x2a and the changed register turns red. Then it loads a small program, steps through it and stops at a breakpoint on a jump. Clicking the zero flag changes the prediction next to the jump from TAKEN to NOT taken, and the next step leaves the loop.">
</p>

You type assembly. It runs. You see what happened.

## Install

Download opasm, unpack it, and start `opasm` in a terminal:

| System | Download |
|---|---|
| macOS 11 or newer, Apple Silicon and Intel | [opasm-macos-universal.zip](https://github.com/aedrax/opasm/releases/latest/download/opasm-macos-universal.zip) |
| Linux x86-64 with glibc 2.34 or newer, such as Ubuntu 22.04 and Debian 12 | [opasm-linux-x86_64.tar.gz](https://github.com/aedrax/opasm/releases/latest/download/opasm-linux-x86_64.tar.gz) |
| Windows 10 or newer, x64 | [opasm-windows-x64.zip](https://github.com/aedrax/opasm/releases/latest/download/opasm-windows-x64.zip) |

### From source

You need [Rust](https://rustup.rs) 1.88 or newer. The three engines are compiled too, which takes a minute or more the first time and needs CMake, Python 3, a C++ compiler and libclang:

```bash
xcode-select --install && brew install cmake    # macOS
sudo apt install build-essential cmake python3 libclang-dev    # Debian, Ubuntu
```

Then:

```bash
cargo install --git https://github.com/aedrax/opasm
opasm
```

Or from a clone, `cargo run --release`. On Windows, install Visual Studio's C++ tools and LLVM as well, and build from a clone, because it contains settings that `cargo install --git` does not read.

## What it does

If it's not a command, it's treated as an instruction.

- What the last command changed is red. Code, stack and data addresses each have their own color.
- Values that are addresses show what they point to, down to the instruction or text at the end. Registers do too if the terminal has room.
- The next instruction shows whether it will branch, and why.
- `watch` keeps a piece of memory on screen.
- Registers, flags, memory and breakpoints can be changed right in the panels, with the keyboard or the mouse.
- The panels can be dragged around, put side by side, resized and zoomed. opasm remembers how you left them.
- In a short terminal, or when a command prints a lot, the stack goes first, then watched memory, then code.

## Keys

| Key | |
|---|---|
| F1 | list the commands |
| F2 | add or remove a breakpoint at the next instruction |
| F3 | return to automatic sizes, or change to the next ready-made layout |
| F4 | zoom the current panel, or the output, and back |
| F7 | step |
| F9 | run |
| Enter on an empty line | repeat the last `step` or `run` |
| Up, Down | earlier lines |
| Tab | complete a command, `$register`, architecture or file name. On an empty line, go to the panels |
| Shift+Tab | go to the panels from below |
| Ctrl+G | show an address in the stack or code panel |
| PgUp, PgDn | scroll the output |
| Ctrl+C | stop a long run, or clear the line |
| Ctrl+D | quit |

Pasting several lines runs each of them.

### In the panels

| Key | Mouse | |
|---|---|---|
| Tab, Shift+Tab | click a title | go to another panel |
| F4 | click the title of the current panel | zoom it, and back. Another panel you go to is zoomed instead |
| Shift+arrows, Alt+arrows | drag the name in a title | move the panel |
| + and - | drag the line above a panel | give it more or fewer rows |
| > and < | drag the line between columns | give it more or fewer columns |
| Arrows, PgUp, PgDn | wheel | move, and scroll through memory |
| Enter, Space | click what is selected | enter a new value for a register, a word on the stack or a watched byte, toggle a flag, or toggle a breakpoint |
| F2 in the code | click left of an address | toggle a breakpoint |
| Home, Backspace | click a title | return to the instruction pointer or stack pointer |
| Ctrl+G | | show another address, by default the one that is selected or that the selection points to |
| Esc | click the prompt | back to the prompt. Typing anything goes there too |

A new value can be any expression, such as `$rsp + 0x10`. The code panel also returns to the instruction pointer by itself when that moves. The stack panel stays where you put it, so you can watch other memory while stepping.

### Arranging the panels

<p align="center">
  <img src="assets/readme/panels.gif" width="100%" alt="The stack panel is dragged next to the code panel, the lines between panels are dragged to resize them, the code panel is zoomed and back, and F3 goes through the ready-made layouts.">
</p>

Drag a panel by the name in its title, and the part of the screen where it will go lights up. Near the left or right end of another panel it goes beside that one, otherwise above or below it. At the very edge of the screen it goes beside all the others. Esc cancels.

The keys move the current panel one step at a time: past its neighbor, beside it, out of its row or column, and finally to the edge of the screen. At the prompt, they move the output.

Drag the lines to change the sizes: the one between two columns, or the one to the left of a panel's name for the rows above and below it. The topmost panel has nothing above it, so its line moves the panel instead. When the panel next to a line has nothing left to give, the one after it gives some. Sizes you have chosen stay the same whatever the panels show, and change only with the size of the terminal. Registers and watched memory still get the rows they need, unless they had too few when you moved a line, or it was next to them.

F3 returns to automatic sizes first. Then it goes through three layouts: everything in one column, two columns above the output, and two columns from top to bottom. After you have moved something, it starts with the first one.

Columns are at least as wide as their values need. If the terminal is too narrow for that, they go below each other until it is wider. If it is too short for the rows you have chosen, the rows are automatic until it is taller.

The layout is kept in `~/.local/state/opasm/layout.json`, or in `$XDG_STATE_HOME/opasm` if that is set. It is saved on every change, and the zoom is not part of it. Delete the file to start afresh.

### Copying text

Because opasm uses the mouse, selecting text to copy it needs an extra key in most terminals: Shift, or Option in iTerm2, or Fn in the macOS Terminal.

## Commands

```
arch [name]             switch or show architecture
endian                  show the byte order
registers / reg         dump all registers
fregs                   dump floating-point and vector registers
memory <addr> [size]    hex dump
telescope [addr] [n]    words of memory and what they point to (default $sp)
regions                 show memory regions
disasm [addr] [count]   disassemble
watch <addr> [size]     keep memory on screen (default 16 bytes)
unwatch <addr>          stop watching
bp <addr>               set breakpoint
clear_bp <addr>         remove breakpoint
list_bp                 show breakpoints
step                    single-step
run [count]             run (stops at breakpoints, default 10 instructions)
set_reg <reg> <val>     write a register
set_mem <addr> <val>    write memory
load_asm <file> [addr]  assemble a file into memory
load_bin <file> [addr]  load raw bytes
dump_asm <file>         export instruction history
dump_mem <f> <a> <sz>   export memory
save <file>             save full state (JSON)
load <file>             restore state
toggle_display          panels on/off
toggle_direct           direct execution mode
? <expr>                calculator (supports $reg refs)
reset                   wipe state
quit / exit             done
```

`fregs` shows each register in hex and as the doubles and floats it holds, lowest first, with zeros at the end left out.

In files read by `load_asm`, `;` starts a comment and labels can be used as jump targets.

Registers and expressions without spaces work anywhere you'd put an address: `memory $rsp`, `bp $rax+0x10`, etc.

## Scripts

Commands can also come from a file or another program. The output is then plain text:

```bash
printf 'arch arm64\nmov x0, #5\nregisters\n' | opasm
```

## Direct execution mode

`toggle_direct` lets you run instructions without advancing the instruction pointer or modifying program memory. Useful for poking at registers without disturbing loaded code.

## Architectures

| Arch | Registers | Endian |
|------|-----------|--------|
| x86 | EAX-EDX, ESI, EDI, ESP, EBP, EIP, EFLAGS + sub-regs | little |
| x64 | RAX-RDX, RSI, RDI, RSP, RBP, RIP, RFLAGS, R8-R15 | little |
| arm | R0-R12, SP, LR, PC, CPSR | little |
| arm64 | X0-X30, SP, PC, NZCV | little |
| mips32 | $zero-$ra, PC, CP0_STATUS | big |
| mips64 | same as mips32, 64-bit | big |
| ppc32 | R0-R31, FPR0-FPR31, LR, CTR, XER, CR, PC | big |
| ppc64 | same as ppc32, 64-bit | big |

Switch at runtime with `arch arm64`, etc.

## State files

`save` and `load` persist everything like registers, floating-point and vector registers (except the PPC vector ones), memory, code history, breakpoints.

Files from version 1 still load, and the other way around. Watched memory is not saved.

## Development

```bash
cargo test
cargo clippy --all-targets
cargo fmt
```

`src/ui` draws the interface and handles keys and the mouse: `layout` (how panels are arranged), `context` (their sizes and contents), `select` (what is selected), `edit`, `prompt`, `mouse` and `resize`. Everything else is a library that knows nothing about the terminal: `session` (commands), `engine` (execution), `assembler`, `arch` (registers and flags), `calc` (expressions), `state` (saved files), `deref` (pointer chains), `branch` (branch predictions), `view` (formatting).

`tests/golden` holds results recorded from version 1, which was written in Python.

Keystone loops forever on some invalid input, so `assembler` runs it in a child process with a time limit.

Pushing a tag such as `v2.0.0` makes a release: GitHub runs the tests, builds opasm for every system and publishes the files. The same workflow can be started by hand to only build them. The macOS program is signed and notarized if these repository secrets are set: `MACOS_CERTIFICATE` (a Developer ID Application certificate as base64 of a `.p12` file), `MACOS_CERTIFICATE_PASSWORD`, `MACOS_NOTARY_KEY` (the text of an App Store Connect `.p8` key), `MACOS_NOTARY_KEY_ID` and `MACOS_NOTARY_ISSUER_ID`.

## License

GPL-2.0
