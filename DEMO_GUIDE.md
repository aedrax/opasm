# Opasm Demo Guide

This guide demonstrates how to load and use assembly files and binary blobs in Opasm.

## Files

1. **`demo.asm`** - Assembly source code file
2. **`demo.bin`** - A small program in raw machine code
3. **`strlen.asm`** - A loop that counts the letters of a word, as in the recording in the [README](README.md)

## Demo 1: Loading Assembly File

### Start Opasm
The demo files are in the repository, so start from there:
```bash
cargo run --release
```

### Load the assembly file
```bash
opasm:x64 ➤ load_asm demo.asm
```

**Expected Output:**
```
Loaded 29 lines (112 bytes) at 0x400000
Set instruction pointer to 0x400000
```

### Execute step by step
```bash
# Execute first instruction and see registers change
opasm:x64 ➤ step
Stepped one instruction

# $rax and $rip are now red (changed)
# Continue stepping. F7 does the same, and so does Enter on an empty line
opasm:x64 ➤ step
opasm:x64 ➤ step
```

After three steps, `mov rcx, 0x2222` has just run and `add rax, rbx` is next:

![Registers, stack, code and output after three steps. $rcx and $rip are red, and an arrow marks add rax, rbx](assets/readme/demo-asm.png)

```bash
# Or run multiple instructions
opasm:x64 ➤ run 5
```

### Examine memory and registers
```bash
# Show all registers, including parts of registers such as $eax
opasm:x64 ➤ registers

# Show memory at current instruction pointer
opasm:x64 ➤ memory $rip 64

# Show disassembly
opasm:x64 ➤ disasm $rip 10
```

## Demo 2: Loading Binary Blob

### Reset the environment
```bash
opasm:x64 ➤ reset
```

### Load the binary file
```bash
opasm:x64 ➤ load_bin demo.bin
opasm:x64 ➤ disasm 0x400000 5
```

**Expected Output:**
```
Loaded 45 bytes at 0x400000
Set instruction pointer to 0x400000
 → 0x0000000000400000  48 b8 48 47 46 45 44 43 42 41  movabs rax, 0x4142434445464748
   0x000000000040000a  48 c7 c3 00 10 00 00           mov rbx, 0x1000
   0x0000000000400011  48 01 d8                       add rax, rbx
   0x0000000000400014  50                             push rax
   0x0000000000400015  48 c7 c1 00 02 00 00           mov rcx, 0x200
```

### Execute the binary code
```bash
# Step through each instruction
opasm:x64 ➤ step
# Watch RAX become 0x4142434445464748 (ASCII "ABCDEFGH")

opasm:x64 ➤ step
# Watch RBX become 0x1000

opasm:x64 ➤ step
# Watch RAX become 0x4142434445465748 (original + 0x1000)

# Continue stepping to see all operations
opasm:x64 ➤ step
opasm:x64 ➤ step
```

## Demo 3: Advanced Usage

### Set breakpoints
```bash
# Start the binary again
opasm:x64 ➤ reset
opasm:x64 ➤ load_bin demo.bin

# Set breakpoint at specific address
opasm:x64 ➤ bp 0x400014

# Run until breakpoint
opasm:x64 ➤ run 10
Executed 3 instructions
Hit breakpoint at 0x400014

# Run again to continue past it
opasm:x64 ➤ run 5
Executed 5 instructions
```

### Use register dereferencing
```bash
# Show memory at current instruction pointer
opasm:x64 ➤ memory $rip 32

# Set memory at stack pointer
opasm:x64 ➤ set_mem $rsp 0xdeadbeef

# Show stack
opasm:x64 ➤ memory $rsp 64

# Show stack as words, and follow the ones that are addresses
opasm:x64 ➤ telescope
```

### Keep memory on screen
```bash
opasm:x64 ➤ watch 0x10000000
opasm:x64 ➤ set_mem 0x10000000 0x41424344
# Changed bytes are red

opasm:x64 ➤ unwatch 0x10000000
```

### Save and restore state
```bash
# Save current state
opasm:x64 ➤ save my_session.json

# Reset and reload
opasm:x64 ➤ reset
opasm:x64 ➤ load my_session.json
```

## Demo 4: Interactive Assembly

### Mix loaded code with live assembly
```bash
# Load assembly file
opasm:x64 ➤ load_asm demo.asm

# Execute some instructions
opasm:x64 ➤ run 5

# Add your own instructions
opasm:x64 ➤ mov r15, 0xcafebabe
opasm:x64 ➤ xor rax, r15
opasm:x64 ➤ push r15
```

## Demo 5: Branches

The next instruction shows whether it will branch:

```bash
opasm:x64 ➤ reset
opasm:x64 ➤ cmp rax, 1

# Write a jump without executing it
opasm:x64 ➤ set_mem $rip 0x2b75 2
```

The code panel shows:
```
   0x0000000000400000  48 83 f8 01  cmp rax, 1
 → 0x0000000000400004  75 2b        jne 0x400031   TAKEN [Reason: !Z]
```

```bash
# Set the zero flag, and it changes to NOT taken [Reason: Z]
opasm:x64 ➤ set_reg rflags 0x40
```

Clicking `ZERO` in the register panel twice switches the flag back off.

Switching it on can end a loop early:

```bash
opasm:x64 ➤ reset
opasm:x64 ➤ load_asm strlen.asm
opasm:x64 ➤ bp 0x400018
opasm:x64 ➤ run
# jne 0x400011 is next, and is TAKEN [Reason: !Z]

# Click zero twice, or
opasm:x64 ➤ set_reg rflags 0x42
opasm:x64 ➤ step
# $rip is now after the loop
```

## Demo 6: Looking around in the panels

```bash
opasm:x64 ➤ reset
opasm:x64 ➤ load_asm demo.asm
```

### Set a breakpoint and run to it
1. Press Shift+Tab on the empty line. The current instruction is selected.
2. Press Down four times and then F2. A red `●` marks `sub rcx, rbx`.
3. Press F9. The program stops there, and the code panel follows.

With the mouse, click left of the address instead.

### Change a register and look at what it points to
1. Click `$rdi` and click it again, or press Tab until the registers are selected, move to it and press Enter.
2. Type `0x10000000` and press Enter. This is the start of the data region.
3. Press Ctrl+G and Enter. The stack panel now shows the memory at that address, and its title says how to get back.

### Change memory
1. Press Enter on the selected word, type `0x4847464544434241` and press Enter. It shows up as the text "ABCDEFGH" after the address of the word in `$rdi`, if the terminal has room.
2. Use the arrow keys or the mouse wheel to see more memory.
3. Press Home to return to `$rsp`, and Esc or any letter to return to the prompt.

## Demo 7: Arranging the panels

This needs a terminal with at least 110 columns. In a narrower one, columns that don't fit go below each other.

A similar arrangement, made with the mouse:

![The stack panel is dragged next to the code panel, panels are resized and zoomed, and F3 goes through the ready-made layouts](assets/readme/panels.gif)

To try it yourself:

1. Drag the stack panel by the name in its title to the right end of the register panel. They are now side by side.
2. Press Tab until the code panel is selected, and then F4. It fills the screen, apart from a little output. Press F4 again to go back.
3. Press Shift+Right. The code panel joins the row above it, as the third column. Once more, and it takes up the whole right side of the screen.
4. Drag the line between two columns to the left or right, or press < and >.
5. Press Ctrl+D to quit and start opasm again. Everything is where you left it.
6. Press F3 to return to automatic sizes, again for the first layout, and again to see the other ready-made ones.

## Tips

- **Large Terminal**: Registers get fewer columns, which leaves room to show what they point to
- **Small Terminal**: Panels that don't fit disappear. `registers` and `telescope` always work, and PgUp scrolls
- **Tab Completion**: Press Tab while typing a command, `$register`, architecture or file name
- **Multiple Exits**: Use `quit`, `exit`, or Ctrl+D to exit. Ctrl+C stops a long `run`
- **Help**: Press F1 or type `help` for complete command reference

## Sample Assembly Programs

The `demo.asm` file includes examples of:
- Register initialization and manipulation
- Arithmetic operations (add, sub, multiply)
- Stack operations (push/pop)
- Logical operations (and, or, xor)
- Memory operations with addressing
- Bit manipulation (shifts)
