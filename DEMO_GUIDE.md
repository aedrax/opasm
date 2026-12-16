# Opasm Demo Guide

This guide demonstrates how to load and use assembly files and binary blobs in the Assembly REPL.

## Files Created

1. **`demo.asm`** - Assembly source code file
2. **`create_demo_binary.py`** - Script that writes `demo.bin`, a small program in raw machine code

## Demo 1: Loading Assembly File

### Start the REPL
```bash
uv run opasm
```

### Load the assembly file
```bash
opasm:x64> load_asm demo.asm
```

**Expected Output:**
```
Loading assembly file: demo.asm
Loaded 29 lines (112 bytes) at 0x400000
Set instruction pointer to 0x400000
```

### Execute step by step
```bash
# Execute first instruction and see registers change
opasm:x64> step
Stepped one instruction

# Registers will show with RAX and RIP in bold (changed)
# Continue stepping
opasm:x64> step
opasm:x64> step

# Or run multiple instructions
opasm:x64> run 5
```

### Examine memory and registers
```bash
# Show all registers
opasm:x64> registers

# Show memory at current instruction pointer
opasm:x64> memory $rip 64

# Show disassembly
opasm:x64> disasm $rip 10
```

## Demo 2: Loading Binary Blob

### Reset the environment
```bash
opasm:x64> reset
```

### Create and load the binary file
Run `python3 create_demo_binary.py` in another terminal to write `demo.bin`, then:
```bash
opasm:x64> load_bin demo.bin
opasm:x64> disasm 0x400000 5
```

**Expected Output:**
```
Loaded 45 bytes at 0x400000
Set instruction pointer to 0x400000
                                     Code Disassembly
╭──────────────┬───────────────────────────────┬────────────────────────────────┬────────╮
│ Address      │ Bytes                         │ Instruction                    │        │
├──────────────┼───────────────────────────────┼────────────────────────────────┼────────┤
│ 0x00400000:  │ 48 b8 48 47 46 45 44 43 42 41 │ movabs rax, 0x4142434445464748 │ <-- IP │
│ 0x0040000a:  │ 48 c7 c3 00 10 00 00          │ mov rbx, 0x1000                │        │
│ 0x00400011:  │ 48 01 d8                      │ add rax, rbx                   │        │
│ 0x00400014:  │ 50                            │ push rax                       │        │
│ 0x00400015:  │ 48 c7 c1 00 02 00 00          │ mov rcx, 0x200                 │        │
╰──────────────┴───────────────────────────────┴────────────────────────────────┴────────╯
```

### Execute the binary code
```bash
# Step through each instruction
opasm:x64> step
# Watch RAX become 0x4142434445464748 (ASCII "ABCDEFGH")

opasm:x64> step  
# Watch RBX become 0x1000

opasm:x64> step
# Watch RAX become 0x4142434445465748 (original + 0x1000)

# Continue stepping to see all operations
opasm:x64> step
opasm:x64> step
```

## Demo 3: Advanced Usage

### Set breakpoints
```bash
# Start the binary again
opasm:x64> reset
opasm:x64> load_bin demo.bin

# Set breakpoint at specific address
opasm:x64> bp 0x400014

# Run until breakpoint
opasm:x64> run 10
Executed 3 instructions
Hit breakpoint at 0x400014

# Run again to continue past it
opasm:x64> run 5
Executed 5 instructions
```

### Use register dereferencing
```bash
# Show memory at current instruction pointer
opasm:x64> memory $rip 32

# Set memory at stack pointer
opasm:x64> set_mem $rsp 0xdeadbeef

# Show stack
opasm:x64> memory $rsp 64
```

### Save and restore state
```bash
# Save current state
opasm:x64> save my_session.json

# Reset and reload
opasm:x64> reset
opasm:x64> load my_session.json
```

## Demo 4: Interactive Assembly

### Mix loaded code with live assembly
```bash
# Load assembly file
opasm:x64> load_asm demo.asm

# Execute some instructions
opasm:x64> run 5

# Add your own instructions
opasm:x64> mov r15, 0xcafebabe
opasm:x64> xor rax, r15
opasm:x64> push r15
```

## Key Features Demonstrated

1. **Assembly File Loading**: Complete programs can be written in files and loaded
2. **Binary Blob Loading**: Pre-compiled machine code can be analyzed
3. **Real-time Execution**: Step through code with immediate visual feedback
4. **State Change Highlighting**: Changed registers/memory appear in bold
5. **Responsive Display**: Registers, flags, stack and code auto-display based on terminal size
6. **Register Dereferencing**: Use `$register` syntax for dynamic addressing
7. **Mixed Execution**: Combine loaded code with interactive assembly

## Tips

- **Large Terminal**: You'll see automatic register and stack display with changes highlighted
- **Small Terminal**: Use manual commands like `registers` and `memory $rsp`
- **Tab Completion**: Press Tab while typing a command name
- **Multiple Exits**: Use `quit`, `exit`, or Ctrl+D to exit. Ctrl+C stops a long `run`
- **Help**: Type `help` for complete command reference

## Sample Assembly Programs

The `demo.asm` file includes examples of:
- Register initialization and manipulation
- Arithmetic operations (add, sub, multiply)
- Stack operations (push/pop)
- Logical operations (and, or, xor)
- Memory operations with addressing
- Bit manipulation (shifts)
