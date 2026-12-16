//! Compares the engines with results recorded from the Python version of opasm.

use capstone::{Capstone, Endian, NO_EXTRA_MODE};
use opasm::arch::Arch;
use opasm::assembler::Assembler;
use serde_json::{Value, json};

fn golden(name: &str) -> Value {
    let path = format!("{}/tests/golden/{name}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

#[test]
fn architecture_tables_match() {
    let golden = golden("architectures.json");
    let names: Vec<_> = golden.as_object().unwrap().keys().collect();
    assert_eq!(names, Arch::names());
    for arch in opasm::arch::ARCHITECTURES.iter() {
        let registers: Vec<_> = arch.registers.iter().map(|r| (&r.name, r.id)).collect();
        let flags: Vec<_> = arch
            .flags
            .iter()
            .map(|f| (f.name, f.bit, f.description))
            .collect();
        let ours = json!({
            "little_endian": arch.little_endian,
            "word_size": arch.word_size,
            "registers": registers,
            "ip": arch.ip,
            "sp": arch.sp,
            "code_base": arch.code_base,
            "stack_base": arch.stack_base,
            "data_base": arch.data_base,
            "flat_memory": arch.flat_memory,
            "startup_bits": arch.startup_bits,
            "float_registers": arch.float_registers,
            "float_size": arch.float_size,
            "float_state": arch.float_state,
            "flag_register": arch.flag_register,
            "flags": flags,
            // Python adds the byte order later
            "uc_mode": arch.uc.1.0 & !(1 << 30),
        });
        assert_eq!(ours, golden[arch.name], "{}", arch.name);
    }
}

#[test]
fn assembly_and_disassembly_match() {
    let mut wrong = Vec::new();
    for entry in golden("assembly.json").as_array().unwrap() {
        let arch = Arch::get(entry["arch"].as_str().unwrap()).unwrap();
        let text = entry["text"].as_str().unwrap();
        let endian = if arch.little_endian {
            Endian::Little
        } else {
            Endian::Big
        };
        let capstone =
            Capstone::new_raw(arch.cs.0, arch.cs.1, NO_EXTRA_MODE, Some(endian)).unwrap();
        let assembler = Assembler::new(arch.ks.0, arch.ks.1).unwrap();

        let ours = match assembler.assemble(text, arch.code_base) {
            Ok(code) if code.is_empty() => format!("Failed to assemble instruction: {text}"),
            Ok(code) => {
                let hex: String = code.iter().map(|byte| format!("{byte:02x}")).collect();
                let instructions = capstone.disasm_all(&code, arch.code_base).unwrap();
                let text: Vec<_> = instructions
                    .iter()
                    .map(|i| format!("{} {}", i.mnemonic().unwrap(), i.op_str().unwrap()))
                    .collect();
                format!("{hex} {text:?}")
            }
            Err(error) => format!("Assembly failed for '{text}': {}", error.message),
        };
        let theirs = match entry["error"].as_str() {
            Some(error) => error.to_owned(),
            None => {
                let text: Vec<_> = entry["disasm"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|t| t.as_str().unwrap())
                    .collect();
                format!("{} {text:?}", entry["bytes"].as_str().unwrap())
            }
        };
        if ours != theirs {
            wrong.push(format!(
                "{} {text:?}\n  rust:   {ours}\n  python: {theirs}",
                arch.name
            ));
        }
    }
    assert!(
        wrong.is_empty(),
        "{} differ:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
}
