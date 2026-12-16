//! Saved files: what they hold, and what happens to broken ones.

mod common;

use std::fs;

use common::*;
use opasm::session::Session;
use proptest::prelude::*;
use serde_json::{Value, json};

const KEYS: [&str; 6] = [
    "version",
    "architecture",
    "registers",
    "memory_regions",
    "code_history",
    "breakpoints",
];

/// A complete state file with one value replaced.
fn state(key: &str, value: Value) -> Value {
    let mut state = json!({
        "version": 1,
        "architecture": "arm",
        "registers": {},
        "memory_regions": {},
        "code_history": [],
        "breakpoints": [],
    });
    state[key] = value;
    state
}

/// Load a file with this content into a session that has something to lose.
fn load(content: impl AsRef<[u8]>) -> (Session, String) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.json");
    fs::write(&path, content).unwrap();
    let mut x64 = session("x64");
    ok(&mut x64, "set_reg rax 5");
    let output = enter(&mut x64, &format!("load {}", path.display()));
    (x64, output)
}

fn assert_refused(content: impl AsRef<[u8]>, expected: &str) {
    let (x64, output) = load(content);
    assert!(
        output.starts_with("error: ") && output.contains(expected),
        "{output}"
    );
    assert_eq!((x64.engine.arch().name, reg(&x64, "rax")), ("x64", 5));
}

#[test]
fn bad_files_leave_the_session_alone() {
    assert_refused("[]", "must contain a JSON object");
    assert_refused(b"\xff\xfe\x00", "Invalid JSON");
    assert_refused("[".repeat(100_000), "Invalid JSON");
    for (key, value) in [
        ("version", json!(2)),
        ("version", json!("1")),
        ("architecture", json!("z80")),
        ("architecture", json!(["arm"])),
        ("registers", json!([])),
        ("registers", json!({"r0": "1"})),
        ("memory_regions", json!([])),
        ("memory_regions", json!({"code": {}})),
        ("memory_regions", json!({"code": {"base": 0, "data": "00"}})),
        (
            "memory_regions",
            json!({"code": {"base": 0x10000, "data": "+f"}}),
        ),
        (
            "memory_regions",
            json!({"code": {"base": 0x10000, "data": "é"}}),
        ),
        ("breakpoints", json!({})),
        ("breakpoints", json!([-1])),
        ("code_history", json!(3)),
        ("code_history", json!([{}])),
        ("float_registers", json!([])),
        ("float_registers", json!({"d0": "1"})),
        ("float_registers", json!({"d0": -1})),
    ] {
        assert_refused(state(key, value).to_string(), "");
    }
    let too_big = r#"{"d0": 340282366920938463463374607431768211456}"#;
    let content = state("float_registers", json!("HERE")).to_string();
    assert_refused(content.replace("\"HERE\"", too_big), "d0");
}

#[test]
fn saved_files_are_small_and_restore_everything() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.json");
    let memory = |x64: &Session| -> Vec<Vec<u8>> {
        let regions = x64.engine.regions().iter();
        regions
            .map(|r| x64.engine.read_memory(r.base, r.size as usize).unwrap())
            .collect()
    };
    let mut x64 = session("x64");
    for line in [
        "mov rax, 5",
        "push rax",
        "set_mem 0x10000010 0xff",
        "bp 0x400001",
    ] {
        ok(&mut x64, line);
    }
    let (saved, registers) = (memory(&x64), x64.engine.registers());
    ok(&mut x64, &format!("save {}", path.display()));
    assert!(fs::metadata(&path).unwrap().len() < 10_000);

    // Dirty places the file does not mention
    for region in x64.engine.regions().to_vec() {
        x64.engine.write_memory(region.base, &[0xAA]).unwrap();
        x64.engine
            .write_memory(region.base + region.size - 1, &[0xAA])
            .unwrap();
    }
    ok(&mut x64, "clear_bp 0x400001");
    ok(&mut x64, &format!("load {}", path.display()));
    assert_eq!((memory(&x64), x64.engine.registers()), (saved, registers));
    assert_eq!(x64.engine.breakpoints, [0x400001].into());
    let history: Vec<_> = x64
        .engine
        .history
        .iter()
        .map(|e| e.instruction.as_str())
        .collect();
    assert_eq!(history, ["mov rax, 5", "push rax"]);
}

#[test]
fn every_architecture_is_restored_from_another() {
    let dir = tempfile::tempdir().unwrap();
    for arch in ARCHES {
        let path = dir.path().join(format!("{arch}.json"));
        let mut session = session(arch);
        let names: Vec<_> = session
            .engine
            .arch()
            .registers
            .iter()
            .map(|r| r.name.clone())
            .collect();
        for (i, name) in names.iter().enumerate() {
            if session.engine.arch().register(name).unwrap().in_panel {
                session
                    .engine
                    .write_register(name, 0x100 + i as u64)
                    .unwrap();
            }
        }
        let before = (session.engine.registers(), session.engine.float_state());
        ok(&mut session, &format!("save {}", path.display()));
        let mut other = common::session(if arch == "x64" { "arm" } else { "x64" });
        ok(&mut other, &format!("load {}", path.display()));
        assert_eq!(other.engine.arch().name, arch);
        assert_eq!(
            (other.engine.registers(), other.engine.float_state()),
            before,
            "{arch}"
        );
    }
}

#[test]
fn files_from_older_versions_load() {
    // Whole regions instead of only what is in use, and no float registers
    let content = json!({
        "version": 1,
        "architecture": "x64",
        "registers": {"rax": 0x42, "rip": 0x400007, "unknown": 1},
        "memory_regions": {
            "code": {"base": 0x400000, "size": 0x100000, "data": "90".repeat(0x100000)},
            "data": {"base": 0x10000000, "size": 4, "data": "DEADbeef"},
            "other": {"base": 0, "size": 1, "data": "00"},
        },
        "code_history": [{
            "instruction": "mov rax, 0x42",
            "address": 0x400000,
            "machine_code": "48c7c042000000",
            "direct_execution": false,
        }],
        "breakpoints": [0x400010, 0x400020],
    });
    let (x64, output) = load(content.to_string());
    assert!(output.contains("State loaded"), "{output}");
    assert_eq!((reg(&x64, "rax"), reg(&x64, "rip")), (0x42, 0x400007));
    assert_eq!(
        x64.engine.read_memory(0x10000000, 4).unwrap(),
        [0xDE, 0xAD, 0xBE, 0xEF]
    );
    assert_eq!(x64.engine.read_memory(0x4FFFFF, 1).unwrap(), [0x90]);
    assert_eq!(x64.engine.breakpoints.len(), 2);
    assert_eq!(x64.engine.history[0].instruction, "mov rax, 0x42");
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn missing_keys_are_named(keys in prop::sample::subsequence(&KEYS[..], 1..=6)) {
        let mut content = state("breakpoints", json!([]));
        for key in &keys {
            content.as_object_mut().unwrap().remove(*key);
        }
        let (x64, output) = load(content.to_string());
        prop_assert!(output.contains("Missing required keys"));
        prop_assert!(keys.iter().all(|key| output.contains(key)), "{}", output);
        prop_assert_eq!(reg(&x64, "rax"), 5);
    }

    #[test]
    fn odd_files_are_refused(content in prop::collection::vec(any::<u8>(), 0..60)) {
        prop_assert!(load(content).1.starts_with("error: "));
    }
}
