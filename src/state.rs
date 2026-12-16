//! Saving and restoring a session as a JSON file.

use std::collections::BTreeSet;
use std::fs;

use serde_json::{Map, Value, json};

use crate::arch::Arch;
use crate::engine::{Engine, HistoryEntry, hex};
use crate::error::{Error, Result};

const VERSION: u64 = 1;
const REQUIRED_KEYS: [&str; 6] = [
    "architecture",
    "breakpoints",
    "code_history",
    "memory_regions",
    "registers",
    "version",
];

pub fn save(engine: &Engine, path: &str) -> Result<()> {
    let text = serde_json::to_string_pretty(&capture(engine)?).expect("JSON values serialize");
    fs::write(path, text)
        .map_err(|error| Error(format!("Cannot write state file '{path}': {error}")))
}

fn capture(engine: &Engine) -> Result<Value> {
    let names = engine.arch().registers.iter().map(|r| r.name.clone());
    let values = engine.registers().into_iter().map(Value::from);
    let registers: Map<_, _> = names.zip(values).collect();
    let float_registers: Map<_, _> = engine
        .float_state()
        .into_iter()
        .map(|(name, bits)| (name.to_owned(), json!(bits)))
        .collect();

    let mut memory = Map::new();
    for region in engine.regions() {
        // Leave out the zeros at either end
        let data = engine.read_memory(region.base, region.size as usize)?;
        let end = data
            .iter()
            .rposition(|byte| *byte != 0)
            .map_or(0, |i| i + 1);
        let start = data[..end].iter().position(|byte| *byte != 0).unwrap_or(0);
        memory.insert(
            region.name.to_owned(),
            json!({
                "base": region.base + start as u64,
                "size": end - start,
                "data": hex(&data[start..end]),
            }),
        );
    }

    Ok(json!({
        "version": VERSION,
        "architecture": engine.arch().name,
        "registers": registers,
        "memory_regions": memory,
        "code_history": engine.history,
        "breakpoints": engine.breakpoints,
        "float_registers": float_registers,
    }))
}

/// Build the machine that a state file describes.
pub fn load(path: &str) -> Result<Engine> {
    let bytes = fs::read(path)
        .map_err(|error| Error(format!("Cannot read state file '{path}': {error}")))?;
    let state: Value =
        serde_json::from_slice(&bytes).map_err(|error| Error(format!("Invalid JSON: {error}")))?;
    restore(&state)
}

fn restore(state: &Value) -> Result<Engine> {
    let Some(state) = state.as_object() else {
        return Err(Error::new("State file must contain a JSON object"));
    };
    let missing: Vec<_> = REQUIRED_KEYS
        .into_iter()
        .filter(|key| !state.contains_key(*key))
        .collect();
    if !missing.is_empty() {
        let missing = missing.join(", ");
        return Err(Error(format!("Missing required keys: {missing}")));
    }
    let version = &state["version"];
    if version.as_u64() != Some(VERSION) {
        return Err(Error(format!(
            "Unsupported schema version: {version} (supported: {VERSION})"
        )));
    }
    let name = &state["architecture"];
    let Some(arch) = name.as_str().and_then(Arch::get) else {
        return Err(Error(format!("Unknown architecture: {name}")));
    };

    let mut engine = Engine::new(arch)?;
    for (name, info) in object(state, "memory_regions")? {
        let invalid = || Error(format!("Invalid memory region '{name}'"));
        let base = info["base"].as_u64().ok_or_else(invalid)?;
        let data = info["data"].as_str().and_then(unhex).ok_or_else(invalid)?;
        if engine.regions().iter().any(|region| region.name == name) {
            engine.write_memory(base, &data)?;
        }
    }
    for (name, value) in object(state, "registers")? {
        let invalid = || Error(format!("Invalid value for '{name}': {value}"));
        let value = integer(value).ok_or_else(invalid)?;
        if arch.register(name).is_some() {
            engine.write_register(name, value as u64)?;
        }
    }
    // Files from older versions do not have this
    if state.contains_key("float_registers") {
        for (name, value) in object(state, "float_registers")? {
            let bits = value.as_number().and_then(|number| number.as_u128());
            let invalid = || Error(format!("Invalid value for '{name}': {value}"));
            engine.set_float_state(name, bits.ok_or_else(invalid)?);
        }
    }
    let invalid = |error| Error(format!("Invalid 'breakpoints': {error}"));
    engine.breakpoints = BTreeSet::from_iter(array::<u64>(state, "breakpoints").map_err(invalid)?);
    let invalid = |error| Error(format!("Invalid 'code_history': {error}"));
    engine.history = array::<HistoryEntry>(state, "code_history").map_err(invalid)?;
    Ok(engine)
}

fn object<'a>(state: &'a Map<String, Value>, key: &str) -> Result<&'a Map<String, Value>> {
    let error = || Error(format!("'{key}' must be a JSON object"));
    state[key].as_object().ok_or_else(error)
}

fn array<T: serde::de::DeserializeOwned>(
    state: &Map<String, Value>,
    key: &str,
) -> serde_json::Result<Vec<T>> {
    serde_json::from_value(state[key].clone())
}

/// A register value. Negative numbers stand for their two's complement.
fn integer(value: &Value) -> Option<i128> {
    value.as_number()?.as_i128()
}

fn unhex(text: &str) -> Option<Vec<u8>> {
    let valid = text.bytes().all(|byte| byte.is_ascii_hexdigit());
    if !valid || !text.len().is_multiple_of(2) {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).ok())
        .collect()
}
