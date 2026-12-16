//! Follows values that are addresses to what they point at.

use crate::engine::Engine;

/// How many pointers to follow.
const MAX_DEPTH: usize = 4;
/// Fewer characters than this are more likely a number than text.
const MIN_TEXT: usize = 4;
const MAX_TEXT: usize = 32;

/// Something a value leads to.
#[derive(Debug, Clone, PartialEq)]
pub enum Link {
    Value(u64),
    Text(String),
    Instruction(String),
}

/// What a value points to, what that points to, and so on. Empty if the value is
/// not the address of any memory.
pub fn chain(engine: &Engine, value: u64) -> Vec<Link> {
    let word_size = engine.arch().word_size;
    let mut links = Vec::new();
    let mut seen = vec![value];
    let mut pointer = value;
    while let Some(region) = engine.region_of(pointer) {
        if region.name == "code" {
            let code = engine.disassemble(pointer, 1).unwrap_or_default();
            links.extend(code.first().map(|i| Link::Instruction(i.text())));
            break;
        }
        let Ok(bytes) = engine.read_memory(pointer, word_size) else {
            break;
        };
        let word = engine.arch().word(&bytes);
        links.push(Link::Value(word));
        if let Some(text) = text_at(engine, pointer) {
            links.push(Link::Text(text));
            break;
        }
        if seen.contains(&word) || seen.len() > MAX_DEPTH {
            break;
        }
        seen.push(word);
        pointer = word;
    }
    links
}

/// Printable text at an address, if there is enough of it to be deliberate.
fn text_at(engine: &Engine, address: u64) -> Option<String> {
    let region = engine.region_of(address)?;
    let available = (region.base + region.size - address) as usize;
    let bytes = engine.read_memory(address, available.min(MAX_TEXT)).ok()?;
    let printable = bytes.iter().take_while(|byte| matches!(byte, b' '..=b'~'));
    let text: String = printable.map(|byte| char::from(*byte)).collect();
    (text.len() >= MIN_TEXT).then_some(text)
}
