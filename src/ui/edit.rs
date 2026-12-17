//! Asking for the new value of something, in place of the prompt.

use num_bigint::BigInt;
use num_traits::Signed;
use ratatui::crossterm::event::{Event, KeyCode, KeyModifiers};
use tui_input::backend::crossterm::EventHandler;
use tui_input::{Input, InputRequest};

use crate::error::{Error, Result};

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Purpose {
    /// By its position in the list of the architecture.
    Register(usize),
    Memory {
        address: u64,
        size: usize,
    },
    /// Show another address.
    GoTo,
}

pub struct Edit {
    pub purpose: Purpose,
    pub input: Input,
    /// Nothing was typed yet, so typing replaces the old value.
    pub is_untouched: bool,
}

impl Edit {
    pub fn new(purpose: Purpose, value: String) -> Self {
        Self {
            purpose,
            input: Input::new(value),
            is_untouched: true,
        }
    }

    pub fn handle(&mut self, event: &Event) {
        let replaces = match event {
            Event::Paste(_) => true,
            Event::Key(key) => {
                let is_text = matches!(
                    key.code,
                    KeyCode::Char(_) | KeyCode::Backspace | KeyCode::Delete
                );
                is_text && (key.modifiers - KeyModifiers::SHIFT).is_empty()
            }
            _ => return,
        };
        if self.is_untouched && replaces {
            self.input.reset();
        }
        self.is_untouched = false;
        if let Event::Paste(text) = event {
            for character in text.trim().chars().filter(|c| !c.is_control()) {
                self.input.handle(InputRequest::InsertChar(character));
            }
        } else {
            self.input.handle_event(event);
        }
    }
}

/// Make a value fit into bytes. Negative ones turn into two's complement.
pub fn fit(value: &BigInt, size: usize) -> Result<BigInt> {
    let range = BigInt::from(1) << (size * 8);
    if *value >= range || (value * 2) < -&range {
        let unit = if size == 1 { "byte" } else { "bytes" };
        return Err(Error(format!("{value:#x} does not fit in {size} {unit}")));
    }
    Ok(if value.is_negative() {
        value + range
    } else {
        value.clone()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_have_to_fit() {
        let fit = |value: i64, size| fit(&BigInt::from(value), size).map(|v| v.to_string());
        assert_eq!(fit(255, 1).unwrap(), "255");
        assert_eq!(fit(-1, 1).unwrap(), "255");
        assert_eq!(fit(-128, 1).unwrap(), "128");
        assert_eq!(fit(-1, 8).unwrap(), u64::MAX.to_string());
        assert!(fit(256, 1).is_err() && fit(-129, 1).is_err());
    }
}
