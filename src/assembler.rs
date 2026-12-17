//! Turns assembly text into machine code with Keystone.
//!
//! Keystone never returns from some bad input, such as a lone `]`, and prints
//! some of its errors straight to the terminal. Each call therefore runs in a
//! short-lived child process that can be given up on.

#[cfg_attr(unix, path = "assembler/fork.rs")]
#[cfg_attr(not(unix), path = "assembler/spawn.rs")]
mod child;

use std::sync::{Mutex, MutexGuard, PoisonError};

use keystone::{Arch, Keystone, Mode};

/// How long Keystone may take before it counts as stuck, plus extra time for
/// long files. It normally gets through megabytes in a second.
const BASE_SECONDS: usize = 1;
const BYTES_PER_SECOND: usize = 100_000;

#[cfg(not(unix))]
pub use child::serve;

/// Keystone sets up tables that all instances share when the first one is made,
/// without regard for other threads. A child must not start halfway through that.
static SETUP: Mutex<()> = Mutex::new(());

fn lock_setup() -> MutexGuard<'static, ()> {
    SETUP.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Why some source text could not be assembled.
#[derive(Debug, Clone, PartialEq)]
pub struct AsmError {
    pub message: String,
    /// A symbol was used that the text does not define.
    pub missing_symbol: bool,
}

impl AsmError {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            missing_symbol: false,
        }
    }
}

/// How a child process ended.
enum End {
    Done,
    Stuck,
    Crashed,
}

/// What a child process has to do.
struct Job<'a> {
    sources: &'a [&'a str],
    address: u64,
    /// Whether the first text that is wrong is the last one to look at.
    until_wrong: bool,
}

pub struct Assembler {
    worker: child::Worker,
}

impl Assembler {
    pub fn new(arch: Arch, mode: Mode) -> Result<Self, String> {
        let _guard = lock_setup();
        match child::Worker::new(arch, mode) {
            Ok(worker) => Ok(Self { worker }),
            Err(error) => Err(keystone::error_msg(error)),
        }
    }

    /// Assemble text that will run at `address`. The result is empty if the text
    /// holds no code.
    pub fn assemble(&self, source: &str, address: u64) -> Result<Vec<u8>, AsmError> {
        let results = self.assemble_each(&[source], address, true)?;
        let first = results.into_iter().next();
        first.unwrap_or_else(|| Err(AsmError::new("Keystone gave no result")))
    }

    /// Assemble several texts separately: all of them, or up to and including the first
    /// one that is wrong. A missing symbol does not count, as another text may define it.
    pub fn assemble_each(
        &self,
        sources: &[&str],
        address: u64,
        until_wrong: bool,
    ) -> Result<Vec<Result<Vec<u8>, AsmError>>, AsmError> {
        // Keystone takes a C string, and the wrapper panics on a zero byte
        if sources.iter().any(|source| source.contains('\0')) {
            return Err(AsmError::new("Unexpected zero byte"));
        }
        let (reply, end) = self
            .worker
            .run(&Job {
                sources,
                address,
                until_wrong,
            })
            .map_err(|error| AsmError::new(format!("Cannot run Keystone: {error}")))?;

        let mut results = Vec::new();
        let mut rest = &reply[..];
        while let Some((error, after)) = rest.split_first_chunk()
            && let Some((length, after)) = after.split_first_chunk()
            && let Some((code, after)) =
                after.split_at_checked(u32::from_le_bytes(*length) as usize)
        {
            results.push(decode(i32::from_le_bytes(*error), code));
            rest = after;
        }
        // The text after the last one that finished is to blame
        match end {
            End::Done => {}
            End::Stuck => results.push(Err(AsmError::new("Keystone got stuck on this input"))),
            End::Crashed => results.push(Err(AsmError::new("Keystone crashed on this input"))),
        }
        Ok(results)
    }
}

impl Job<'_> {
    /// How long this may take.
    fn seconds(&self) -> usize {
        let length: usize = self.sources.iter().map(|source| source.len()).sum();
        BASE_SECONDS + length / BYTES_PER_SECOND
    }

    /// What the child process does: send the result of each text.
    fn work(&self, keystone: &Keystone, send: impl Fn(&[u8])) {
        for source in self.sources {
            let (error, code) = match keystone.asm(source.to_string(), self.address) {
                Ok(result) => (0, result.bytes),
                Err(error) => (error.bits(), Vec::new()),
            };
            send(&error.to_le_bytes());
            send(&(code.len() as u32).to_le_bytes());
            send(&code);
            let is_wrong = decode(error, &code).is_err_and(|error| !error.missing_symbol);
            if self.until_wrong && is_wrong {
                break;
            }
        }
    }
}

fn decode(error: i32, code: &[u8]) -> Result<Vec<u8>, AsmError> {
    if error == 0 {
        return Ok(code.to_vec());
    }
    let error = keystone::Error::from_bits_truncate(error);
    Err(AsmError {
        message: keystone::error_msg(error),
        missing_symbol: error == keystone::Error::ASM_SYMBOL_MISSING,
    })
}
