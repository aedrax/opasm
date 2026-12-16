//! Turns assembly text into machine code with Keystone.
//!
//! Keystone never returns from some bad input, such as a lone `]`, and prints
//! some of its errors straight to the terminal. Each call therefore runs in a
//! short-lived child process that can be given up on.

use std::fs::File;
use std::io::{self, Read};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::{Mutex, MutexGuard, PoisonError};

use keystone::{Arch, Keystone, Mode};

/// How long Keystone may take before it counts as stuck, plus extra time for
/// long files. It normally gets through megabytes in a second.
const BASE_SECONDS: usize = 1;
const BYTES_PER_SECOND: usize = 100_000;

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

pub struct Assembler {
    keystone: Keystone,
}

impl Assembler {
    pub fn new(arch: Arch, mode: Mode) -> Result<Self, String> {
        let _guard = lock_setup();
        match Keystone::new(arch, mode) {
            Ok(keystone) => Ok(Self { keystone }),
            Err(error) => Err(keystone::error_msg(error)),
        }
    }

    /// Assemble text that will run at `address`. The result is empty if the text
    /// holds no code.
    pub fn assemble(&self, source: &str, address: u64) -> Result<Vec<u8>, AsmError> {
        let results = self.assemble_each(&[source], address, |_| true)?;
        let first = results.into_iter().next();
        first.unwrap_or_else(|| Err(AsmError::new("Keystone gave no result")))
    }

    /// Assemble several texts separately, up to and including the first one for
    /// which `stop` returns true.
    pub fn assemble_each(
        &self,
        sources: &[&str],
        address: u64,
        stop: impl Fn(&Result<Vec<u8>, AsmError>) -> bool,
    ) -> Result<Vec<Result<Vec<u8>, AsmError>>, AsmError> {
        // Keystone takes a C string, and the wrapper panics on a zero byte
        if sources.iter().any(|source| source.contains('\0')) {
            return Err(AsmError::new("Unexpected zero byte"));
        }
        let length: usize = sources.iter().map(|source| source.len()).sum();
        let (reply, status) = in_child(BASE_SECONDS + length / BYTES_PER_SECOND, |send| {
            for source in sources {
                let (error, code) = match self.keystone.asm(source.to_string(), address) {
                    Ok(result) => (0, result.bytes),
                    Err(error) => (error.bits(), Vec::new()),
                };
                send(&error.to_le_bytes());
                send(&(code.len() as u32).to_le_bytes());
                send(&code);
                if stop(&decode(error, &code)) {
                    break;
                }
            }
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
        if libc::WIFSIGNALED(status) {
            // The text after the last one that finished is to blame
            results.push(Err(AsmError::new(match libc::WTERMSIG(status) {
                libc::SIGALRM => "Keystone got stuck on this input",
                _ => "Keystone crashed on this input",
            })));
        }
        Ok(results)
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

/// Run `work` in a child process that is killed after some seconds. Returns what
/// it sent and its exit status.
fn in_child(seconds: usize, work: impl FnOnce(&dyn Fn(&[u8]))) -> io::Result<(Vec<u8>, i32)> {
    let mut fds = [0; 2];
    if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let (reader, writer) = unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };

    let child = {
        let _guard = lock_setup();
        unsafe { libc::fork() }
    };
    match child {
        -1 => Err(io::Error::last_os_error()),
        0 => unsafe {
            libc::alarm(seconds as libc::c_uint);
            let null = libc::open(c"/dev/null".as_ptr(), libc::O_WRONLY);
            libc::dup2(null, libc::STDERR_FILENO);
            work(&|mut data| {
                while !data.is_empty() {
                    match libc::write(writer.as_raw_fd(), data.as_ptr().cast(), data.len()) {
                        count @ 1.. => data = &data[count as usize..],
                        _ => libc::_exit(1),
                    }
                }
            });
            // Leave at once, without running the parent's cleanup a second time
            libc::_exit(0)
        },
        child => {
            drop(writer);
            let mut reply = Vec::new();
            let outcome = File::from(reader).read_to_end(&mut reply);
            let mut status = 0;
            while unsafe { libc::waitpid(child, &mut status, 0) } == -1 {
                let error = io::Error::last_os_error();
                if error.kind() != io::ErrorKind::Interrupted {
                    return Err(error);
                }
            }
            outcome.map(|_| (reply, status))
        }
    }
}
