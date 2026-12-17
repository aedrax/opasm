//! This program started a second time to do the work, for systems that cannot copy a
//! running process.

use std::ffi::OsStr;
use std::io::{self, Read, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio, exit};
use std::time::Duration;
use std::{env, thread};

use keystone::{Arch, Error, Keystone, Mode};

use super::{End, Job};

/// The argument that starts it as a child.
const ARGUMENT: &str = "--assemble";
/// The exit status of a child that took too long. Crashes use 3 and huge numbers.
const STUCK: i32 = 100;

pub struct Worker {
    arch: Arch,
    mode: Mode,
}

impl Worker {
    pub fn new(arch: Arch, mode: Mode) -> Result<Self, Error> {
        // Only to see whether it works
        Keystone::new(arch, mode)?;
        Ok(Self { arch, mode })
    }

    /// Run a job in a child process. Returns what it sent.
    pub fn run(&self, job: &Job) -> io::Result<(Vec<u8>, End)> {
        let mut request = Vec::new();
        request.extend((self.arch as u32).to_le_bytes());
        request.extend(self.mode.bits().to_le_bytes());
        request.extend(job.address.to_le_bytes());
        request.push(job.until_wrong.into());
        for source in job.sources {
            request.extend((source.len() as u32).to_le_bytes());
            request.extend(source.as_bytes());
        }
        let mut child = Command::new(program()?)
            .arg(ARGUMENT)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;
        if let Some(mut stdin) = child.stdin.take() {
            // It reads everything before it answers. If it cannot, its status says so
            let _ = stdin.write_all(&request);
        }
        let output = child.wait_with_output()?;
        let end = match output.status.code() {
            Some(0) => End::Done,
            Some(STUCK) => End::Stuck,
            _ => End::Crashed,
        };
        Ok((output.stdout, end))
    }
}

/// The program to start, which is this one.
fn program() -> io::Result<PathBuf> {
    let this = env::current_exe()?;
    if cfg!(debug_assertions) {
        // Tests are programs of their own, somewhere below the folder it is in
        let name = format!("opasm{}", env::consts::EXE_SUFFIX);
        let mut paths = this.ancestors().skip(1).map(|folder| folder.join(&name));
        if let Some(path) = paths.find(|path| path.is_file()) {
            return Ok(path);
        }
    }
    Ok(this)
}

/// Do the work and quit, if that is what this process was started for.
pub fn serve() {
    if env::args_os().nth(1).as_deref() != Some(OsStr::new(ARGUMENT)) {
        return;
    }
    hide_crashes();
    let mut request = Vec::new();
    let is_read = io::stdin().read_to_end(&mut request).is_ok();
    exit(match is_read.then(|| answer(&request)).flatten() {
        Some(()) => 0,
        None => 1,
    });
}

/// Returns nothing if the request makes no sense.
fn answer(request: &[u8]) -> Option<()> {
    let (arch, rest) = request.split_first_chunk()?;
    let (mode, rest) = rest.split_first_chunk()?;
    let (address, rest) = rest.split_first_chunk()?;
    let (until_wrong, mut rest) = rest.split_first()?;
    let mut sources = Vec::new();
    while let Some((length, after)) = rest.split_first_chunk() {
        let (source, after) = after.split_at_checked(u32::from_le_bytes(*length) as usize)?;
        sources.push(str::from_utf8(source).ok()?);
        rest = after;
    }
    let arches = [Arch::ARM, Arch::ARM64, Arch::MIPS, Arch::X86, Arch::PPC];
    let mut arches = arches.into_iter();
    let arch = arches.find(|known| *known as u32 == u32::from_le_bytes(*arch))?;
    let mode = Mode::from_bits(i32::from_le_bytes(*mode))?;
    let job = Job {
        sources: &sources,
        address: u64::from_le_bytes(*address),
        until_wrong: *until_wrong != 0,
    };

    let keystone = Keystone::new(arch, mode).ok()?;
    let limit = Duration::from_secs(job.seconds() as u64);
    thread::spawn(move || {
        thread::sleep(limit);
        exit(STUCK);
    });
    job.work(&keystone, |data| {
        let mut stdout = io::stdout();
        if stdout
            .write_all(data)
            .and_then(|()| stdout.flush())
            .is_err()
        {
            exit(1);
        }
    });
    Some(())
}

/// Keep Windows from showing a window if Keystone crashes.
fn hide_crashes() {
    #[cfg(windows)]
    {
        const NO_WINDOWS: u32 = 0x0001 | 0x0002; // For failures, and for crashes
        unsafe extern "system" {
            fn SetErrorMode(mode: u32) -> u32;
        }
        unsafe { SetErrorMode(NO_WINDOWS) };
    }
}
