//! A copy of this process that does the work.

use std::fs::File;
use std::io::{self, Read};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

use keystone::{Arch, Error, Keystone, Mode};

use super::{End, Job, lock_setup};

pub struct Worker(Keystone);

impl Worker {
    pub fn new(arch: Arch, mode: Mode) -> Result<Self, Error> {
        Keystone::new(arch, mode).map(Self)
    }

    /// Run a job in a child process. Returns what it sent.
    pub fn run(&self, job: &Job) -> io::Result<(Vec<u8>, End)> {
        let mut fds = [0; 2];
        if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let (reader, writer) =
            unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };

        let child = {
            let _guard = lock_setup();
            unsafe { libc::fork() }
        };
        match child {
            -1 => Err(io::Error::last_os_error()),
            0 => unsafe {
                libc::alarm(job.seconds() as libc::c_uint);
                let null = libc::open(c"/dev/null".as_ptr(), libc::O_WRONLY);
                libc::dup2(null, libc::STDERR_FILENO);
                job.work(&self.0, |mut data| {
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
                let end = match libc::WIFSIGNALED(status) {
                    true if libc::WTERMSIG(status) == libc::SIGALRM => End::Stuck,
                    true => End::Crashed,
                    false => End::Done,
                };
                outcome.map(|_| (reply, end))
            }
        }
    }
}
