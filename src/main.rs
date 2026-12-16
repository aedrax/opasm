use std::io::{self, BufRead, IsTerminal};
use std::process::ExitCode;

use opasm::error::Result;
use opasm::session::{Session, Status};

fn main() -> ExitCode {
    match Session::new().and_then(run) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run(session: Session) -> Result<()> {
    if io::stdin().is_terminal() {
        todo!()
    }
    run_script(session, io::stdin().lock())
}

/// Execute commands from a file or pipe and print plain text.
fn run_script(mut session: Session, input: impl BufRead) -> Result<()> {
    for line in input.lines().map_while(io::Result::ok) {
        let (status, output) = session.exec(&line);
        for line in output {
            println!("{line}");
        }
        if status == Status::Quit {
            break;
        }
    }
    Ok(())
}
