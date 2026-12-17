use std::io::{self, BufRead, IsTerminal, Write};
use std::process::ExitCode;

use opasm::error::{Error, Result};
use opasm::session::{Session, Status};
use opasm::ui;

fn main() -> ExitCode {
    #[cfg(not(unix))]
    opasm::assembler::serve();
    match Session::new().and_then(run) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run(session: Session) -> Result<()> {
    if io::stdin().is_terminal() && io::stdout().is_terminal() {
        return ui::run(session)
            .map_err(|error| Error(format!("Cannot use the terminal: {error}")));
    }
    run_script(session, io::stdin().lock())
}

/// Execute commands from a file or pipe and print plain text.
fn run_script(mut session: Session, input: impl BufRead) -> Result<()> {
    let mut stdout = io::stdout().lock();
    for line in input.split(b'\n').map_while(io::Result::ok) {
        let (status, output) = session.exec(&String::from_utf8_lossy(&line));
        let written = output
            .iter()
            .try_for_each(|line| writeln!(stdout, "{line}"));
        // Nothing can be written once the reader, such as "head", is done
        if status == Status::Quit || written.is_err() {
            break;
        }
    }
    Ok(())
}
