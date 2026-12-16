//! Runs the program with commands from a pipe.

use std::io::{Read, Write};
use std::process::{Child, Command, Stdio};

fn start(input: &[u8]) -> Child {
    let mut child = Command::new(env!("CARGO_BIN_EXE_opasm"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(input).unwrap();
    child
}

#[test]
fn commands_from_a_pipe_print_plain_text() {
    let input = b"mov rax, 5\r\n\xff\xfe\n\n? $rax + 1\nquit\nmov rax, 6\n";
    let output = start(input).wait_with_output().unwrap();
    let text = String::from_utf8(output.stdout).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines[0], "Executed: mov rax, 5");
    assert!(lines[1].starts_with("error: "));
    assert_eq!(lines[2], "Decimal      6");
    assert!(
        !text.contains("mov rax, 6") && !text.contains('\x1b'),
        "{text}"
    );
    assert!(output.status.success() && output.stderr.is_empty());
}

#[test]
fn a_reader_that_stops_early_is_not_an_error() {
    let mut child = start(b"memory 0x400000 0x100000\n");
    let mut start = [0; 10];
    child.stdout.take().unwrap().read_exact(&mut start).unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    assert_eq!(String::from_utf8_lossy(&output.stderr), "");
}
