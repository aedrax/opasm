//! Helpers for tests that type commands into a session.
#![allow(dead_code)]

use opasm::engine::FloatRegister;
use opasm::session::{Session, Status};

pub const ARCHES: [&str; 8] = [
    "arm", "arm64", "mips32", "mips64", "ppc32", "ppc64", "x64", "x86",
];

pub fn session(arch: &str) -> Session {
    let mut session = Session::new().unwrap();
    ok(&mut session, &format!("arch {arch}"));
    session
}

/// Enter one line and return what it printed.
pub fn enter(session: &mut Session, line: &str) -> String {
    let (status, output) = session.exec(line);
    assert_eq!(status, Status::Ready, "{line}");
    output.iter().map(|line| format!("{line}\n")).collect()
}

/// Enter a line that must not fail.
pub fn ok(session: &mut Session, line: &str) -> String {
    let output = enter(session, line);
    assert!(!output.contains("error"), "{line}: {output}");
    output
}

pub fn reg(session: &Session, name: &str) -> u64 {
    session.engine.read_register(name).unwrap()
}

/// Write assembled lines to the code region without running them.
pub fn place(session: &mut Session, lines: &[&str]) {
    let mut address = session.engine.arch().code_base;
    for line in lines {
        let code = session.engine.assemble(line, address).unwrap();
        session.engine.write_memory(address, &code).unwrap();
        address += code.len() as u64;
    }
}

pub fn float(session: &Session, name: &str) -> FloatRegister {
    let mut registers = session.engine.float_registers().into_iter();
    registers.find(|register| register.name == name).unwrap()
}
