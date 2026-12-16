//! Keystone sets itself up on first use, which several threads may do at once.
//! This is in a file of its own because it only happens once per process.

mod common;

use std::sync::Barrier;

use opasm::arch::Arch;
use opasm::engine::Engine;

#[test]
fn threads_can_start_engines_at_once() {
    let barrier = Barrier::new(common::ARCHES.len());
    std::thread::scope(|scope| {
        for name in common::ARCHES {
            let barrier = &barrier;
            scope.spawn(move || {
                barrier.wait();
                let engine = Engine::new(Arch::get(name).unwrap()).unwrap();
                engine.assemble("nop", engine.ip()).unwrap();
            });
        }
    });
}
