// SPDX-License-Identifier: Apache-2.0
//! Embedding binary that dispatches the isolated ceremony worker when started
//! with the worker marker argument, mirroring `RunCeremonyWorkerCLI`.

#![forbid(unsafe_code)]

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (handled, code) =
        algovoi_bubble_production::ceremony_worker::run_ceremony_worker_cli(&args);
    if handled {
        std::process::exit(code);
    }
    eprintln!("algovoi-ceremony-worker: start this binary with --algovoi-ceremony-worker");
    std::process::exit(2);
}
