// SPDX-License-Identifier: Apache-2.0
//! Embedding binary for the ceremony launcher. It dispatches the isolated
//! ceremony worker when started with the worker marker argument, mirroring the
//! Go embedder contract (`RunCeremonyWorkerCLI` before launcher dispatch).

#![forbid(unsafe_code)]

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (handled, code) =
        algovoi_bubble_production::ceremony_worker::run_ceremony_worker_cli(&args);
    if handled {
        std::process::exit(code);
    }
    std::process::exit(algovoi_bubble_production::ceremony_launcher::ceremony_main(
        &args,
    ));
}
