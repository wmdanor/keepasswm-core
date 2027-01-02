#![forbid(unsafe_code)]

use std::process::ExitCode;

fn main() -> ExitCode {
    keepasswm_core_release_sign::cli::run_main()
}
