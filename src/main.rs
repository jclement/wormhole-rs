//! wormhole-rs binary entry point. Everything lives in the `cli` module (argument parsing,
//! prompts, exit codes) and the `wormhole` library behind it.

mod cli;

fn main() {
    std::process::exit(cli::main());
}
