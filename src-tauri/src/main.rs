#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod app;
mod backend;
mod components;
mod config;
mod daemon;
mod killswitch;
mod util;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    // тот же бинарник с повышенными правами: ядро туннеля или снятие блокировки kill-switch
    if args.iter().any(|a| a == "--core") {
        std::process::exit(daemon::core_main(&args));
    }
    if args.iter().any(|a| a == "--ks-off") {
        std::process::exit(daemon::ks_off_main());
    }
    app::run();
}
