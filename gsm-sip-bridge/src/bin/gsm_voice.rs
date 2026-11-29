//! `gsm-voice` — the trimmed VoLTE + SMS-only entry point.
//!
//! Everything the full `gsm-sip-bridge` binary does is still compiled into the
//! library at this stage; this binary simply refuses to run the subsystems the
//! voice/SMS deployment does not use (VoWiFi/ePDG diagnostics, circuit-switched
//! card management, the supervisor). The code itself is being cut down in
//! follow-up commits; keeping the entry point honest from the start means a
//! stray `gsm-voice supervise` fails loudly instead of starting the wrong
//! engine on the one AT port this device has.

use gsm_sip_bridge::cli::{Cli, Commands};
use gsm_sip_bridge::commands;
use gsm_sip_bridge::observability::logging;
use std::process::ExitCode;

fn main() -> ExitCode {
    let cli = Cli::parse_args();

    let log_level = cli
        .config
        .as_deref()
        .map(gsm_sip_bridge::config::read_log_level)
        .unwrap_or_else(|| "info".to_string());
    logging::init(&log_level, cli.verbose);

    let Some(command) = &cli.command else {
        eprintln!("gsm-voice: a subcommand is required (see `gsm-voice --help`)");
        return ExitCode::from(2);
    };

    let supported = matches!(
        command,
        Commands::VoltePdn(_)
            | Commands::VolteStatus(_)
            | Commands::VolteDiscover(_)
            | Commands::VolteRegister(_)
            | Commands::VolteCall(_)
            | Commands::VolteListen(_)
            | Commands::VolteBridge(_)
            | Commands::VolteDiscoverLines(_)
            | Commands::VolteCarrierAgent(_)
            | Commands::VolteCleanup(_)
            | Commands::SmsStatus { .. }
            | Commands::Config(_)
    );
    if !supported {
        eprintln!(
            "gsm-voice: this build only carries VoLTE voice + SMS commands; \
             run the full gsm-sip-bridge binary for that subcommand"
        );
        return ExitCode::from(2);
    }

    commands::run(&cli, command)
}
