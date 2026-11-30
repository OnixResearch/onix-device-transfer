// SPDX-License-Identifier: GPL-3.0-or-later
use clap::{Parser, Subcommand};
use onix_transfer::cmd;
use tracing_subscriber::EnvFilter;

#[derive(Parser)]
#[command(
    name = "onix-transfer",
    version,
    about = "Deterministic iPhone to GrapheneOS / Mobile NixOS transfer companion for OnixOS"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Read-only USB/ADB/SSH preflight checks for source iPhone and target Pixel
    Preflight(cmd::preflight::Args),
    /// Extract an iPhone (live USB or local backup) into a canonical content-addressed bundle
    Extract(cmd::extract::Args),
    /// Compute a deterministic transfer diff plan between a bundle and target observations
    Plan(cmd::plan::Args),
    /// Idempotently push a verified bundle to the target and seal a redacted operation ledger receipt
    Apply(cmd::apply::Args),
    /// Read-only on-device SHA-256 verification against a bundle or standalone manifest.json
    Verify(cmd::verify::Args),
    /// Launch native Android/GrapheneOS import prompts (Contacts .vcf, Calendars .ics, SMS-IE, Obtainium) via MediaStore URI
    ImportAssist(cmd::import_assist::Args),
    /// Headless, zero-tap, idempotent import of Contacts, Calendars, and Call History via Android ContentProviders
    ImportDevice(cmd::import_device::Args),
    /// Zero-write deterministic streaming archive upload (`tar --sort=name | rclone rcat`) with SHA256SUMS
    Archive(cmd::archive::Args),
    /// Declarative, lockfile-pinned, SHA-256-verified Android app snapshot, lock, and idempotent apply
    Apps(cmd::apps::Args),
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env())
        .with_writer(std::io::stderr)
        .init();

    let cli = Cli::parse();
    match cli.command {
        Commands::Preflight(args) => cmd::preflight::run(args).await,
        Commands::Extract(args) => cmd::extract::run(args).await,
        Commands::Plan(args) => cmd::plan::run(args),
        Commands::Apply(args) => cmd::apply::run(args),
        Commands::Verify(args) => cmd::verify::run(args),
        Commands::ImportAssist(args) => cmd::import_assist::run(args),
        Commands::ImportDevice(args) => cmd::import_device::run(args),
        Commands::Archive(args) => cmd::archive::run(args),
        Commands::Apps(args) => cmd::apps::run(args),
    }
}
