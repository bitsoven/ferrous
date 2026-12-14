use std::path::PathBuf;

use clap::Parser;
use ferrous_core::{Config, Result};

/// Ferrous — DNS filtering for the household.
#[derive(Debug, Parser)]
#[command(version, about)]
struct Args {
    /// Path to the TOML configuration file.
    #[arg(short, long, value_name = "PATH", default_value = "ferrous.toml")]
    config: PathBuf,
}

#[tokio::main]
async fn main() -> std::process::ExitCode {
    let args = Args::parse();

    // hickory logs every query at info and a second line of detail; that is
    // noise under load and writes client query names to stdout, so keep only its
    // warnings (RULES §10, privacy).
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| {
                tracing_subscriber::EnvFilter::new("info,hickory_server=warn,hickory_net=warn")
            }),
        )
        .init();

    match run(args).await {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("ferrous: {err}");
            std::process::ExitCode::FAILURE
        }
    }
}

async fn run(args: Args) -> Result<()> {
    let config = Config::load(&args.config)?;
    ferrous_core::serve(config, async {
        if tokio::signal::ctrl_c().await.is_ok() {
            tracing::info!("interrupt received");
        }
    })
    .await
}
