use std::path::PathBuf;

use clap::{Parser, Subcommand};
use ferrous_core::{
    Config, ImportReport, Result, Store, import_adguard, import_adlists_file, import_pihole,
};

/// Ferrous — DNS filtering for the household.
#[derive(Debug, Parser)]
#[command(version, about)]
struct Cli {
    /// Path to the TOML configuration file.
    #[arg(
        short,
        long,
        value_name = "PATH",
        default_value = "ferrous.toml",
        global = true
    )]
    config: PathBuf,

    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Import lists and clients from Pi-hole or AdGuard Home into a state DB.
    Import {
        /// Pi-hole gravity.db.
        #[arg(long, value_name = "PATH")]
        pihole: Option<PathBuf>,
        /// AdGuardHome.yaml.
        #[arg(long, value_name = "PATH")]
        adguard: Option<PathBuf>,
        /// Pi-hole adlists.list (one URL per line).
        #[arg(long, value_name = "PATH")]
        adlists: Option<PathBuf>,
        /// State database to create or update.
        #[arg(long, value_name = "PATH")]
        state_db: PathBuf,
    },
}

#[tokio::main]
async fn main() -> std::process::ExitCode {
    let cli = Cli::parse();

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| {
                tracing_subscriber::EnvFilter::new("info,hickory_server=warn,hickory_net=warn")
            }),
        )
        .init();

    let result = match cli.command {
        Some(Command::Import {
            pihole,
            adguard,
            adlists,
            state_db,
        }) => run_import(pihole, adguard, adlists, state_db),
        None => run_server(cli.config).await,
    };

    match result {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("ferrous: {err}");
            std::process::ExitCode::FAILURE
        }
    }
}

async fn run_server(config_path: PathBuf) -> Result<()> {
    let config = Config::load(&config_path)?;
    ferrous_core::serve(config, async {
        if tokio::signal::ctrl_c().await.is_ok() {
            tracing::info!("interrupt received");
        }
    })
    .await
}

fn run_import(
    pihole: Option<PathBuf>,
    adguard: Option<PathBuf>,
    adlists: Option<PathBuf>,
    state_db: PathBuf,
) -> Result<()> {
    if pihole.is_none() && adguard.is_none() && adlists.is_none() {
        return Err(ferrous_core::Error::Config(
            "import needs at least one of --pihole, --adguard or --adlists".into(),
        ));
    }

    let store = Store::open(Some(&state_db))?;
    if let Some(path) = pihole {
        print_report("Pi-hole gravity.db", import_pihole(&store, &path)?);
    }
    if let Some(path) = adguard {
        print_report("AdGuardHome.yaml", import_adguard(&store, &path)?);
    }
    if let Some(path) = adlists {
        print_report("adlists.list", import_adlists_file(&store, &path)?);
    }
    println!("state database: {}", state_db.display());
    Ok(())
}

fn print_report(label: &str, report: ImportReport) {
    println!(
        "{label}: {} lists added, {} skipped; {} clients added, {} skipped",
        report.lists_added, report.lists_skipped, report.clients_added, report.clients_skipped
    );
    for warning in &report.warnings {
        println!("  warning: {warning}");
    }
}
