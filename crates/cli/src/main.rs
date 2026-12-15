use std::path::PathBuf;

use clap::{Parser, Subcommand};
use ferrous_core::{
    Config, Error, ImportReport, Result, Store, hash_password, import_adguard, import_adlists_file,
    import_pihole, validate_password, validate_username,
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
    /// Manage admin users for the web UI and API.
    Users {
        #[command(subcommand)]
        command: UsersCommand,
    },
}

#[derive(Debug, Subcommand)]
enum UsersCommand {
    /// Create a user (prompts for a password).
    Add {
        #[arg(long, value_name = "PATH")]
        state_db: PathBuf,
        #[arg(long)]
        username: String,
        /// Read the password from stdin instead of prompting (no confirmation).
        #[arg(long)]
        password_stdin: bool,
    },
    /// Change a user's password (prompts for a new one).
    Passwd {
        #[arg(long, value_name = "PATH")]
        state_db: PathBuf,
        #[arg(long)]
        username: String,
        /// Read the new password from stdin instead of prompting.
        #[arg(long)]
        password_stdin: bool,
    },
    /// List configured users.
    List {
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
        Some(Command::Users { command }) => run_users(command),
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

// One summary block keeps counts, settings and warnings for one source together.
fn print_report(label: &str, report: ImportReport) {
    println!(
        "{label}: {} lists added, {} skipped; {} clients added, {} skipped",
        report.lists_added, report.lists_skipped, report.clients_added, report.clients_skipped
    );
    let has_details = report.client_overrides_added > 0
        || report.client_services_added > 0
        || report.services_added > 0
        || report.services_skipped > 0
        || report.rules_added > 0
        || report.rules_skipped > 0
        || report.rewrites_added > 0
        || report.rewrites_skipped > 0
        || report.static_leases_added > 0
        || report.static_leases_skipped > 0
        || report.safe_search_imported
        || report.blocking_imported
        || report.dns_settings_imported
        || report.dhcp_settings_imported
        || report.querylog_settings_imported;
    if has_details {
        println!(
            "  services: {} added, {} skipped; client overrides: {} ({} services)",
            report.services_added,
            report.services_skipped,
            report.client_overrides_added,
            report.client_services_added
        );
        println!(
            "  rules: {} added, {} skipped; rewrites: {} added, {} skipped; static leases: {} added, {} skipped",
            report.rules_added,
            report.rules_skipped,
            report.rewrites_added,
            report.rewrites_skipped,
            report.static_leases_added,
            report.static_leases_skipped
        );
        let mut imported = Vec::new();
        if report.safe_search_imported {
            imported.push("safe search");
        }
        if report.blocking_imported {
            imported.push("blocking");
        }
        if report.dns_settings_imported {
            imported.push("DNS");
        }
        if report.dhcp_settings_imported {
            imported.push("DHCP");
        }
        if report.querylog_settings_imported {
            imported.push("query log");
        }
        if !imported.is_empty() {
            println!("  settings imported: {}", imported.join(", "));
        }
    }
    for warning in &report.warnings {
        println!("  warning: {warning}");
    }
}

fn run_users(command: UsersCommand) -> Result<()> {
    match command {
        UsersCommand::Add {
            state_db,
            username,
            password_stdin,
        } => {
            validate_username(&username).map_err(Error::Config)?;
            let password = if password_stdin {
                read_stdin_password()?
            } else {
                read_new_password()?
            };
            let store = Store::open(Some(&state_db))?;
            let hash = hash_password(&password).map_err(Error::Config)?;
            let user = store.create_user(&username, &hash)?;
            println!("user `{}` created in {}", user.username, state_db.display());
        }
        UsersCommand::Passwd {
            state_db,
            username,
            password_stdin,
        } => {
            let store = Store::open(Some(&state_db))?;
            let Some((user, _)) = store.user_by_name(&username)? else {
                return Err(Error::NotFound);
            };
            let password = if password_stdin {
                read_stdin_password()?
            } else {
                read_new_password()?
            };
            let hash = hash_password(&password).map_err(Error::Config)?;
            store.set_user_password(user.id, &hash)?;
            store.delete_user_sessions(user.id)?;
            println!("password updated for `{}`", user.username);
        }
        UsersCommand::List { state_db } => {
            let store = Store::open(Some(&state_db))?;
            for user in store.users()? {
                println!("{}\t{}", user.id, user.username);
            }
        }
    }
    Ok(())
}

/// Prompts twice without echo, then applies the password policy.
fn read_new_password() -> Result<String> {
    let password = rpassword::prompt_password("Password: ")?;
    let confirm = rpassword::prompt_password("Repeat password: ")?;
    if password != confirm {
        return Err(Error::Config("passwords do not match".into()));
    }
    validate_password(&password).map_err(Error::Config)?;
    Ok(password)
}

/// Reads one line from stdin without prompting; for containers and scripts.
fn read_stdin_password() -> Result<String> {
    use std::io::BufRead;
    let mut line = String::new();
    std::io::stdin().lock().read_line(&mut line)?;
    let password = line.trim_end_matches(['\r', '\n']).to_string();
    validate_password(&password).map_err(Error::Config)?;
    Ok(password)
}
