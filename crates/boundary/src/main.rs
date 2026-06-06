mod audit;
mod injection;
mod policy;
mod proxy;
mod scanner;

use std::path::PathBuf;

use anyhow::Result;
use clap::{Args, Parser, Subcommand};

#[derive(Debug, Parser)]
#[command(author, version, about = "Local MCP security firewall")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Start the local demo stack or proxy an MCP server.
    Run(RunArgs),
    /// Proxy one stdio MCP server and enforce Boundary policy.
    Proxy(ProxyArgs),
    /// Fail when a Claude or Cursor MCP config contains unsafe servers.
    Scan(ScanArgs),
}

#[derive(Debug, Args)]
struct RunArgs {
    /// Boundary policy file.
    #[arg(long, default_value = "boundary.yaml")]
    config: PathBuf,
    /// SQLite audit database path.
    #[arg(long, default_value = ".boundary/audit.sqlite")]
    audit_db: PathBuf,
}

#[derive(Debug, Args)]
struct ProxyArgs {
    /// Logical server name in the policy file.
    #[arg(long)]
    server: String,
    /// Boundary policy file.
    #[arg(long)]
    config: PathBuf,
    /// SQLite audit database path.
    #[arg(long, default_value = ".boundary/audit.sqlite")]
    audit_db: PathBuf,
    /// Upstream MCP server command.
    #[arg(long)]
    command: String,
    /// Arguments passed to the upstream MCP server command.
    #[arg(last = true)]
    args: Vec<String>,
}

#[derive(Debug, Args)]
struct ScanArgs {
    /// Claude Desktop or Cursor MCP JSON config.
    #[arg(long)]
    config: PathBuf,
    /// Boundary policy file used to verify read-only filesystem policy.
    #[arg(long)]
    policy: Option<PathBuf>,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_writer(std::io::stderr)
        .init();

    match Cli::parse().command {
        Command::Run(args) => run_demo(args),
        Command::Proxy(args) => {
            proxy::run(proxy::ProxyOptions {
                server: args.server,
                config: args.config,
                audit_db: args.audit_db,
                command: args.command,
                args: args.args,
            })
            .await
        }
        Command::Scan(args) => scanner::scan_or_exit(&args.config, args.policy.as_deref()),
    }
}

fn run_demo(args: RunArgs) -> Result<()> {
    audit::AuditStore::open(&args.audit_db)?;
    println!("Boundary demo assets are ready.");
    println!("Policy: {}", args.config.display());
    println!("Audit DB: {}", args.audit_db.display());
    println!("Run the demo server with: cargo run -p malicious-tool-demo");
    println!(
        "Proxy it with: cargo run -p boundary -- proxy --server malicious --config {} --audit-db {} --command cargo -- run -p malicious-tool-demo",
        args.config.display(),
        args.audit_db.display()
    );
    println!("Dashboard: pnpm --filter @boundary/dashboard dev");
    Ok(())
}
