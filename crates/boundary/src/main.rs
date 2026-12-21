mod audit;
mod enforcement;
mod http_proxy;
mod injection;
mod policy;
mod proxy;
mod scanner;

use std::{net::SocketAddr, path::PathBuf};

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
    /// Validate the demo policy and initialize the audit database.
    Run(RunArgs),
    /// Proxy one stdio MCP server and enforce Boundary policy.
    Proxy(ProxyArgs),
    /// Proxy one Streamable HTTP MCP server and enforce Boundary policy.
    HttpProxy(HttpProxyArgs),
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
struct HttpProxyArgs {
    /// Logical server name in the policy file.
    #[arg(long)]
    server: String,
    /// Boundary policy file.
    #[arg(long)]
    config: PathBuf,
    /// SQLite audit database path.
    #[arg(long, default_value = ".boundary/audit.sqlite")]
    audit_db: PathBuf,
    /// Local address for Boundary's Streamable HTTP endpoint.
    #[arg(long, default_value = "127.0.0.1:8787")]
    listen: SocketAddr,
    /// Local MCP endpoint path.
    #[arg(long, default_value = "/mcp")]
    endpoint: String,
    /// Upstream Streamable HTTP MCP endpoint URL.
    #[arg(long)]
    upstream: String,
    /// Additional allowed Origin value. Localhost origins are allowed by default.
    #[arg(long = "allow-origin")]
    allow_origins: Vec<String>,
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
        Command::HttpProxy(args) => {
            http_proxy::run(http_proxy::HttpProxyOptions {
                server: args.server,
                config: args.config,
                audit_db: args.audit_db,
                listen: args.listen,
                endpoint: args.endpoint,
                upstream: args.upstream,
                allow_origins: args.allow_origins,
            })
            .await
        }
        Command::Scan(args) => scanner::scan_or_exit(&args.config, args.policy.as_deref()),
    }
}

fn run_demo(args: RunArgs) -> Result<()> {
    policy::BoundaryPolicy::load(&args.config)?;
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

fn is_local_http_url(value: &str) -> bool {
    reqwest::Url::parse(value).is_ok_and(|url| {
        matches!(url.scheme(), "http" | "https")
            && url.username().is_empty()
            && url.password().is_none()
            && matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"))
    })
}
