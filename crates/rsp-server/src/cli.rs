//! The command line of `freersp-server` (here so that `freersp man` can
//! write its manual page too).

use clap::{Args, Parser, Subcommand};
use std::path::PathBuf;

/// The configuration read when -c is not given and the file exists.
pub const DEFAULT_CONFIG: &str = "/etc/rsp-server/config.toml";

#[derive(Parser)]
#[command(name = "freersp-server", version, about = "freersp server: SM-DP+ (SGP.22 ES9+), SM-DS, admin API, portal and web console", after_help = "The tools (profiles, activation codes, templates, tenants, certificates, database\nmaintenance) are in the `freersp` command: freersp -c CONFIG --help")]
pub struct Cli {
    /// Configuration file (TOML).
    #[arg(short, long, global = true, env = "RSP_SERVER_CONFIG")]
    pub config: Option<PathBuf>,
    /// A SQLite database file (instead of db_path and db_url).
    #[arg(long, global = true)]
    pub db: Option<PathBuf>,
    /// Verbose logging (debug).
    #[arg(short, long, global = true)]
    pub verbose: bool,
    #[command(subcommand)]
    pub cmd: Cmd,
}

#[derive(Subcommand)]
pub enum Cmd {
    /// Run the ES9+ server and the admin API / web console.
    Serve(ServeArgs),
    /// Run the web console (may be on another host than `serve`); uses its own config file.
    Web {
        /// Web console configuration (TOML).
        #[arg(long = "web-config", short = 'w', default_value = "/etc/rsp-server/web.toml")]
        web_config: PathBuf,
    },
}

#[derive(Args)]
pub struct ServeArgs {
    /// ES9+ listen address (host:port).
    #[arg(long)]
    pub listen: Option<std::net::SocketAddr>,
    /// Admin API / web console listen address (loopback).
    #[arg(long)]
    pub admin_listen: Option<std::net::SocketAddr>,
    /// Public SM-DP+ address (FQDN[:port]) used in serverSigned1 and activation codes.
    #[arg(long)]
    pub smdp_address: Option<String>,
    /// Plain HTTP (behind a TLS reverse proxy); like osmo-smdpp --nossl.
    #[arg(long, conflicts_with = "tls")]
    pub nossl: bool,
    /// Built-in TLS with es9p.tls_cert / es9p.tls_key.
    #[arg(long)]
    pub tls: bool,
    /// TLS certificate chain (PEM) for built-in TLS.
    #[arg(long)]
    pub tls_cert: Option<PathBuf>,
    /// TLS private key (PEM) for built-in TLS.
    #[arg(long)]
    pub tls_key: Option<PathBuf>,
    /// Use Brainpool credentials (osmo-smdpp -b); not supported by this build.
    #[arg(short = 'b', long)]
    pub brainpool: bool,
}
