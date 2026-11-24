//! `freersp-server`: the SM-DP+ (ES9+), the SM-DS, the admin API, the
//! portal (`serve`) and the separate web console (`web`).  Every tool is in
//! the `freersp` command.

use anyhow::{bail, Result};
use clap::parser::ValueSource;
use clap::{CommandFactory, FromArgMatches};
use rsp_server::cli::{Cli, Cmd, DEFAULT_CONFIG};
use rsp_server::Config;
use std::path::Path;

fn load_config(cli: &Cli) -> Result<Config> {
    let mut cfg = match &cli.config {
        Some(p) => Config::load(p)?,
        None if Path::new(DEFAULT_CONFIG).exists() => Config::load(Path::new(DEFAULT_CONFIG))?,
        None => Config::default(),
    };
    cfg.choose_database(cli.db.as_deref());
    Ok(cfg)
}

fn main() -> Result<()> {
    let matches = Cli::command().get_matches();
    let cli = Cli::from_arg_matches(&matches).unwrap_or_else(|e| e.exit());
    // given on the command line (before or after the subcommand), not by RSP_SERVER_CONFIG
    let typed = |id: &str| [Some(&matches), matches.subcommand().map(|(_, m)| m)].into_iter().flatten().any(|m| m.value_source(id) == Some(ValueSource::CommandLine));
    let filter = if cli.verbose { "debug" } else { "info" };
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_env("RSP_LOG").unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(format!("rsp_server={filter},warn"))))
        .with_writer(std::io::stderr)
        .with_ansi(std::io::IsTerminal::is_terminal(&std::io::stderr()))
        .with_target(false)
        .init();
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
    match cli.cmd {
        Cmd::Web { ref web_config } => {
            if typed("config") || typed("db") {
                bail!("freersp-server web reads only its own configuration: -w FILE (default /etc/rsp-server/web.toml), not -c/--db");
            }
            let wc = rsp_server::config::WebConfig::load(web_config)?;
            rt.block_on(rsp_server::web::run(wc))
        }
        Cmd::Serve(ref a) => {
            let mut cfg = load_config(&cli)?;
            if let Some(l) = a.listen {
                cfg.es9p.listen = l;
            }
            if let Some(l) = a.admin_listen {
                cfg.admin.listen = l;
            }
            if let Some(s) = a.smdp_address.clone() {
                cfg.smdp_address = s;
            }
            if a.nossl {
                cfg.es9p.tls = false;
            }
            if a.tls {
                cfg.es9p.tls = true;
            }
            if a.tls_cert.is_some() {
                cfg.es9p.tls_cert = a.tls_cert.clone();
            }
            if a.tls_key.is_some() {
                cfg.es9p.tls_key = a.tls_key.clone();
            }
            if a.brainpool {
                cfg.pki.brainpool = true;
            }
            rt.block_on(rsp_server::serve::run(cfg))
        }
    }
}
