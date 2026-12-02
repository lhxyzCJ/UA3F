//! UA3F entry point (port of `main.go` and `cmd/root.go`).

mod cli;

use std::sync::Arc;

use clap::Parser;
use tokio::sync::Mutex as AsyncMutex;

use ua3f_api::api::{ApiServer, SharedRestartable, SharedServer};
use ua3f_core::common::Server;
use ua3f_core::daemon::daemon_setup;
use ua3f_core::log::{log_header, set_log_conf};
use ua3f_server::server::{new_desync_server, new_netlink_server, new_server};

use crate::cli::{generate_template, Cli, APP_VERSION};

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    if let Err(error) = run(cli).await {
        log::error!("ua3f exited with error: {error}");
        eprintln!("ua3f: {error}");
        std::process::exit(1);
    }
}

async fn run(cli: Cli) -> Result<(), String> {
    if cli.version {
        println!("UA3F version {APP_VERSION}");
        return Ok(());
    }
    if cli.generate_config {
        return generate_template().map_err(|error| error.to_string());
    }

    let cfg = cli.config().map_err(|error| error.to_string())?;
    let broadcaster = set_log_conf(&cfg.log_level);
    log_header(APP_VERSION, &cfg);
    daemon_setup(&cfg).map_err(|error| error.to_string())?;

    let mut api = ApiServer::new(APP_VERSION, cfg.clone(), broadcaster);
    {
        let loader_cli = cli.clone();
        api.state().set_config_loader(Arc::new(move || loader_cli.config()));
    }

    // L3 helper (netlink mode) — no-op unless l3-rewrite features are enabled.
    let mut helper = new_netlink_server(Arc::new(cfg.clone()));
    if let Err(error) = helper.start() {
        log::warn!("netlink helper start failed error={error}");
    }
    let helper: SharedRestartable = Arc::new(AsyncMutex::new(Box::new(helper)));
    api.state().set_helper(helper);

    // Desync (reorder / inject) — no-op unless enabled.
    let mut desync = new_desync_server(Arc::new(cfg.clone()));
    if let Err(error) = desync.start() {
        log::warn!("desync start failed error={error}");
    }
    let desync: SharedRestartable = Arc::new(AsyncMutex::new(Box::new(desync)));
    api.state().set_desync(desync);

    let server = new_server(Arc::new(cfg.clone()))?;
    let server: SharedServer = Arc::new(AsyncMutex::new(server));
    {
        let mut guard = server.lock().await;
        guard.start().map_err(|error| error.to_string())?;
    }
    api.state().set_server(server);
    api.start().await.map_err(|error| error.to_string())?;

    let mut sigint = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())
        .map_err(|error| error.to_string())?;
    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .map_err(|error| error.to_string())?;
    let mut sighup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())
        .map_err(|error| error.to_string())?;

    loop {
        tokio::select! {
            _ = sigint.recv() => {
                log::info!("Received SIGINT, shutting down");
                break;
            }
            _ = sigterm.recv() => {
                log::info!("Received SIGTERM, shutting down");
                break;
            }
            _ = sighup.recv() => {
                log::info!("Received SIGHUP, restarting...");
                if let Err(error) = api.restart_system().await {
                    log::error!("restart error: {error}");
                }
            }
        }
    }

    api.close_system().await;
    Ok(())
}
