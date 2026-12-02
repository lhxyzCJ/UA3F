//! UA3F entry point (port of `main.go` and `cmd/root.go`).

use std::sync::Arc;

use clap::Parser;
use tokio::sync::Mutex as AsyncMutex;

use ua3f_api::api::{ApiServer, SharedRestartable, SharedServer};
use ua3f_core::common::Server;
use ua3f_core::daemon::daemon_setup;
use ua3f_core::log::{log_header, set_log_conf};
use ua3f_server::server::{new_desync_server, new_netlink_server, new_server};

use ua3f_cli::cli::{generate_template, run_cert_command, Cli, Commands, APP_VERSION};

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
    // Go's `initConfig` runs before the version/generate-config handling, so a
    // configured-but-unreadable file fails even for `-v`.
    let cfg = cli.config().map_err(|error| error.to_string())?;
    if let Some(command) = &cli.command {
        match command {
            Commands::Cert { command } => {
                return run_cert_command(command);
            }
        }
    }
    if cli.version.unwrap_or(false) {
        println!("UA3F version {APP_VERSION}");
        return Ok(());
    }
    if cli.generate_config.unwrap_or(false) {
        return generate_template().map_err(|error| error.to_string());
    }

    let broadcaster = set_log_conf(&cfg.log_level);
    log_header(APP_VERSION, &cfg);
    daemon_setup(&cfg).map_err(|error| error.to_string())?;

    let mut api = ApiServer::new(APP_VERSION, cfg.clone(), broadcaster);
    {
        let loader_cli = cli.clone();
        api.state().set_config_loader(Arc::new(move || loader_cli.config()));
    }

    // Go `runRoot` starts the API first, then the helper/desync/server, and
    // calls `api.CloseSystem()` on every startup failure so no netfilter rules
    // are leaked.
    if let Err(error) = api.start().await {
        api.close_system().await;
        return Err(error.to_string());
    }

    // L3 helper (netlink mode) — no-op unless l3-rewrite features are enabled.
    let mut helper = new_netlink_server(Arc::new(cfg.clone()));
    if let Err(error) = helper.start() {
        log::error!("helper.Start error={error}");
        api.close_system().await;
        return Err(format!("helper.Start: {error}"));
    }
    let helper: SharedRestartable = Arc::new(AsyncMutex::new(Box::new(helper)));
    api.state().set_helper(helper);

    // Desync (reorder / inject) — no-op unless enabled.
    let mut desync = new_desync_server(Arc::new(cfg.clone()));
    if let Err(error) = desync.start() {
        log::error!("desync.Start error={error}");
        api.close_system().await;
        return Err(format!("desync.Start: {error}"));
    }
    let desync: SharedRestartable = Arc::new(AsyncMutex::new(Box::new(desync)));
    api.state().set_desync(desync);

    let server = match new_server(Arc::new(cfg.clone())) {
        Ok(server) => server,
        Err(error) => {
            api.close_system().await;
            return Err(error);
        }
    };
    let server: SharedServer = Arc::new(AsyncMutex::new(server));
    {
        let mut guard = server.lock().await;
        if let Err(error) = guard.start() {
            drop(guard);
            api.close_system().await;
            return Err(error.to_string());
        }
    }
    api.state().set_server(server);

    let mut sigint = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())
        .map_err(|error| error.to_string())?;
    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .map_err(|error| error.to_string())?;
    let mut sighup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())
        .map_err(|error| error.to_string())?;
    let mut sigquit = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::quit())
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
            _ = sigquit.recv() => {
                log::info!("Received SIGQUIT, shutting down");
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
