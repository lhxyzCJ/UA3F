//! UA3F entry point (port of `main.go` and `cmd/root.go`).

use std::sync::{Arc, Mutex as StdMutex};

use clap::Parser;
use tokio::sync::Mutex as AsyncMutex;

use ua3f_api::api::{ApiServer, SharedRestartable, SharedServer};
use ua3f_core::common::{Restartable, Server, ServerError};
use ua3f_core::config::Config;
use ua3f_core::daemon::daemon_setup;
use ua3f_core::log::{log_header, set_log_conf};
use ua3f_server::server::{new_desync_server, new_netlink_server, new_server};

use ua3f_cli::cli::{
    completion_script, generate_template, print_cert_help, print_completion_help, run_cert_command,
    Cli, Commands, APP_VERSION,
};

/// Restartable wrapper that can be installed in `ApiState` before `start` is
/// called. Go assigns `apiSrv.Helper`/`apiSrv.Desync` before `Start`, so a
/// failed start still runs the component's cleanup from `CloseSystem`; the
/// shared state lets `run` start the same object through the registered hook.
struct Registered<T> {
    inner: Arc<StdMutex<Option<T>>>,
}

impl<T> Registered<T> {
    fn new(server: T) -> (Self, Arc<StdMutex<Option<T>>>) {
        let inner = Arc::new(StdMutex::new(Some(server)));
        (
            Self {
                inner: inner.clone(),
            },
            inner,
        )
    }
}

impl<T: Server + Restartable + 'static> Restartable for Registered<T> {
    fn restart(&mut self, cfg: &Config) -> Result<Box<dyn Restartable>, ServerError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| ServerError::Message("registered server lock poisoned".to_string()))?;
        let mut server = guard.take().ok_or_else(|| {
            ServerError::Message("registered server already consumed".to_string())
        })?;
        match Restartable::restart(&mut server, cfg) {
            Ok(restarted) => Ok(restarted),
            Err(error) => {
                *guard = Some(server);
                Err(error)
            }
        }
    }

    fn close(&mut self) -> Result<(), ServerError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| ServerError::Message("registered server lock poisoned".to_string()))?;
        match guard.take() {
            Some(mut server) => Server::close(&mut server),
            None => Ok(()),
        }
    }
}

#[tokio::main]
async fn main() {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(error) => {
            use clap::error::ErrorKind;
            match error.kind() {
                // clap reports --help/--version as parse "errors"; Cobra exits
                // 0 for those and 1 for every real parse error.
                ErrorKind::DisplayHelp | ErrorKind::DisplayVersion => {
                    let _ = error.print();
                    std::process::exit(0);
                }
                _ => {
                    let rendered = error.to_string();
                    let message = rendered.strip_prefix("error: ").unwrap_or(&rendered);
                    eprintln!("Error: {message}");
                    std::process::exit(1);
                }
            }
        }
    };
    if let Err(error) = run(cli).await {
        log::error!("ua3f exited with error: {error}");
        eprintln!("ua3f: {error}");
        std::process::exit(1);
    }
}

async fn run(cli: Cli) -> Result<(), String> {
    // Cobra prints help for a non-runnable parent command (`cert`,
    // `completion`) without running `OnInitialize` (`initConfig`), so these
    // must not touch the config file. Every runnable command still loads the
    // config first: Go's `initConfig` runs before `runRoot` (`-v`, `-g`) and
    // before a `cert` subcommand's `RunE`.
    if let Some(command) = &cli.command {
        match command {
            Commands::Cert { command: None } => return print_cert_help(),
            Commands::Completion { shell: None } => return print_completion_help(),
            _ => {}
        }
    }
    // `initConfig` reads and merges the config file but performs no type
    // conversion or validation. A configured-but-unreadable or malformed file
    // stays fatal, while a readable file with invalid values cannot block
    // `-v`, `-g` or a `cert` subcommand.
    let settings = cli.settings().map_err(|error| error.to_string())?;
    if let Some(command) = &cli.command {
        match command {
            Commands::Cert {
                command: Some(command),
            } => return run_cert_command(command),
            Commands::Completion { shell: Some(shell) } => {
                print!("{}", completion_script(*shell));
                return Ok(());
            }
            // Handled above before the config was loaded.
            Commands::Cert { command: None } | Commands::Completion { shell: None } => {}
        }
    }
    if cli.version.unwrap_or(false) {
        println!("UA3F version {APP_VERSION}");
        return Ok(());
    }
    if cli.generate_config.unwrap_or(false) {
        return generate_template().map_err(|error| error.to_string());
    }

    let cfg = Config::from_settings(&settings).map_err(|error| error.to_string())?;

    let broadcaster = set_log_conf(&cfg.log_level);
    log_header(APP_VERSION, &cfg);
    daemon_setup(&cfg).map_err(|error| error.to_string())?;

    let mut api = ApiServer::new(APP_VERSION, cfg.clone(), broadcaster);
    {
        let loader_cli = cli.clone();
        api.state()
            .set_config_loader(Arc::new(move || loader_cli.config()));
    }

    // Go `runRoot` starts the API first, then the helper/desync/server, and
    // calls `api.CloseSystem()` on every startup failure so no netfilter rules
    // are leaked.
    if let Err(error) = api.start().await {
        api.close_system().await;
        return Err(error.to_string());
    }

    // L3 helper (netlink mode) — no-op unless l3-rewrite features are enabled.
    // Register it before starting so `close_system` can roll back rules,
    // queues and TC links when `start` fails part-way (Go assigns
    // `apiSrv.Helper` before `Helper.Start`).
    let (helper_handle, helper_state) = Registered::new(new_netlink_server(Arc::new(cfg.clone())));
    let helper: SharedRestartable = Arc::new(AsyncMutex::new(Box::new(helper_handle)));
    api.state().set_helper(helper).await;
    let helper_start = match helper_state.lock() {
        Ok(mut guard) => match guard.as_mut() {
            Some(server) => Server::start(server),
            None => Ok(()),
        },
        Err(_) => Err(ServerError::Message("helper lock poisoned".to_string())),
    };
    if let Err(error) = helper_start {
        log::error!("helper.Start error={error}");
        api.close_system().await;
        return Err(format!("helper.Start: {error}"));
    }

    // Desync (reorder / inject) — no-op unless enabled. Registered before
    // `start` for the same rollback reason as the helper.
    let (desync_handle, desync_state) = Registered::new(new_desync_server(Arc::new(cfg.clone())));
    let desync: SharedRestartable = Arc::new(AsyncMutex::new(Box::new(desync_handle)));
    api.state().set_desync(desync).await;
    let desync_start = match desync_state.lock() {
        Ok(mut guard) => match guard.as_mut() {
            Some(server) => Server::start(server),
            None => Ok(()),
        },
        Err(_) => Err(ServerError::Message("desync lock poisoned".to_string())),
    };
    if let Err(error) = desync_start {
        log::error!("desync.Start error={error}");
        api.close_system().await;
        return Err(format!("desync.Start: {error}"));
    }

    let server = match new_server(Arc::new(cfg.clone())) {
        Ok(server) => server,
        Err(error) => {
            api.close_system().await;
            return Err(error);
        }
    };
    let server: SharedServer = Arc::new(AsyncMutex::new(server));
    api.state().set_server(server.clone()).await;
    {
        let mut guard = server.lock().await;
        if let Err(error) = guard.start() {
            drop(guard);
            api.close_system().await;
            return Err(error.to_string());
        }
    }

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

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use ua3f_core::common::Rewriter;

    struct FakeComponent {
        starts: Arc<AtomicUsize>,
        closes: Arc<AtomicUsize>,
    }

    impl Server for FakeComponent {
        fn start(&mut self) -> Result<(), ServerError> {
            self.starts.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }

        fn close(&mut self) -> Result<(), ServerError> {
            self.closes.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }

        fn restart(&mut self, _cfg: &Config) -> Result<Box<dyn Server>, ServerError> {
            Err(ServerError::Message("not used".to_string()))
        }

        fn rewriter(&self) -> Option<Arc<dyn Rewriter>> {
            None
        }
    }

    impl Restartable for FakeComponent {
        fn restart(&mut self, _cfg: &Config) -> Result<Box<dyn Restartable>, ServerError> {
            Err(ServerError::Message("not used".to_string()))
        }

        fn close(&mut self) -> Result<(), ServerError> {
            Server::close(self)
        }
    }

    fn fake() -> (FakeComponent, Arc<AtomicUsize>, Arc<AtomicUsize>) {
        let starts = Arc::new(AtomicUsize::new(0));
        let closes = Arc::new(AtomicUsize::new(0));
        (
            FakeComponent {
                starts: starts.clone(),
                closes: closes.clone(),
            },
            starts,
            closes,
        )
    }

    #[test]
    fn registered_component_can_be_closed_before_it_starts() {
        let (component, starts, closes) = fake();
        let (mut registered, _state) = Registered::new(component);
        // `close_system` runs this after a failed start.
        registered.close().expect("close");
        assert_eq!(starts.load(Ordering::SeqCst), 0);
        assert_eq!(closes.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn failed_restart_keeps_the_registered_component_closable() {
        let (component, starts, closes) = fake();
        let (mut registered, _state) = Registered::new(component);
        for _ in 0..2 {
            let error = match registered.restart(&Config::default()) {
                Ok(_) => panic!("restart should fail"),
                Err(error) => error,
            };
            // The original server is put back after each failure, not left
            // consumed ("already consumed" on the next attempt).
            assert_eq!(error.to_string(), "not used");
        }
        // `close_system` still reaches the component.
        registered.close().expect("close");
        assert_eq!(starts.load(Ordering::SeqCst), 0);
        assert_eq!(closes.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn registration_allows_starting_through_the_shared_state() {
        let (component, starts, closes) = fake();
        let (registered, state) = Registered::new(component);
        let mut handle: Box<dyn Restartable> = Box::new(registered);
        {
            let mut guard = state.lock().expect("state");
            Server::start(guard.as_mut().expect("registered")).expect("start");
        }
        assert_eq!(starts.load(Ordering::SeqCst), 1);
        handle.close().expect("close");
        assert_eq!(closes.load(Ordering::SeqCst), 1);
    }
}
