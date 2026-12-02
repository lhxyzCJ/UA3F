//! `match.DomainSet`: the request host has a domain from a local file or a
//! remote URL as suffix. The list loads asynchronously, like the Go code.

use std::fs;
use std::io::Read;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};

use ua3f_core::common::{Action, ActionTarget, Metadata, Rule, RuleType};
use ua3f_core::config;
use ua3f_core::statistics::Recorder;

pub struct DomainSet {
    action: Arc<dyn Action>,
    source: String,
    domain_set: RwLock<Vec<String>>,
    loaded: AtomicBool,
}

impl DomainSet {
    pub fn new(
        rule: &config::Rule,
        recorder: Option<Arc<Recorder>>,
        target: ActionTarget,
    ) -> Option<Arc<dyn Rule>> {
        let action = super::new_action(rule, recorder, target)?;
        let domain_set = Arc::new(Self {
            action,
            source: rule.match_value.clone(),
            domain_set: RwLock::new(Vec::new()),
            loaded: AtomicBool::new(false),
        });

        // Load the list asynchronously to avoid blocking (Go starts a goroutine).
        let loader = Arc::clone(&domain_set);
        std::thread::spawn(move || {
            log::info!("loading domain set source={}", loader.source);
            match loader.load_domain_set() {
                Ok(()) => {
                    let count = loader
                        .domain_set
                        .read()
                        .unwrap_or_else(|error| error.into_inner())
                        .len();
                    log::info!("domain set loaded source={} count={}", loader.source, count);
                }
                Err(error) => {
                    log::error!(
                        "failed to load domain set source={} error={}",
                        loader.source,
                        error
                    );
                }
            }
        });

        Some(domain_set)
    }

    /// Loads the domain list synchronously (`loadDomainSet`).
    pub fn load_domain_set(&self) -> Result<(), String> {
        let data = if self.source.starts_with("http://") || self.source.starts_with("https://") {
            load_from_url(&self.source)?
        } else {
            fs::read(&self.source).map_err(|error| error.to_string())?
        };

        let domains = parse_domain_list(&data);
        let mut domain_set = self
            .domain_set
            .write()
            .unwrap_or_else(|error| error.into_inner());
        *domain_set = domains;
        self.loaded.store(true, Ordering::Relaxed);
        Ok(())
    }

    pub fn is_loaded(&self) -> bool {
        self.loaded.load(Ordering::Relaxed)
    }
}

impl Rule for DomainSet {
    fn rule_type(&self) -> RuleType {
        RuleType::DomainSet
    }

    fn matches(&self, metadata: &mut Metadata) -> bool {
        let host = metadata.host();
        let domain_set = self
            .domain_set
            .read()
            .unwrap_or_else(|error| error.into_inner());
        domain_set.iter().any(|domain| host.ends_with(domain))
    }

    fn action(&self) -> Arc<dyn Action> {
        self.action.clone()
    }

    fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "type": self.rule_type().as_str(),
            "action": self.action.to_json(),
        })
    }
}

fn load_from_url(url: &str) -> Result<Vec<u8>, String> {
    let mut builder = ureq::AgentBuilder::new();
    if let Some(proxy) = proxy_for(url) {
        let proxy = ureq::Proxy::new(&proxy).map_err(|error| error.to_string())?;
        builder = builder.proxy(proxy);
    }

    // Go reads the response body regardless of the status code.
    let response = match builder.build().get(url).call() {
        Ok(response) => response,
        Err(ureq::Error::Status(_, response)) => response,
        Err(error) => return Err(error.to_string()),
    };
    let mut data = Vec::new();
    response
        .into_reader()
        .read_to_end(&mut data)
        .map_err(|error| error.to_string())?;
    Ok(data)
}

/// The proxy for a URL, honoring the same environment variables Go does.
fn proxy_for(url: &str) -> Option<String> {
    let https = url.starts_with("https://");
    let names: [&str; 4] = if https {
        ["HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"]
    } else {
        ["HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy"]
    };
    names
        .iter()
        .find_map(|name| std::env::var(name).ok().filter(|value| !value.is_empty()))
}

/// Parses a domain list, skipping empty lines and `#` comments.
fn parse_domain_list(data: &[u8]) -> Vec<String> {
    String::from_utf8_lossy(data)
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(str::to_string)
        .collect()
}
