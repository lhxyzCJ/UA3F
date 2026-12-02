//! `match.IPCIDR` and `match.SrcIP`: the connection peer address is inside a
//! CIDR network.

use std::net::IpAddr;
use std::sync::Arc;

use ua3f_core::common::{Action, ActionTarget, Metadata, Rule, RuleType};
use ua3f_core::config;
use ua3f_core::statistics::Recorder;

use super::ip_network::IpNetwork;

pub struct IpCidr {
    action: Arc<dyn Action>,
    network: IpNetwork,
}

impl IpCidr {
    pub fn new(
        rule: &config::Rule,
        recorder: Option<Arc<Recorder>>,
        target: ActionTarget,
    ) -> Option<Arc<dyn Rule>> {
        let action = super::new_action(rule, recorder, target)?;
        let network = match IpNetwork::parse_with_default_prefix(&rule.match_value) {
            Some(network) => network,
            None => {
                log::error!("net.ParseCIDR value={}", rule.match_value);
                return None;
            }
        };
        Some(Arc::new(Self { action, network }))
    }
}

impl Rule for IpCidr {
    fn rule_type(&self) -> RuleType {
        RuleType::IpCidr
    }

    fn matches(&self, metadata: &mut Metadata) -> bool {
        let Some(conn_link) = metadata.conn_link.as_ref() else {
            return false;
        };
        let Ok(ip) = conn_link.r_ip().parse::<IpAddr>() else {
            return false;
        };
        self.network.contains(ip)
    }

    fn action(&self) -> Arc<dyn Action> {
        self.action.clone()
    }

    fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "type": self.rule_type().as_str(),
            "ip_cidr": self.network.to_cidr_string(),
            "action": self.action.to_json(),
        })
    }
}

pub struct SrcIp {
    action: Arc<dyn Action>,
    network: IpNetwork,
}

impl SrcIp {
    pub fn new(
        rule: &config::Rule,
        recorder: Option<Arc<Recorder>>,
        target: ActionTarget,
    ) -> Option<Arc<dyn Rule>> {
        let action = super::new_action(rule, recorder, target)?;
        let network = match IpNetwork::parse_with_default_prefix(&rule.match_value) {
            Some(network) => network,
            None => {
                log::error!("net.ParseCIDR value={}", rule.match_value);
                return None;
            }
        };
        Some(Arc::new(Self { action, network }))
    }
}

impl Rule for SrcIp {
    fn rule_type(&self) -> RuleType {
        RuleType::SrcIp
    }

    fn matches(&self, metadata: &mut Metadata) -> bool {
        let Some(conn_link) = metadata.conn_link.as_ref() else {
            return false;
        };
        let Ok(ip) = conn_link.l_ip().parse::<IpAddr>() else {
            return false;
        };
        self.network.contains(ip)
    }

    fn action(&self) -> Arc<dyn Action> {
        self.action.clone()
    }

    fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "type": self.rule_type().as_str(),
            "ip_cidr": self.network.to_cidr_string(),
            "action": self.action.to_json(),
        })
    }
}
