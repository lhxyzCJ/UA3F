//! `rewrite.PacketRewriter`: rewrites the User-Agent inside an NFQUEUE packet
//! payload in place.

use std::sync::Arc;

use ua3f_core::common::metadata::go_string_from_bytes;
use ua3f_core::common::{Metadata, RewriteDecision, Rewriter, Rule};
use ua3f_core::config::{Config, RewriteMode};
use ua3f_core::log::{log_debug_with_addr, log_error_with_addr, log_info_with_addr};
use ua3f_core::statistics::{PassThroughRecord, Record, Recorder, RewriteRecord};
use ua3f_rule::action::Direct;
use ua3f_rule::regex::{compile_case_insensitive, replace_all, CompiledRegex};

/// `uaTag` in the Go code: `"\r\nUser-Agent:"`.
const UA_TAG: &[u8] = b"\r\nUser-Agent:";

pub struct PacketRewriter {
    ua_regex: Option<CompiledRegex>,
    recorder: Option<Arc<Recorder>>,
    rewrite_mode: RewriteMode,
    user_agent: String,
    partial_replace: bool,
}

impl PacketRewriter {
    pub fn new(
        cfg: &Config,
        recorder: Option<Arc<Recorder>>,
    ) -> Result<Self, crate::rewrite::RewriteError> {
        let ua_regex = if cfg.user_agent_regex.is_empty() {
            None
        } else {
            Some(compile_case_insensitive(&cfg.user_agent_regex)?)
        };

        Ok(Self {
            ua_regex,
            recorder,
            rewrite_mode: cfg.rewrite_mode,
            user_agent: cfg.user_agent.clone(),
            partial_replace: cfg.user_agent_partial_replace,
        })
    }

    /// `shouldRewriteUA`.
    fn should_rewrite_ua(&self, src_addr: &str, dst_addr: &str, ua: &str) -> bool {
        let Some(regex) = &self.ua_regex else {
            return true;
        };

        match regex.is_match(ua) {
            Ok(matches) => matches,
            Err(error) => {
                log_error_with_addr(
                    src_addr,
                    dst_addr,
                    &format!("r.uaRegex.MatchString Error matching User-Agent regex: {error}"),
                );
                true
            }
        }
    }

    /// `buildUserAgent`: partial (regex) or full replacement.
    fn build_user_agent(&self, origin_ua: &str) -> String {
        if self.partial_replace {
            if let Some(regex) = &self.ua_regex {
                return match replace_all(regex, origin_ua, &self.user_agent) {
                    Ok(value) => value,
                    Err(error) => {
                        log::error!("r.uaRegex.Replace error={error}");
                        self.user_agent.clone()
                    }
                };
            }
        }
        self.user_agent.clone()
    }

    /// `buildReplacement`: the new User-Agent padded/truncated to `n` bytes.
    fn build_replacement(
        &self,
        src_addr: &str,
        dst_addr: &str,
        original_ua: &str,
        n: usize,
    ) -> Option<Vec<u8>> {
        if n == 0 {
            return None;
        }

        let new_ua = self.build_user_agent(original_ua);
        log_info_with_addr(
            src_addr,
            dst_addr,
            &format!("Rewritten User-Agent: {new_ua}"),
        );
        if let Some(recorder) = &self.recorder {
            recorder.add_record(Record::Rewrite(RewriteRecord::new(
                dst_addr,
                original_ua,
                new_ua.clone(),
            )));
        }

        let bytes = new_ua.as_bytes();
        if bytes.len() >= n {
            return Some(bytes[..n].to_vec());
        }

        let mut out = vec![b' '; n];
        out[..bytes.len()].copy_from_slice(bytes);
        Some(out)
    }

    /// `RewritePacketUserAgent`: rewrites every User-Agent value in place.
    pub fn rewrite_packet_user_agent(
        &self,
        payload: &mut [u8],
        src_addr: &str,
        dst_addr: &str,
    ) -> (bool, bool, bool) {
        let (positions, unterminated) = find_user_agent_in_payload(payload);

        if unterminated {
            log_info_with_addr(
                src_addr,
                dst_addr,
                "Unterminated User-Agent found, not rewriting",
            );
            return (true, false, false);
        }

        if positions.is_empty() {
            log_debug_with_addr(src_addr, dst_addr, "No User-Agent found in payload");
            return (false, false, false);
        }

        let mut modified = false;
        for (value_start, value_end) in positions {
            let n = value_end.saturating_sub(value_start);
            if n == 0 {
                continue;
            }

            // Keep the raw bytes for the Valve comparison and only build the
            // string view regexp2 sees (`[]rune(string(bytes))`: each invalid
            // byte becomes one U+FFFD) for matching, logging and recording.
            let original_bytes = &payload[value_start..value_end];
            let original_ua = go_string_from_bytes(original_bytes);
            log_info_with_addr(
                src_addr,
                dst_addr,
                &format!("Original User-Agent: {original_ua}"),
            );

            if original_bytes == b"Valve/Steam HTTP Client 1.0" {
                return (true, false, true);
            }

            if !self.should_rewrite_ua(src_addr, dst_addr, &original_ua) {
                if let Some(recorder) = &self.recorder {
                    recorder.add_record(Record::PassThrough(PassThroughRecord::new(
                        src_addr,
                        dst_addr,
                        &original_ua,
                    )));
                }
                return (true, false, false);
            }

            if let Some(replacement) = self.build_replacement(src_addr, dst_addr, &original_ua, n) {
                payload[value_start..value_end].copy_from_slice(&replacement);
                modified = true;
            }
        }

        (true, modified, false)
    }
}

impl Rewriter for PacketRewriter {
    fn rewrite_request(&self, metadata: &mut Metadata) -> RewriteDecision {
        if self.rewrite_mode == RewriteMode::Direct {
            return RewriteDecision {
                modified: false,
                ..Default::default()
            };
        }

        let src_addr = metadata.src_addr();
        let dst_addr = metadata.dest_addr();
        let Some(packet) = metadata.packet.as_mut() else {
            return RewriteDecision {
                modified: false,
                ..Default::default()
            };
        };
        if packet.payload.is_empty() {
            return RewriteDecision {
                modified: false,
                ..Default::default()
            };
        }

        let (has_ua, modified, skip) =
            self.rewrite_packet_user_agent(&mut packet.payload, &src_addr, &dst_addr);
        RewriteDecision {
            modified,
            has_ua,
            need_skip: skip,
            ..Default::default()
        }
    }

    fn rewrite_response(&self, _metadata: &mut Metadata) -> RewriteDecision {
        RewriteDecision {
            action: Some(Arc::new(Direct::new(None))),
            ..Default::default()
        }
    }

    fn serve_request(&self) -> bool {
        true
    }

    fn serve_response(&self) -> bool {
        false
    }

    fn header_rules(&self) -> Vec<Arc<dyn Rule>> {
        Vec::new()
    }

    fn body_rules(&self) -> Vec<Arc<dyn Rule>> {
        Vec::new()
    }

    fn redirect_rules(&self) -> Vec<Arc<dyn Rule>> {
        Vec::new()
    }
}

/// `toLowerASCII`.
fn to_lower_ascii(byte: u8) -> u8 {
    if byte.is_ascii_uppercase() {
        byte + 32
    } else {
        byte
    }
}

/// `indexFoldASCII`: case-insensitive ASCII search.
fn index_fold_ascii(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    if haystack.len() < needle.len() {
        return None;
    }

    let first = to_lower_ascii(needle[0]);
    let limit = haystack.len() - needle.len();
    for index in 0..=limit {
        if to_lower_ascii(haystack[index]) != first {
            continue;
        }
        if needle
            .iter()
            .skip(1)
            .enumerate()
            .all(|(offset, &expected)| {
                to_lower_ascii(haystack[index + 1 + offset]) == to_lower_ascii(expected)
            })
        {
            return Some(index);
        }
    }
    None
}

/// `findUserAgentInPayload`: the (start, end) byte ranges of every
/// `User-Agent` value in a raw HTTP payload.
fn find_user_agent_in_payload(payload: &[u8]) -> (Vec<(usize, usize)>, bool) {
    let mut positions = Vec::new();
    if payload.len() < UA_TAG.len() {
        return (positions, false);
    }

    let mut search_start = 0usize;
    while search_start + UA_TAG.len() <= payload.len() {
        let Some(offset) = index_fold_ascii(&payload[search_start..], UA_TAG) else {
            break;
        };
        let key_position = search_start + offset;
        let mut value_start = key_position + UA_TAG.len();

        if value_start < payload.len() && payload[value_start] == b' ' {
            value_start += 1;
        }
        if value_start >= payload.len() {
            return (Vec::new(), true);
        }

        let Some(relative_end) = payload[value_start..]
            .iter()
            .position(|&byte| byte == b'\r')
        else {
            return (Vec::new(), true);
        };
        let value_end = value_start + relative_end;

        if value_end > value_start {
            positions.push((value_start, value_end));
        }

        search_start = value_end;
    }

    (positions, false)
}
