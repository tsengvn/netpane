use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};

use arc_swap::ArcSwap;
use proxy_domain::{
    BUILTIN_SSL_BYPASS_HOSTS, BlockMode, BreakpointMatchResult, RuleAction, RuleEntry, RuleSource,
    RulesSnapshot, ScriptRuleMatch, SslDecision, ThrottleProfile, TrafficDecision,
    evaluate_presorted_breakpoint_rules, evaluate_presorted_script_rules,
    evaluate_presorted_throttle_rules, evaluate_presorted_traffic_rules_with_options,
    evaluate_ssl_connect_with_map_flag, normalize_throttle_profile, rule_matches_connect_host,
    validate_rule_action,
};

pub const MAX_RULES: usize = 4_096;
pub const MAX_RULE_ID_LEN: usize = 128;

pub fn validate_rule_id(id: &str) -> Result<(), &'static str> {
    if id.trim().is_empty() {
        return Err("rule.id must not be empty");
    }
    if id.len() > MAX_RULE_ID_LEN {
        return Err("rule.id must not exceed 128 bytes");
    }
    if id.contains('/') {
        return Err("rule.id must not contain '/'");
    }
    Ok(())
}

pub fn validate_rule_entry(rule: &RuleEntry) -> Result<(), &'static str> {
    validate_rule_id(&rule.id)?;
    validate_rule_action(&rule.action)?;
    Ok(())
}

#[derive(Debug, Clone)]
pub struct CompiledRuleTable {
    pub ssl_proxying_enabled: bool,
    pub honor_system_bypass: bool,
    pub map_rules_enabled: bool,
    pub rules: Vec<RuleEntry>,
    pub has_breakpoint_rules: bool,
    pub has_throttle_rules: bool,
    pub has_script_rules: bool,
    pub active_mcp_mock_count: usize,
    pub active_map_rule_count: usize,
    enabled_rules: Vec<RuleEntry>,
}

impl CompiledRuleTable {
    #[must_use]
    pub fn new(
        ssl_proxying_enabled: bool,
        honor_system_bypass: bool,
        rules: Vec<RuleEntry>,
    ) -> Self {
        Self::new_with_map_flag(ssl_proxying_enabled, honor_system_bypass, true, rules)
    }

    #[must_use]
    pub fn new_with_map_flag(
        ssl_proxying_enabled: bool,
        honor_system_bypass: bool,
        map_rules_enabled: bool,
        mut rules: Vec<RuleEntry>,
    ) -> Self {
        sort_rules_desc(&mut rules);
        let enabled_rules: Vec<RuleEntry> = rules.iter().filter(|r| r.enabled).cloned().collect();
        let has_breakpoint_rules = enabled_rules.iter().any(|r| {
            matches!(
                r.action,
                RuleAction::Breakpoint {
                    intercept_request,
                    intercept_response,
                } if intercept_request || intercept_response
            )
        });
        let has_throttle_rules = enabled_rules
            .iter()
            .any(|r| matches!(r.action, RuleAction::Throttle { .. }));
        let has_script_rules = enabled_rules.iter().any(|r| {
            matches!(
                r.action,
                RuleAction::Script {
                    intercept_request,
                    intercept_response,
                    ..
                } if intercept_request || intercept_response
            )
        });
        let active_mcp_mock_count = enabled_rules
            .iter()
            .filter(|r| r.source == RuleSource::Mcp)
            .count();
        let active_map_rule_count = enabled_rules
            .iter()
            .filter(|r| {
                matches!(
                    r.action,
                    RuleAction::MapResponse { .. }
                        | RuleAction::MapLocal { .. }
                        | RuleAction::MapRemote { .. }
                )
            })
            .count();
        Self {
            ssl_proxying_enabled,
            honor_system_bypass,
            map_rules_enabled,
            rules,
            has_breakpoint_rules,
            has_throttle_rules,
            has_script_rules,
            active_mcp_mock_count,
            active_map_rule_count,
            enabled_rules,
        }
    }

    #[must_use]
    pub fn evaluate_ssl_connect(&self, host: &str, port: u16) -> SslDecision {
        evaluate_ssl_connect_with_map_flag(
            &self.rules,
            self.ssl_proxying_enabled,
            self.honor_system_bypass,
            self.map_rules_enabled,
            host,
            port,
        )
    }

    /// Evaluate SSL interception rules against both the `CONNECT` authority host and the
    /// TLS ClientHello SNI hostname (when present and different).
    ///
    /// Any hard passthrough decision (`PassthroughDisabled`, `PassthroughSystemBypass`, or
    /// `PassthroughExcluded`) on *either* host always wins so a spoofed SNI can never bypass
    /// an excluded or OS-pinned `CONNECT` host (and vice versa).
    #[must_use]
    pub fn evaluate_dual_ssl_connect(
        &self,
        authority_host: &str,
        sni_host: Option<&str>,
        port: u16,
    ) -> SslDecision {
        let auth_dec = self.evaluate_ssl_connect(authority_host, port);
        let Some(sni) =
            sni_host.filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case(authority_host))
        else {
            return auth_dec;
        };

        let sni_dec = self.evaluate_ssl_connect(sni, port);

        for hard in [
            SslDecision::PassthroughDisabled,
            SslDecision::PassthroughSystemBypass,
            SslDecision::PassthroughExcluded,
        ] {
            if auth_dec == hard || sni_dec == hard {
                return hard;
            }
        }

        if auth_dec == SslDecision::Intercept || sni_dec == SslDecision::Intercept {
            SslDecision::Intercept
        } else {
            SslDecision::PassthroughNotIncluded
        }
    }

    /// Evaluate HTTP-layer traffic manipulation rules (`Block`/`Allow`, `MapLocal`/`MapRemote`, `DnsSpoof`)
    /// directly against the pre-sorted enabled rules without per-request cloning or re-sorting.
    pub fn evaluate_traffic_rules(
        &self,
        method: &str,
        url: &str,
    ) -> Result<TrafficDecision, String> {
        evaluate_presorted_traffic_rules_with_options(
            &self.enabled_rules,
            method,
            url,
            self.map_rules_enabled,
        )
    }

    /// Evaluate live breakpoint rules against pre-sorted enabled rules (respecting `Block` vs `Allow`).
    #[must_use]
    pub fn evaluate_breakpoint_rules(&self, method: &str, url: &str) -> BreakpointMatchResult {
        if !self.has_breakpoint_rules {
            return BreakpointMatchResult::unmatched();
        }
        evaluate_presorted_breakpoint_rules(&self.enabled_rules, method, url)
    }

    /// Evaluate the highest-priority enabled `RuleAction::Throttle` matching `(method, url)`.
    #[must_use]
    pub fn evaluate_throttle_rule(
        &self,
        method: &str,
        url: &str,
    ) -> Option<(String, ThrottleProfile)> {
        if !self.has_throttle_rules {
            return None;
        }
        evaluate_presorted_throttle_rules(&self.enabled_rules, method, url)
    }

    /// Evaluate all matching enabled `RuleAction::Script` rules in descending priority order.
    #[must_use]
    pub fn evaluate_script_rules(&self, method: &str, url: &str) -> Vec<ScriptRuleMatch> {
        if !self.has_script_rules {
            return Vec::new();
        }
        evaluate_presorted_script_rules(&self.enabled_rules, method, url)
    }

    /// Evaluate the highest-priority enabled host-wide `RuleAction::Throttle` matching a blind
    /// `CONNECT` tunnel (`authority_host` or optional `sni_host`).
    #[must_use]
    pub fn evaluate_connect_throttle_rule(
        &self,
        authority_host: &str,
        sni_host: Option<&str>,
        port: u16,
    ) -> Option<(String, ThrottleProfile)> {
        if !self.has_throttle_rules {
            return None;
        }
        for rule in &self.enabled_rules {
            let RuleAction::Throttle { profile } = &rule.action else {
                continue;
            };
            if rule.match_spec.path_glob.is_some() {
                continue;
            }
            if let Some(ref m) = rule.match_spec.method
                && !m.eq_ignore_ascii_case("CONNECT")
            {
                continue;
            }
            let matched = sni_host
                .is_some_and(|sni| rule_matches_connect_host(&rule.match_spec, sni, port))
                || rule_matches_connect_host(&rule.match_spec, authority_host, port);
            if matched {
                return Some((rule.id.clone(), *profile));
            }
        }
        None
    }

    /// Return `true` if any enabled HTTP-layer traffic rule (`MapLocal`, `MapRemote`, `Block`,
    /// `Allow`, `Breakpoint`, or active `Throttle`) could match requests to `(host, port)`. Used by
    /// lazy MITM to skip eager upstream dialing for offline/mocked/breakpoint/throttled domains.
    #[must_use]
    pub fn has_traffic_rule_for_host(&self, host: &str, port: u16) -> bool {
        self.enabled_rules.iter().any(|rule| {
            let is_relevant = match &rule.action {
                RuleAction::MapResponse { .. }
                | RuleAction::MapLocal { .. }
                | RuleAction::MapRemote { .. } => self.map_rules_enabled,
                RuleAction::Block { .. }
                | RuleAction::Allow
                | RuleAction::Breakpoint { .. }
                | RuleAction::Script { .. } => true,
                RuleAction::Throttle { profile } => profile.enabled,
                RuleAction::SslInclude | RuleAction::SslExclude | RuleAction::DnsSpoof { .. } => {
                    false
                }
            };
            is_relevant && rule_matches_connect_host(&rule.match_spec, host, port)
        })
    }

    /// Check if a host-wide `Block` rule (`path_glob: None, method: None`) deterministically
    /// wins at `CONNECT` time (no higher-priority `Allow` or path/method-specific `Block` rule
    /// could match the host).
    #[must_use]
    pub fn evaluate_connect_fast_block(
        &self,
        host: &str,
        port: u16,
    ) -> Option<(String, BlockMode)> {
        for rule in &self.enabled_rules {
            match rule.action {
                RuleAction::Allow if rule_matches_connect_host(&rule.match_spec, host, port) => {
                    return None;
                }
                RuleAction::Block { mode }
                    if rule_matches_connect_host(&rule.match_spec, host, port) =>
                {
                    if rule.match_spec.path_glob.is_none() && rule.match_spec.method.is_none() {
                        return Some((rule.id.clone(), mode));
                    }
                    // A higher-priority path/method-specific Block rule needs decrypted request evaluation.
                    return None;
                }
                _ => {}
            }
        }
        None
    }

    /// Fallback host-wide `Block` vs host-wide `Allow` (`path_glob: None, method: None`) check
    /// for non-MITM passthrough tunnels when `evaluate_connect_fast_block` deferred to a
    /// higher-priority path/method-specific rule.
    #[must_use]
    pub fn evaluate_passthrough_host_block(
        &self,
        host: &str,
        port: u16,
    ) -> Option<(String, BlockMode)> {
        for rule in &self.enabled_rules {
            if rule.match_spec.path_glob.is_some() || rule.match_spec.method.is_some() {
                continue;
            }
            match rule.action {
                RuleAction::Allow if rule_matches_connect_host(&rule.match_spec, host, port) => {
                    return None;
                }
                RuleAction::Block { mode }
                    if rule_matches_connect_host(&rule.match_spec, host, port) =>
                {
                    return Some((rule.id.clone(), mode));
                }
                _ => {}
            }
        }
        None
    }

    /// Find the highest-priority enabled host-wide `DnsSpoof` rule matching `sni_host` or
    /// `authority_host` at `CONNECT` time (used for blind passthrough tunnels and MITM probing).
    #[must_use]
    pub fn find_dns_spoof_for_connect(
        &self,
        authority_host: &str,
        sni_host: Option<&str>,
        port: u16,
    ) -> Option<(String, IpAddr)> {
        for rule in &self.enabled_rules {
            let RuleAction::DnsSpoof { target_ip } = &rule.action else {
                continue;
            };
            if rule.match_spec.path_glob.is_some() {
                continue;
            }
            if let Some(ref m) = rule.match_spec.method
                && !m.eq_ignore_ascii_case("CONNECT")
            {
                continue;
            }
            let matched = sni_host
                .is_some_and(|sni| rule_matches_connect_host(&rule.match_spec, sni, port))
                || rule_matches_connect_host(&rule.match_spec, authority_host, port);
            if matched && let Ok(ip) = target_ip.trim().parse::<IpAddr>() {
                return Some((rule.id.clone(), ip));
            }
        }
        None
    }

    #[must_use]
    pub fn to_snapshot(&self) -> RulesSnapshot {
        RulesSnapshot {
            ssl_proxying_enabled: self.ssl_proxying_enabled,
            honor_system_bypass: self.honor_system_bypass,
            builtin_bypass_hosts: BUILTIN_SSL_BYPASS_HOSTS
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            rules: self.rules.clone(),
        }
    }
}

/// Lock-free read / atomic hot-swap rule table backed by `ArcSwap<CompiledRuleTable>`.
#[derive(Debug)]
pub struct RuleTableStore {
    current: ArcSwap<CompiledRuleTable>,
    write_lock: Mutex<()>,
}

impl RuleTableStore {
    #[must_use]
    pub fn new(
        ssl_proxying_enabled: bool,
        honor_system_bypass: bool,
        initial_rules: Vec<RuleEntry>,
    ) -> Self {
        Self {
            current: ArcSwap::from_pointee(CompiledRuleTable::new(
                ssl_proxying_enabled,
                honor_system_bypass,
                initial_rules,
            )),
            write_lock: Mutex::new(()),
        }
    }

    /// Lock-free O(1) count of active MCP mock rules without cloning the full rule table.
    #[must_use]
    pub fn active_mcp_mock_count(&self) -> usize {
        self.current.load().active_mcp_mock_count
    }

    #[must_use]
    pub fn active_map_rule_count(&self) -> usize {
        self.current.load().active_map_rule_count
    }

    #[must_use]
    pub fn map_rules_enabled(&self) -> bool {
        self.current.load().map_rules_enabled
    }

    /// Atomically enable or bypass all `MapResponse`/`MapLocal`/`MapRemote` rules without deleting them.
    pub fn set_map_rules_enabled(&self, enabled: bool) -> RulesSnapshot {
        let _guard = self
            .write_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let old = self.current.load_full();
        let next = Arc::new(CompiledRuleTable::new_with_map_flag(
            old.ssl_proxying_enabled,
            old.honor_system_bypass,
            enabled,
            old.rules.clone(),
        ));
        let snap = next.to_snapshot();
        self.current.store(next);
        snap
    }

    /// Lock-free evaluation on a single host.
    #[must_use]
    pub fn evaluate_ssl_connect(&self, host: &str, port: u16) -> SslDecision {
        self.current.load().evaluate_ssl_connect(host, port)
    }

    /// Lock-free dual-host evaluation on the hot `CONNECT` path (`authority_host` + optional `sni`).
    #[must_use]
    pub fn evaluate_dual_ssl_connect(
        &self,
        authority_host: &str,
        sni_host: Option<&str>,
        port: u16,
    ) -> SslDecision {
        self.current
            .load()
            .evaluate_dual_ssl_connect(authority_host, sni_host, port)
    }

    /// Lock-free traffic rule evaluation on HTTP / decrypted HTTPS requests.
    pub fn evaluate_traffic_rules(
        &self,
        method: &str,
        url: &str,
    ) -> Result<TrafficDecision, String> {
        self.current.load().evaluate_traffic_rules(method, url)
    }

    /// Lock-free breakpoint rule evaluation on HTTP / decrypted HTTPS requests.
    #[must_use]
    pub fn evaluate_breakpoint_rules(&self, method: &str, url: &str) -> BreakpointMatchResult {
        self.current.load().evaluate_breakpoint_rules(method, url)
    }

    /// Lock-free per-request throttle rule lookup.
    #[must_use]
    pub fn evaluate_throttle_rule(
        &self,
        method: &str,
        url: &str,
    ) -> Option<(String, ThrottleProfile)> {
        self.current.load().evaluate_throttle_rule(method, url)
    }

    /// Lock-free per-request script rule lookup (descending priority order).
    #[must_use]
    pub fn evaluate_script_rules(&self, method: &str, url: &str) -> Vec<ScriptRuleMatch> {
        self.current.load().evaluate_script_rules(method, url)
    }

    /// Lock-free connect-time throttle rule lookup for blind tunnels.
    #[must_use]
    pub fn evaluate_connect_throttle_rule(
        &self,
        authority_host: &str,
        sni_host: Option<&str>,
        port: u16,
    ) -> Option<(String, ThrottleProfile)> {
        self.current
            .load()
            .evaluate_connect_throttle_rule(authority_host, sni_host, port)
    }

    /// Lock-free check for whether any enabled HTTP traffic rule can match `(host, port)`.
    #[must_use]
    pub fn has_traffic_rule_for_host(&self, host: &str, port: u16) -> bool {
        self.current.load().has_traffic_rule_for_host(host, port)
    }

    /// Lock-free connect-time fast-block check.
    #[must_use]
    pub fn evaluate_connect_fast_block(
        &self,
        host: &str,
        port: u16,
    ) -> Option<(String, BlockMode)> {
        self.current.load().evaluate_connect_fast_block(host, port)
    }

    /// Lock-free passthrough-tunnel host-wide block fallback check.
    #[must_use]
    pub fn evaluate_passthrough_host_block(
        &self,
        host: &str,
        port: u16,
    ) -> Option<(String, BlockMode)> {
        self.current
            .load()
            .evaluate_passthrough_host_block(host, port)
    }

    /// Lock-free connect-time DNS spoof lookup.
    #[must_use]
    pub fn find_dns_spoof_for_connect(
        &self,
        authority_host: &str,
        sni_host: Option<&str>,
        port: u16,
    ) -> Option<(String, IpAddr)> {
        self.current
            .load()
            .find_dns_spoof_for_connect(authority_host, sni_host, port)
    }

    /// Lock-free snapshot of the active rule table.
    #[must_use]
    pub fn snapshot(&self) -> RulesSnapshot {
        self.current.load().to_snapshot()
    }

    /// Validate rule ID, action parameters, and capacity (`MAX_RULES = 4096`), then atomically
    /// upsert by `rule.id`.
    pub fn try_upsert_rule(&self, mut rule: RuleEntry) -> Result<RulesSnapshot, &'static str> {
        if let RuleAction::Throttle { ref mut profile } = rule.action {
            *profile = normalize_throttle_profile(*profile);
        }
        validate_rule_entry(&rule)?;
        let _guard = self
            .write_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let old = self.current.load_full();
        let mut next_rules = old.rules.clone();
        if let Some(existing) = next_rules.iter_mut().find(|r| r.id == rule.id) {
            *existing = rule;
        } else {
            if next_rules.len() >= MAX_RULES {
                return Err("maximum rule count (4096) reached");
            }
            next_rules.push(rule);
        }
        let next = Arc::new(CompiledRuleTable::new_with_map_flag(
            old.ssl_proxying_enabled,
            old.honor_system_bypass,
            old.map_rules_enabled,
            next_rules,
        ));
        let snap = next.to_snapshot();
        self.current.store(next);
        Ok(snap)
    }

    /// Atomically upsert a rule by `rule.id`, keeping rules sorted by descending priority.
    pub fn upsert_rule(&self, rule: RuleEntry) -> RulesSnapshot {
        match self.try_upsert_rule(rule) {
            Ok(snap) => snap,
            Err(_) => self.snapshot(),
        }
    }

    /// Atomically delete a rule by `id`.
    pub fn delete_rule(&self, id: &str) -> RulesSnapshot {
        let _guard = self
            .write_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let old = self.current.load_full();
        let next_rules: Vec<RuleEntry> = old.rules.iter().filter(|r| r.id != id).cloned().collect();
        let next = Arc::new(CompiledRuleTable::new_with_map_flag(
            old.ssl_proxying_enabled,
            old.honor_system_bypass,
            old.map_rules_enabled,
            next_rules,
        ));
        let snap = next.to_snapshot();
        self.current.store(next);
        snap
    }

    /// Validate and atomically upsert `rule` ONLY if no existing rule with `rule.id` belongs to a
    /// different `RuleSource` (preventing MCP calls from overwriting `User` or `Builtin` rules).
    pub fn try_upsert_rule_for_source(
        &self,
        mut rule: RuleEntry,
        allowed_source: proxy_domain::RuleSource,
    ) -> Result<RulesSnapshot, &'static str> {
        if rule.source != allowed_source {
            return Err("rule source mismatch");
        }
        if let RuleAction::Throttle { ref mut profile } = rule.action {
            *profile = normalize_throttle_profile(*profile);
        }
        validate_rule_entry(&rule)?;
        let _guard = self
            .write_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let old = self.current.load_full();
        let mut next_rules = old.rules.clone();
        if let Some(existing) = next_rules.iter_mut().find(|r| r.id == rule.id) {
            if existing.source != allowed_source {
                return Err("refusing to overwrite rule owned by a different source");
            }
            *existing = rule;
        } else {
            if next_rules.len() >= MAX_RULES {
                return Err("maximum rule count (4096) reached");
            }
            next_rules.push(rule);
        }
        let next = Arc::new(CompiledRuleTable::new_with_map_flag(
            old.ssl_proxying_enabled,
            old.honor_system_bypass,
            old.map_rules_enabled,
            next_rules,
        ));
        let snap = next.to_snapshot();
        self.current.store(next);
        Ok(snap)
    }

    /// Atomically toggle `enabled` on a rule by `id`, refusing if the rule belongs to a different
    /// `RuleSource`.
    pub fn try_set_rule_enabled_for_source(
        &self,
        id: &str,
        enabled: bool,
        allowed_source: proxy_domain::RuleSource,
    ) -> Result<RuleEntry, &'static str> {
        let _guard = self
            .write_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let old = self.current.load_full();
        let mut next_rules = old.rules.clone();
        let Some(existing) = next_rules.iter_mut().find(|r| r.id == id) else {
            return Err("rule not found");
        };
        if existing.source != allowed_source {
            return Err("refusing to toggle rule owned by a different source");
        }
        existing.enabled = enabled;
        let updated = existing.clone();
        let next = Arc::new(CompiledRuleTable::new_with_map_flag(
            old.ssl_proxying_enabled,
            old.honor_system_bypass,
            old.map_rules_enabled,
            next_rules,
        ));
        self.current.store(next);
        Ok(updated)
    }

    /// Atomically delete a rule by `id` ONLY if it belongs to `allowed_source`.
    /// Returns `Ok((None, snap))` when no rule with `id` exists.
    pub fn try_delete_rule_for_source(
        &self,
        id: &str,
        allowed_source: proxy_domain::RuleSource,
    ) -> Result<(Option<RuleEntry>, RulesSnapshot), &'static str> {
        let _guard = self
            .write_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let old = self.current.load_full();
        let Some(existing) = old.rules.iter().find(|r| r.id == id) else {
            return Ok((None, old.to_snapshot()));
        };
        if existing.source != allowed_source {
            return Err("refusing to delete rule owned by a different source");
        }
        let removed = existing.clone();
        let next_rules: Vec<RuleEntry> = old.rules.iter().filter(|r| r.id != id).cloned().collect();
        let next = Arc::new(CompiledRuleTable::new_with_map_flag(
            old.ssl_proxying_enabled,
            old.honor_system_bypass,
            old.map_rules_enabled,
            next_rules,
        ));
        let snap = next.to_snapshot();
        self.current.store(next);
        Ok((Some(removed), snap))
    }

    /// Atomically delete all rules matching a specific `RuleSource`, returning the removed rules
    /// and the updated snapshot.
    pub fn delete_rules_by_source(
        &self,
        source: proxy_domain::RuleSource,
    ) -> (Vec<RuleEntry>, RulesSnapshot) {
        let _guard = self
            .write_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let old = self.current.load_full();
        let mut removed = Vec::new();
        let mut kept = Vec::with_capacity(old.rules.len());
        for rule in &old.rules {
            if rule.source == source {
                removed.push(rule.clone());
            } else {
                kept.push(rule.clone());
            }
        }
        let next = Arc::new(CompiledRuleTable::new_with_map_flag(
            old.ssl_proxying_enabled,
            old.honor_system_bypass,
            old.map_rules_enabled,
            kept,
        ));
        let snap = next.to_snapshot();
        self.current.store(next);
        (removed, snap)
    }

    /// Atomically update global SSL proxying and system-bypass toggles.
    pub fn update_ssl_settings(
        &self,
        ssl_proxying_enabled: Option<bool>,
        honor_system_bypass: Option<bool>,
    ) -> RulesSnapshot {
        let _guard = self
            .write_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let old = self.current.load_full();
        let next = Arc::new(CompiledRuleTable::new_with_map_flag(
            ssl_proxying_enabled.unwrap_or(old.ssl_proxying_enabled),
            honor_system_bypass.unwrap_or(old.honor_system_bypass),
            old.map_rules_enabled,
            old.rules.clone(),
        ));
        let snap = next.to_snapshot();
        self.current.store(next);
        snap
    }

    /// Atomically replace all user rules (e.g., on startup load from `rules.json`).
    pub fn replace_rules(&self, rules: Vec<RuleEntry>) -> RulesSnapshot {
        let _guard = self
            .write_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let old = self.current.load_full();
        let next = Arc::new(CompiledRuleTable::new_with_map_flag(
            old.ssl_proxying_enabled,
            old.honor_system_bypass,
            old.map_rules_enabled,
            rules,
        ));
        let snap = next.to_snapshot();
        self.current.store(next);
        snap
    }
}

fn sort_rules_desc(rules: &mut [RuleEntry]) {
    // Rust's `slice::sort_by_key` is stable: ties in `priority` preserve insertion slice order,
    // matching `proxy_domain::evaluate_traffic_rules`.
    rules.sort_by_key(|a| std::cmp::Reverse(a.priority));
}

#[cfg(test)]
mod tests {
    use proxy_domain::{MatchSpec, RuleAction, RuleSource};

    use super::*;

    fn mk_rule(id: &str, host_glob: &str, priority: i32, action: RuleAction) -> RuleEntry {
        RuleEntry {
            id: id.to_string(),
            name: id.to_string(),
            enabled: true,
            source: RuleSource::User,
            priority,
            match_spec: MatchSpec {
                host_glob: Some(host_glob.to_string()),
                path_glob: None,
                method: None,
            },
            action,
        }
    }

    #[test]
    fn sorts_by_descending_priority_and_hot_swaps_atomically() {
        let store = RuleTableStore::new(
            true,
            true,
            vec![
                mk_rule("low", "api.example.com", 10, RuleAction::SslInclude),
                mk_rule("high", "*.example.com", 100, RuleAction::SslInclude),
            ],
        );

        let snap = store.snapshot();
        assert_eq!(snap.rules[0].id, "high");
        assert_eq!(snap.rules[1].id, "low");
        assert_eq!(
            store.evaluate_ssl_connect("api.example.com", 443),
            SslDecision::Intercept
        );

        // Hot-swap in an exclude rule
        store.upsert_rule(mk_rule(
            "exc",
            "api.example.com",
            200,
            RuleAction::SslExclude,
        ));
        assert_eq!(
            store.evaluate_ssl_connect("api.example.com", 443),
            SslDecision::PassthroughExcluded
        );

        // Delete the exclude rule -> back to Intercept
        store.delete_rule("exc");
        assert_eq!(
            store.evaluate_ssl_connect("api.example.com", 443),
            SslDecision::Intercept
        );

        // Disable SSL proxying globally
        let disabled = store.update_ssl_settings(Some(false), None);
        assert!(!disabled.ssl_proxying_enabled);
        assert!(disabled.honor_system_bypass);
        assert_eq!(
            store.evaluate_ssl_connect("api.example.com", 443),
            SslDecision::PassthroughDisabled
        );
    }

    #[test]
    fn dual_host_evaluation_blocks_spoofed_sni_and_allows_ip_plus_sni_match() {
        let store = RuleTableStore::new(
            true,
            true,
            vec![
                mk_rule("inc-ex", "*.example.com", 100, RuleAction::SslInclude),
                mk_rule("inc-ip", "127.0.0.1", 100, RuleAction::SslInclude),
                mk_rule(
                    "exc-pin",
                    "pinned.corp.internal",
                    200,
                    RuleAction::SslExclude,
                ),
            ],
        );

        // Spoofed SNI on OS-pinned CONNECT authority must NOT bypass system bypass!
        assert_eq!(
            store.evaluate_dual_ssl_connect(
                "msftconnecttest.com",
                Some("included.example.com"),
                443
            ),
            SslDecision::PassthroughSystemBypass
        );
        // Spoofed SNI on explicitly excluded CONNECT authority must NOT bypass SslExclude!
        assert_eq!(
            store.evaluate_dual_ssl_connect(
                "pinned.corp.internal",
                Some("included.example.com"),
                443
            ),
            SslDecision::PassthroughExcluded
        );
        // Included CONNECT IP + non-included SNI still intercepts cleanly!
        assert_eq!(
            store.evaluate_dual_ssl_connect("127.0.0.1", Some("local.test"), 8443),
            SslDecision::Intercept
        );
    }

    #[test]
    fn rejects_invalid_rule_ids_and_invalid_traffic_actions() {
        let store = RuleTableStore::new(true, true, Vec::new());
        assert!(
            store
                .try_upsert_rule(mk_rule("", "*", 100, RuleAction::SslInclude))
                .is_err()
        );
        assert!(
            store
                .try_upsert_rule(mk_rule("bad/id", "*", 100, RuleAction::SslInclude))
                .is_err()
        );
        let long_id = "x".repeat(MAX_RULE_ID_LEN + 1);
        assert!(
            store
                .try_upsert_rule(mk_rule(&long_id, "*", 100, RuleAction::SslInclude))
                .is_err()
        );
        assert!(
            store
                .try_upsert_rule(mk_rule(
                    "bad-ip",
                    "a.test",
                    100,
                    RuleAction::DnsSpoof {
                        target_ip: "not-an-ip".to_string()
                    }
                ))
                .is_err()
        );
        assert!(
            store
                .try_upsert_rule(mk_rule(
                    "bad-ml",
                    "a.test",
                    100,
                    RuleAction::MapLocal {
                        local_path: " ".to_string(),
                        status_code: 200,
                        headers: Vec::new()
                    }
                ))
                .is_err()
        );
        assert!(
            store
                .try_upsert_rule(mk_rule(
                    "bad-ml-code",
                    "a.test",
                    100,
                    RuleAction::MapLocal {
                        local_path: "/tmp/a.json".to_string(),
                        status_code: 600,
                        headers: Vec::new()
                    }
                ))
                .is_err()
        );
        assert!(
            store
                .try_upsert_rule(mk_rule(
                    "bad-mr",
                    "a.test",
                    100,
                    RuleAction::MapRemote {
                        target_scheme: None,
                        target_host: "".to_string(),
                        target_port: None,
                        path_prefix_from: None,
                        path_prefix_to: None,
                        preserve_original_host_header: false,
                    }
                ))
                .is_err()
        );
    }

    #[test]
    fn connect_fast_block_respects_higher_priority_allow_and_path_specific_rules() {
        let store = RuleTableStore::new(
            true,
            true,
            vec![
                mk_rule(
                    "blk-ads",
                    "*.ads.test",
                    100,
                    RuleAction::Block {
                        mode: BlockMode::Status403,
                    },
                ),
                mk_rule("allow-ok", "ok.ads.test", 200, RuleAction::Allow),
            ],
        );

        assert_eq!(
            store.evaluate_connect_fast_block("tracker.ads.test", 443),
            Some(("blk-ads".to_string(), BlockMode::Status403))
        );
        assert_eq!(store.evaluate_connect_fast_block("ok.ads.test", 443), None);
    }

    #[test]
    fn passthrough_host_block_enforces_host_block_when_path_allow_defers_and_honors_host_allow() {
        let store = RuleTableStore::new(
            false,
            true,
            vec![
                RuleEntry {
                    id: "allow-health-path".to_string(),
                    name: "allow health".to_string(),
                    enabled: true,
                    source: RuleSource::User,
                    priority: 200,
                    match_spec: MatchSpec {
                        host_glob: Some("mixed.ads.test".to_string()),
                        path_glob: Some("/health".to_string()),
                        method: None,
                    },
                    action: RuleAction::Allow,
                },
                mk_rule(
                    "blk-mixed",
                    "mixed.ads.test",
                    100,
                    RuleAction::Block {
                        mode: BlockMode::Status403,
                    },
                ),
                mk_rule("allow-host", "exempt.ads.test", 200, RuleAction::Allow),
                mk_rule(
                    "blk-all-ads",
                    "*.ads.test",
                    100,
                    RuleAction::Block {
                        mode: BlockMode::Status404,
                    },
                ),
            ],
        );

        // Fast block deferred because of path-scoped Allow, but passthrough fallback still blocks!
        assert_eq!(
            store.evaluate_connect_fast_block("mixed.ads.test", 443),
            None
        );
        assert_eq!(
            store.evaluate_passthrough_host_block("mixed.ads.test", 443),
            Some(("blk-mixed".to_string(), BlockMode::Status403))
        );
        // Host-wide Allow still overrides lower-priority host-wide Block!
        assert_eq!(
            store.evaluate_passthrough_host_block("exempt.ads.test", 443),
            None
        );
    }

    #[test]
    fn compiled_rule_table_preserves_insertion_order_for_equal_priority_ties() -> Result<(), String>
    {
        // Note: "z-block-first" is alphabetically AFTER "a-allow-second", so insertion order MUST win!
        let store = RuleTableStore::new(
            true,
            true,
            vec![
                mk_rule(
                    "z-block-first",
                    "tie.test",
                    100,
                    RuleAction::Block {
                        mode: BlockMode::DropConnection,
                    },
                ),
                mk_rule("a-allow-second", "tie.test", 100, RuleAction::Allow),
            ],
        );

        let dec = store.evaluate_traffic_rules("GET", "https://tie.test/check")?;
        assert_eq!(
            dec,
            TrafficDecision::Blocked {
                rule_id: "z-block-first".to_string(),
                mode: BlockMode::DropConnection,
            }
        );
        Ok(())
    }

    #[test]
    fn compiled_rule_table_precomputes_has_breakpoint_rules() {
        let empty = CompiledRuleTable::new(true, true, Vec::new());
        assert!(!empty.has_breakpoint_rules);
        assert!(
            !empty
                .evaluate_breakpoint_rules("GET", "https://api.test/v1")
                .matched
        );

        let non_bp = CompiledRuleTable::new(
            true,
            true,
            vec![
                mk_rule("inc", "*.test", 100, RuleAction::SslInclude),
                mk_rule("allow", "api.test", 100, RuleAction::Allow),
                RuleEntry {
                    enabled: false,
                    ..mk_rule(
                        "bp-disabled",
                        "api.test",
                        200,
                        RuleAction::Breakpoint {
                            intercept_request: true,
                            intercept_response: true,
                        },
                    )
                },
                mk_rule(
                    "bp-noop",
                    "api.test",
                    150,
                    RuleAction::Breakpoint {
                        intercept_request: false,
                        intercept_response: false,
                    },
                ),
            ],
        );
        assert!(!non_bp.has_breakpoint_rules);

        let active_bp = CompiledRuleTable::new(
            true,
            true,
            vec![mk_rule(
                "bp-active",
                "api.test",
                100,
                RuleAction::Breakpoint {
                    intercept_request: false,
                    intercept_response: true,
                },
            )],
        );
        assert!(active_bp.has_breakpoint_rules);
        let res = active_bp.evaluate_breakpoint_rules("GET", "https://api.test/v1");
        assert!(res.matched);
        assert_eq!(res.rule_id.as_deref(), Some("bp-active"));
        assert!(!res.intercept_request);
        assert!(res.intercept_response);
    }

    #[test]
    fn has_throttle_rules_short_circuits_when_absent_and_evaluates_when_present() {
        let empty = CompiledRuleTable::new(true, true, Vec::new());
        assert!(!empty.has_throttle_rules);
        assert!(
            empty
                .evaluate_throttle_rule("GET", "https://api.test/v1")
                .is_none()
        );
        assert!(
            empty
                .evaluate_connect_throttle_rule("api.test", None, 443)
                .is_none()
        );

        let disabled_only = CompiledRuleTable::new(
            true,
            true,
            vec![RuleEntry {
                enabled: false,
                ..mk_rule(
                    "thr-disabled",
                    "api.test",
                    100,
                    RuleAction::Throttle {
                        profile: proxy_domain::preset_profile(
                            proxy_domain::NetworkPresetId::Slow3g,
                        ),
                    },
                )
            }],
        );
        assert!(!disabled_only.has_throttle_rules);

        let active = CompiledRuleTable::new(
            true,
            true,
            vec![mk_rule(
                "thr-active",
                "api.test",
                100,
                RuleAction::Throttle {
                    profile: proxy_domain::preset_profile(proxy_domain::NetworkPresetId::Slow3g),
                },
            )],
        );
        assert!(active.has_throttle_rules);
        let matched = active.evaluate_throttle_rule("GET", "https://api.test/v1");
        assert_eq!(
            matched.as_ref().map(|(id, _)| id.as_str()),
            Some("thr-active")
        );
        let conn_matched = active.evaluate_connect_throttle_rule("api.test", None, 443);
        assert_eq!(
            conn_matched.as_ref().map(|(id, _)| id.as_str()),
            Some("thr-active")
        );
    }
}
