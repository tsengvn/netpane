use std::borrow::Borrow;

use crate::{ComposeCookiePair, ComposeKeyValue, RuleAction, RuleEntry, matches_request};

fn default_forward_str() -> String {
    "forward".to_string()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BreakpointPhase {
    Request,
    Response,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BreakpointTimeoutBehavior {
    #[default]
    ForwardUnmodified,
    Abort504,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct BreakpointMatchResult {
    pub matched: bool,
    pub rule_id: Option<String>,
    pub intercept_request: bool,
    pub intercept_response: bool,
}

impl BreakpointMatchResult {
    #[must_use]
    pub const fn unmatched() -> Self {
        Self {
            matched: false,
            rule_id: None,
            intercept_request: false,
            intercept_response: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PausedBreakpointItem {
    pub breakpoint_id: String,
    pub flow_id: u64,
    pub rule_id: String,
    pub phase: BreakpointPhase,
    pub paused_at_unix_ms: u64,
    pub expires_at_unix_ms: u64,
    pub method: String,
    pub url: String,
    pub request_headers: Vec<(String, String)>,
    #[serde(default)]
    pub request_body_utf8: Option<String>,
    #[serde(default)]
    pub request_body_base64: Option<String>,
    pub request_body_truncated: bool,
    #[serde(default)]
    pub status_code: Option<u16>,
    #[serde(default)]
    pub response_headers: Vec<(String, String)>,
    #[serde(default)]
    pub response_body_utf8: Option<String>,
    #[serde(default)]
    pub response_body_base64: Option<String>,
    pub response_body_truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum BreakpointResolution {
    Forward,
    Modify {
        #[serde(default)]
        method: Option<String>,
        #[serde(default)]
        url: Option<String>,
        #[serde(default)]
        headers: Option<Vec<ComposeKeyValue>>,
        #[serde(default)]
        cookies: Option<Vec<ComposeCookiePair>>,
        #[serde(default)]
        status_code: Option<u16>,
        #[serde(default)]
        body_text: Option<String>,
        #[serde(default)]
        body_base64: Option<String>,
    },
    Abort {
        #[serde(default)]
        status_code: Option<u16>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct BreakpointsSnapshot {
    pub breakpoints_enabled: bool,
    pub timeout_ms: u64,
    pub timeout_behavior: BreakpointTimeoutBehavior,
    pub paused: Vec<PausedBreakpointItem>,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct UpdateBreakpointSettingsRequest {
    #[serde(default)]
    pub breakpoints_enabled: Option<bool>,
    #[serde(default)]
    pub timeout_ms: Option<u64>,
    #[serde(default)]
    pub timeout_behavior: Option<BreakpointTimeoutBehavior>,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ResumeAllBreakpointsRequest {
    #[serde(default = "default_forward_str")]
    pub action: String,
}

fn evaluate_presorted_breakpoint_rules_impl<T: Borrow<RuleEntry>>(
    presorted_rules: &[T],
    method: &str,
    url: &str,
) -> BreakpointMatchResult {
    // 1. Fast path: find the highest-priority enabled Breakpoint rule matching (method, url)
    //    first so requests matching no breakpoint rule never scan Block/Allow rules.
    let mut matched_bp: Option<BreakpointMatchResult> = None;
    for item in presorted_rules {
        let rule = item.borrow();
        if !rule.enabled {
            continue;
        }
        if let RuleAction::Breakpoint {
            intercept_request,
            intercept_response,
        } = rule.action
            && (intercept_request || intercept_response)
            && matches_request(&rule.match_spec, method, url)
        {
            matched_bp = Some(BreakpointMatchResult {
                matched: true,
                rule_id: Some(rule.id.clone()),
                intercept_request,
                intercept_response,
            });
            break;
        }
    }

    let Some(bp_match) = matched_bp else {
        return BreakpointMatchResult::unmatched();
    };

    // 2. Block vs Allow: if a Block rule wins over Allow for (method, url),
    //    blocked traffic is rejected immediately without pausing.
    for item in presorted_rules {
        let rule = item.borrow();
        if !rule.enabled {
            continue;
        }
        match rule.action {
            RuleAction::Block { .. } if matches_request(&rule.match_spec, method, url) => {
                return BreakpointMatchResult::unmatched();
            }
            RuleAction::Allow if matches_request(&rule.match_spec, method, url) => {
                break;
            }
            _ => {}
        }
    }

    bp_match
}

/// Evaluate breakpoint rules against a slice that is ALREADY stably pre-sorted by `priority`
/// descending (preserving insertion order for ties).
#[must_use]
pub fn evaluate_presorted_breakpoint_rules(
    presorted_rules: &[RuleEntry],
    method: &str,
    url: &str,
) -> BreakpointMatchResult {
    evaluate_presorted_breakpoint_rules_impl(presorted_rules, method, url)
}

/// Pure, deterministic breakpoint matcher evaluating enabled rules sorted by `priority`
/// descending (ties broken by slice order), respecting `Block` vs `Allow` precedence.
#[must_use]
pub fn evaluate_breakpoint_rules(
    rules: &[RuleEntry],
    method: &str,
    url: &str,
) -> BreakpointMatchResult {
    let mut enabled: Vec<&RuleEntry> = rules.iter().filter(|r| r.enabled).collect();
    enabled.sort_by_key(|a| std::cmp::Reverse(a.priority));
    evaluate_presorted_breakpoint_rules_impl(&enabled, method, url)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{BlockMode, MatchSpec, RuleSource};

    fn mk_rule(
        id: &str,
        priority: i32,
        enabled: bool,
        host_glob: Option<&str>,
        path_glob: Option<&str>,
        method: Option<&str>,
        action: RuleAction,
    ) -> RuleEntry {
        RuleEntry {
            id: id.to_string(),
            name: id.to_string(),
            enabled,
            source: RuleSource::User,
            priority,
            match_spec: MatchSpec {
                host_glob: host_glob.map(ToString::to_string),
                path_glob: path_glob.map(ToString::to_string),
                method: method.map(ToString::to_string),
            },
            action,
        }
    }

    #[test]
    fn matches_highest_priority_breakpoint_and_breaks_ties_by_slice_order() {
        let rules = vec![
            mk_rule(
                "bp-low",
                50,
                true,
                Some("api.example.com"),
                Some("/v1/*"),
                None,
                RuleAction::Breakpoint {
                    intercept_request: true,
                    intercept_response: false,
                },
            ),
            mk_rule(
                "bp-high-first",
                200,
                true,
                Some("api.example.com"),
                Some("/v1/*"),
                Some("POST"),
                RuleAction::Breakpoint {
                    intercept_request: true,
                    intercept_response: true,
                },
            ),
            mk_rule(
                "bp-high-second",
                200,
                true,
                Some("api.example.com"),
                Some("/v1/*"),
                Some("POST"),
                RuleAction::Breakpoint {
                    intercept_request: false,
                    intercept_response: true,
                },
            ),
        ];

        assert_eq!(
            evaluate_breakpoint_rules(&rules, "POST", "https://api.example.com/v1/orders"),
            BreakpointMatchResult {
                matched: true,
                rule_id: Some("bp-high-first".to_string()),
                intercept_request: true,
                intercept_response: true,
            }
        );

        assert_eq!(
            evaluate_breakpoint_rules(&rules, "GET", "https://api.example.com/v1/orders"),
            BreakpointMatchResult {
                matched: true,
                rule_id: Some("bp-low".to_string()),
                intercept_request: true,
                intercept_response: false,
            }
        );
    }

    #[test]
    fn block_suppresses_breakpoint_unless_higher_priority_allow_wins() {
        let rules = vec![
            mk_rule(
                "blk",
                100,
                true,
                Some("*.example.com"),
                None,
                None,
                RuleAction::Block {
                    mode: BlockMode::Status403,
                },
            ),
            mk_rule(
                "allow-api",
                150,
                true,
                Some("api.example.com"),
                None,
                None,
                RuleAction::Allow,
            ),
            mk_rule(
                "bp-all",
                300,
                true,
                Some("*.example.com"),
                None,
                None,
                RuleAction::Breakpoint {
                    intercept_request: true,
                    intercept_response: true,
                },
            ),
        ];

        // Blocked host must NOT pause at breakpoint
        assert_eq!(
            evaluate_breakpoint_rules(&rules, "GET", "https://ads.example.com/pixel"),
            BreakpointMatchResult::unmatched()
        );

        // Allowed host DOES pause at breakpoint
        assert_eq!(
            evaluate_breakpoint_rules(&rules, "GET", "https://api.example.com/v1/users"),
            BreakpointMatchResult {
                matched: true,
                rule_id: Some("bp-all".to_string()),
                intercept_request: true,
                intercept_response: true,
            }
        );
    }

    #[test]
    fn ignores_disabled_and_noop_breakpoint_rules() {
        let rules = vec![
            mk_rule(
                "bp-disabled",
                300,
                false,
                Some("api.example.com"),
                None,
                None,
                RuleAction::Breakpoint {
                    intercept_request: true,
                    intercept_response: true,
                },
            ),
            mk_rule(
                "bp-noop",
                200,
                true,
                Some("api.example.com"),
                None,
                None,
                RuleAction::Breakpoint {
                    intercept_request: false,
                    intercept_response: false,
                },
            ),
        ];

        assert_eq!(
            evaluate_breakpoint_rules(&rules, "GET", "https://api.example.com/v1"),
            BreakpointMatchResult::unmatched()
        );
    }
}
