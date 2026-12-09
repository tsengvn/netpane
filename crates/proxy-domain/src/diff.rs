use std::collections::{BTreeMap, BTreeSet};

const MAX_LCS_LINES_PER_SIDE: usize = 2_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiffChangeKind {
    Unchanged,
    Added,
    Removed,
    Changed,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DiffFieldEntry {
    pub key: String,
    pub left: Option<String>,
    pub right: Option<String>,
    pub change: DiffChangeKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiffLineKind {
    Context,
    Add,
    Remove,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DiffBodyLine {
    pub kind: DiffLineKind,
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct FlowDiffSide {
    pub flow_id: u64,
    pub method: String,
    pub url: String,
    #[serde(default)]
    pub status_code: Option<u16>,
    #[serde(default)]
    pub duration_ms: Option<u64>,
    #[serde(default)]
    pub request_headers: Vec<(String, String)>,
    #[serde(default)]
    pub response_headers: Vec<(String, String)>,
    #[serde(default)]
    pub request_body_utf8: Option<String>,
    #[serde(default)]
    pub response_body_utf8: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct FlowDiffReport {
    pub identical: bool,
    pub summary_diffs: Vec<DiffFieldEntry>,
    pub query_diffs: Vec<DiffFieldEntry>,
    pub request_header_diffs: Vec<DiffFieldEntry>,
    pub response_header_diffs: Vec<DiffFieldEntry>,
    pub request_body_lines: Vec<DiffBodyLine>,
    pub response_body_lines: Vec<DiffBodyLine>,
}

fn classify_change(left: Option<&str>, right: Option<&str>) -> DiffChangeKind {
    match (left, right) {
        (None, None) => DiffChangeKind::Unchanged,
        (None, Some(_)) => DiffChangeKind::Added,
        (Some(_), None) => DiffChangeKind::Removed,
        (Some(l), Some(r)) if l == r => DiffChangeKind::Unchanged,
        (Some(_), Some(_)) => DiffChangeKind::Changed,
    }
}

fn diff_field_entry(
    key: impl Into<String>,
    left: Option<String>,
    right: Option<String>,
) -> DiffFieldEntry {
    let change = classify_change(left.as_deref(), right.as_deref());
    DiffFieldEntry {
        key: key.into(),
        left,
        right,
        change,
    }
}

fn strip_query_and_fragment(url: &str) -> String {
    let without_frag = url.split_once('#').map_or(url, |(before, _)| before);
    let base = without_frag
        .split_once('?')
        .map_or(without_frag, |(before, _)| before);
    base.to_string()
}

fn parse_query_map(url: &str) -> BTreeMap<String, String> {
    let without_frag = url.split_once('#').map_or(url, |(before, _)| before);
    let Some((_, query)) = without_frag.split_once('?') else {
        return BTreeMap::new();
    };
    let mut grouped: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for segment in query.split('&') {
        if segment.is_empty() {
            continue;
        }
        let (k, v) = match segment.split_once('=') {
            Some((k, v)) => (k.to_string(), v.to_string()),
            None => (segment.to_string(), String::new()),
        };
        grouped.entry(k).or_default().push(v);
    }
    grouped
        .into_iter()
        .map(|(k, vals)| (k, vals.join(", ")))
        .collect()
}

fn normalize_headers_map(headers: &[(String, String)]) -> BTreeMap<String, String> {
    let mut grouped: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (k, v) in headers {
        grouped
            .entry(k.to_ascii_lowercase())
            .or_default()
            .push(v.clone());
    }
    grouped
        .into_iter()
        .map(|(k, vals)| (k, vals.join(", ")))
        .collect()
}

fn diff_sorted_maps(
    left: &BTreeMap<String, String>,
    right: &BTreeMap<String, String>,
) -> Vec<DiffFieldEntry> {
    let mut keys: BTreeSet<&str> = BTreeSet::new();
    for k in left.keys() {
        keys.insert(k.as_str());
    }
    for k in right.keys() {
        keys.insert(k.as_str());
    }
    keys.into_iter()
        .map(|k| diff_field_entry(k, left.get(k).cloned(), right.get(k).cloned()))
        .collect()
}

fn canonicalize_json_value(value: serde_json::Value) -> serde_json::Value {
    match value {
        serde_json::Value::Array(items) => {
            serde_json::Value::Array(items.into_iter().map(canonicalize_json_value).collect())
        }
        serde_json::Value::Object(map) => {
            let mut sorted: BTreeMap<String, serde_json::Value> = BTreeMap::new();
            for (k, v) in map {
                sorted.insert(k, canonicalize_json_value(v));
            }
            let mut out = serde_json::Map::with_capacity(sorted.len());
            for (k, v) in sorted {
                out.insert(k, v);
            }
            serde_json::Value::Object(out)
        }
        other => other,
    }
}

fn canonicalize_body_lines(body: Option<&str>) -> Vec<String> {
    let Some(raw) = body else {
        return Vec::new();
    };
    if raw.is_empty() {
        return Vec::new();
    }
    let normalized = match serde_json::from_str::<serde_json::Value>(raw) {
        Ok(val) => {
            let sorted = canonicalize_json_value(val);
            serde_json::to_string_pretty(&sorted).unwrap_or_else(|_| raw.to_string())
        }
        Err(_) => raw.to_string(),
    };
    normalized.lines().map(ToString::to_string).collect()
}

fn diff_lines(left: &[String], right: &[String]) -> Vec<DiffBodyLine> {
    let mut prefix = 0usize;
    let min_len = left.len().min(right.len());
    while prefix < min_len && left[prefix] == right[prefix] {
        prefix += 1;
    }

    let mut suffix = 0usize;
    let rem_left = left.len() - prefix;
    let rem_right = right.len() - prefix;
    let max_suffix = rem_left.min(rem_right);
    while suffix < max_suffix && left[left.len() - 1 - suffix] == right[right.len() - 1 - suffix] {
        suffix += 1;
    }

    let left_mid = &left[prefix..left.len() - suffix];
    let right_mid = &right[prefix..right.len() - suffix];

    let mut out = Vec::with_capacity(left.len().max(right.len()));
    for line in &left[..prefix] {
        out.push(DiffBodyLine {
            kind: DiffLineKind::Context,
            text: line.clone(),
        });
    }

    if left_mid.is_empty() && right_mid.is_empty() {
        // Only common lines
    } else if left_mid.len() <= MAX_LCS_LINES_PER_SIDE && right_mid.len() <= MAX_LCS_LINES_PER_SIDE
    {
        let m = left_mid.len();
        let n = right_mid.len();
        let cols = n + 1;
        let mut dp = vec![0u32; (m + 1) * cols];
        for i in (0..m).rev() {
            for j in (0..n).rev() {
                dp[i * cols + j] = if left_mid[i] == right_mid[j] {
                    dp[(i + 1) * cols + (j + 1)] + 1
                } else {
                    dp[(i + 1) * cols + j].max(dp[i * cols + (j + 1)])
                };
            }
        }
        let mut i = 0usize;
        let mut j = 0usize;
        while i < m && j < n {
            if left_mid[i] == right_mid[j] {
                out.push(DiffBodyLine {
                    kind: DiffLineKind::Context,
                    text: left_mid[i].clone(),
                });
                i += 1;
                j += 1;
            } else if dp[(i + 1) * cols + j] >= dp[i * cols + (j + 1)] {
                out.push(DiffBodyLine {
                    kind: DiffLineKind::Remove,
                    text: left_mid[i].clone(),
                });
                i += 1;
            } else {
                out.push(DiffBodyLine {
                    kind: DiffLineKind::Add,
                    text: right_mid[j].clone(),
                });
                j += 1;
            }
        }
        while i < m {
            out.push(DiffBodyLine {
                kind: DiffLineKind::Remove,
                text: left_mid[i].clone(),
            });
            i += 1;
        }
        while j < n {
            out.push(DiffBodyLine {
                kind: DiffLineKind::Add,
                text: right_mid[j].clone(),
            });
            j += 1;
        }
    } else {
        // Linear fallback for giant differing bodies exceeding the LCS matrix cap.
        for line in left_mid {
            out.push(DiffBodyLine {
                kind: DiffLineKind::Remove,
                text: line.clone(),
            });
        }
        for line in right_mid {
            out.push(DiffBodyLine {
                kind: DiffLineKind::Add,
                text: line.clone(),
            });
        }
    }

    for line in &left[left.len() - suffix..] {
        out.push(DiffBodyLine {
            kind: DiffLineKind::Context,
            text: line.clone(),
        });
    }

    out
}

/// Compute a deterministic structural diff between two HTTP flows, normalizing header names,
/// splitting query parameters out of the base URL, and sorting JSON object keys before line diff.
#[must_use]
pub fn compute_flow_diff(left: &FlowDiffSide, right: &FlowDiffSide) -> FlowDiffReport {
    let summary_diffs = vec![
        diff_field_entry(
            "method",
            Some(left.method.clone()),
            Some(right.method.clone()),
        ),
        diff_field_entry(
            "url",
            Some(strip_query_and_fragment(&left.url)),
            Some(strip_query_and_fragment(&right.url)),
        ),
        diff_field_entry(
            "status_code",
            left.status_code.map(|c| c.to_string()),
            right.status_code.map(|c| c.to_string()),
        ),
    ];

    let query_diffs = diff_sorted_maps(&parse_query_map(&left.url), &parse_query_map(&right.url));
    let request_header_diffs = diff_sorted_maps(
        &normalize_headers_map(&left.request_headers),
        &normalize_headers_map(&right.request_headers),
    );
    let response_header_diffs = diff_sorted_maps(
        &normalize_headers_map(&left.response_headers),
        &normalize_headers_map(&right.response_headers),
    );

    let left_req_lines = canonicalize_body_lines(left.request_body_utf8.as_deref());
    let right_req_lines = canonicalize_body_lines(right.request_body_utf8.as_deref());
    let request_body_lines = diff_lines(&left_req_lines, &right_req_lines);

    let left_res_lines = canonicalize_body_lines(left.response_body_utf8.as_deref());
    let right_res_lines = canonicalize_body_lines(right.response_body_utf8.as_deref());
    let response_body_lines = diff_lines(&left_res_lines, &right_res_lines);

    let identical = summary_diffs
        .iter()
        .chain(query_diffs.iter())
        .chain(request_header_diffs.iter())
        .chain(response_header_diffs.iter())
        .all(|entry| entry.change == DiffChangeKind::Unchanged)
        && request_body_lines
            .iter()
            .chain(response_body_lines.iter())
            .all(|line| line.kind == DiffLineKind::Context);

    FlowDiffReport {
        identical,
        summary_diffs,
        query_diffs,
        request_header_diffs,
        response_header_diffs,
        request_body_lines,
        response_body_lines,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_side(flow_id: u64) -> FlowDiffSide {
        FlowDiffSide {
            flow_id,
            method: "POST".to_string(),
            url: "https://api.example.com/v1/items?b=2&a=1#frag".to_string(),
            status_code: Some(200),
            duration_ms: Some(12),
            request_headers: vec![
                ("Content-Type".to_string(), "application/json".to_string()),
                ("X-Trace".to_string(), "t1".to_string()),
            ],
            response_headers: vec![("Content-Type".to_string(), "application/json".to_string())],
            request_body_utf8: Some(r#"{"b":2,"a":1}"#.to_string()),
            response_body_utf8: Some(r#"{"ok":true,"nested":{"z":9,"a":1}}"#.to_string()),
        }
    }

    #[test]
    fn json_key_order_and_header_case_and_duration_are_identical() {
        let left = sample_side(1);
        let mut right = sample_side(2);
        right.duration_ms = Some(999);
        right.url = "https://api.example.com/v1/items?a=1&b=2#other".to_string();
        right.request_headers = vec![
            ("content-type".to_string(), "application/json".to_string()),
            ("x-trace".to_string(), "t1".to_string()),
        ];
        right.request_body_utf8 = Some(r#"{"a": 1, "b": 2}"#.to_string());
        right.response_body_utf8 = Some(r#"{"nested": {"a": 1, "z": 9}, "ok": true}"#.to_string());

        let report = compute_flow_diff(&left, &right);
        assert!(report.identical);
        assert_eq!(report.summary_diffs.len(), 3);
        assert_eq!(report.summary_diffs[0].key, "method");
        assert_eq!(report.summary_diffs[1].key, "url");
        assert_eq!(report.summary_diffs[2].key, "status_code");
    }

    #[test]
    fn detects_query_header_status_and_body_changes() {
        let left = sample_side(1);
        let mut right = sample_side(2);
        right.status_code = Some(201);
        right.url = "https://api.example.com/v1/items?a=1&b=3&c=4".to_string();
        right
            .response_headers
            .push(("X-Cache".to_string(), "HIT".to_string()));
        right.response_body_utf8 = Some(r#"{"ok":false,"nested":{"a":1,"z":9}}"#.to_string());

        let report = compute_flow_diff(&left, &right);
        assert!(!report.identical);
        assert_eq!(report.summary_diffs[1].change, DiffChangeKind::Unchanged);
        assert_eq!(report.summary_diffs[2].change, DiffChangeKind::Changed);

        let changed_q: Vec<&str> = report
            .query_diffs
            .iter()
            .filter(|e| e.change != DiffChangeKind::Unchanged)
            .map(|e| e.key.as_str())
            .collect();
        assert_eq!(changed_q, vec!["b", "c"]);

        let changed_res_h: Vec<&str> = report
            .response_header_diffs
            .iter()
            .filter(|e| e.change != DiffChangeKind::Unchanged)
            .map(|e| e.key.as_str())
            .collect();
        assert_eq!(changed_res_h, vec!["x-cache"]);

        assert!(
            report
                .response_body_lines
                .iter()
                .any(|l| l.kind == DiffLineKind::Remove && l.text.contains("\"ok\": true"))
        );
        assert!(
            report
                .response_body_lines
                .iter()
                .any(|l| l.kind == DiffLineKind::Add && l.text.contains("\"ok\": false"))
        );
    }
}
