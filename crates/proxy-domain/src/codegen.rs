use crate::RequestSnapshot;

/// Target language/tool for HTTP request code generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CodegenTarget {
    CurlPosix,
    CurlPowershell,
    PythonRequests,
    JsFetch,
    NodeAxios,
    GoNetHttp,
    RustReqwest,
    SwiftUrlSession,
}

/// Shell-safe subset of RFC 9110 `tchar` that can be emitted bare after `-X`
/// without any POSIX/PowerShell metacharacter interpretation (`|`, `&`, `$`, `` ` ``, `'`, etc.).
fn is_shell_safe_method_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'+')
}

/// Validate that an HTTP method string is a non-empty shell/code-safe HTTP method token.
#[must_use]
pub fn is_valid_http_method_token(method: &str) -> bool {
    !method.is_empty() && method.bytes().all(is_shell_safe_method_byte)
}

fn push_escaped_fragment(out: &mut String, value: &str, strip_crlf: bool, ascii_uppercase: bool) {
    for ch in value.chars() {
        if ch == '\0' || (strip_crlf && matches!(ch, '\r' | '\n')) {
            continue;
        }
        let ch = if ascii_uppercase {
            ch.to_ascii_uppercase()
        } else {
            ch
        };
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
}

fn sanitize_single_line(value: &str, ascii_uppercase: bool) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        if matches!(ch, '\0' | '\r' | '\n') {
            continue;
        }
        if ascii_uppercase {
            out.push(ch.to_ascii_uppercase());
        } else {
            out.push(ch);
        }
    }
    out
}

fn sanitize_body(body: &str) -> String {
    body.chars().filter(|&c| c != '\0').collect()
}

fn non_empty_body(req: &RequestSnapshot) -> Option<String> {
    let raw = req.body_utf8.as_deref()?;
    if !raw.chars().any(|c| c != '\0') {
        return None;
    }
    Some(sanitize_body(raw))
}

fn sanitize_method_for_code(method: &str) -> String {
    let cleaned = sanitize_single_line(method.trim(), true);
    if cleaned.is_empty() {
        "GET".to_string()
    } else {
        cleaned
    }
}

fn filter_codegen_headers(headers: &[(String, String)]) -> Vec<(String, String)> {
    let mut out = Vec::with_capacity(headers.len());
    for (name, value) in headers {
        let clean_name = sanitize_single_line(name, false);
        if clean_name.is_empty() || clean_name.starts_with(':') {
            continue;
        }
        if clean_name.eq_ignore_ascii_case("host")
            || clean_name.eq_ignore_ascii_case("content-length")
        {
            continue;
        }
        let clean_value = sanitize_single_line(value, false);
        out.push((clean_name, clean_value));
    }
    out
}

/// Merge duplicate header names for object/dict-based HTTP clients (`PythonRequests`, `JsFetch`,
/// `NodeAxios`), preserving first-seen order and casing and joining `Cookie` with `"; "` and
/// other headers with `", "`.
fn merge_headers_for_map(headers: &[(String, String)]) -> Vec<(String, String)> {
    let mut merged: Vec<(String, String)> = Vec::with_capacity(headers.len());
    for (name, value) in headers {
        if let Some((_, existing_val)) = merged
            .iter_mut()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
        {
            if name.eq_ignore_ascii_case("cookie") {
                existing_val.push_str("; ");
            } else {
                existing_val.push_str(", ");
            }
            existing_val.push_str(value);
        } else {
            merged.push((name.clone(), value.clone()));
        }
    }
    merged
}

fn escape_double_quoted_common(s: &str, escape_swift_interp: bool) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                if escape_swift_interp {
                    out.push_str(&format!("\\u{{{:x}}}", c as u32));
                } else {
                    out.push_str(&format!("\\u{:04x}", c as u32));
                }
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn escape_json_string(s: &str) -> String {
    serde_json::to_string(s).unwrap_or_else(|_| escape_double_quoted_common(s, false))
}

fn escape_python_string(s: &str) -> String {
    escape_double_quoted_common(s, false)
}

fn escape_go_string(s: &str) -> String {
    escape_double_quoted_common(s, false)
}

fn escape_rust_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push_str(&format!("\\u{{{:x}}}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn escape_swift_string(s: &str) -> String {
    escape_double_quoted_common(s, true)
}

fn is_powershell_single_quote(ch: char) -> bool {
    matches!(ch, '\'' | '\u{2018}' | '\u{2019}' | '\u{201A}' | '\u{201B}')
}

fn push_powershell_single_quoted(
    out: &mut String,
    value: &str,
    strip_crlf: bool,
    ascii_uppercase: bool,
) {
    out.push('\'');
    for ch in value.chars() {
        if ch == '\0' || (strip_crlf && matches!(ch, '\r' | '\n')) {
            continue;
        }
        let ch = if ascii_uppercase {
            ch.to_ascii_uppercase()
        } else {
            ch
        };
        if is_powershell_single_quote(ch) {
            out.push(ch);
            out.push(ch);
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
}

#[must_use]
pub fn to_curl_posix(req: &RequestSnapshot) -> String {
    let mut out = String::from("curl -X ");

    if is_valid_http_method_token(&req.method) {
        for ch in req.method.chars() {
            out.push(ch.to_ascii_uppercase());
        }
    } else {
        out.push('\'');
        push_escaped_fragment(&mut out, &req.method, true, true);
        out.push('\'');
    }

    out.push_str(" '");
    push_escaped_fragment(&mut out, &req.url, true, false);
    out.push('\'');

    for (name, value) in &req.headers {
        out.push_str(" -H '");
        push_escaped_fragment(&mut out, name, true, false);
        out.push_str(": ");
        push_escaped_fragment(&mut out, value, true, false);
        out.push('\'');
    }

    if let Some(body) = req.body_utf8.as_deref()
        && body.chars().any(|c| c != '\0')
    {
        out.push_str(" --data-raw '");
        push_escaped_fragment(&mut out, body, false, false);
        out.push('\'');
    }

    out
}

/// Alias for [`to_curl_posix`].
#[must_use]
pub fn to_curl(req: &RequestSnapshot) -> String {
    to_curl_posix(req)
}

fn to_curl_powershell(req: &RequestSnapshot) -> String {
    let mut out = String::from("curl.exe -X ");
    if is_valid_http_method_token(&req.method) {
        for ch in req.method.chars() {
            out.push(ch.to_ascii_uppercase());
        }
    } else {
        push_powershell_single_quoted(&mut out, &req.method, true, true);
    }

    out.push(' ');
    push_powershell_single_quoted(&mut out, &req.url, true, false);

    for (name, value) in filter_codegen_headers(&req.headers) {
        out.push_str(" -H ");
        let combined = format!("{name}: {value}");
        push_powershell_single_quoted(&mut out, &combined, true, false);
    }

    if let Some(body) = non_empty_body(req) {
        out.push_str(" --data-raw ");
        push_powershell_single_quoted(&mut out, &body, false, false);
    }

    out
}

fn to_python_requests(req: &RequestSnapshot) -> String {
    let method = sanitize_method_for_code(&req.method);
    let url = sanitize_single_line(&req.url, false);
    let headers = merge_headers_for_map(&filter_codegen_headers(&req.headers));
    let body = non_empty_body(req);

    let mut out = String::from("import requests\n\n");
    out.push_str(&format!("url = {}\n", escape_python_string(&url)));

    if !headers.is_empty() {
        out.push_str("headers = {\n");
        for (name, value) in &headers {
            out.push_str(&format!(
                "    {}: {},\n",
                escape_python_string(name),
                escape_python_string(value)
            ));
        }
        out.push_str("}\n");
    }

    if let Some(ref b) = body {
        out.push_str(&format!("data = {}\n", escape_python_string(b)));
    }

    out.push_str(&format!(
        "response = requests.request({}, url",
        escape_python_string(&method)
    ));
    if !headers.is_empty() {
        out.push_str(", headers=headers");
    }
    if body.is_some() {
        out.push_str(", data=data");
    }
    out.push_str(")\nprint(response.status_code, response.text)\n");
    out
}

fn to_js_fetch(req: &RequestSnapshot) -> String {
    let method = sanitize_method_for_code(&req.method);
    let url = sanitize_single_line(&req.url, false);
    let headers = merge_headers_for_map(&filter_codegen_headers(&req.headers));
    let body = non_empty_body(req);

    let mut out = format!(
        "const response = await fetch({}, {{\n",
        escape_json_string(&url)
    );
    out.push_str(&format!("  method: {},\n", escape_json_string(&method)));
    if !headers.is_empty() {
        out.push_str("  headers: {\n");
        for (name, value) in &headers {
            out.push_str(&format!(
                "    {}: {},\n",
                escape_json_string(name),
                escape_json_string(value)
            ));
        }
        out.push_str("  },\n");
    }
    if let Some(ref b) = body {
        out.push_str(&format!("  body: {},\n", escape_json_string(b)));
    }
    out.push_str("});\nconst text = await response.text();\nconsole.log(response.status, text);\n");
    out
}

fn to_node_axios(req: &RequestSnapshot) -> String {
    let method = sanitize_method_for_code(&req.method);
    let url = sanitize_single_line(&req.url, false);
    let headers = merge_headers_for_map(&filter_codegen_headers(&req.headers));
    let body = non_empty_body(req);

    let mut out = String::from("import axios from \"axios\";\n\nconst response = await axios({\n");
    out.push_str(&format!("  method: {},\n", escape_json_string(&method)));
    out.push_str(&format!("  url: {},\n", escape_json_string(&url)));
    if !headers.is_empty() {
        out.push_str("  headers: {\n");
        for (name, value) in &headers {
            out.push_str(&format!(
                "    {}: {},\n",
                escape_json_string(name),
                escape_json_string(value)
            ));
        }
        out.push_str("  },\n");
    }
    if let Some(ref b) = body {
        out.push_str(&format!("  data: {},\n", escape_json_string(b)));
    }
    out.push_str("});\nconsole.log(response.status, response.data);\n");
    out
}

fn to_go_net_http(req: &RequestSnapshot) -> String {
    let method = sanitize_method_for_code(&req.method);
    let url = sanitize_single_line(&req.url, false);
    let headers = filter_codegen_headers(&req.headers);
    let body = non_empty_body(req);

    let mut out = String::from("package main\n\nimport (\n\t\"fmt\"\n\t\"io\"\n\t\"net/http\"\n");
    if body.is_some() {
        out.push_str("\t\"strings\"\n");
    }
    out.push_str(")\n\nfunc main() {\n");
    if let Some(ref b) = body {
        out.push_str(&format!(
            "\tbody := strings.NewReader({})\n",
            escape_go_string(b)
        ));
        out.push_str(&format!(
            "\treq, err := http.NewRequest({}, {}, body)\n",
            escape_go_string(&method),
            escape_go_string(&url)
        ));
    } else {
        out.push_str(&format!(
            "\treq, err := http.NewRequest({}, {}, nil)\n",
            escape_go_string(&method),
            escape_go_string(&url)
        ));
    }
    out.push_str("\tif err != nil {\n\t\tpanic(err)\n\t}\n");
    for (name, value) in &headers {
        out.push_str(&format!(
            "\treq.Header.Add({}, {})\n",
            escape_go_string(name),
            escape_go_string(value)
        ));
    }
    out.push_str(
        "\tresp, err := http.DefaultClient.Do(req)\n\tif err != nil {\n\t\tpanic(err)\n\t}\n\tdefer resp.Body.Close()\n\tdata, _ := io.ReadAll(resp.Body)\n\tfmt.Println(resp.StatusCode, string(data))\n}\n",
    );
    out
}

fn to_rust_reqwest(req: &RequestSnapshot) -> String {
    let method = sanitize_method_for_code(&req.method);
    let url = sanitize_single_line(&req.url, false);
    let headers = filter_codegen_headers(&req.headers);
    let body = non_empty_body(req);

    let mut out = String::from("let client = reqwest::Client::new();\nlet response = client\n");
    let standard_fn = match method.as_str() {
        "GET" => Some("get"),
        "POST" => Some("post"),
        "PUT" => Some("put"),
        "PATCH" => Some("patch"),
        "DELETE" => Some("delete"),
        "HEAD" => Some("head"),
        _ => None,
    };
    if let Some(fn_name) = standard_fn {
        out.push_str(&format!("    .{fn_name}({})\n", escape_rust_string(&url)));
    } else {
        out.push_str(&format!(
            "    .request(reqwest::Method::from_bytes({}.as_bytes())?, {})\n",
            escape_rust_string(&method),
            escape_rust_string(&url)
        ));
    }
    for (name, value) in &headers {
        out.push_str(&format!(
            "    .header({}, {})\n",
            escape_rust_string(name),
            escape_rust_string(value)
        ));
    }
    if let Some(ref b) = body {
        out.push_str(&format!("    .body({})\n", escape_rust_string(b)));
    }
    out.push_str(
        "    .send()\n    .await?;\nprintln!(\"{} {}\", response.status(), response.text().await?);\n",
    );
    out
}

fn to_swift_url_session(req: &RequestSnapshot) -> String {
    let method = sanitize_method_for_code(&req.method);
    let url = sanitize_single_line(&req.url, false);
    let headers = filter_codegen_headers(&req.headers);
    let body = non_empty_body(req);

    let mut out = String::from("import Foundation\n\n");
    out.push_str(&format!(
        "var request = URLRequest(url: URL(string: {})!)\n",
        escape_swift_string(&url)
    ));
    out.push_str(&format!(
        "request.httpMethod = {}\n",
        escape_swift_string(&method)
    ));
    for (name, value) in &headers {
        out.push_str(&format!(
            "request.addValue({}, forHTTPHeaderField: {})\n",
            escape_swift_string(value),
            escape_swift_string(name)
        ));
    }
    if let Some(ref b) = body {
        out.push_str(&format!(
            "request.httpBody = {}.data(using: .utf8)\n",
            escape_swift_string(b)
        ));
    }
    out.push_str(
        "\nlet (data, response) = try await URLSession.shared.data(for: request)\nprint((response as? HTTPURLResponse)?.statusCode ?? 0, String(data: data, encoding: .utf8) ?? \"\")\n",
    );
    out
}

/// Generate a ready-to-run HTTP client code snippet for the requested target language.
#[must_use]
pub fn generate_request_code(target: CodegenTarget, snapshot: &RequestSnapshot) -> String {
    match target {
        CodegenTarget::CurlPosix => to_curl_posix(snapshot),
        CodegenTarget::CurlPowershell => to_curl_powershell(snapshot),
        CodegenTarget::PythonRequests => to_python_requests(snapshot),
        CodegenTarget::JsFetch => to_js_fetch(snapshot),
        CodegenTarget::NodeAxios => to_node_axios(snapshot),
        CodegenTarget::GoNetHttp => to_go_net_http(snapshot),
        CodegenTarget::RustReqwest => to_rust_reqwest(snapshot),
        CodegenTarget::SwiftUrlSession => to_swift_url_session(snapshot),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_single_quotes_in_url_headers_and_body() {
        let req = RequestSnapshot {
            method: "POST".to_string(),
            url: "https://api.example.com/v1/items?tag=a'b".to_string(),
            headers: vec![
                ("Content-Type".to_string(), "application/json".to_string()),
                ("X-Author".to_string(), "O'Reilly".to_string()),
            ],
            body_utf8: Some("{\"name\":\"O'Reilly\"}".to_string()),
        };

        let expected = "curl -X POST 'https://api.example.com/v1/items?tag=a'\\''b' \
            -H 'Content-Type: application/json' \
            -H 'X-Author: O'\\''Reilly' \
            --data-raw '{\"name\":\"O'\\''Reilly\"}'";
        assert_eq!(to_curl_posix(&req), expected);
        assert_eq!(
            generate_request_code(CodegenTarget::CurlPosix, &req),
            expected
        );
    }

    #[test]
    fn preserves_duplicate_headers_order_and_casing() {
        let req = RequestSnapshot {
            method: "get".to_string(),
            url: "https://api.example.com/v1/session".to_string(),
            headers: vec![
                ("Set-Cookie".to_string(), "a=1".to_string()),
                ("X-Custom-Header".to_string(), "First".to_string()),
                ("Set-Cookie".to_string(), "b=2".to_string()),
            ],
            body_utf8: None,
        };

        let expected = "curl -X GET 'https://api.example.com/v1/session' \
            -H 'Set-Cookie: a=1' \
            -H 'X-Custom-Header: First' \
            -H 'Set-Cookie: b=2'";
        assert_eq!(to_curl_posix(&req), expected);
    }

    #[test]
    fn omits_data_raw_when_body_is_none_or_empty() {
        let req_empty = RequestSnapshot {
            method: "delete".to_string(),
            url: "https://api.example.com/v1/items/42".to_string(),
            headers: vec![],
            body_utf8: Some(String::new()),
        };

        assert_eq!(
            to_curl_posix(&req_empty),
            "curl -X DELETE 'https://api.example.com/v1/items/42'"
        );
    }

    #[test]
    fn quotes_untrusted_http_method_to_prevent_shell_injection() {
        let req = RequestSnapshot {
            method: "GET; echo pwn".to_string(),
            url: "https://api.example.com/v1/test".to_string(),
            headers: vec![],
            body_utf8: None,
        };
        assert_eq!(
            to_curl_posix(&req),
            "curl -X 'GET; ECHO PWN' 'https://api.example.com/v1/test'"
        );
        assert!(!is_valid_http_method_token(&req.method));

        let ps = generate_request_code(CodegenTarget::CurlPowershell, &req);
        assert_eq!(
            ps,
            "curl.exe -X 'GET; ECHO PWN' 'https://api.example.com/v1/test'"
        );
    }

    #[test]
    fn strips_crlf_and_nul_from_headers_and_url_while_preserving_multiline_body() {
        let req = RequestSnapshot {
            method: "POST".to_string(),
            url: "https://api.example.com/v1/test\r\n".to_string(),
            headers: vec![("X-Safe".to_string(), "ok\r\nX-Injected: 1\0".to_string())],
            body_utf8: Some("line1\nline2\0".to_string()),
        };
        assert_eq!(
            to_curl_posix(&req),
            "curl -X POST 'https://api.example.com/v1/test' -H 'X-Safe: okX-Injected: 1' --data-raw 'line1\nline2'"
        );
    }

    #[test]
    fn generates_all_eight_targets_stripping_h2_pseudo_and_host_headers() {
        let req = RequestSnapshot {
            method: "POST".to_string(),
            url: "https://api.example.com/v1/echo?q=a'b".to_string(),
            headers: vec![
                (":method".to_string(), "POST".to_string()),
                ("Host".to_string(), "api.example.com".to_string()),
                ("Content-Length".to_string(), "20".to_string()),
                ("Content-Type".to_string(), "application/json".to_string()),
                ("X-Note".to_string(), "O'Reilly \"quote\" \\(x)".to_string()),
            ],
            body_utf8: Some("{\"k\":\"line1\nline2\"}".to_string()),
        };

        let ps = generate_request_code(CodegenTarget::CurlPowershell, &req);
        assert!(ps.starts_with("curl.exe -X POST 'https://api.example.com/v1/echo?q=a''b'"));
        assert!(!ps.contains(":method"));
        assert!(!ps.contains("Host:"));
        assert!(!ps.contains("Content-Length:"));
        assert!(ps.contains("O''Reilly"));

        let py = generate_request_code(CodegenTarget::PythonRequests, &req);
        assert!(py.contains("import requests"));
        assert!(py.contains("requests.request(\"POST\", url, headers=headers, data=data)"));
        assert!(!py.contains(":method"));
        assert!(py.contains("\\n"));

        let fetch = generate_request_code(CodegenTarget::JsFetch, &req);
        assert!(fetch.contains("await fetch(\"https://api.example.com/v1/echo?q=a'b\""));
        assert!(fetch.contains("method: \"POST\""));
        assert!(!fetch.contains("Content-Length"));

        let axios = generate_request_code(CodegenTarget::NodeAxios, &req);
        assert!(axios.contains("import axios from \"axios\""));
        assert!(axios.contains("data: "));

        let go = generate_request_code(CodegenTarget::GoNetHttp, &req);
        assert!(go.contains("http.NewRequest(\"POST\""));
        assert!(go.contains("\"strings\""));
        assert!(go.contains("req.Header.Add(\"Content-Type\", \"application/json\")"));

        let rust = generate_request_code(CodegenTarget::RustReqwest, &req);
        assert!(rust.contains("reqwest::Client::new()"));
        assert!(rust.contains(".post(\"https://api.example.com/v1/echo?q=a'b\")"));
        assert!(rust.contains(".body("));

        let swift = generate_request_code(CodegenTarget::SwiftUrlSession, &req);
        assert!(swift.contains("URLSession.shared.data(for: request)"));
        assert!(swift.contains("\\\\(x)"));
    }

    #[test]
    fn escapes_all_five_powershell_single_quote_chars_and_strips_crlf_nul() {
        let req = RequestSnapshot {
            method: "POST\r\n".to_string(),
            url: "https://api.example.com/v1/q?a='1'&b=\u{2018}2\u{2019}&c=\u{201A}3\u{201B}\r\n\0"
                .to_string(),
            headers: vec![(
                "X-Quote\r\n".to_string(),
                "it\u{2019}s \u{2018}quoted\u{201A}\u{201B}'ok'\r\n\0".to_string(),
            )],
            body_utf8: Some("body\u{2019}s 'payload'\0".to_string()),
        };

        let ps = generate_request_code(CodegenTarget::CurlPowershell, &req);
        assert!(ps.contains(
            "a=''1''&b=\u{2018}\u{2018}2\u{2019}\u{2019}&c=\u{201A}\u{201A}3\u{201B}\u{201B}"
        ));
        assert!(ps.contains(
            "it\u{2019}\u{2019}s \u{2018}\u{2018}quoted\u{201A}\u{201A}\u{201B}\u{201B}''ok''"
        ));
        assert!(ps.contains("body\u{2019}\u{2019}s ''payload''"));
        assert!(!ps.contains('\r'));
        assert!(!ps.contains('\n'));
        assert!(!ps.contains('\0'));

        // Verify none of the 8 targets emit raw NUL or raw CR/LF inside URL/headers
        for target in [
            CodegenTarget::CurlPosix,
            CodegenTarget::CurlPowershell,
            CodegenTarget::PythonRequests,
            CodegenTarget::JsFetch,
            CodegenTarget::NodeAxios,
            CodegenTarget::GoNetHttp,
            CodegenTarget::RustReqwest,
            CodegenTarget::SwiftUrlSession,
        ] {
            let code = generate_request_code(target, &req);
            assert!(!code.contains('\0'), "target {target:?} leaked NUL");
            assert!(!code.contains('\r'), "target {target:?} leaked raw CR");
        }
    }
}
