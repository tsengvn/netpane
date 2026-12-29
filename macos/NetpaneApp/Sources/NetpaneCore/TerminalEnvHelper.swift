import Foundation

/// Sandbox-safe terminal proxy snippet generator (pure `Foundation`, safe for App Extensions).
/// Host App copies the returned snippet to `NSPasteboard.general`; NEVER reads or writes shell rc files.
public enum TerminalEnvHelper {
    public static let defaultNoProxy = "localhost,127.0.0.1,::1"

    public static func escapePOSIXSingleQuoted(_ value: String) -> String {
        var out = ""
        out.reserveCapacity(value.count)
        for ch in value {
            if ch == "\0" || ch == "\r" || ch == "\n" {
                continue
            }
            if ch == "'" {
                out.append("'\\''")
            } else {
                out.append(ch)
            }
        }
        return out
    }

    public static func shellExportSnippet(
        port: UInt16,
        caPemPath: String? = nil,
        includeCAEnv: Bool = false
    ) -> String {
        let proxyURL = "http://127.0.0.1:\(port)"
        var lines = [
            "export ALL_PROXY='\(escapePOSIXSingleQuoted(proxyURL))'",
            "export HTTP_PROXY='\(escapePOSIXSingleQuoted(proxyURL))'",
            "export HTTPS_PROXY='\(escapePOSIXSingleQuoted(proxyURL))'",
            "export NO_PROXY='\(defaultNoProxy)'",
        ]
        if includeCAEnv, let caPemPath, !caPemPath.isEmpty {
            let escaped = escapePOSIXSingleQuoted(caPemPath)
            lines.append("export SSL_CERT_FILE='\(escaped)'")
            lines.append("export REQUESTS_CA_BUNDLE='\(escaped)'")
            lines.append("export CURL_CA_BUNDLE='\(escaped)'")
            lines.append("export NODE_EXTRA_CA_CERTS='\(escaped)'")
            lines.append("export CARGO_HTTP_CAINFO='\(escaped)'")
        }
        return lines.joined(separator: "\n")
    }
}
