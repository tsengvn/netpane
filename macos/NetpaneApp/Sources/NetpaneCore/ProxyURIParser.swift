import Foundation

public struct ParsedProxyURI: Equatable, Sendable {
    public var scheme: ProxyScheme
    public var host: String
    public var port: UInt16
    public var username: String?
    public var password: String?
    public var label: String?

    public init(
        scheme: ProxyScheme,
        host: String,
        port: UInt16,
        username: String? = nil,
        password: String? = nil,
        label: String? = nil
    ) {
        self.scheme = scheme
        self.host = host
        self.port = port
        self.username = username
        self.password = password
        self.label = label
    }

    public func toDTO() -> UpstreamProxyDTO {
        UpstreamProxyDTO(scheme: scheme, host: host, port: port, username: username, password: password)
    }
}

public enum ProxyURIParserError: Error, LocalizedError, Equatable, Sendable {
    case empty
    case unsupportedScheme(String)
    case missingPort
    case invalidPort(String)
    case invalidHost

    public var errorDescription: String? {
        switch self {
        case .empty: return "Proxy URI cannot be empty."
        case .unsupportedScheme(let s): return "Unsupported scheme '\(s)'. Use socks5h://, socks5://, http://, or https://."
        case .missingPort: return "Proxy URI must include a port (for example :1080)."
        case .invalidPort(let p): return "Invalid port '\(p)'."
        case .invalidHost: return "Invalid proxy host."
        }
    }
}

public enum ProxyURIParser {
    /// Parses `socks5://`, `socks5h://`, `http://`, or `https://` URIs with optional
    /// percent-encoded `user:pass@`, bracketed IPv6 `[::1]:1080`, and `#ProfileName` fragment.
    public static func parse(_ raw: String) throws -> ParsedProxyURI {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            throw ProxyURIParserError.empty
        }

        let withoutFrag: String
        let label: String?
        if let hashIdx = trimmed.firstIndex(of: "#") {
            withoutFrag = String(trimmed[..<hashIdx])
            let rawFrag = String(trimmed[trimmed.index(after: hashIdx)...])
                .trimmingCharacters(in: .whitespacesAndNewlines)
            label = rawFrag.isEmpty ? nil : (rawFrag.removingPercentEncoding ?? rawFrag)
        } else {
            withoutFrag = trimmed
            label = nil
        }

        let scheme: ProxyScheme
        let afterScheme: String
        if let range = withoutFrag.range(of: "://") {
            let rawScheme = String(withoutFrag[..<range.lowerBound]).lowercased()
            switch rawScheme {
            case "http": scheme = .http
            case "https": scheme = .https
            case "socks5": scheme = .socks5
            case "socks5h": scheme = .socks5h
            default: throw ProxyURIParserError.unsupportedScheme(rawScheme)
            }
            afterScheme = String(withoutFrag[range.upperBound...])
        } else {
            scheme = .http
            afterScheme = withoutFrag
        }

        // Drop any trailing path or query
        var authorityBlock = afterScheme
        if let slashIdx = authorityBlock.firstIndex(of: "/") {
            authorityBlock = String(authorityBlock[..<slashIdx])
        }
        if let qIdx = authorityBlock.firstIndex(of: "?") {
            authorityBlock = String(authorityBlock[..<qIdx])
        }
        guard !authorityBlock.isEmpty else {
            throw ProxyURIParserError.empty
        }

        let username: String?
        let password: String?
        let hostPort: String
        if let atIdx = authorityBlock.lastIndex(of: "@") {
            let userInfo = String(authorityBlock[..<atIdx])
            hostPort = String(authorityBlock[authorityBlock.index(after: atIdx)...])
            if let colonIdx = userInfo.firstIndex(of: ":") {
                let rawU = String(userInfo[..<colonIdx])
                let rawP = String(userInfo[userInfo.index(after: colonIdx)...])
                let u = rawU.removingPercentEncoding ?? rawU
                let p = rawP.removingPercentEncoding ?? rawP
                username = u.isEmpty ? nil : u
                password = p.isEmpty ? nil : p
            } else {
                let u = userInfo.removingPercentEncoding ?? userInfo
                username = u.isEmpty ? nil : u
                password = nil
            }
        } else {
            username = nil
            password = nil
            hostPort = authorityBlock
        }

        let host: String
        let portString: String
        if hostPort.hasPrefix("[") {
            guard let closeIdx = hostPort.firstIndex(of: "]") else {
                throw ProxyURIParserError.invalidHost
            }
            host = String(hostPort[hostPort.index(after: hostPort.startIndex)..<closeIdx])
            let remainder = String(hostPort[hostPort.index(after: closeIdx)...])
            guard remainder.hasPrefix(":") else {
                throw ProxyURIParserError.missingPort
            }
            portString = String(remainder.dropFirst())
        } else {
            guard let colonIdx = hostPort.lastIndex(of: ":") else {
                throw ProxyURIParserError.missingPort
            }
            host = String(hostPort[..<colonIdx])
            if host.contains(":") {
                throw ProxyURIParserError.invalidHost
            }
            portString = String(hostPort[hostPort.index(after: colonIdx)...])
        }

        let cleanHost = host.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleanHost.isEmpty,
              !cleanHost.contains(where: { $0.isWhitespace || $0 == "/" || $0 == "?" || $0 == "#" }) else {
            throw ProxyURIParserError.invalidHost
        }

        guard let port = UInt16(portString.trimmingCharacters(in: .whitespaces)), port > 0 else {
            throw ProxyURIParserError.invalidPort(portString)
        }

        return ParsedProxyURI(
            scheme: scheme,
            host: cleanHost,
            port: port,
            username: username,
            password: password,
            label: label
        )
    }

    /// Returns a display-safe masked version of a pasted URI with password redacted as `••••••••`.
    public static func maskPassword(in raw: String) -> String {
        guard let parsed = try? parse(raw) else {
            return raw
        }
        let auth: String
        if let user = parsed.username, !user.isEmpty {
            auth = parsed.password != nil ? "\(user):••••••••@" : "\(user)@"
        } else {
            auth = ""
        }
        let hostPart = parsed.host.contains(":") && !parsed.host.hasPrefix("[") ? "[\(parsed.host)]" : parsed.host
        let frag = parsed.label.map { "#\($0)" } ?? ""
        return "\(parsed.scheme.rawValue)://\(auth)\(hostPart):\(parsed.port)\(frag)"
    }
}
