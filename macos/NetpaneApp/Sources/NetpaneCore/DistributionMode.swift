import Foundation

public enum NetpaneDistributionMode: String, Sendable {
    case mas
    case direct

    public static var current: Self {
        if let raw = ProcessInfo.processInfo.environment["NETPANE_DISTRIBUTION_MODE"]?.lowercased(),
           raw == "mas" {
            return .mas
        }
        #if NETPANE_MAS
        return .mas
        #else
        return .direct
        #endif
    }

    /// Mac App Store builds MUST default HTTPS MITM decryption to OFF (App Review Guideline 5.1.1).
    public var defaultSslProxyingEnabled: Bool {
        self == .direct
    }

    public var isSandboxed: Bool {
        if let container = ProcessInfo.processInfo.environment["APP_SANDBOX_CONTAINER_ID"],
           !container.isEmpty {
            return true
        }
        if ProcessInfo.processInfo.environment["NETPANE_SANDBOXED"] == "1" {
            return true
        }
        return self == .mas
    }
}
