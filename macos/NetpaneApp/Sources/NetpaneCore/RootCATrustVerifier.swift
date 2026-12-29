import Foundation
import Security

public struct RootCATrustVerificationResult: Equatable, Sendable {
    public let trusted: Bool
    public let detail: String

    public init(trusted: Bool, detail: String) {
        self.trusted = trusted
        self.detail = detail
    }
}

public enum RootCATrustVerifier {
    public static let defaultVerifyHost = "verify.netpane.local"

    /// Verifies whether macOS Keychain genuinely trusts Netpane's local Root CA by evaluating
    /// a freshly minted ephemeral leaf cert signed by the local Root CA.
    ///
    /// When `customAnchors == nil` (production), NEVER calls `SecTrustSetAnchorCertificates`
    /// so macOS evaluates strictly against the user's Keychain.
    public static func evaluate(
        leafDER: Data,
        rootCADER: Data,
        host: String = defaultVerifyHost,
        customAnchors: [SecCertificate]? = nil
    ) -> RootCATrustVerificationResult {
        guard let leafCert = SecCertificateCreateWithData(nil, leafDER as CFData),
              let rootCert = SecCertificateCreateWithData(nil, rootCADER as CFData) else {
            return .init(trusted: false, detail: "Invalid DER certificate data.")
        }

        let policy = SecPolicyCreateSSL(true, host as CFString)
        var trustRef: SecTrust?
        let status = SecTrustCreateWithCertificates([leafCert, rootCert] as CFArray, policy, &trustRef)
        guard status == errSecSuccess, let trust = trustRef else {
            return .init(trusted: false, detail: "Failed to construct SecTrust (OSStatus \(status)).")
        }

        if let customAnchors {
            SecTrustSetAnchorCertificates(trust, customAnchors as CFArray)
            SecTrustSetAnchorCertificatesOnly(trust, true)
        }

        var cfError: CFError?
        let ok = SecTrustEvaluateWithError(trust, &cfError)
        if ok {
            return .init(trusted: true, detail: "Verified via SecTrustEvaluateWithError for \(host).")
        }
        let reason = (cfError as Error?)?.localizedDescription ?? "Root CA is not marked Always Trust in Keychain."
        return .init(trusted: false, detail: reason)
    }

    public static func verify(using dto: EphemeralVerifyCertDTO) -> RootCATrustVerificationResult {
        guard let leafDER = Data(base64Encoded: dto.leaf_der_base64),
              let rootCADER = Data(base64Encoded: dto.root_ca_der_base64) else {
            return .init(trusted: false, detail: "Invalid base64 verification certificate payload.")
        }
        return evaluate(leafDER: leafDER, rootCADER: rootCADER, host: dto.host)
    }
}
