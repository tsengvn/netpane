import AppKit
import NetpaneCore
import SwiftUI

/// Screen 3/3 — Quick Add & Test Proxy / SOCKS5 Sheet (matches `hybrid-03-sheets-and-flow.png`).
/// Stores credentials EXCLUSIVELY in `SecretStore` (macOS Keychain in prod, mock file in tests).
struct AddProxySheetView: View {
    @ObservedObject var state: AppState
    @Environment(\.dismiss) private var dismiss

    @State private var uriInput: String = ""
    @State private var profileName: String = ""
    @State private var scheme: ProxyScheme = .socks5h
    @State private var host: String = ""
    @State private var portString: String = "1080"
    @State private var username: String = ""
    @State private var password: String = ""
    @State private var parseError: String?
    @State private var isTesting: Bool = false
    @State private var probeResult: ProbeResultDTO?

    init(state: AppState, prefillDemo: Bool = false) {
        self.state = state
        if prefillDemo {
            _uriInput = State(initialValue: "socks5h://alice:••••••••@198.51.100.12:1080#SG-Fast")
            _profileName = State(initialValue: "SG-Fast SOCKS5")
            _scheme = State(initialValue: .socks5h)
            _host = State(initialValue: "198.51.100.12")
            _portString = State(initialValue: "1080")
            _username = State(initialValue: "alice")
            _password = State(initialValue: "demo-secret")
            _probeResult = State(initialValue: ProbeResultDTO(
                ok: true,
                tcp_connect_ms: 14,
                tls_handshake_ms: 20,
                total_ms: 34,
                tls_version: "TLS 1.3",
                exit_ip: "198.51.100.12",
                country: "SG",
                org: "Singtel",
                remote_dns_leak_free: true
            ))
        }
    }

    var body: some View {
        ZStack {
            GlassChromeBackground(
                material: .hudWindow,
                blendingMode: .withinWindow,
                tintColor: NSColor(calibratedRed: 0.06, green: 0.09, blue: 0.17, alpha: 0.90)
            )
            VStack(alignment: .leading, spacing: 14) {
                HStack {
                    Text("QUICK ADD & TEST PROXY / SOCKS5")
                        .font(.system(size: 10.5, weight: .bold))
                        .foregroundStyle(NetpaneTheme.emeraldText)
                        .padding(.horizontal, 10)
                        .padding(.vertical, 3)
                        .background(Capsule().fill(NetpaneTheme.emerald.opacity(0.14)))
                        .overlay(Capsule().strokeBorder(NetpaneTheme.emerald.opacity(0.45), lineWidth: 1))
                    Spacer()
                    Text("macOS Keychain Auth")
                        .font(.system(size: 11))
                        .foregroundStyle(NetpaneTheme.textSecondary)
                }

                Text("Add or Paste Proxy URI")
                    .font(.system(size: 20, weight: .bold))
                    .foregroundStyle(NetpaneTheme.textPrimary)

                // URI input + Auto-Parse button
                HStack(spacing: 8) {
                    TextField("socks5h://user:pass@host:1080#SG-Fast", text: $uriInput)
                        .textFieldStyle(.plain)
                        .font(.system(size: 12.5, design: .monospaced))
                        .foregroundStyle(NetpaneTheme.textPrimary)
                    Button {
                        pasteAndParse()
                    } label: {
                        Text("⌘V Auto-Parse")
                            .font(.system(size: 11.5, weight: .bold))
                            .foregroundStyle(.white)
                            .padding(.horizontal, 12)
                            .padding(.vertical, 6)
                            .background(Capsule().fill(NetpaneTheme.sapphireBright))
                    }
                    .buttonStyle(.plain)
                    .accessibilityLabel("Paste and auto-parse proxy URI")
                }
                .padding(.horizontal, 11)
                .padding(.vertical, 8)
                .background(RoundedRectangle(cornerRadius: 10).fill(Color.black.opacity(0.42)))
                .overlay(RoundedRectangle(cornerRadius: 10).strokeBorder(NetpaneTheme.cardBorder, lineWidth: 1))

                if let err = parseError {
                    Text(err)
                        .font(.system(size: 11))
                        .foregroundStyle(NetpaneTheme.crimsonText)
                }

                // Manual editable fields (Protocol / Host / Port)
                HStack(spacing: 10) {
                    labeledField("PROTOCOL", width: 126) {
                        Picker("", selection: $scheme) {
                            ForEach(ProxyScheme.allCases) { s in
                                Text(s.displayName).tag(s)
                            }
                        }
                        .labelsHidden()
                        .pickerStyle(.menu)
                    }
                    labeledField("HOST / IP") {
                        TextField("198.51.100.12", text: $host)
                            .textFieldStyle(.plain)
                            .font(.system(size: 12.5, design: .monospaced))
                            .foregroundStyle(NetpaneTheme.textPrimary)
                    }
                    labeledField("PORT", width: 88) {
                        TextField("1080", text: $portString)
                            .textFieldStyle(.plain)
                            .font(.system(size: 12.5, design: .monospaced))
                            .foregroundStyle(NetpaneTheme.textPrimary)
                    }
                }

                // Editable Profile Name + Username + Keychain Password
                HStack(spacing: 10) {
                    labeledField("PROFILE NAME") {
                        TextField("SG-Fast SOCKS5", text: $profileName)
                            .textFieldStyle(.plain)
                            .font(.system(size: 12.5))
                            .foregroundStyle(NetpaneTheme.textPrimary)
                    }
                    labeledField("USERNAME", width: 126) {
                        TextField("Optional", text: $username)
                            .textFieldStyle(.plain)
                            .font(.system(size: 12.5, design: .monospaced))
                            .foregroundStyle(NetpaneTheme.textPrimary)
                    }
                    labeledField("PASSWORD (KEYCHAIN)", width: 156) {
                        SecureField("Optional", text: $password)
                            .textFieldStyle(.plain)
                            .font(.system(size: 12.5, design: .monospaced))
                            .foregroundStyle(NetpaneTheme.textPrimary)
                    }
                }

                healthCard

                HStack(spacing: 10) {
                    Button {
                        runProbe()
                    } label: {
                        Text(isTesting ? "Testing…" : "⚡ Test Again (⌘T)")
                            .font(.system(size: 12, weight: .bold))
                            .foregroundStyle(NetpaneTheme.emeraldText)
                            .padding(.horizontal, 14)
                            .padding(.vertical, 8)
                            .background(Capsule().fill(Color.black.opacity(0.32)))
                            .overlay(Capsule().strokeBorder(NetpaneTheme.emerald.opacity(0.55), lineWidth: 1))
                    }
                    .buttonStyle(.plain)
                    .disabled(isTesting || host.trimmingCharacters(in: .whitespaces).isEmpty)
                    .keyboardShortcut("t", modifiers: .command)

                    Spacer()

                    Button("Cancel") {
                        dismiss()
                    }
                    .buttonStyle(.plain)
                    .font(.system(size: 12.5, weight: .semibold))
                    .foregroundStyle(NetpaneTheme.textPrimary)
                    .padding(.horizontal, 16)
                    .padding(.vertical, 8)
                    .background(Capsule().fill(Color.white.opacity(0.10)))

                    Button {
                        saveAndActivate()
                    } label: {
                        Text("Save & Activate Profile")
                            .font(.system(size: 12.5, weight: .bold))
                            .foregroundStyle(.white)
                            .padding(.horizontal, 18)
                            .padding(.vertical, 8)
                            .background(Capsule().fill(NetpaneTheme.sapphireBright))
                    }
                    .buttonStyle(.plain)
                    .disabled(host.trimmingCharacters(in: .whitespaces).isEmpty)
                }
            }
            .padding(20)
        }
        .frame(width: 600)
        .preferredColorScheme(.dark)
    }

    @ViewBuilder
    private var healthCard: some View {
        if let res = probeResult {
            if res.ok {
                VStack(alignment: .leading, spacing: 5) {
                    HStack {
                        Text("✓ Proxy Handshake Healthy")
                            .font(.system(size: 13, weight: .bold))
                            .foregroundStyle(NetpaneTheme.emeraldText)
                        Spacer()
                        Text("\(res.total_ms) ms total")
                            .font(.system(size: 11, weight: .bold, design: .monospaced))
                            .foregroundStyle(NetpaneTheme.emeraldText)
                    }
                    Text("• TCP Connect: \(res.tcp_connect_ms ?? 0) ms   |   \(res.tls_version ?? "TLS") Handshake: \(res.tls_handshake_ms ?? 0) ms")
                        .font(.system(size: 11.5, design: .monospaced))
                        .foregroundStyle(NetpaneTheme.textPrimary.opacity(0.92))
                    if let ip = res.exit_ip {
                        let meta = [res.country, res.org].compactMap { $0 }.joined(separator: " · ")
                        Text("• Exit IP: \(ip)\(meta.isEmpty ? "" : " (\(meta))")")
                            .font(.system(size: 11.5, design: .monospaced))
                            .foregroundStyle(NetpaneTheme.textPrimary.opacity(0.92))
                    }
                    if res.remote_dns_leak_free {
                        Text("• Remote DNS (SOCKS5h): No Local DNS Leak ✓")
                            .font(.system(size: 11.5, design: .monospaced))
                            .foregroundStyle(NetpaneTheme.emeraldText)
                    } else if scheme == .socks5 {
                        Text("⚠ Local DNS (SOCKS5): Switch to SOCKS5h to prevent local DNS leaks")
                            .font(.system(size: 11.5))
                            .foregroundStyle(NetpaneTheme.amberText)
                    }
                }
                .padding(12)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(RoundedRectangle(cornerRadius: 11).fill(NetpaneTheme.emerald.opacity(0.16)))
                .overlay(RoundedRectangle(cornerRadius: 11).strokeBorder(NetpaneTheme.emerald.opacity(0.55), lineWidth: 1))
            } else {
                VStack(alignment: .leading, spacing: 4) {
                    Text("✗ Proxy Probe Failed\(res.error_kind.map { " (\($0))" } ?? "")")
                        .font(.system(size: 12.5, weight: .bold))
                        .foregroundStyle(NetpaneTheme.crimsonText)
                    Text(res.error ?? "Unable to establish upstream tunnel.")
                        .font(.system(size: 11, design: .monospaced))
                        .foregroundStyle(NetpaneTheme.textPrimary.opacity(0.9))
                }
                .padding(12)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(RoundedRectangle(cornerRadius: 11).fill(NetpaneTheme.crimson.opacity(0.14)))
                .overlay(RoundedRectangle(cornerRadius: 11).strokeBorder(NetpaneTheme.crimson.opacity(0.45), lineWidth: 1))
            }
        } else if scheme == .socks5 {
            HStack {
                Text("⚠ SOCKS5 resolves hostnames locally. Prefer SOCKS5h for zero local DNS leak.")
                    .font(.system(size: 11))
                    .foregroundStyle(NetpaneTheme.amberText)
            }
            .padding(10)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(RoundedRectangle(cornerRadius: 9).fill(NetpaneTheme.amber.opacity(0.12)))
            .overlay(RoundedRectangle(cornerRadius: 9).strokeBorder(NetpaneTheme.amber.opacity(0.4), lineWidth: 1))
        }
    }

    private func labeledField<Content: View>(_ title: String, width: CGFloat? = nil, @ViewBuilder content: () -> Content) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(title)
                .font(.system(size: 9.5, weight: .bold))
                .foregroundStyle(NetpaneTheme.textSecondary)
            content()
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 8)
        .frame(width: width, alignment: .leading)
        .frame(maxWidth: width == nil ? .infinity : nil, alignment: .leading)
        .background(RoundedRectangle(cornerRadius: 9).fill(Color.black.opacity(0.32)))
        .overlay(RoundedRectangle(cornerRadius: 9).strokeBorder(NetpaneTheme.cardBorder, lineWidth: 1))
    }

    private func pasteAndParse() {
        parseError = nil
        let candidate: String
        if let clip = NSPasteboard.general.string(forType: .string), !clip.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
           uriInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            candidate = clip
        } else {
            candidate = uriInput
        }
        do {
            let parsed = try ProxyURIParser.parse(candidate)
            scheme = parsed.scheme
            host = parsed.host
            portString = String(parsed.port)
            username = parsed.username ?? ""
            password = parsed.password ?? ""
            if let label = parsed.label, !label.isEmpty {
                profileName = label
            } else if profileName.isEmpty {
                profileName = "\(parsed.scheme.displayName) \(parsed.host)"
            }
            uriInput = ProxyURIParser.maskPassword(in: candidate)
            runProbe()
        } catch {
            parseError = error.localizedDescription
        }
    }

    private func runProbe() {
        guard let port = UInt16(portString.trimmingCharacters(in: .whitespaces)), port > 0 else {
            parseError = "Port must be between 1 and 65535."
            return
        }
        parseError = nil
        isTesting = true
        let dto = UpstreamProxyDTO(
            scheme: scheme,
            host: host.trimmingCharacters(in: .whitespaces),
            port: port,
            username: username.isEmpty ? nil : username,
            password: password.isEmpty ? nil : password
        )
        Task.detached {
            let res = NetpaneEngineClient.probeProxy(config: dto)
            await MainActor.run {
                self.isTesting = false
                self.probeResult = res
            }
        }
    }

    private func saveAndActivate() {
        guard let port = UInt16(portString.trimmingCharacters(in: .whitespaces)), port > 0 else {
            parseError = "Port must be between 1 and 65535."
            return
        }
        let cleanHost = host.trimmingCharacters(in: .whitespaces)
        let finalName = profileName.trimmingCharacters(in: .whitespaces).isEmpty
            ? "\(scheme.displayName) \(cleanHost)"
            : profileName.trimmingCharacters(in: .whitespaces)
        let profile = ProxyProfile(
            name: finalName,
            scheme: scheme,
            host: cleanHost,
            port: port,
            username: username.isEmpty ? nil : username,
            hasPassword: !password.isEmpty,
            countryCode: probeResult?.country,
            exitIP: probeResult?.exit_ip,
            org: probeResult?.org,
            lastLatencyMs: probeResult?.ok == true ? probeResult?.total_ms : nil,
            lastTlsVersion: probeResult?.tls_version,
            lastTestedAt: probeResult != nil ? Date() : nil
        )
        state.saveAndActivateProfile(profile, password: password.isEmpty ? nil : password)
        dismiss()
    }
}
