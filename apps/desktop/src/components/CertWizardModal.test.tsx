import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import App from "../App";
import { createMemoryNetpaneClient } from "../api/netpaneClient";
import { CertWizardModal } from "./CertWizardModal";

describe("Certificate Setup Wizard Modal", () => {
  afterEach(() => {
    cleanup();
    window.localStorage.clear();
  });

  it("renders Not Yet Trusted, installs Root CA on click, transitions to Trusted, and updates toolbar pill", async () => {
    const client = createMemoryNetpaneClient({
      caCertStatus: {
        trusted_in_os: false,
        subject_cn: "Netpane Root CA",
        fingerprint_sha256: "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90",
        cert_pem_path: "C:\\Users\\dev\\.netpane\\ca\\netpane-root-ca.pem",
        cert_der_path: "C:\\Users\\dev\\.netpane\\ca\\netpane-root-ca.der",
        not_after_unix: 2112220800,
        trust_detail: "Certificate not installed in Windows Root store.",
        unknown_ca_hosts: ["pinned.banking.example"],
      },
    });

    const installSpy = vi.spyOn(client, "installCaCert");
    const exportSpy = vi.spyOn(client, "exportCaCertPem");
    const upsertSpy = vi.spyOn(client, "upsertRule");

    render(<App client={client} pollIntervalMs={5000} />);

    // Toolbar shows amber "Trust Root CA" pill with alert count badge "1"
    await waitFor(() => {
      expect(screen.getByTestId("toolbar-ca-pill").textContent).toContain("Trust Root CA");
    });
    expect(screen.getByTestId("toolbar-unknown-ca-badge").textContent).toBe("1");

    // Open Certificate Setup Wizard Modal
    fireEvent.click(screen.getByTestId("toolbar-ca-pill"));

    expect(screen.getByRole("dialog", { name: /Root CA Certificate Setup/i })).toBeTruthy();
    expect(screen.getByText("Not Yet Trusted")).toBeTruthy();
    expect(screen.getByText("Netpane Root CA")).toBeTruthy();
    expect(screen.getByTestId("cert-fingerprint").textContent).toContain("A1:B2:C3:D4");
    expect(screen.getByText("C:\\Users\\dev\\.netpane\\ca\\netpane-root-ca.pem")).toBeTruthy();
    expect(screen.getByText("C:\\Users\\dev\\.netpane\\ca\\netpane-root-ca.der")).toBeTruthy();

    // Verify unknown_ca_hosts alert banner & 1-click "Bypass SSL" creating ssl_exclude rule
    expect(screen.getByTestId("unknown-ca-banner")).toBeTruthy();
    expect(screen.getByText("pinned.banking.example")).toBeTruthy();

    fireEvent.click(screen.getByRole("button", { name: "Bypass SSL" }));

    await waitFor(() => {
      expect(upsertSpy).toHaveBeenCalledTimes(1);
    });
    const createdRule = upsertSpy.mock.calls[0][0];
    expect(createdRule.action).toEqual({ kind: "ssl_exclude" });
    expect(createdRule.match_spec.host_glob).toBe("pinned.banking.example");
    expect(createdRule.enabled).toBe(true);

    // Host transitions to Bypassed badge in the modal
    await waitFor(() => {
      expect(screen.getByText("Bypassed")).toBeTruthy();
    });

    // Click "Install & Trust Root CA" -> transitions from Not Yet Trusted to Trusted
    fireEvent.click(screen.getByRole("button", { name: /Install & Trust Root CA/i }));

    await waitFor(() => {
      expect(installSpy).toHaveBeenCalledTimes(1);
      expect(screen.getByText("Trusted in OS Certificate Store")).toBeTruthy();
    });

    // Toolbar pill updates to green "CA Trusted"
    expect(screen.getByTestId("toolbar-ca-pill").textContent).toContain("CA Trusted");

    // Click "Download Root CA (.pem)" -> invokes exportCaCertPem and triggers download
    const anchorClickSpy = vi
      .spyOn(HTMLAnchorElement.prototype, "click")
      .mockImplementation(() => {});
    try {
      fireEvent.click(screen.getByRole("button", { name: /Download Root CA \(\.pem\)/i }));
      await waitFor(() => {
        expect(exportSpy).toHaveBeenCalledTimes(1);
        expect(screen.getByText(/Root CA PEM exported/i)).toBeTruthy();
      });
    } finally {
      anchorClickSpy.mockRestore();
    }
  });

  it("displays an error alert cleanly when installCaCert fails", () => {
    render(
      <CertWizardModal
        open={true}
        caCertStatus={{
          exists: true,
          cert_pem_path: "~/.netpane/ca/netpane-root-ca.pem",
          cert_der_path: "~/.netpane/ca/netpane-root-ca.der",
          subject_cn: "Netpane Root CA",
          fingerprint_sha256: "FF".repeat(32),
          not_after_unix: 2112220800,
          trusted_in_os: false,
          trust_detail: "Not trusted",
          unknown_ca_hosts: [],
        }}
        rulesSnapshot={null}
        installing={false}
        error="Permission denied adding certificate to Root store"
        onClose={vi.fn()}
        onInstallCaCert={vi.fn(async () => null)}
        onExportCaCertPem={vi.fn(async () => "")}
        onRefreshStatus={vi.fn(async () => null)}
        onBypassHost={vi.fn(async () => null)}
      />,
    );

    const alert = screen.getByRole("alert");
    expect(alert.textContent).toContain("Permission denied adding certificate to Root store");
  });
});
