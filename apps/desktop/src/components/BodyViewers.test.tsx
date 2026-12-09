import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { BodySliceInfo } from "../types/netpane";
import { buildHexDumpRows, buildJsonPath, formatXmlHtml } from "../utils/bodyParsers";
import {
  BodyViewer,
  FormBodyView,
  HexBodyView,
  ImageBodyView,
  JsonTreeView,
} from "./BodyViewers";

describe("Phase 3 Rich Body Viewers", () => {
  afterEach(() => {
    cleanup();
  });

  describe("JsonTreeView", () => {
    const sampleJson = {
      data: {
        items: [
          { id: 1, name: "alpha" },
          { id: 2, name: "beta-target" },
        ],
      },
      "weird.key": {
        "x-custom header": "special-val",
      },
      active: true,
      note: null,
    };

    it("supports depth < 2 default collapse, Expand All / Collapse All, and count badges", () => {
      render(<JsonTreeView data={sampleJson} />);

      // Initially expanded up to depth < 2 ($ and $.data expanded; $.data.items at depth 2 starts collapsed)
      expect(screen.getByTestId("json-count-$").textContent).toBe("{4}");
      expect(screen.getByTestId("json-count-$.data.items").textContent).toBe("[2]");
      expect(screen.getByTestId("json-toggle-$.data").getAttribute("aria-expanded")).toBe("true");
      expect(screen.getByTestId("json-toggle-$.data.items").getAttribute("aria-expanded")).toBe("false");
      expect(screen.queryByText(/"beta-target"/)).toBeNull();

      // Expand All reveals deeply nested nodes
      fireEvent.click(screen.getByTestId("json-expand-all"));
      expect(screen.getByText(/"beta-target"/)).toBeTruthy();

      // Collapse $.data -> nested items should unmount
      const toggleData = screen.getByTestId("json-toggle-$.data");
      expect(toggleData.getAttribute("aria-expanded")).toBe("true");
      fireEvent.click(toggleData);
      expect(toggleData.getAttribute("aria-expanded")).toBe("false");
      expect(screen.queryByText(/"beta-target"/)).toBeNull();

      // Re-expand $.data ($.data.items was expanded under Expand All -> beta-target visible again)
      fireEvent.click(toggleData);
      expect(screen.getByTestId("json-toggle-$.data").getAttribute("aria-expanded")).toBe("true");

      // Collapse All hides everything below root
      fireEvent.click(screen.getByTestId("json-collapse-all"));
      expect(screen.queryByText(/"beta-target"/)).toBeNull();
      expect(screen.getByTestId("json-toggle-$").getAttribute("aria-expanded")).toBe("false");

      // Expand All restores nested nodes
      fireEvent.click(screen.getByTestId("json-expand-all"));
      expect(screen.getByText(/"beta-target"/)).toBeTruthy();
    });

    it("generates and copies exact JSONPath (dot & bracket notation) and node values", () => {
      expect(buildJsonPath("$", "data")).toBe("$.data");
      expect(buildJsonPath("$.data.items", 1)).toBe("$.data.items[1]");
      expect(buildJsonPath("$.data.items[1]", "name")).toBe("$.data.items[1].name");
      expect(buildJsonPath("$", "weird.key")).toBe("$['weird.key']");
      expect(buildJsonPath("$['weird.key']", "x-custom header")).toBe(
        "$['weird.key']['x-custom header']",
      );

      const copySpy = vi.fn();
      render(<JsonTreeView data={sampleJson} onCopy={copySpy} />);

      // Expand all so depth >= 2 children are mounted for path copy
      fireEvent.click(screen.getByTestId("json-expand-all"));

      // Copy nested array item property JSONPath
      fireEvent.click(screen.getByTestId("json-copy-path-$.data.items[1].name"));
      expect(copySpy).toHaveBeenLastCalledWith("$.data.items[1].name");

      // Copy value for that string node
      fireEvent.click(screen.getByTestId("json-copy-val-$.data.items[1].name"));
      expect(copySpy).toHaveBeenLastCalledWith("beta-target");

      // Copy bracket-notation JSONPath for special key with dot & space
      fireEvent.click(
        screen.getByTestId("json-copy-path-$['weird.key']['x-custom header']"),
      );
      expect(copySpy).toHaveBeenLastCalledWith("$['weird.key']['x-custom header']");
    });

    it("paginates large JSON arrays past 100 entries with a Show more button", () => {
      const largeArray = Array.from({ length: 250 }, (_, idx) => `item-${idx}`);
      render(<JsonTreeView data={largeArray} />);

      expect(screen.getByTestId("json-count-$").textContent).toBe("[250]");
      expect(screen.getByText(/"item-0"/)).toBeTruthy();
      expect(screen.getByText(/"item-99"/)).toBeTruthy();
      expect(screen.queryByText(/"item-100"/)).toBeNull();

      const showMore = screen.getByTestId("json-show-more-$");
      expect(showMore.textContent).toContain("150 remaining");

      fireEvent.click(showMore);
      expect(screen.getByText(/"item-100"/)).toBeTruthy();
      expect(screen.getByText(/"item-199"/)).toBeTruthy();
      expect(screen.queryByText(/"item-200"/)).toBeNull();
      expect(screen.getByTestId("json-show-more-$").textContent).toContain("50 remaining");

      fireEvent.click(screen.getByTestId("json-show-more-$"));
      expect(screen.getByText(/"item-249"/)).toBeTruthy();
      expect(screen.queryByTestId("json-show-more-$")).toBeNull();
    });

    it("filters keys and values internally while hiding non-matching siblings", () => {
      render(<JsonTreeView data={sampleJson} />);

      const filterInput = screen.getByTestId("json-tree-filter");
      fireEvent.change(filterInput, { target: { value: "beta-target" } });

      expect(screen.getByText(/"beta-target"/)).toBeTruthy();
      expect(screen.queryByText(/"alpha"/)).toBeNull();
      expect(screen.queryByText(/"special-val"/)).toBeNull();

      // Non-matching query displays empty message
      fireEvent.change(filterInput, { target: { value: "nonexistent-needle" } });
      expect(screen.getByText(/No JSON keys or values match/i)).toBeTruthy();
    });
  });

  describe("FormBodyView", () => {
    it("parses application/x-www-form-urlencoded payloads into structured table rows", () => {
      render(
        <FormBodyView
          text="username=leonard%20hofstadter&role=physicist&tag=alpha&tag=beta"
          contentType="application/x-www-form-urlencoded; charset=utf-8"
        />,
      );

      const table = screen.getByTestId("form-body-table");
      expect(table.textContent).toContain("username");
      expect(table.textContent).toContain("leonard hofstadter");
      expect(table.textContent).toContain("role");
      expect(table.textContent).toContain("physicist");
      expect(table.textContent).toContain("alpha");
      expect(table.textContent).toContain("beta");
      expect(screen.getByText("URL-Encoded Form")).toBeTruthy();
    });

    it("parses multipart/form-data payloads with boundary, filename, and part content-type", () => {
      const boundary = "----NetpaneFormBoundary7MA4YWxk";
      const payload = [
        `--${boundary}`,
        'Content-Disposition: form-data; name="title"',
        "",
        "Release Screenshot",
        `--${boundary}`,
        'Content-Disposition: form-data; name="attachment"; filename="diagram.png"',
        "Content-Type: image/png",
        "",
        "<binary-png-bytes>",
        `--${boundary}--`,
        "",
      ].join("\r\n");

      render(
        <FormBodyView
          text={payload}
          contentType={`multipart/form-data; boundary=${boundary}`}
        />,
      );

      expect(screen.getByText("Multipart Form-Data")).toBeTruthy();
      const table = screen.getByTestId("form-body-table");
      expect(table.textContent).toContain("title");
      expect(table.textContent).toContain("Release Screenshot");
      expect(table.textContent).toContain("attachment");
      expect(table.textContent).toContain("diagram.png");
      expect(table.textContent).toContain("image/png");
      expect(table.textContent).toContain("<binary-png-bytes>");
    });
  });

  describe("HexBodyView, Compression Badge, Decode Error, XML & ImageBodyView", () => {
    it("renders canonical 16-byte offset + hex + ASCII rows on binary hex_preview", () => {
      // "GET /v1 HTTP/1.1\r\n" = 18 bytes -> 2 rows (16 bytes + 2 bytes)
      const hexPreview =
        "47 45 54 20 2f 76 31 20 48 54 54 50 2f 31 2e 31 0d 0a";

      const rows = buildHexDumpRows(
        new Uint8Array([
          0x47, 0x45, 0x54, 0x20, 0x2f, 0x76, 0x31, 0x20, 0x48, 0x54, 0x54, 0x50,
          0x2f, 0x31, 0x2e, 0x31, 0x0d, 0x0a,
        ]),
      );
      expect(rows).toHaveLength(2);
      expect(rows[0].formattedLine).toBe(
        "00000000  47 45 54 20 2f 76 31 20  48 54 54 50 2f 31 2e 31  |GET /v1 HTTP/1.1|",
      );
      expect(rows[1].offset).toBe("00000010");
      expect(rows[1].ascii).toBe("..");

      render(<HexBodyView hexPreview={hexPreview} totalWireBytes={18} />);

      expect(screen.getByTestId("hex-row-0").textContent).toBe(
        "00000000  47 45 54 20 2f 76 31 20  48 54 54 50 2f 31 2e 31  |GET /v1 HTTP/1.1|",
      );
      expect(screen.getByTestId("hex-row-1").textContent).toContain("00000010");
      expect(screen.getByTestId("hex-row-1").textContent).toContain("0d 0a");
      expect(screen.getByTestId("hex-row-1").textContent).toContain("|..|");
    });

    it("auto-selects Hex mode for binary payloads and displays gzip compression ratio & decode error banners", () => {
      const binaryBody: BodySliceInfo = {
        total_wire_bytes: 1229, // ~1.2 KB
        captured_bytes: 1229,
        truncated: false,
        content_encoding: "gzip",
        decoded_bytes: 5530, // ~5.4 KB
        decode_error: null,
        preview_utf8: null,
        hex_preview: "47 45 54 20 2f 76 31 20 48 54 54 50 2f 31 2e 31",
        is_binary: true,
      };

      const { rerender } = render(
        <BodyViewer
          flowId={12}
          part="response"
          body={binaryBody}
          contentType="application/octet-stream"
        />,
      );

      // Hex mode selected automatically for non-image binary payload
      expect(screen.getByTestId("body-mode-hex").getAttribute("aria-selected")).toBe("true");
      expect(screen.getByTestId("hex-body-viewer")).toBeTruthy();

      // Compression badge displays wire -> decoded sizes
      expect(screen.getByTestId("body-compression-badge").textContent).toBe(
        "gzip · 1.2 KB wire → 5.4 KB decoded",
      );

      // Rerender with decode_error -> renders alert banner
      rerender(
        <BodyViewer
          flowId={12}
          part="response"
          body={{
            ...binaryBody,
            decode_error: "corrupt gzip header at byte 0",
          }}
          contentType="application/octet-stream"
        />,
      );

      const errBanner = screen.getByTestId("body-decode-error-banner");
      expect(errBanner.textContent).toContain("corrupt gzip header at byte 0");
    });

    it("renders ImageBodyView pointing to decoded netpanebody:// URL and pretty-formats XML/HTML", () => {
      const imgBody: BodySliceInfo = {
        total_wire_bytes: 4096,
        captured_bytes: 4096,
        truncated: false,
        content_encoding: null,
        preview_utf8: null,
        is_binary: true,
      };

      render(
        <BodyViewer
          flowId={9}
          part="response"
          body={imgBody}
          contentType="image/png"
        />,
      );

      // Preview tab selected automatically for image/* even when is_binary is true
      expect(screen.getByTestId("body-mode-preview").getAttribute("aria-selected")).toBe("true");
      const img = screen.getByTestId("image-body-preview") as HTMLImageElement;
      expect(img.getAttribute("src")).toBe("netpanebody://localhost/flow/9/response?decoded=true");

      // Direct ImageBodyView test
      cleanup();
      render(
        <ImageBodyView
          flowId={15}
          part="response"
          body={imgBody}
          contentType="image/webp"
        />,
      );
      expect(
        screen.getByTestId("image-body-preview").getAttribute("src"),
      ).toBe("netpanebody://localhost/flow/15/response?decoded=true");

      // XML/HTML formatter
      const formatted = formatXmlHtml("<root><user id=\"1\"><name>Ada</name></user></root>");
      expect(formatted).toBe('<root>\n  <user id="1">\n    <name>Ada</name>\n  </user>\n</root>');
    });
  });
});
