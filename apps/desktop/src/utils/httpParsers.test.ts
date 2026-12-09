import { describe, expect, it } from "vitest";
import { getFlowBodyUrl } from "../api/netpaneClient";
import {
  extractClientIp,
  parseQueryParams,
  parseRequestCookies,
  parseResponseSetCookies,
  tryPrettyPrintJson,
} from "./httpParsers";

describe("extractClientIp", () => {
  it("strips ephemeral ports from IPv4 and bracketed IPv6 addresses", () => {
    expect(extractClientIp("127.0.0.1:54321")).toBe("127.0.0.1");
    expect(extractClientIp("192.168.1.42:60112")).toBe("192.168.1.42");
    expect(extractClientIp("[::1]:54321")).toBe("::1");
    expect(extractClientIp("[2001:db8::42]:44321")).toBe("2001:db8::42");
    expect(extractClientIp("::1")).toBe("::1");
    expect(extractClientIp("127.0.0.1")).toBe("127.0.0.1");
    expect(extractClientIp("")).toBe("unknown");
  });
});

describe("parseQueryParams", () => {
  it("parses query parameters preserving duplicate keys and decoding values", () => {
    const params = parseQueryParams(
      "/v1/search?q=hello+world&tag=ios&tag=mobile&empty=&token=a%3Db#results",
    );
    expect(params).toEqual([
      { key: "q", value: "hello world" },
      { key: "tag", value: "ios" },
      { key: "tag", value: "mobile" },
      { key: "empty", value: "" },
      { key: "token", value: "a=b" },
    ]);
  });

  it("returns an empty array when path has no query string", () => {
    expect(parseQueryParams("/v1/health")).toEqual([]);
    expect(parseQueryParams("")).toEqual([]);
  });
});

describe("parseRequestCookies", () => {
  it("parses multiple Cookie headers and preserves '=' inside base64 values", () => {
    const headers: [string, string][] = [
      ["Host", "api.example.com"],
      ["Cookie", "session=eyJ1c2VyIjoxfQ==; theme=dark"],
      ["cookie", "locale=en-US; duplicate=1; duplicate=2"],
    ];

    expect(parseRequestCookies(headers)).toEqual([
      { name: "session", value: "eyJ1c2VyIjoxfQ==" },
      { name: "theme", value: "dark" },
      { name: "locale", value: "en-US" },
      { name: "duplicate", value: "1" },
      { name: "duplicate", value: "2" },
    ]);
  });

  it("parses bare-flag cookies with parity to Rust parse_cookie_header and skips empty-name tokens", () => {
    const headers: [string, string][] = [
      ["Cookie", "sid=1; HttpOnlyFlag; =orphan; empty="],
    ];
    expect(parseRequestCookies(headers)).toEqual([
      { name: "sid", value: "1" },
      { name: "HttpOnlyFlag", value: "" },
      { name: "empty", value: "" },
    ]);
  });
});

describe("parseResponseSetCookies", () => {
  it("parses multiple duplicate Set-Cookie headers with RFC 6265 attributes", () => {
    const headers: [string, string][] = [
      ["Content-Type", "application/json"],
      [
        "Set-Cookie",
        "sid=abc=123; Domain=.netpane.dev; Path=/; Max-Age=3600; HttpOnly; Secure; SameSite=Lax",
      ],
      [
        "set-cookie",
        "prefs=compact; Path=/app; Expires=Wed, 09 Dec 2026 10:00:00 GMT; SameSite=Strict",
      ],
    ];

    const parsed = parseResponseSetCookies(headers);
    expect(parsed).toHaveLength(2);
    expect(parsed[0]).toMatchObject({
      name: "sid",
      value: "abc=123",
      domain: ".netpane.dev",
      path: "/",
      maxAge: "3600",
      httpOnly: true,
      secure: true,
      sameSite: "Lax",
    });
    expect(parsed[1]).toMatchObject({
      name: "prefs",
      value: "compact",
      domain: null,
      path: "/app",
      expires: "Wed, 09 Dec 2026 10:00:00 GMT",
      httpOnly: false,
      secure: false,
      sameSite: "Strict",
    });
  });
});

describe("tryPrettyPrintJson & getFlowBodyUrl", () => {
  it("pretty-prints valid JSON when content-type includes json", () => {
    const res = tryPrettyPrintJson('{"ok":true,"n":2}', "application/problem+json; charset=utf-8");
    expect(res.isJson).toBe(true);
    expect(res.formatted).toBe('{\n  "ok": true,\n  "n": 2\n}');

    expect(tryPrettyPrintJson('{"ok":true}', "text/plain").isJson).toBe(false);
    expect(tryPrettyPrintJson("{broken", "application/json").isJson).toBe(false);
  });

  it("formats netpanebody:// stream URLs accurately", () => {
    expect(getFlowBodyUrl(42, "request")).toBe("netpanebody://localhost/flow/42/request?decoded=true");
    expect(getFlowBodyUrl(42, "response")).toBe("netpanebody://localhost/flow/42/response?decoded=true");
    expect(getFlowBodyUrl(42, "request", false)).toBe("netpanebody://localhost/flow/42/request");
    expect(getFlowBodyUrl(42, "response", false)).toBe("netpanebody://localhost/flow/42/response");
  });
});
