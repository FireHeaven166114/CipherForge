import { afterEach, describe, expect, it, vi } from "vitest";

import { makeShareCreated, removeClipboardStubs, stubClipboard, stubExecCommand } from "../../test/filesFixtures";
import {
  SHARE_REACHABILITY_COPY,
  buildShareLink,
  classifyShareUrl,
  copyText,
  extractShareUrlHost,
  resolveShareLink,
} from "./link";

describe("classifyShareUrl", () => {
  it("classifies loopback and unspecified hosts as local", () => {
    for (const url of [
      "http://127.0.0.1:5173/share/abc",
      "http://localhost:5173/share/abc",
      "https://localhost/share/abc",
      "http://app.localhost:5173/share/abc",
      "http://[::1]:5173/share/abc",
      "http://0.0.0.0:5173/share/abc",
      "not-a-url",
    ]) {
      expect(classifyShareUrl(url), url).toBe("local");
    }
  });

  it("classifies RFC1918, CGNAT, link-local, .local/.lan/.internal, single-label, and public HTTP hosts as lan", () => {
    for (const url of [
      "http://192.168.1.25:5173/share/abc",
      "http://10.0.0.15:8080/share/abc",
      "http://172.16.4.9:5173/share/abc",
      "http://100.64.1.2:5173/share/abc",
      "http://169.254.1.10/share/abc",
      "http://workstation.local:5173/share/abc",
      "https://cipherforge.lan/share/abc",
      "https://vault.internal/share/abc",
      "http://frontend:5173/share/abc",
      "http://cipherforge.example.com/share/abc",
    ]) {
      expect(classifyShareUrl(url), url).toBe("lan");
    }
  });

  it("classifies public HTTPS domains (including subpaths and ports) as public_https", () => {
    for (const url of [
      "https://cipherforge.example.com/share/abc",
      "https://cipherforge.example.com:8443/app/share/abc",
      "https://vault.security.example.org/share/abc",
    ]) {
      expect(classifyShareUrl(url), url).toBe("public_https");
    }
  });
});

describe("extractShareUrlHost", () => {
  it("extracts host with non-default port and strips default ports", () => {
    expect(extractShareUrlHost("https://cipherforge.example.com:443/share/abc")).toBe("cipherforge.example.com");
    expect(extractShareUrlHost("http://192.168.1.25:5173/share/abc")).toBe("192.168.1.25:5173");
    expect(extractShareUrlHost("not-a-url")).toBe("");
  });
});

describe("buildShareLink", () => {
  it("joins base URL and path without trailing-slash duplication and preserves subpath prefixes", () => {
    expect(buildShareLink("/share/abc", "https://cipherforge.example")).toBe("https://cipherforge.example/share/abc");
    expect(buildShareLink("/share/abc", "https://cipherforge.example/")).toBe("https://cipherforge.example/share/abc");
    expect(buildShareLink("/share/abc", "https://cipherforge.example/cipherforge/")).toBe(
      "https://cipherforge.example/cipherforge/share/abc",
    );
    expect(buildShareLink("/share/abc")).toBe(`${window.location.origin}/share/abc`);
  });

  it("adds the slash a path is missing", () => {
    expect(buildShareLink("share/abc", "https://cipherforge.example")).toBe("https://cipherforge.example/share/abc");
  });

  it("cannot be pointed at another site, however odd the path", () => {
    expect(buildShareLink("//evil.example/x", "https://cipherforge.example").startsWith("https://cipherforge.example/")).toBe(
      true,
    );
    expect(buildShareLink("https://evil.example/x", "https://cipherforge.example")).toBe(
      "https://cipherforge.example/https://evil.example/x",
    );
  });
});

describe("resolveShareLink", () => {
  it("preserves the canonical server-issued URL instead of rewriting to window.location.origin", () => {
    const created = makeShareCreated({
      url: "https://cipherforge.example.com/share/abc123",
      reachability: "public_https",
      host: "cipherforge.example.com",
    });

    expect(resolveShareLink(created)).toEqual({
      url: "https://cipherforge.example.com/share/abc123",
      reachability: "public_https",
      host: "cipherforge.example.com",
    });
    expect(SHARE_REACHABILITY_COPY.local.label).toBe("Local-only link");
    expect(SHARE_REACHABILITY_COPY.lan.label).toBe("Local-network link");
    expect(SHARE_REACHABILITY_COPY.public_https.label).toBe("Public HTTPS link");
  });

  it("extracts host from url when host is empty and rejects non-http(s) or malformed URLs", () => {
    expect(
      resolveShareLink(
        makeShareCreated({
          url: "http://192.168.1.50:5173/share/abc123",
          reachability: "lan",
          host: "",
        }),
      ),
    ).toEqual({
      url: "http://192.168.1.50:5173/share/abc123",
      reachability: "lan",
      host: "192.168.1.50:5173",
    });

    expect(() => resolveShareLink(makeShareCreated({ url: "javascript:alert(1)" }))).toThrow(/unsupported scheme/i);
    expect(() => resolveShareLink(makeShareCreated({ url: "not a url" }))).toThrow(/invalid share URL/i);
  });
});

describe("copyText", () => {
  afterEach(() => {
    removeClipboardStubs();
  });

  function input(value = "link") {
    const element = document.createElement("input");
    element.value = value;
    document.body.append(element);
    return element;
  }

  it("uses the clipboard API when the page has it", async () => {
    const writeText = stubClipboard();
    const execCommand = stubExecCommand();

    await expect(copyText("https://x.example/share/t", input())).resolves.toBe(true);

    expect(writeText).toHaveBeenCalledWith("https://x.example/share/t");
    expect(execCommand).not.toHaveBeenCalled();
  });

  it("selects the text and copies it the old way when the clipboard API refuses", async () => {
    stubClipboard(() => Promise.reject(new Error("denied")));
    const execCommand = stubExecCommand(true);
    const source = input("secret-link");
    const select = vi.spyOn(source, "select");

    await expect(copyText("secret-link", source)).resolves.toBe(true);

    expect(select).toHaveBeenCalled();
    expect(execCommand).toHaveBeenCalledWith("copy");
    expect(source).toHaveFocus();
  });

  it("uses the old way when there is no clipboard API", async () => {
    const execCommand = stubExecCommand(true);
    await expect(copyText("text", input())).resolves.toBe(true);
    expect(execCommand).toHaveBeenCalledWith("copy");
  });

  it("reports failure, leaving the text selected, when nothing could copy it", async () => {
    const source = input("secret-link");
    const select = vi.spyOn(source, "select");

    await expect(copyText("secret-link", source)).resolves.toBe(false);
    expect(select).toHaveBeenCalled();

    stubExecCommand(false);
    await expect(copyText("secret-link", source)).resolves.toBe(false);
  });

  it("reports failure when the old way throws or there is no input to select", async () => {
    const execCommand = stubExecCommand();
    execCommand.mockImplementation(() => {
      throw new Error("not allowed");
    });

    await expect(copyText("text", input())).resolves.toBe(false);
    await expect(copyText("text", null)).resolves.toBe(false);
  });
});
