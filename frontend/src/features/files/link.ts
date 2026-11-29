import type { ShareCreated, ShareUrlScope } from "../../types/files";

export interface ShareReachabilityCopy {
  readonly label: string;
  readonly description: string;
}

/**
 * Exact user-facing reachability indicators for generated share links.
 * Kept aligned with backend/app/core/public_urls.py.
 */
export const SHARE_REACHABILITY_COPY: Readonly<Record<ShareUrlScope, ShareReachabilityCopy>> = {
  local: {
    label: "Local-only link",
    description:
      "This link points to this computer and will not work on another device. Configure PUBLIC_APP_URL before sharing.",
  },
  lan: {
    label: "Local-network link",
    description: "This link can normally be opened only by devices connected to the same network or VPN.",
  },
  public_https: {
    label: "Public HTTPS link",
    description:
      "This link can be opened from the internet while the CipherForge deployment is online and reachable.",
  },
};

const LOCAL_ONLY_HOST_SUFFIXES = [".localhost"];
const LAN_HOST_SUFFIXES = [".local", ".lan", ".home", ".internal", ".corp", ".home.arpa"];

function stripIpv6Brackets(hostname: string): string {
  return hostname.startsWith("[") && hostname.endsWith("]") ? hostname.slice(1, -1) : hostname;
}

function parseIpv4(hostname: string): readonly [number, number, number, number] | null {
  const parts = hostname.split(".");
  if (parts.length !== 4) return null;
  const nums: number[] = [];
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const n = Number(part);
    if (n < 0 || n > 255) return null;
    nums.push(n);
  }
  return [nums[0]!, nums[1]!, nums[2]!, nums[3]!];
}

function isLoopbackOrUnspecifiedHost(hostname: string): boolean {
  const host = stripIpv6Brackets(hostname.toLowerCase());
  if (host === "localhost" || LOCAL_ONLY_HOST_SUFFIXES.some((s) => host.endsWith(s))) return true;
  if (host === "::1" || host === "::" || host === "0:0:0:0:0:0:0:1" || host === "0:0:0:0:0:0:0:0") {
    return true;
  }
  const ipv4 = parseIpv4(host);
  if (ipv4 !== null) {
    return ipv4[0] === 127 || (ipv4[0] === 0 && ipv4[1] === 0 && ipv4[2] === 0 && ipv4[3] === 0);
  }
  // IPv4-mapped IPv6 loopback (::ffff:127.x.x.x or ::ffff:7f00:1)
  if (host.startsWith("::ffff:")) {
    const mapped = host.slice("::ffff:".length);
    if (mapped.startsWith("7f") || mapped.startsWith("127.")) return true;
  }
  return false;
}

function isPrivateOrLanHost(hostname: string): boolean {
  const host = stripIpv6Brackets(hostname.toLowerCase());
  if (LAN_HOST_SUFFIXES.some((s) => host.endsWith(s))) return true;
  const ipv4 = parseIpv4(host);
  if (ipv4 !== null) {
    const [a, b] = ipv4;
    if (a === 10) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 169 && b === 254) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    return false;
  }
  if (host.includes(":")) {
    const firstHextet = host.split(":")[0] ?? "";
    const value = Number.parseInt(firstHextet || "0", 16);
    if (!Number.isNaN(value)) {
      // Unique-local fc00::/7 or link-local fe80::/10
      if ((value & 0xfe00) === 0xfc00 || (value & 0xffc0) === 0xfe80) return true;
    }
    return false;
  }
  // Single-label hostnames (for example "frontend" or "cipherforge-lan") are internal/LAN names.
  return !host.includes(".");
}

/** Classifies a share URL as local-only, local-network, or public HTTPS. */
export function classifyShareUrl(rawUrl: string): ShareUrlScope {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return "local";
  }
  if (isLoopbackOrUnspecifiedHost(parsed.hostname)) return "local";
  if (isPrivateOrLanHost(parsed.hostname)) return "lan";
  if (parsed.protocol === "https:") return "public_https";
  return "lan";
}

/** Extracts `host` (lowercase hostname plus non-default port) from a URL, or empty string if invalid. */
export function extractShareUrlHost(rawUrl: string): string {
  try {
    return new URL(rawUrl).host;
  } catch {
    return "";
  }
}

/**
 * Joins a base URL (which may include a subpath such as `https://example.com/cipherforge`) with a
 * share path (`/share/<token>`), without double slashes and without letting the path redirect the
 * URL to another origin.
 */
export function buildShareLink(path: string, baseUrl: string = window.location.origin): string {
  const cleanBase = baseUrl.trim().replace(/\/+$/, "");
  const cleanPath = path.startsWith("/") ? path : `/${path}`;
  return `${cleanBase}${cleanPath}`;
}

export interface ResolvedShareLink {
  readonly url: string;
  readonly reachability: ShareUrlScope;
  readonly host: string;
}

/**
 * Validates and returns the canonical share URL issued by the backend. Never rewrites a valid
 * server-issued URL to `window.location.origin`.
 */
export function resolveShareLink(created: ShareCreated): ResolvedShareLink {
  const raw = created.url.trim();
  let parsed: URL;
  try {
    parsed = new URL(raw);
  } catch {
    throw new Error("The API returned an invalid share URL.");
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error("The API returned a share URL with an unsupported scheme.");
  }
  return {
    url: raw,
    reachability: created.reachability,
    host: created.host || parsed.host,
  };
}

/** Copies what is selected in `source` the old way, for pages where the clipboard API is not offered. */
function copySelection(source: HTMLInputElement | null): boolean {
  if (source === null) return false;
  source.focus();
  source.select();
  if (typeof document.execCommand !== "function") return false;
  try {
    return document.execCommand("copy");
  } catch {
    return false;
  }
}

/**
 * Puts `text` on the clipboard. The clipboard API needs a secure page and permission, so when it
 * is missing or refuses, the text in `source` is selected and copied the old way. When that fails
 * too the text stays selected, ready for the person to copy it themselves. Resolves to whether the
 * clipboard now holds the text.
 */
export async function copyText(text: string, source: HTMLInputElement | null): Promise<boolean> {
  if (typeof navigator !== "undefined" && typeof navigator.clipboard?.writeText === "function") {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch {
      // Refused or unavailable: fall back to selecting the text.
    }
  }
  return copySelection(source);
}
