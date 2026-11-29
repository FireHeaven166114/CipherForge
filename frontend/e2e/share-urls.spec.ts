import { execFileSync, spawn, type ChildProcess } from "node:child_process";
import { randomBytes } from "node:crypto";
import { createReadStream, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync } from "node:fs";
import {
  createServer as createHttpServer,
  request as httpRequest,
  type IncomingMessage,
  type OutgoingHttpHeaders,
  type Server as HttpServer,
  type ServerResponse,
} from "node:http";
import { createServer as createHttpsServer, type Server as HttpsServer } from "node:https";
import { connect as netConnect, createServer as createNetServer, type AddressInfo } from "node:net";
import { networkInterfaces, tmpdir } from "node:os";
import { extname, join, resolve, sep } from "node:path";

import { expect, test, type Browser, type BrowserContext, type Page } from "@playwright/test";

import type { ShareCreated } from "../src/types/files";
import { bytesOf, savedBytes, sha256, uniqueTag } from "./files-api";
import { must } from "./text";

/**
 * End-to-end verification of canonical share-link URL generation across all three deployment
 * topologies:
 *   - Scenario A: Local development (`PUBLIC_APP_URL=http://127.0.0.1:5173`)
 *   - Scenario B: LAN mode (externally bound `0.0.0.0` backend + frontend using LAN IPv4)
 *   - Scenario C: Production-style HTTPS behind a real TLS reverse proxy
 *                 (`PUBLIC_APP_URL=https://cipherforge.example.test`)
 *
 * Each scenario launches the real `app.main:create_app` backend against a freshly migrated
 * throwaway SQLite database and encrypted blob store, pairs it with an in-process reverse proxy
 * serving the built `frontend/dist`, exercises real browser clicks and downloads, and cleans up
 * every child process and temporary directory.
 */

const FRONTEND_DIR = resolve(import.meta.dirname, "..");
const BACKEND_DIR = resolve(FRONTEND_DIR, "..", "backend");
const DIST_DIR = resolve(FRONTEND_DIR, "dist");

const CONTENT_TYPES: Readonly<Record<string, string>> = {
  ".html": "text/html",
  ".js": "application/javascript",
  ".css": "text/css",
  ".svg": "image/svg+xml",
  ".woff2": "font/woff2",
  ".json": "application/json",
  ".png": "image/png",
  ".ico": "image/x-icon",
  ".txt": "text/plain",
};

const HIDDEN_BACKEND_HEADERS = ["x-content-type-options", "x-frame-options", "referrer-policy"];
const PROXIED_PATH = /^\/(?:api\/|health$|ready$)/;

function backendPython(): string {
  if (process.env.E2E_PYTHON) return process.env.E2E_PYTHON;
  for (const candidate of [
    resolve(BACKEND_DIR, ".venv", "Scripts", "python.exe"),
    resolve(BACKEND_DIR, ".venv", "bin", "python"),
  ]) {
    if (existsSync(candidate)) return candidate;
  }
  return "python";
}

function readNginxSecurityHeaders(): Record<string, string> {
  const config = readFileSync(resolve(FRONTEND_DIR, "nginx.conf"), "utf8");
  const headers: Record<string, string> = {};
  for (const match of config.matchAll(/^\s*add_header\s+([A-Za-z-]+)\s+"([^"]*)"\s+always;/gm)) {
    const [, name, value] = match;
    if (name && value !== undefined) headers[name.toLowerCase()] = value;
  }
  return headers;
}

const SECURITY_HEADERS = readNginxSecurityHeaders();

async function freePort(host = "127.0.0.1"): Promise<number> {
  return new Promise<number>((resolvePort, reject) => {
    const probe = createNetServer();
    probe.unref();
    probe.on("error", reject);
    probe.listen(0, host, () => {
      const address = probe.address() as AddressInfo | null;
      const port = address?.port ?? 0;
      probe.close(() => resolvePort(port));
    });
  });
}

function detectLocalLanIpv4(): string | null {
  const ifaces = networkInterfaces();
  for (const entries of Object.values(ifaces)) {
    if (!entries) continue;
    for (const entry of entries) {
      if (entry.family !== "IPv4" || entry.internal) continue;
      if (
        entry.address.startsWith("192.168.") ||
        entry.address.startsWith("10.") ||
        /^172\.(1[6-9]|2\d|3[01])\./.test(entry.address)
      ) {
        return entry.address;
      }
    }
  }
  return null;
}

interface SelfSignedCert {
  readonly cert: string;
  readonly key: string;
}

/** Generates an ephemeral self-signed X.509 certificate for a test domain using backend cryptography. */
function generateSelfSignedCert(hostname: string): SelfSignedCert {
  const script = [
    "import datetime, json, sys",
    "from cryptography import x509",
    "from cryptography.hazmat.primitives import hashes, serialization",
    "from cryptography.hazmat.primitives.asymmetric import rsa",
    "from cryptography.x509.oid import NameOID",
    "host = sys.argv[1]",
    "key = rsa.generate_private_key(public_exponent=65537, key_size=2048)",
    "now = datetime.datetime.now(datetime.timezone.utc)",
    "subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host)])",
    "cert = (x509.CertificateBuilder()",
    "  .subject_name(subject).issuer_name(issuer).public_key(key.public_key())",
    "  .serial_number(x509.random_serial_number())",
    "  .not_valid_before(now - datetime.timedelta(minutes=5))",
    "  .not_valid_after(now + datetime.timedelta(days=1))",
    "  .add_extension(x509.SubjectAlternativeName([x509.DNSName(host)]), critical=False)",
    "  .sign(key, hashes.SHA256()))",
    "print(json.dumps({",
    "  'cert': cert.public_bytes(serialization.Encoding.PEM).decode('ascii'),",
    "  'key': key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()).decode('ascii'),",
    "}))",
  ].join("\n");
  const raw = execFileSync(backendPython(), ["-c", script, hostname], {
    cwd: BACKEND_DIR,
    encoding: "utf8",
  });
  return JSON.parse(raw) as SelfSignedCert;
}

interface IsolatedBackend {
  readonly port: number;
  readonly dbPath: string;
  stop(): Promise<void>;
}

async function startIsolatedBackend(options: {
  readonly bindHost: string;
  readonly publicAppUrl: string;
  readonly internalApiUrl?: string;
  readonly corsOrigins?: string;
  readonly trustProxyHeaders?: boolean;
  readonly tag: string;
}): Promise<IsolatedBackend> {
  const port = await freePort("127.0.0.1");
  const workDir = mkdtempSync(join(tmpdir(), `cf-e2e-${options.tag}-`));
  const dbPath = join(workDir, "cipherforge.db");
  const blobsDir = join(workDir, "blobs");
  mkdirSync(blobsDir, { recursive: true });
  const databaseUrl = `sqlite+pysqlite:///${dbPath.replaceAll("\\", "/")}`;
  const masterKey = randomBytes(32).toString("base64url");

  const env: NodeJS.ProcessEnv = {
    ...process.env,
    PYTHONPATH: ".",
    PYTHONUNBUFFERED: "1",
    ENVIRONMENT: "development",
    AUTH_MODE: "dev",
    DEV_AUTH_ROLES: "SecurityAnalyst",
    LOG_FORMAT: "console",
    DATABASE_URL: databaseUrl,
    CIPHERFORGE_MASTER_KEY: masterKey,
    ENCRYPTED_FILE_STORAGE_PATH: blobsDir,
    PUBLIC_APP_URL: options.publicAppUrl,
    FILE_UPLOAD_RATE_LIMIT_PER_MINUTE: "600",
    SHARE_CREATE_RATE_LIMIT_PER_MINUTE: "600",
    SHARE_DOWNLOAD_RATE_LIMIT_PER_MINUTE: "600",
    ...(options.internalApiUrl ? { INTERNAL_API_URL: options.internalApiUrl } : {}),
    ...(options.corsOrigins ? { CORS_ORIGINS: options.corsOrigins } : {}),
    ...(options.trustProxyHeaders ? { TRUST_PROXY_HEADERS: "true" } : {}),
  };

  execFileSync(backendPython(), ["-m", "alembic", "upgrade", "head"], {
    cwd: BACKEND_DIR,
    env,
    stdio: "pipe",
  });

  const child: ChildProcess = spawn(
    backendPython(),
    [
      "-m",
      "uvicorn",
      "app.main:create_app",
      "--factory",
      "--host",
      options.bindHost,
      "--port",
      String(port),
    ],
    {
      cwd: BACKEND_DIR,
      env,
      stdio: "pipe",
    },
  );

  let stderr = "";
  child.stderr?.on("data", (chunk: Buffer) => {
    stderr += chunk.toString("utf8");
  });

  const readyUrl = `http://127.0.0.1:${port}/ready`;
  const deadline = Date.now() + 30_000;
  let ready = false;
  while (Date.now() < deadline) {
    if (child.exitCode !== null) {
      rmSync(workDir, { recursive: true, force: true });
      throw new Error(`Backend exited early (${child.exitCode}): ${stderr}`);
    }
    try {
      const response = await fetch(readyUrl);
      if (response.ok) {
        ready = true;
        break;
      }
    } catch {
      // Backend still starting up.
    }
    await new Promise((r) => setTimeout(r, 150));
  }
  if (!ready) {
    child.kill();
    rmSync(workDir, { recursive: true, force: true });
    throw new Error(`Timed out waiting for backend on port ${port}: ${stderr}`);
  }

  return {
    port,
    dbPath,
    async stop() {
      if (child.exitCode === null) {
        child.kill();
        await new Promise<void>((resolveExit) => {
          const timer = setTimeout(resolveExit, 3_000);
          child.once("exit", () => {
            clearTimeout(timer);
            resolveExit();
          });
        });
      }
      try {
        rmSync(workDir, { recursive: true, force: true });
      } catch {
        // Best-effort cleanup of temp directory.
      }
    },
  };
}

function resolveDistFile(pathname: string): string | null {
  let decoded: string;
  try {
    decoded = decodeURIComponent(pathname);
  } catch {
    return null;
  }
  if (decoded.includes("\0")) return null;
  const candidate = resolve(join(DIST_DIR, decoded));
  if (candidate !== DIST_DIR && !candidate.startsWith(DIST_DIR + sep)) return null;
  try {
    return statSync(candidate).isFile() ? candidate : null;
  } catch {
    return null;
  }
}

interface ReverseProxyHandle {
  readonly port: number;
  close(): Promise<void>;
}

/**
 * In-process reverse proxy that serves the real `frontend/dist` build and forwards `/api/*`,
 * `/health`, and `/ready` to the isolated backend. Supports plain HTTP (dev/LAN) or real TLS
 * termination with forwarded HTTPS headers and HSTS (production-style test).
 */
async function startReverseProxy(options: {
  readonly bindHost: string;
  readonly port?: number;
  readonly apiPort: number;
  readonly tls?: SelfSignedCert;
  readonly forwardedHost?: string;
}): Promise<ReverseProxyHandle> {
  const extraHeaders: OutgoingHttpHeaders = options.tls
    ? { ...SECURITY_HEADERS, "strict-transport-security": "max-age=63072000; includeSubDomains" }
    : { ...SECURITY_HEADERS };

  const handler = (request: IncomingMessage, response: ServerResponse): void => {
    const { pathname } = new URL(request.url ?? "/", "http://localhost");
    if (PROXIED_PATH.test(pathname)) {
      const forwardedHeaders: OutgoingHttpHeaders = {
        ...request.headers,
        connection: "close",
        "x-forwarded-proto": options.tls ? "https" : "http",
        ...(options.forwardedHost ? { "x-forwarded-host": options.forwardedHost } : {}),
      };
      const upstream = httpRequest(
        {
          hostname: "127.0.0.1",
          port: options.apiPort,
          method: request.method,
          path: request.url,
          headers: forwardedHeaders,
        },
        (reply) => {
          const replyHeaders = { ...reply.headers };
          for (const name of HIDDEN_BACKEND_HEADERS) delete replyHeaders[name];
          response.writeHead(reply.statusCode ?? 502, { ...replyHeaders, ...extraHeaders });
          reply.pipe(response);
        },
      );
      upstream.on("error", () => {
        if (!response.headersSent) {
          response.writeHead(502, { "content-type": "text/plain", ...extraHeaders });
          response.end("Bad gateway");
        } else {
          response.destroy();
        }
      });
      request.pipe(upstream);
      return;
    }

    const file = resolveDistFile(pathname) ?? (pathname.startsWith("/assets/") ? null : resolveDistFile("/index.html"));
    if (!file) {
      response.writeHead(404, { "content-type": "text/plain", ...extraHeaders });
      response.end("Not found");
      return;
    }
    response.writeHead(200, {
      "content-type": CONTENT_TYPES[extname(file)] ?? "application/octet-stream",
      "content-length": statSync(file).size,
      "cache-control": "no-cache",
      ...extraHeaders,
    });
    if (request.method === "HEAD") {
      response.end();
      return;
    }
    createReadStream(file).pipe(response);
  };

  const server: HttpServer | HttpsServer = options.tls
    ? createHttpsServer({ key: options.tls.key, cert: options.tls.cert }, handler)
    : createHttpServer(handler);

  const port = await new Promise<number>((resolvePort, reject) => {
    server.on("error", reject);
    server.listen(options.port ?? 0, options.bindHost, () => {
      const address = server.address() as AddressInfo | null;
      resolvePort(must(address?.port, "proxy listening port"));
    });
  });

  return {
    port,
    close: () => new Promise<void>((done) => server.close(() => done())),
  };
}

/**
 * Minimal local HTTP CONNECT tunnel so Playwright can navigate to
 * `https://cipherforge.example.test/...` without editing `/etc/hosts` or requiring admin rights.
 */
async function startConnectForwardProxy(targetHostname: string, targetPort: number): Promise<ReverseProxyHandle> {
  const server = createHttpServer((_req, res) => {
    res.writeHead(405);
    res.end("CONNECT only");
  });

  server.on("connect", (req, clientSocket, head) => {
    const [host] = (req.url ?? "").split(":");
    if (host?.toLowerCase() !== targetHostname.toLowerCase()) {
      clientSocket.write("HTTP/1.1 403 Forbidden\r\n\r\n");
      clientSocket.destroy();
      return;
    }
    const upstream = netConnect(targetPort, "127.0.0.1", () => {
      clientSocket.write("HTTP/1.1 200 Connection Established\r\n\r\n");
      if (head.length > 0) upstream.write(head);
      upstream.pipe(clientSocket);
      clientSocket.pipe(upstream);
    });
    upstream.on("error", () => clientSocket.destroy());
    clientSocket.on("error", () => upstream.destroy());
  });

  const port = await new Promise<number>((resolvePort, reject) => {
    server.on("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const address = server.address() as AddressInfo | null;
      resolvePort(must(address?.port, "connect proxy listening port"));
    });
  });

  return {
    port,
    close: () => new Promise<void>((done) => server.close(() => done())),
  };
}

/** Uploads a file and opens its detail view in `/files`, then creates a share link through the UI. */
async function uploadAndCreateShareViaUi(
  page: Page,
  options: {
    readonly baseUrl: string;
    readonly fileName: string;
    readonly payload: Buffer;
    readonly password?: string;
    readonly maxDownloads?: string;
  },
): Promise<{ readonly link: string; readonly regionText: string }> {
  await page.goto(`${options.baseUrl}/files`);
  await expect(page.getByRole("heading", { level: 1 })).toBeVisible();

  const chooserPromise = page.waitForEvent("filechooser");
  await page.getByText("choose a file", { exact: true }).click();
  await (await chooserPromise).setFiles({
    name: options.fileName,
    mimeType: "application/octet-stream",
    buffer: options.payload,
  });
  await page.getByRole("button", { name: "Encrypt and upload" }).click();
  await expect(page.getByRole("status").filter({ hasText: "is encrypted and stored" })).toBeVisible();

  await page.getByRole("link", { name: options.fileName, exact: true }).click();
  const form = page.getByRole("form", { name: "Create a share link" });
  await expect(form).toBeVisible();

  if (options.maxDownloads !== undefined) {
    await form.getByLabel("Maximum downloads").fill(options.maxDownloads);
  }
  if (options.password !== undefined) {
    await form.getByLabel("Password (optional)").fill(options.password);
  }
  await form.getByRole("button", { name: "Create link" }).click();

  const region = page.getByRole("region", { name: "Your new share link" });
  await expect(region).toBeVisible();
  const link = await region.getByRole("textbox", { name: "Share link", exact: true }).inputValue();
  const regionText = (await region.textContent()) ?? "";
  return { link, regionText };
}

/** Backdates a share in a throwaway SQLite DB so the backend evaluates it as genuinely expired. */
async function expireShareInDb(dbPath: string, shareId: string): Promise<void> {
  const { DatabaseSync } = await import("node:sqlite");
  const db = new DatabaseSync(dbPath);
  try {
    db.exec("PRAGMA busy_timeout = 5000");
    const stmt = db.prepare("UPDATE file_shares SET created_at = ?, expires_at = ? WHERE id = ?");
    let changed = Number(stmt.run("2000-01-01 00:00:00.000000", "2000-01-02 00:00:00.000000", shareId.replaceAll("-", "")).changes);
    if (changed === 0) {
      changed = Number(stmt.run("2000-01-01 00:00:00.000000", "2000-01-02 00:00:00.000000", shareId).changes);
    }
    expect(changed).toBe(1);
  } finally {
    db.close();
  }
}

async function downloadFromSharePage(page: Page, shareUrl: string, password?: string): Promise<Buffer> {
  await page.goto(shareUrl);
  if (password !== undefined) {
    await page.getByLabel("Password").fill(password);
  }
  const downloadPromise = page.waitForEvent("download");
  await page.getByRole("button", { name: "Download", exact: true }).click();
  const download = await downloadPromise;
  return savedBytes(download);
}

test.describe("Canonical share-link URL generation across deployment modes", () => {
  test.setTimeout(90_000);

  test("Scenario A: Local development emits PUBLIC_APP_URL (http://127.0.0.1:5173) and displays the local-only warning", async ({
    browser,
  }) => {
    const tag = uniqueTag();
    const configuredPublicUrl = "http://127.0.0.1:5173";
    const backend = await startIsolatedBackend({
      bindHost: "127.0.0.1",
      publicAppUrl: configuredPublicUrl,
      tag: `local-${tag}`,
    });
    const proxy = await startReverseProxy({
      bindHost: "127.0.0.1",
      apiPort: backend.port,
    });
    const context = await browser.newContext();
    try {
      const page = await context.newPage();
      const payload = bytesOf(`local-${tag}`, 2048);
      const { link, regionText } = await uploadAndCreateShareViaUi(page, {
        baseUrl: `http://127.0.0.1:${proxy.port}`,
        fileName: `local-${tag}.bin`,
        payload,
      });

      expect(link.startsWith(`${configuredPublicUrl}/share/`)).toBe(true);
      expect(regionText).toContain("Local-only link");
      expect(regionText).toContain(
        "This link points to this computer and will not work on another device. Configure PUBLIC_APP_URL before sharing.",
      );
      expect(regionText).toContain("127.0.0.1:5173");

      // Also verify opening the share route on the active local proxy downloads byte-for-byte.
      const sharePath = new URL(link).pathname;
      const visitorContext = await browser.newContext({ acceptDownloads: true });
      try {
        const visitorPage = await visitorContext.newPage();
        const downloaded = await downloadFromSharePage(
          visitorPage,
          `http://127.0.0.1:${proxy.port}${sharePath}`,
        );
        expect(sha256(downloaded)).toBe(sha256(payload));
      } finally {
        await visitorContext.close();
      }
    } finally {
      await context.close();
      await proxy.close();
      await backend.stop();
    }
  });

  test("Scenario B: LAN mode emits the configured LAN origin, labels it local-network, and serves a second browser client", async ({
    browser,
  }) => {
    const tag = uniqueTag();
    const detectedLanIp = detectLocalLanIpv4();
    const lanHost = detectedLanIp ?? "192.168.56.10";
    const lanWebPort = await freePort("0.0.0.0");
    const lanPublicUrl = `http://${lanHost}:${lanWebPort}`;

    const lanBackend = await startIsolatedBackend({
      bindHost: "0.0.0.0",
      publicAppUrl: lanPublicUrl,
      internalApiUrl: "http://127.0.0.1:8000",
      tag: `lan-${tag}`,
    });
    const lanProxy = await startReverseProxy({
      bindHost: "0.0.0.0",
      port: lanWebPort,
      apiPort: lanBackend.port,
    });

    const ownerContext = await browser.newContext();
    try {
      const ownerPage = await ownerContext.newPage();
      const payload = bytesOf(`lan-${tag}`, 4096);
      const password = `LanPass-${tag}`;
      const ownerBaseUrl = detectedLanIp ? lanPublicUrl : `http://127.0.0.1:${lanProxy.port}`;

      const { link, regionText } = await uploadAndCreateShareViaUi(ownerPage, {
        baseUrl: ownerBaseUrl,
        fileName: `lan-${tag}.bin`,
        payload,
        password,
      });

      expect(link.startsWith(`${lanPublicUrl}/share/`)).toBe(true);
      expect(link).not.toContain("localhost");
      expect(link).not.toContain("127.0.0.1");
      expect(link).not.toContain("0.0.0.0");
      expect(regionText).toContain("Local-network link");
      expect(regionText).toContain(
        "This link can normally be opened only by devices connected to the same network or VPN.",
      );
      expect(regionText).toContain(`${lanHost}:${lanProxy.port}`);

      // Verify reachability from a completely separate clean browser context over the LAN address
      // when this machine has a real non-loopback LAN IPv4 address.
      const visitorContext = await browser.newContext({ acceptDownloads: true });
      try {
        const visitorPage = await visitorContext.newPage();
        const visitorUrl = detectedLanIp
          ? link
          : `http://127.0.0.1:${lanProxy.port}${new URL(link).pathname}`;
        const downloaded = await downloadFromSharePage(visitorPage, visitorUrl, password);
        expect(sha256(downloaded)).toBe(sha256(payload));
      } finally {
        await visitorContext.close();
      }
    } finally {
      await ownerContext.close();
      await lanProxy.close();
      await lanBackend.stop();
    }
  });

  test("Scenario C: Production-style HTTPS behind TLS proxy emits https://cipherforge.example.test, resists Host poisoning, verifies SHA-256, and enforces controls", async ({
    browser,
  }) => {
    const tag = uniqueTag();
    const publicHost = "cipherforge.example.test";
    const publicOrigin = `https://${publicHost}`;
    const cert = generateSelfSignedCert(publicHost);

    const backend = await startIsolatedBackend({
      bindHost: "127.0.0.1",
      publicAppUrl: publicOrigin,
      internalApiUrl: "http://backend:8000",
      corsOrigins: publicOrigin,
      trustProxyHeaders: true,
      tag: `prod-${tag}`,
    });
    const tlsProxy = await startReverseProxy({
      bindHost: "127.0.0.1",
      apiPort: backend.port,
      tls: cert,
      forwardedHost: publicHost,
    });
    const connectProxy = await startConnectForwardProxy(publicHost, tlsProxy.port);

    const makeTlsContext = async (extra: Parameters<Browser["newContext"]>[0] = {}): Promise<BrowserContext> =>
      browser.newContext({
        ignoreHTTPSErrors: true,
        proxy: { server: `http://127.0.0.1:${connectProxy.port}` },
        ...extra,
      });

    const ownerContext = await makeTlsContext();
    try {
      const ownerPage = await ownerContext.newPage();
      const payload = bytesOf(`prod-${tag}`, 8192);
      const expectedSha256 = sha256(payload);
      const password = `ProdPass-${tag}!`;
      const fileName = `prod-${tag}.bin`;

      // 1-4. Upload and create share via HTTPS console; verify public HTTPS URL and UI badge.
      const { link, regionText } = await uploadAndCreateShareViaUi(ownerPage, {
        baseUrl: publicOrigin,
        fileName,
        payload,
        password,
        maxDownloads: "2",
      });

      expect(link.startsWith(`${publicOrigin}/share/`)).toBe(true);
      expect(link.startsWith("http://")).toBe(false);
      expect(link).not.toContain("127.0.0.1");
      expect(link).not.toContain("localhost");
      expect(link).not.toContain(String(backend.port));
      expect(regionText).toContain("Public HTTPS link");
      expect(regionText).toContain(
        "This link can be opened from the internet while the CipherForge deployment is online and reachable.",
      );
      expect(regionText).toContain(publicHost);

      // 5-6. Direct request with malicious Host + X-Forwarded-Host + X-Forwarded-Proto: http
      // cannot downgrade HTTPS or poison the generated URL.
      const filesRes = await fetch(`http://127.0.0.1:${backend.port}/api/v1/files`);
      const filesJson = (await filesRes.json()) as { items: { id: string; name: string }[] };
      const uploaded = must(
        filesJson.items.find((f) => f.name === fileName),
        "uploaded file record",
      );

      const poisonedShare = await new Promise<ShareCreated>((resolveReq, rejectReq) => {
        const body = JSON.stringify({ expires_in_hours: 24, max_downloads: 1 });
        const req = httpRequest(
          {
            hostname: "127.0.0.1",
            port: backend.port,
            method: "POST",
            path: `/api/v1/files/${uploaded.id}/shares`,
            headers: {
              host: "evil.attacker.example",
              "x-forwarded-host": "evil.attacker.example",
              "x-forwarded-proto": "http",
              "content-type": "application/json",
              "content-length": Buffer.byteLength(body),
            },
          },
          (res) => {
            let data = "";
            res.on("data", (chunk: Buffer) => {
              data += chunk.toString("utf8");
            });
            res.on("end", () => {
              if (res.statusCode !== 201) {
                rejectReq(new Error(`Expected 201, got ${res.statusCode}: ${data}`));
                return;
              }
              resolveReq(JSON.parse(data) as ShareCreated);
            });
          },
        );
        req.on("error", rejectReq);
        req.write(body);
        req.end();
      });
      expect(poisonedShare.url).toBe(`${publicOrigin}/share/${poisonedShare.token}`);
      expect(poisonedShare.reachability).toBe("public_https");
      expect(poisonedShare.host).toBe(publicHost);

      // 7-10. Clean browser context opens https://cipherforge.example.test/share/<token>,
      // rejects wrong password, accepts right password, downloads file, SHA-256 matches.
      const visitorContext = await makeTlsContext({ acceptDownloads: true });
      try {
        const visitorPage = await visitorContext.newPage();
        await visitorPage.goto(link);
        await visitorPage.getByLabel("Password").fill("wrong-password-123");
        await visitorPage.getByRole("button", { name: "Download", exact: true }).click();
        await expect(visitorPage.getByRole("alert")).toBeVisible();

        await visitorPage.getByLabel("Password").fill(password);
        const dl1Promise = visitorPage.waitForEvent("download");
        await visitorPage.getByRole("button", { name: "Download", exact: true }).click();
        const dl1Bytes = await savedBytes(await dl1Promise);
        expect(sha256(dl1Bytes)).toBe(expectedSha256);

        // 11a. Second download reaches max_downloads=2; reloading reports limit reached.
        const dl2Bytes = await downloadFromSharePage(visitorPage, link, password);
        expect(sha256(dl2Bytes)).toBe(expectedSha256);

        await visitorPage.goto(link);
        await expect(visitorPage.getByText("This link has reached its download limit")).toBeVisible();

        // 11b. Revocation enforcement.
        const revokeRes = await fetch(
          `http://127.0.0.1:${backend.port}/api/v1/files/${uploaded.id}/shares/${poisonedShare.share.id}/revoke`,
          { method: "POST" },
        );
        expect(revokeRes.ok).toBe(true);
        await visitorPage.goto(poisonedShare.url);
        await expect(visitorPage.getByText("This link has been revoked")).toBeVisible();

        // 11c. Expiration enforcement.
        const expCreate = await fetch(
          `http://127.0.0.1:${backend.port}/api/v1/files/${uploaded.id}/shares`,
          {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify({ expires_in_hours: 1, max_downloads: 1 }),
          },
        );
        expect(expCreate.status).toBe(201);
        const expShare = (await expCreate.json()) as ShareCreated;
        await expireShareInDb(backend.dbPath, expShare.share.id);

        await visitorPage.goto(expShare.url);
        await expect(visitorPage.getByText("This link has expired")).toBeVisible();
      } finally {
        await visitorContext.close();
      }
    } finally {
      await ownerContext.close();
      await connectProxy.close();
      await tlsProxy.close();
      await backend.stop();
    }
  });
});
