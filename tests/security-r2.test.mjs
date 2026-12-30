import test from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs";
import net from "node:net";
import path from "node:path";

const ROOT = path.resolve(import.meta.dirname, "..");

function findBinary() {
  if (process.env.BLOODTEST_BIN && fs.existsSync(process.env.BLOODTEST_BIN)) {
    return process.env.BLOODTEST_BIN;
  }
  const candidates = [
    path.join(ROOT, "target", "bloodtest.new.exe"),
    path.join(ROOT, "target", "bloodtest.exe"),
    path.join(ROOT, "target", "bloodtest"),
  ];
  for (const c of candidates) {
    if (fs.existsSync(c)) return c;
  }
  throw new Error(`BloodTest binary not found. Checked: ${candidates.join(", ")}`);
}

function getFreePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.listen(0, "127.0.0.1", () => {
      const port = srv.address().port;
      srv.close((err) => (err ? reject(err) : resolve(port)));
    });
    srv.on("error", reject);
  });
}

function startUiWithToken(bin, port, maxReqs = 40) {
  return new Promise((resolve, reject) => {
    const proc = spawn(bin, ["ui", "--demo", "--port", String(port), "--max-requests", String(maxReqs)], {
      cwd: ROOT,
      stdio: ["ignore", "pipe", "pipe"],
    });
    let out = "";
    const timer = setTimeout(() => {
      proc.kill();
      reject(new Error(`Timed out waiting for startup token URL. Output so far: ${out}`));
    }, 8000);
    proc.stdout.on("data", (d) => {
      out += d.toString("utf8");
      const m = out.match(/http:\/\/127\.0\.0\.1:\d+\/\?token=([0-9a-f]{64})/i);
      if (m) {
        clearTimeout(timer);
        resolve({ proc, token: m[1] });
      }
    });
    proc.on("error", (err) => {
      clearTimeout(timer);
      reject(err);
    });
    proc.on("exit", (code) => {
      if (!out.includes("?token=")) {
        clearTimeout(timer);
        reject(new Error(`Server exited early (${code}). Output: ${out}`));
      }
    });
  });
}

function rawRequest(port, rawHttp, timeoutMs = 5000) {
  return new Promise((resolve, reject) => {
    const sock = net.connect(port, "127.0.0.1", () => {
      sock.write(rawHttp);
    });
    sock.setTimeout(timeoutMs, () => {
      sock.destroy();
      reject(new Error("rawRequest timed out"));
    });
    let data = "";
    sock.on("data", (chunk) => {
      data += chunk.toString("utf8");
    });
    sock.on("end", () => resolve(data));
    sock.on("error", reject);
  });
}

test("R2: localhost server blocks wrong Host, DNS rebinding, missing token, cross-site POST, GET /api/scan, >16KB header, and silent clients", async () => {
  const bin = findBinary();
  const port = await getFreePort();
  const { proc, token } = await startUiWithToken(bin, port, 50);

  try {
    // 1. Wrong Host header -> 403 Forbidden
    const rWrongHost = await rawRequest(port, `GET /api/vulns HTTP/1.1\r\nHost: evil.example:${port}\r\nCookie: bt_session=${token}\r\n\r\n`);
    assert.ok(rWrongHost.startsWith("HTTP/1.1 403 Forbidden\r\n"), `Expected 403 wrong Host, got: ${rWrongHost.split("\r\n")[0]}`);

    // 2. DNS rebinding Host -> 403 Forbidden
    const rRebind = await rawRequest(port, `GET /api/vulns HTTP/1.1\r\nHost: evil-rebind.attacker.example\r\n\r\n`);
    assert.ok(rRebind.startsWith("HTTP/1.1 403 Forbidden\r\n"), `Expected 403 DNS rebind, got: ${rRebind.split("\r\n")[0]}`);

    // 3. Missing session token on / and /api/vulns -> 401 Unauthorized
    const rNoTokRoot = await rawRequest(port, `GET / HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\n\r\n`);
    assert.ok(rNoTokRoot.startsWith("HTTP/1.1 401 Unauthorized\r\n"), `Expected 401 missing token /, got: ${rNoTokRoot.split("\r\n")[0]}`);
    const rNoTokApi = await rawRequest(port, `GET /api/vulns HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\n\r\n`);
    assert.ok(rNoTokApi.startsWith("HTTP/1.1 401 Unauthorized\r\n"), `Expected 401 missing token API, got: ${rNoTokApi.split("\r\n")[0]}`);

    // 4. One-time URL token bootstrap -> 302 with HttpOnly SameSite=Strict cookie
    const rBoot = await rawRequest(port, `GET /?token=${token} HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\n\r\n`);
    assert.ok(rBoot.startsWith("HTTP/1.1 302 Found\r\n"), `Expected 302 bootstrap, got: ${rBoot.split("\r\n")[0]}`);
    assert.ok(rBoot.includes("Location: /\r\n"));
    assert.ok(rBoot.includes(`Set-Cookie: bt_session=${token}; HttpOnly; SameSite=Strict; Path=/`));

    // 5. Authenticated GET / contains CSRF meta tag and GET /api/vulns returns 200 OK
    const rHtml = await rawRequest(port, `GET / HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\nCookie: bt_session=${token}\r\n\r\n`);
    assert.ok(rHtml.startsWith("HTTP/1.1 200 OK\r\n"));
    assert.ok(rHtml.includes(`<meta name="bt-csrf" content="${token}">`));

    const rVulns = await rawRequest(port, `GET /api/vulns HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\nCookie: bt_session=${token}\r\n\r\n`);
    assert.ok(rVulns.startsWith("HTTP/1.1 200 OK\r\n"));

    // 6. GET /api/scan rejected with 405 Method Not Allowed
    const rScanGet = await rawRequest(port, `GET /api/scan?p=README.md HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\nCookie: bt_session=${token}\r\n\r\n`);
    assert.ok(rScanGet.startsWith("HTTP/1.1 405 Method Not Allowed\r\n"), `Expected 405 GET /api/scan, got: ${rScanGet.split("\r\n")[0]}`);

    // 7. Cross-site POST /api/scan -> 403 Forbidden
    const body = JSON.stringify({ path: "README.md" });
    const rCross = await rawRequest(
      port,
      `POST /api/scan HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\nOrigin: https://evil.example\r\nCookie: bt_session=${token}\r\nX-BloodTest-Token: ${token}\r\nContent-Length: ${Buffer.byteLength(body)}\r\n\r\n${body}`
    );
    assert.ok(rCross.startsWith("HTTP/1.1 403 Forbidden\r\n"), `Expected 403 cross-site POST, got: ${rCross.split("\r\n")[0]}`);

    // 8. Missing X-BloodTest-Token on POST /api/scan -> 403 Forbidden
    const rNoCsrf = await rawRequest(
      port,
      `POST /api/scan HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\nOrigin: http://127.0.0.1:${port}\r\nCookie: bt_session=${token}\r\nContent-Length: ${Buffer.byteLength(body)}\r\n\r\n${body}`
    );
    assert.ok(rNoCsrf.startsWith("HTTP/1.1 403 Forbidden\r\n"), `Expected 403 missing CSRF header, got: ${rNoCsrf.split("\r\n")[0]}`);

    // 9. Valid POST /api/scan succeeds with 200 OK
    const rScanOk = await rawRequest(
      port,
      `POST /api/scan HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\nOrigin: http://127.0.0.1:${port}\r\nCookie: bt_session=${token}\r\nX-BloodTest-Token: ${token}\r\nContent-Type: application/json\r\nContent-Length: ${Buffer.byteLength(body)}\r\n\r\n${body}`
    );
    assert.ok(rScanOk.startsWith("HTTP/1.1 200 OK\r\n"), `Expected 200 valid POST /api/scan, got: ${rScanOk.split("\r\n")[0]}`);
    assert.ok(rScanOk.includes('"threats":0'));

    // 10. Oversized >16 KB header -> 431 Request Header Fields Too Large
    const bigHeader = "X-Pad: " + "a".repeat(17000);
    const rBig = await rawRequest(port, `GET / HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\n${bigHeader}\r\n\r\n`);
    assert.ok(rBig.startsWith("HTTP/1.1 431 "), `Expected 431 for >16KB header, got: ${rBig.split("\r\n")[0]}`);

    // 11. Three silent TCP clients must NOT block a real authenticated client; silent sockets close after ~2s timeout
    const silentSockets = [0, 1, 2].map(() => {
      const s = net.connect(port, "127.0.0.1");
      s.on("error", () => {});
      return s;
    });
    const silentClosed = silentSockets.map(
      (s) => new Promise((res) => {
        s.once("close", () => res(true));
        setTimeout(() => res(false), 4500);
      })
    );
    await new Promise((r) => setTimeout(r, 80));

    const t0 = Date.now();
    const rFast = await rawRequest(port, `GET /api/health HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\nCookie: bt_session=${token}\r\n\r\n`, 1500);
    const elapsedMs = Date.now() - t0;
    assert.ok(rFast.startsWith("HTTP/1.1 200 OK\r\n"), "Silent clients stalled the server!");
    assert.ok(elapsedMs < 500, `Expected <500ms response despite 3 silent clients, got ${elapsedMs}ms`);

    const closedResults = await Promise.all(silentClosed);
    assert.deepEqual(closedResults, [true, true, true], "Silent TCP sockets were not closed by server read timeout");
    silentSockets.forEach((s) => s.destroy());
  } finally {
    proc.kill();
  }
});
