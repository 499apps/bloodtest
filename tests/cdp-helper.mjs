import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const MAX_CAPTURED_BYTES = 64 * 1024;

export function findChrome() {
  if (process.env.CHROME_PATH && fs.existsSync(process.env.CHROME_PATH)) {
    return process.env.CHROME_PATH;
  }
  const candidates = [
    "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
    "C:\\Program Files (x86)\\Google\\Chrome\\Application\\chrome.exe",
    "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe",
    "C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe",
    "/usr/bin/google-chrome",
    "/usr/bin/chromium",
    "/usr/bin/chromium-browser",
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
  ];
  for (const c of candidates) {
    if (fs.existsSync(c)) return c;
  }
  throw new Error("No Chromium-based browser found. Set CHROME_PATH.");
}

export function parseDevToolsActivePort(text) {
  if (typeof text !== "string") return null;
  const lines = text.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
  if (lines.length < 2) return null;
  if (!/^\d+$/.test(lines[0])) return null;
  const port = Number(lines[0]);
  if (!Number.isInteger(port) || port < 1 || port > 65535) return null;
  const wsPath = lines[1];
  if (!wsPath.startsWith("/")) return null;
  return { port, wsPath };
}

export function countOpenTcpConnections() {
  const counts = {
    total: 0,
    established: 0,
    timeWait: 0,
    closeWait: 0,
    listening: 0,
    other: 0,
    summary: "unavailable",
  };
  try {
    let out = "";
    if (process.platform === "win32") {
      const r = spawnSync("netstat", ["-ano", "-p", "tcp"], {
        encoding: "utf8",
        timeout: 3000,
      });
      if (r.status === 0 && r.stdout) out = r.stdout;
    } else {
      const r = spawnSync("ss", ["-tan"], {
        encoding: "utf8",
        timeout: 3000,
      });
      if (r.status === 0 && r.stdout) {
        out = r.stdout;
      } else {
        const r2 = spawnSync("netstat", ["-an"], {
          encoding: "utf8",
          timeout: 3000,
        });
        if (r2.status === 0 && r2.stdout) out = r2.stdout;
      }
    }
    if (!out) return counts;
    for (const rawLine of out.split(/\r?\n/)) {
      const line = rawLine.trim();
      if (!line) continue;
      if (process.platform === "win32") {
        if (!/^TCP\s+/i.test(line)) continue;
        const parts = line.split(/\s+/);
        const state = (parts[3] || "").toUpperCase();
        counts.total++;
        if (state === "ESTABLISHED") counts.established++;
        else if (state === "TIME_WAIT") counts.timeWait++;
        else if (state === "CLOSE_WAIT") counts.closeWait++;
        else if (state === "LISTENING") counts.listening++;
        else counts.other++;
      } else {
        if (/^(State|Proto|Active)\b/i.test(line)) continue;
        if (line.startsWith("tcp") || /^[A-Z][A-Z0-9_-]+\s+\d+\s+\d+/.test(line)) {
          const upper = line.toUpperCase();
          counts.total++;
          if (upper.includes("ESTAB")) counts.established++;
          else if (upper.includes("TIME-WAIT") || upper.includes("TIME_WAIT")) counts.timeWait++;
          else if (upper.includes("CLOSE-WAIT") || upper.includes("CLOSE_WAIT")) counts.closeWait++;
          else if (upper.includes("LISTEN")) counts.listening++;
          else counts.other++;
        }
      }
    }
    counts.summary = `total=${counts.total} (ESTAB=${counts.established} TIME_WAIT=${counts.timeWait} CLOSE_WAIT=${counts.closeWait} LISTEN=${counts.listening} OTHER=${counts.other})`;
  } catch {
    counts.summary = "error";
  }
  return counts;
}

function appendBounded(current, chunk) {
  const next = current + String(chunk);
  if (next.length <= MAX_CAPTURED_BYTES) return next;
  return next.slice(next.length - MAX_CAPTURED_BYTES);
}

async function fetchJsonWithDeadline(url, deadlineMs) {
  let lastErr = null;
  while (Date.now() < deadlineMs) {
    const remaining = Math.max(200, deadlineMs - Date.now());
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), Math.min(remaining, 2500));
    try {
      const resp = await fetch(url, { signal: ctrl.signal });
      if (resp.ok) return await resp.json();
      lastErr = new Error(`HTTP ${resp.status} from ${url}`);
    } catch (err) {
      lastErr = err;
    } finally {
      clearTimeout(timer);
    }
    if (Date.now() < deadlineMs) {
      await new Promise((r) => setTimeout(r, 80));
    }
  }
  throw lastErr || new Error(`Timed out waiting for ${url}`);
}

function killBrowserTree(proc) {
  if (!proc || proc.pid == null) return;
  try {
    if (process.platform === "win32") {
      spawnSync("taskkill", ["/PID", String(proc.pid), "/T", "/F"], { stdio: "ignore", timeout: 5000 });
    } else {
      try {
        process.kill(-proc.pid, "SIGKILL");
      } catch {
        proc.kill("SIGKILL");
      }
    }
  } catch {
    try {
      proc.kill("SIGKILL");
    } catch {
      // ignore
    }
  }
}

function closeProcPipes(proc) {
  if (!proc) return;
  for (const stream of [proc.stdout, proc.stderr]) {
    if (!stream) continue;
    try {
      stream.removeAllListeners("data");
      stream.destroy();
    } catch {
      // ignore
    }
  }
}

async function terminateProcessAndWait(proc) {
  if (!proc) return;
  if (proc.exitCode === null && proc.signalCode === null) {
    const exitedPromise = new Promise((resolve) => {
      proc.once("exit", resolve);
    });
    try {
      if (process.platform !== "win32" && proc.pid != null) {
        try {
          process.kill(-proc.pid, "SIGTERM");
        } catch {
          proc.kill("SIGTERM");
        }
      } else {
        proc.kill("SIGTERM");
      }
    } catch {
      // ignore
    }
    let waitTimer;
    const exitedGracefully = await Promise.race([
      exitedPromise.then(() => true),
      new Promise((resolve) => {
        waitTimer = setTimeout(() => resolve(false), 500);
      }),
    ]);
    clearTimeout(waitTimer);
    if (!exitedGracefully && proc.exitCode === null && proc.signalCode === null) {
      killBrowserTree(proc);
      let killTimer;
      await Promise.race([
        exitedPromise,
        new Promise((resolve) => {
          killTimer = setTimeout(resolve, 3000);
        }),
      ]);
      clearTimeout(killTimer);
    }
  } else if (process.platform !== "win32" && proc.pid != null) {
    // Clean up any remaining helpers in Chrome's detached process group even after leader exit.
    try {
      process.kill(-proc.pid, "SIGKILL");
    } catch {
      // ignore (ESRCH when no helpers remain)
    }
  }
  closeProcPipes(proc);
}

function formatLaunchFailure({ label, reason, elapsedMs, exitCode, exitSignal, chrome, tcp, stderr, stdout }) {
  const errTail = (stderr || "").trim() || "<empty>";
  const outTail = (stdout || "").trim() || "<empty>";
  return [
    `[cdp] ${label}: ${reason}`,
    `  elapsedMs=${elapsedMs}`,
    `  exitCode=${exitCode === null ? "running" : exitCode}`,
    `  exitSignal=${exitSignal ?? "none"}`,
    `  chrome=${chrome}`,
    `  tcp=${tcp.summary}`,
    `  stderr=${errTail}`,
    `  stdout=${outTail}`,
  ].join("\n");
}

export class CdpSession {
  constructor({ label, chrome, proc, ws, userDataDir, port, startMs, dapMs, state }) {
    this.label = label;
    this.chrome = chrome;
    this.proc = proc;
    this.ws = ws;
    this.userDataDir = userDataDir;
    this.port = port;
    this.startMs = startMs;
    this.dapMs = dapMs;
    this.state = state;
    this.nextId = 1;
    this.pending = new Map();
    this.consoleErrors = [];
    this.exceptions = [];
    this.failedRequests = [];
    this.inFlight = new Map();
    this.closed = false;

    ws.addEventListener("message", (ev) => {
      const msg = JSON.parse(String(ev.data));
      if (msg.id && this.pending.has(msg.id)) {
        const { resolve, reject, timer } = this.pending.get(msg.id);
        clearTimeout(timer);
        this.pending.delete(msg.id);
        if (msg.error) reject(new Error(msg.error.message || JSON.stringify(msg.error)));
        else resolve(msg.result);
        return;
      }
      if (msg.method === "Runtime.consoleAPICalled" && msg.params.type === "error") {
        const txt = (msg.params.args || []).map((a) => a.value ?? a.description ?? "").join(" ");
        this.consoleErrors.push(txt);
      } else if (msg.method === "Runtime.exceptionThrown") {
        this.exceptions.push(msg.params.exceptionDetails?.text || "Runtime exception");
      } else if (msg.method === "Network.requestWillBeSent") {
        const rid = msg.params.requestId;
        if (rid) {
          this.inFlight.set(rid, {
            url: msg.params.request?.url || "<unknown>",
            method: msg.params.request?.method || "?",
            type: msg.params.type || "?",
          });
        }
      } else if (msg.method === "Network.loadingFinished") {
        const rid = msg.params.requestId;
        if (rid) this.inFlight.delete(rid);
      } else if (msg.method === "Network.loadingFailed") {
        const rid = msg.params.requestId;
        const req = rid ? this.inFlight.get(rid) : null;
        if (rid) this.inFlight.delete(rid);
        if (!msg.params.canceled) {
          const tcp = countOpenTcpConnections();
          const entry = {
            requestId: rid || "",
            url: req?.url || "<unknown>",
            method: req?.method || "?",
            type: req?.type || "?",
            errorText: msg.params.errorText || "Network failure",
            inFlightCount: this.inFlight.size,
            tcpConnections: tcp,
          };
          this.failedRequests.push(entry);
          console.error(
            `[cdp] ${this.label}: Network.loadingFailed error=${entry.errorText} method=${entry.method} type=${entry.type} url=${entry.url} inFlight=${entry.inFlightCount} tcp=${tcp.summary}`
          );
        }
      }
    });

    const rejectAllPending = (reason) => {
      for (const [, entry] of this.pending.entries()) {
        clearTimeout(entry.timer);
        entry.reject(new Error(reason));
      }
      this.pending.clear();
    };
    ws.addEventListener("close", () => rejectAllPending("CDP WebSocket closed unexpectedly"));
    ws.addEventListener("error", () => rejectAllPending("CDP WebSocket error"));
  }

  get exitCode() {
    return this.state.exitCode;
  }

  get exitSignal() {
    return this.state.exitSignal;
  }

  get stderr() {
    return this.state.stderr;
  }

  get stdout() {
    return this.state.stdout;
  }

  formatDiagnostics() {
    const tcp = countOpenTcpConnections();
    const lines = [
      `[cdp-diagnostics] label=${this.label} startMs=${this.startMs} dapMs=${this.dapMs} port=${this.port} exitCode=${this.state.exitCode === null ? "running" : this.state.exitCode} signal=${this.state.exitSignal ?? "none"} chrome=${this.chrome}`,
      `  tcp=${tcp.summary}`,
      `  inFlightRequests=${this.inFlight.size}`,
      `  failedRequests=${this.failedRequests.length}`,
    ];
    for (const f of this.failedRequests) {
      lines.push(`    - ${f.errorText} ${f.method} ${f.type} ${f.url} (inFlight=${f.inFlightCount}, tcp=${f.tcpConnections?.summary || "n/a"})`);
    }
    const errTail = this.state.stderr.trim();
    lines.push(`  stderr=${errTail || "<empty>"}`);
    const outTail = this.state.stdout.trim();
    if (outTail) lines.push(`  stdout=${outTail}`);
    return lines.join("\n");
  }

  send(method, params = {}, timeoutMs = 15000) {
    const id = this.nextId++;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        if (this.pending.has(id)) {
          this.pending.delete(id);
          reject(new Error(`CDP timeout after ${timeoutMs}ms: ${method}`));
        }
      }, timeoutMs);
      this.pending.set(id, { resolve, reject, timer });
      try {
        this.ws.send(JSON.stringify({ id, method, params }));
      } catch (err) {
        clearTimeout(timer);
        this.pending.delete(id);
        reject(err);
      }
    });
  }

  async setViewport(width, height) {
    await this.send("Emulation.setDeviceMetricsOverride", {
      width,
      height,
      deviceScaleFactor: 1,
      mobile: width <= 480,
    });
  }

  async goto(url, timeoutMs = 12000) {
    let handler;
    const loaded = new Promise((resolve) => {
      handler = (ev) => {
        const msg = JSON.parse(String(ev.data));
        if (msg.method === "Page.loadEventFired") {
          this.ws.removeEventListener("message", handler);
          resolve();
        }
      };
      this.ws.addEventListener("message", handler);
    });
    await this.send("Page.navigate", { url });
    let navTimer;
    try {
      await Promise.race([
        loaded,
        new Promise((_, reject) => {
          navTimer = setTimeout(() => {
            this.ws.removeEventListener("message", handler);
            reject(new Error(`Navigation timeout: ${url}`));
          }, timeoutMs);
        }),
      ]);
    } finally {
      clearTimeout(navTimer);
    }
  }

  async eval(expression) {
    const res = await this.send("Runtime.evaluate", {
      expression,
      awaitPromise: true,
      returnByValue: true,
    });
    if (res.exceptionDetails) {
      throw new Error(res.exceptionDetails.exception?.description || res.exceptionDetails.text || "JS eval error");
    }
    return res.result?.value;
  }

  async waitFor(predicateExpr, timeoutMs = 10000) {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
      const ok = await this.eval(`Boolean(${predicateExpr})`);
      if (ok) return;
      await new Promise((r) => setTimeout(r, 100));
    }
    throw new Error(`Timed out waiting for: ${predicateExpr}`);
  }

  async pressKey(key) {
    const vk = key === "Escape" ? 27 : key === "Enter" ? 13 : 0;
    const base = { key, code: key, windowsVirtualKeyCode: vk, nativeVirtualKeyCode: vk };
    if (key === "Enter") {
      await this.send("Input.dispatchKeyEvent", { type: "rawKeyDown", ...base, text: "\r", unmodifiedText: "\r" });
      await this.send("Input.dispatchKeyEvent", { type: "keyUp", ...base });
    } else {
      await this.send("Input.dispatchKeyEvent", { type: "rawKeyDown", ...base });
      await this.send("Input.dispatchKeyEvent", { type: "keyUp", ...base });
    }
  }

  async close() {
    if (this.closed) return;
    this.closed = true;
    for (const [, entry] of this.pending.entries()) {
      clearTimeout(entry.timer);
      entry.reject(new Error("CDP browser closed"));
    }
    this.pending.clear();
    try {
      this.ws.close();
    } catch {
      // ignore
    }
    await terminateProcessAndWait(this.proc);
    console.log(
      `[cdp] ${this.label}: closed (exitCode=${this.state.exitCode}, signal=${this.state.exitSignal ?? "none"}, startMs=${this.startMs}, failedRequests=${this.failedRequests.length})`
    );
    try {
      fs.rmSync(this.userDataDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    } catch {
      // Windows may briefly hold lock on temp profile dir.
    }
  }
}

export async function launchCdpBrowser({
  label = "cdp",
  startupTimeoutMs = 30000,
  chromePath = null,
  extraArgs = [],
  rawArgs = null,
} = {}) {
  const chrome = chromePath || findChrome();
  const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), "bt-cdp-"));
  const dapPath = path.join(userDataDir, "DevToolsActivePort");
  let args;
  if (Array.isArray(rawArgs)) {
    args = [...rawArgs];
  } else {
    args = [
      "--headless=new",
      "--disable-gpu",
      "--no-first-run",
      "--no-default-browser-check",
      "--disable-extensions",
      "--disable-background-networking",
      "--disable-component-update",
      "--disable-sync",
      "--metrics-recording-only",
      "--no-proxy-server",
      "--disable-default-apps",
      "--disable-crash-reporter",
      "--mute-audio",
      "--remote-debugging-port=0",
      `--user-data-dir=${userDataDir}`,
      ...extraArgs,
    ];
    if (process.platform === "linux") {
      args.unshift("--no-sandbox", "--disable-dev-shm-usage");
    }
    args.push("about:blank");
  }

  const state = { stdout: "", stderr: "", exitCode: null, exitSignal: null, exited: false };
  const t0 = Date.now();
  const deadline = t0 + startupTimeoutMs;
  const proc = spawn(chrome, args, {
    stdio: ["ignore", "pipe", "pipe"],
    detached: process.platform !== "win32",
  });
  let spawnErr = null;
  proc.on("error", (err) => {
    spawnErr = err;
    state.exited = true;
  });
  proc.stdout?.on("data", (d) => {
    state.stdout = appendBounded(state.stdout, d);
  });
  proc.stderr?.on("data", (d) => {
    state.stderr = appendBounded(state.stderr, d);
  });
  proc.once("exit", (code, signal) => {
    state.exitCode = code;
    state.exitSignal = signal;
    state.exited = true;
  });

  let ws = null;
  try {
    let activePort = null;
    while (Date.now() < deadline) {
      if (spawnErr) {
        throw new Error(
          formatLaunchFailure({
            label,
            reason: `browser spawn error: ${spawnErr.message}`,
            elapsedMs: Date.now() - t0,
            exitCode: state.exitCode,
            exitSignal: state.exitSignal,
            chrome,
            tcp: countOpenTcpConnections(),
            stderr: state.stderr,
            stdout: state.stdout,
          })
        );
      }
      if (fs.existsSync(dapPath)) {
        try {
          const parsed = parseDevToolsActivePort(fs.readFileSync(dapPath, "utf8"));
          if (parsed) {
            activePort = parsed;
            break;
          }
        } catch {
          // file may still be mid-write
        }
      }
      if (state.exited) {
        // Give stderr pipe a brief tick to flush remaining bytes.
        await new Promise((r) => setTimeout(r, 30));
        throw new Error(
          formatLaunchFailure({
            label,
            reason: "browser exited before writing DevToolsActivePort",
            elapsedMs: Date.now() - t0,
            exitCode: state.exitCode,
            exitSignal: state.exitSignal,
            chrome,
            tcp: countOpenTcpConnections(),
            stderr: state.stderr,
            stdout: state.stdout,
          })
        );
      }
      await new Promise((r) => setTimeout(r, 40));
    }

    if (!activePort) {
      throw new Error(
        formatLaunchFailure({
          label,
          reason: `timed out after ${startupTimeoutMs}ms waiting for DevToolsActivePort`,
          elapsedMs: Date.now() - t0,
          exitCode: state.exitCode,
          exitSignal: state.exitSignal,
          chrome,
          tcp: countOpenTcpConnections(),
          stderr: state.stderr,
          stdout: state.stdout,
        })
      );
    }

    const dapMs = Date.now() - t0;
    const listUrl = `http://127.0.0.1:${activePort.port}/json/list`;
    let targets;
    try {
      targets = await fetchJsonWithDeadline(listUrl, deadline);
    } catch (err) {
      throw new Error(
        formatLaunchFailure({
          label,
          reason: `failed to fetch ${listUrl}: ${err.message}`,
          elapsedMs: Date.now() - t0,
          exitCode: state.exitCode,
          exitSignal: state.exitSignal,
          chrome,
          tcp: countOpenTcpConnections(),
          stderr: state.stderr,
          stdout: state.stdout,
        })
      );
    }

    const pageTarget = Array.isArray(targets) ? targets.find((t) => t.type === "page") || targets[0] : null;
    if (!pageTarget?.webSocketDebuggerUrl) {
      throw new Error(
        formatLaunchFailure({
          label,
          reason: `no CDP page target found at ${listUrl}`,
          elapsedMs: Date.now() - t0,
          exitCode: state.exitCode,
          exitSignal: state.exitSignal,
          chrome,
          tcp: countOpenTcpConnections(),
          stderr: state.stderr,
          stdout: state.stdout,
        })
      );
    }

    ws = new WebSocket(pageTarget.webSocketDebuggerUrl);
    const wsBudget = Math.max(1000, deadline - Date.now());
    let openTimer;
    try {
      await new Promise((resolve, reject) => {
        openTimer = setTimeout(() => reject(new Error(`CDP WebSocket open timeout after ${wsBudget}ms`)), wsBudget);
        ws.addEventListener("open", resolve, { once: true });
        ws.addEventListener("error", () => reject(new Error("CDP WebSocket failed to open")), { once: true });
      });
    } catch (err) {
      throw new Error(
        formatLaunchFailure({
          label,
          reason: err.message,
          elapsedMs: Date.now() - t0,
          exitCode: state.exitCode,
          exitSignal: state.exitSignal,
          chrome,
          tcp: countOpenTcpConnections(),
          stderr: state.stderr,
          stdout: state.stdout,
        })
      );
    } finally {
      clearTimeout(openTimer);
    }

    const startMs = Date.now() - t0;
    const tcp = countOpenTcpConnections();
    console.log(
      `[cdp] ${label}: ready in ${startMs}ms (dap=${dapMs}ms, port=${activePort.port}, chrome=${path.basename(chrome)}, tcp=${tcp.summary})`
    );

    const session = new CdpSession({
      label,
      chrome,
      proc,
      ws,
      userDataDir,
      port: activePort.port,
      startMs,
      dapMs,
      state,
    });
    await session.send("Page.enable");
    await session.send("Runtime.enable");
    await session.send("Network.enable");
    return session;
  } catch (err) {
    if (ws) {
      try {
        ws.close();
      } catch {
        // ignore
      }
    }
    await terminateProcessAndWait(proc);
    try {
      fs.rmSync(userDataDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    } catch {
      // ignore
    }
    throw err;
  }
}
