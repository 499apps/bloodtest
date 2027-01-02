// Headless WebGL capture & verification for Stage 1 "The Drop" 3D prototype.
// Produces:
//   - design/prototype-drop/fallbacks/drop-{empty,checking,good,attention,action}-{light,dark}.webp (10 real 3D stills)
//   - design/screenshots/proto-workbench-{light,dark}.webp
//   - design/screenshots/proto-silhouette-64px-gray.webp
//   - design/assets/drop-prototype-demo.mp4 & .webm
// Verifies: 0 console errors, 0 external requests, 0 idle draws, honesty invariants, Turn-off-3D fallback.

import http from "node:http";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawn, spawnSync } from "node:child_process";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { findChrome } from "../../tests/cdp-helper.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DESIGN_DIR = path.resolve(__dirname, "..");
const PROTO_DIR = path.join(DESIGN_DIR, "prototype-drop");
const FALLBACK_DIR = path.join(PROTO_DIR, "fallbacks");
const SHOT_DIR = path.join(DESIGN_DIR, "screenshots");
const ASSET_DIR = path.join(DESIGN_DIR, "assets");
fs.mkdirSync(FALLBACK_DIR, { recursive: true });
fs.mkdirSync(SHOT_DIR, { recursive: true });
fs.mkdirSync(ASSET_DIR, { recursive: true });

const MIME = {
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".webp": "image/webp",
  ".png": "image/png",
  ".jpg": "image/jpeg",
  ".txt": "text/plain; charset=utf-8",
};

function startServer(rootDir) {
  return new Promise((resolve, reject) => {
    const server = http.createServer((req, res) => {
      const urlPath = decodeURIComponent((req.url || "/").split("?")[0]);
      const rel = urlPath === "/" ? "/index.html" : urlPath;
      const full = path.resolve(rootDir, "." + rel);
      if (!full.startsWith(rootDir + path.sep) && full !== rootDir) {
        res.writeHead(403); res.end("forbidden"); return;
      }
      if (!fs.existsSync(full) || !fs.statSync(full).isFile()) {
        res.writeHead(404); res.end("not found"); return;
      }
      const ext = path.extname(full).toLowerCase();
      res.writeHead(200, { "Content-Type": MIME[ext] || "application/octet-stream" });
      fs.createReadStream(full).pipe(res);
    });
    server.on("error", reject);
    server.listen(0, "127.0.0.1", () => {
      resolve({ server, baseUrl: `http://127.0.0.1:${server.address().port}` });
    });
  });
}

function pngBufToWebp(buf, outPath, quality = 86) {
  const tmp = outPath.replace(/\.webp$/, ".tmp.png");
  fs.writeFileSync(tmp, buf);
  try {
    execFileSync("ffmpeg", ["-y", "-loglevel", "error", "-i", tmp, "-c:v", "libwebp", "-q:v", String(quality), outPath]);
  } finally {
    fs.rmSync(tmp, { force: true });
  }
}

async function captureCanvasPng(session) {
  const dataUrl = await session.eval(`document.getElementById('drop-canvas').toDataURL('image/png')`);
  return Buffer.from(dataUrl.replace(/^data:image\/png;base64,/, ""), "base64");
}

async function waitFrames(session, count = 4) {
  await session.eval(`new Promise(resolve => {
    let n = ${count};
    const tick = () => (--n <= 0 ? resolve() : requestAnimationFrame(tick));
    requestAnimationFrame(tick);
  })`);
}

async function launchWebglCdp() {
  const chrome = findChrome();
  const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), "bt-cdp-gl-"));
  const dapPath = path.join(userDataDir, "DevToolsActivePort");
  const args = [
    "--headless=new",
    "--use-gl=angle",
    "--use-angle=swiftshader",
    "--enable-unsafe-swiftshader",
    "--ignore-gpu-blocklist",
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
    "about:blank",
  ];
  if (process.platform === "linux") args.unshift("--no-sandbox", "--disable-dev-shm-usage");

  const proc = spawn(chrome, args, { stdio: ["ignore", "pipe", "pipe"] });
  let stderr = "";
  proc.stderr.on("data", (d) => { stderr += String(d); });

  const deadline = Date.now() + 20000;
  let port = null;
  while (Date.now() < deadline) {
    if (fs.existsSync(dapPath)) {
      const lines = fs.readFileSync(dapPath, "utf8").split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
      if (lines.length >= 2 && /^\d+$/.test(lines[0])) {
        port = Number(lines[0]);
        break;
      }
    }
    const m = stderr.match(/DevTools listening on ws:\/\/127\.0\.0\.1:(\d+)\//);
    if (m) {
      port = Number(m[1]);
      break;
    }
    await new Promise((r) => setTimeout(r, 80));
  }
  if (!port) {
    try { spawnSync("taskkill", ["/PID", String(proc.pid), "/T", "/F"], { stdio: "ignore" }); } catch {}
    throw new Error(`Chrome WebGL DevTools port not found. stderr=${stderr}`);
  }
  const resp = await fetch(`http://127.0.0.1:${port}/json/list`);
  const targets = await resp.json();
  const page = targets.find((t) => t.type === "page") || targets[0];
  const ws = new WebSocket(page.webSocketDebuggerUrl);
  await new Promise((resolve, reject) => {
    ws.addEventListener("open", resolve, { once: true });
    ws.addEventListener("error", reject, { once: true });
  });
  let nextId = 1;
  const pending = new Map();
  ws.addEventListener("message", (ev) => {
    const msg = JSON.parse(String(ev.data));
    if (msg.id && pending.has(msg.id)) {
      const { resolve, reject, timer } = pending.get(msg.id);
      pending.delete(msg.id);
      clearTimeout(timer);
      if (msg.error) reject(new Error(msg.error.message || JSON.stringify(msg.error)));
      else resolve(msg.result);
    }
  });
  const send = (method, params = {}, timeoutMs = 20000) => {
    const id = nextId++;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        pending.delete(id);
        reject(new Error(`CDP timeout: ${method}`));
      }, timeoutMs);
      pending.set(id, { resolve, reject, timer });
      ws.send(JSON.stringify({ id, method, params }));
    });
  };
  await send("Page.enable");
  await send("Runtime.enable");
  await send("Network.enable");
  return {
    ws,
    send,
    async setViewport(width, height) {
      await send("Emulation.setDeviceMetricsOverride", { width, height, deviceScaleFactor: 1, mobile: false });
    },
    async goto(url) {
      const loaded = new Promise((resolve) => {
        const h = (ev) => {
          const msg = JSON.parse(String(ev.data));
          if (msg.method === "Page.loadEventFired") {
            ws.removeEventListener("message", h);
            resolve();
          }
        };
        ws.addEventListener("message", h);
      });
      await send("Page.navigate", { url });
      await loaded;
    },
    async eval(expression) {
      const res = await send("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true });
      if (res.exceptionDetails) throw new Error(res.exceptionDetails.exception?.description || res.exceptionDetails.text);
      return res.result?.value;
    },
    async waitFor(expr, timeoutMs = 15000) {
      const dl = Date.now() + timeoutMs;
      while (Date.now() < dl) {
        if (await this.eval(expr)) return;
        await new Promise((r) => setTimeout(r, 100));
      }
      throw new Error(`waitFor timeout: ${expr}`);
    },
    async close() {
      try { ws.close(); } catch {}
      try {
        if (process.platform === "win32") spawnSync("taskkill", ["/PID", String(proc.pid), "/T", "/F"], { stdio: "ignore" });
        else proc.kill("SIGKILL");
      } catch {}
      try { fs.rmSync(userDataDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 }); } catch {}
    },
  };
}

async function main() {
  const { server, baseUrl } = await startServer(PROTO_DIR);
  const tmpFrames = fs.mkdtempSync(path.join(os.tmpdir(), "bt-drop-frames-"));
  const externalRequests = [];
  const consoleErrors = [];
  let session;

  try {
    session = await launchWebglCdp();
    await session.setViewport(1200, 760);

    session.ws.addEventListener("message", (ev) => {
      const msg = JSON.parse(String(ev.data));
      if (msg.method === "Network.requestWillBeSent") {
        const u = msg.params?.request?.url || "";
        if (u && !u.startsWith(baseUrl) && !u.startsWith("data:") && !u.startsWith("about:")) {
          externalRequests.push(u);
        }
      } else if (msg.method === "Runtime.exceptionThrown") {
        consoleErrors.push(msg.params?.exceptionDetails?.exception?.description || msg.params?.exceptionDetails?.text || "exception");
      } else if (msg.method === "Runtime.consoleAPICalled" && msg.params?.type === "error") {
        consoleErrors.push((msg.params.args || []).map((a) => a.value ?? a.description).join(" "));
      }
    });

    await session.goto(`${baseUrl}/index.html`);
    await session.waitFor(`Boolean(window.__BLOODTEST_DROP__)`, 15000);
    await waitFrames(session, 4);

    // 1. Capture 10 fallback stills from the real 3D canvas (5 tones x 2 themes).
    const stateMap = [
      { key: "empty", preset: "welcome" },
      { key: "checking", preset: "checking_2" },
      { key: "good", preset: "all_good" },
      { key: "attention", preset: "attention" },
      { key: "action", preset: "action" },
    ];
    for (const theme of ["light", "dark"]) {
      await session.eval(`window.__BLOODTEST_DROP__.setTheme('${theme}')`);
      for (const sm of stateMap) {
        await session.eval(`window.__BLOODTEST_DROP__.setPreset('${sm.preset}', { instant: true })`);
        await waitFrames(session, 2);
        const buf = await captureCanvasPng(session);
        const out = path.join(FALLBACK_DIR, `drop-${sm.key}-${theme}.webp`);
        pngBufToWebp(buf, out, 86);
        console.log(`fallback ${path.basename(out)} (${fs.statSync(out).size} B)`);
      }
    }

    // 2. Capture full workbench screenshots (light & dark, Attention preset).
    await session.eval(`window.__BLOODTEST_DROP__.setTheme('light'); window.__BLOODTEST_DROP__.setPreset('attention', { instant: true });`);
    await waitFrames(session, 3);
    const wbLight = await session.send("Page.captureScreenshot", { format: "png", captureBeyondViewport: false });
    pngBufToWebp(Buffer.from(wbLight.data, "base64"), path.join(SHOT_DIR, "proto-workbench-light.webp"), 86);

    await session.eval(`window.__BLOODTEST_DROP__.setTheme('dark'); window.__BLOODTEST_DROP__.setPreset('all_good', { instant: true });`);
    await waitFrames(session, 3);
    const wbDark = await session.send("Page.captureScreenshot", { format: "png", captureBeyondViewport: false });
    pngBufToWebp(Buffer.from(wbDark.data, "base64"), path.join(SHOT_DIR, "proto-workbench-dark.webp"), 86);

    // 3. Honesty invariant checks.
    const honChecks = await session.eval(`(() => {
      const api = window.__BLOODTEST_DROP__;
      api.setPreset('one_not_checked', { instant: true });
      const p1 = api.getPresentation();
      const s1 = document.getElementById('score-readout').textContent;
      api.setPreset('partial_finding', { instant: true });
      const p2 = api.getPresentation();
      const s2 = document.getElementById('score-readout').textContent;
      api.setPreset('all_good', { instant: true });
      const p3 = api.getPresentation();
      const s3 = document.getElementById('score-readout').textContent;
      return { p1, s1, p2, s2, p3, s3 };
    })()`);
    console.log("honesty checks:", JSON.stringify({
      oneNotChecked: { canShowScore: honChecks.p1.canShowScore, canShowTeal: honChecks.p1.canShowTeal, scoreText: honChecks.s1 },
      partialFinding: { canShowScore: honChecks.p2.canShowScore, canShowTeal: honChecks.p2.canShowTeal, tone: honChecks.p2.tone, scoreText: honChecks.s2 },
      allGood: { canShowScore: honChecks.p3.canShowScore, canShowTeal: honChecks.p3.canShowTeal, scoreText: honChecks.s3 },
    }));
    if (honChecks.p1.canShowScore || honChecks.p1.canShowTeal || honChecks.s1 !== "—") {
      throw new Error("Honesty violation: one_not_checked showed score or teal!");
    }
    if (honChecks.p2.canShowScore || honChecks.p2.canShowTeal || honChecks.p2.tone !== "attention") {
      throw new Error("Honesty violation: partial_finding failed!");
    }

    // 4. Idle draw check: wait until RAF settles, measure draws over 1,200 ms.
    await session.eval(`window.__BLOODTEST_DROP__.setTheme('light'); window.__BLOODTEST_DROP__.setPreset('all_good', { instant: true });`);
    await new Promise((r) => setTimeout(r, 700));
    const drawsBefore = await session.eval(`window.__BLOODTEST_DROP__.getStats().totalDraws`);
    await new Promise((r) => setTimeout(r, 1200));
    const drawsAfter = await session.eval(`window.__BLOODTEST_DROP__.getStats().totalDraws`);
    const rafActive = await session.eval(`window.__BLOODTEST_DROP__.getStats().rafActive`);
    console.log(`idle draw check: before=${drawsBefore}, after=${drawsAfter}, delta=${drawsAfter - drawsBefore}, rafActive=${rafActive}`);
    if (drawsAfter !== drawsBefore || rafActive) {
      throw new Error(`Idle draw check failed: delta=${drawsAfter - drawsBefore}, rafActive=${rafActive}`);
    }

    // 5. Fallback toggle check (Turn off 3D).
    await session.eval(`window.__BLOODTEST_DROP__.setDisable3d(true)`);
    await new Promise((r) => setTimeout(r, 150));
    const fbCheck = await session.eval(`({
      canvasHidden: document.getElementById('drop-canvas').hidden,
      imgHidden: document.getElementById('drop-fallback').hidden,
      imgComplete: document.getElementById('drop-fallback').complete,
      imgNaturalW: document.getElementById('drop-fallback').naturalWidth,
    })`);
    console.log("Turn-off-3D fallback check:", JSON.stringify(fbCheck));
    if (!fbCheck.canvasHidden || fbCheck.imgHidden || !fbCheck.imgComplete || fbCheck.imgNaturalW === 0) {
      throw new Error("Fallback image failed to load when 3D is turned off!");
    }
    await session.eval(`window.__BLOODTEST_DROP__.setDisable3d(false)`);
    await waitFrames(session, 2);

    // 6. Short demo video (960x600 @ 10 fps = ~12 s, smooth story across states).
    const sequence = [
      { label: "welcome", run: () => session.eval(`window.__BLOODTEST_DROP__.setTheme('light'); window.__BLOODTEST_DROP__.setPreset('welcome', { instant: true });`), frames: 12 },
      { label: "check1", run: () => session.eval(`window.__BLOODTEST_DROP__.setPreset('checking_1');`), frames: 14 },
      { label: "check2", run: () => session.eval(`window.__BLOODTEST_DROP__.setPreset('checking_2');`), frames: 14 },
      { label: "good", run: () => session.eval(`window.__BLOODTEST_DROP__.setPreset('all_good'); window.__BLOODTEST_DROP__.triggerRipple();`), frames: 18 },
      { label: "attention", run: () => session.eval(`window.__BLOODTEST_DROP__.setPreset('attention');`), frames: 16 },
      { label: "focus_ports", run: () => session.eval(`window.__BLOODTEST_DROP__.setArea('ports');`), frames: 18 },
      { label: "action", run: () => session.eval(`window.__BLOODTEST_DROP__.setArea(null); window.__BLOODTEST_DROP__.setPreset('action');`), frames: 16 },
      { label: "dark_good", run: () => session.eval(`window.__BLOODTEST_DROP__.setTheme('dark'); window.__BLOODTEST_DROP__.setPreset('all_good', { instant: true });`), frames: 14 },
    ];
    let frameIdx = 0;
    for (const step of sequence) {
      await step.run();
      for (let i = 0; i < step.frames; i++) {
        await waitFrames(session, 2);
        const shot = await session.send("Page.captureScreenshot", { format: "png", captureBeyondViewport: false });
        const fPath = path.join(tmpFrames, `frame_${String(frameIdx).padStart(4, "0")}.png`);
        fs.writeFileSync(fPath, Buffer.from(shot.data, "base64"));
        frameIdx++;
      }
      console.log(`video step ${step.label}: totalFrames=${frameIdx}`);
    }

    // Encode MP4 (H.264) & WebM (VP9).
    const mp4Path = path.join(ASSET_DIR, "drop-prototype-demo.mp4");
    const webmPath = path.join(ASSET_DIR, "drop-prototype-demo.webm");
    execFileSync("ffmpeg", [
      "-y", "-loglevel", "error", "-framerate", "10",
      "-i", path.join(tmpFrames, "frame_%04d.png"),
      "-vf", "scale=960:-2",
      "-c:v", "libx264", "-pix_fmt", "yuv420p", "-crf", "26", "-preset", "medium", "-movflags", "+faststart",
      mp4Path,
    ]);
    execFileSync("ffmpeg", [
      "-y", "-loglevel", "error", "-framerate", "10",
      "-i", path.join(tmpFrames, "frame_%04d.png"),
      "-vf", "scale=960:-2",
      "-c:v", "libvpx-vp9", "-b:v", "0", "-crf", "36", "-pix_fmt", "yuv420p",
      webmPath,
    ]);
    console.log(`encoded mp4=${fs.statSync(mp4Path).size} B, webm=${fs.statSync(webmPath).size} B`);

    // 7. Render 64 px grayscale silhouette strip from the canvas (cropped around each object via focusArea).
    await session.eval(`window.__BLOODTEST_DROP__.setTheme('light'); window.__BLOODTEST_DROP__.setPreset('all_good', { instant: true });`);
    const silPaths = [];
    for (const areaId of ["settings", "ports", "startup", "apps"]) {
      await session.eval(`window.__BLOODTEST_DROP__.setArea('${areaId}')`);
      await waitFrames(session, 16);
      const buf = await captureCanvasPng(session);
      const rawP = path.join(tmpFrames, `sil_${areaId}.png`);
      fs.writeFileSync(rawP, buf);
      silPaths.push(rawP);
    }
    // Compose 4 x 96x64 grayscale tiles side-by-side (easy to inspect silhouette clarity).
    const silOut = path.join(SHOT_DIR, "proto-silhouette-64px-gray.webp");
    execFileSync("ffmpeg", [
      "-y", "-loglevel", "error",
      "-i", silPaths[0], "-i", silPaths[1], "-i", silPaths[2], "-i", silPaths[3],
      "-filter_complex",
      "[0:v]crop=iw*0.42:ih*0.62:iw*0.29:ih*0.19,scale=96:64,format=gray[a];" +
      "[1:v]crop=iw*0.42:ih*0.62:iw*0.29:ih*0.19,scale=96:64,format=gray[b];" +
      "[2:v]crop=iw*0.42:ih*0.62:iw*0.29:ih*0.19,scale=96:64,format=gray[c];" +
      "[3:v]crop=iw*0.42:ih*0.62:iw*0.29:ih*0.19,scale=96:64,format=gray[d];" +
      "[a][b][c][d]hstack=inputs=4[out]",
      "-map", "[out]", "-c:v", "libwebp", "-lossless", "1", silOut,
    ]);
    console.log(`silhouette strip ${path.basename(silOut)} (${fs.statSync(silOut).size} B)`);

    console.log("\n=== Prototype Verification ===");
    console.log(`External requests: ${externalRequests.length}`);
    console.log(`Console/page errors: ${consoleErrors.length}`);
    if (externalRequests.length) console.log(externalRequests);
    if (consoleErrors.length) console.log(consoleErrors);
    if (externalRequests.length || consoleErrors.length) process.exitCode = 1;
  } finally {
    if (session) await session.close();
    server.close();
    fs.rmSync(tmpFrames, { recursive: true, force: true });
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
