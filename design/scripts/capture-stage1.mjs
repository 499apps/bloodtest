// Headless screenshot & check script for Stage 1 design directions.
// Usage: node design/scripts/capture-stage1.mjs
// Strictly headless, localhost-only, zero external requests.

import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { launchCdpBrowser } from "../../tests/cdp-helper.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DESIGN_DIR = path.resolve(__dirname, "..");
const OUT_DIR = path.join(DESIGN_DIR, "screenshots");
fs.mkdirSync(OUT_DIR, { recursive: true });

const MIME = {
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".mjs": "application/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".webp": "image/webp",
  ".jpg": "image/jpeg",
  ".jpeg": "image/jpeg",
  ".png": "image/png",
  ".svg": "image/svg+xml",
  ".mp4": "video/mp4",
  ".webm": "video/webm",
  ".txt": "text/plain; charset=utf-8",
};

function startStaticServer(rootDir) {
  return new Promise((resolve, reject) => {
    const server = http.createServer((req, res) => {
      const urlPath = decodeURIComponent((req.url || "/").split("?")[0]);
      const rel = urlPath === "/" ? "/stage1-review.html" : urlPath;
      const full = path.resolve(rootDir, "." + rel);
      if (!full.startsWith(rootDir + path.sep) && full !== rootDir) {
        res.writeHead(403);
        res.end("forbidden");
        return;
      }
      if (!fs.existsSync(full) || !fs.statSync(full).isFile()) {
        res.writeHead(404);
        res.end("not found");
        return;
      }
      const ext = path.extname(full).toLowerCase();
      res.writeHead(200, { "Content-Type": MIME[ext] || "application/octet-stream" });
      fs.createReadStream(full).pipe(res);
    });
    server.on("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      resolve({ server, baseUrl: `http://127.0.0.1:${addr.port}` });
    });
  });
}

function pngBufferToWebp(pngBuf, outPath, quality = 86) {
  const tmpPng = outPath.replace(/\.webp$/, ".tmp.png");
  fs.writeFileSync(tmpPng, pngBuf);
  try {
    execFileSync("ffmpeg", ["-y", "-loglevel", "error", "-i", tmpPng, "-c:v", "libwebp", "-q:v", String(quality), outPath]);
  } finally {
    fs.rmSync(tmpPng, { force: true });
  }
}

const DIRECTIONS = [
  { id: "a", file: "directions/direction-a-drop.html" },
  { id: "b", file: "directions/direction-b-clinic-cards.html" },
  { id: "c", file: "directions/direction-c-home-map.html" },
];
const SCREENS = ["welcome", "checkup", "result", "area"];
const THEMES = ["light", "dark"];

async function main() {
  const { server, baseUrl } = await startStaticServer(DESIGN_DIR);
  let session;
  const externalRequests = [];
  const consoleErrors = [];
  const overflowIssues = [];
  try {
    session = await launchCdpBrowser({ label: "stage1-directions" });
    await session.setViewport(1024, 640);

    session.ws.addEventListener("message", (ev) => {
      const msg = JSON.parse(String(ev.data));
      if (msg.method === "Network.requestWillBeSent") {
        const u = msg.params?.request?.url || "";
        if (u && !u.startsWith(baseUrl) && !u.startsWith("data:") && !u.startsWith("about:")) {
          externalRequests.push(u);
        }
      } else if (msg.method === "Runtime.exceptionThrown") {
        consoleErrors.push(msg.params?.exceptionDetails?.text || "exception");
      } else if (msg.method === "Runtime.consoleAPICalled" && msg.params?.type === "error") {
        consoleErrors.push((msg.params.args || []).map((a) => a.value ?? a.description).join(" "));
      }
    });

    for (const dir of DIRECTIONS) {
      await session.goto(`${baseUrl}/${dir.file}`);
      for (const theme of THEMES) {
        await session.eval(`(() => {
          const btn = document.querySelector('[data-theme-set="${theme}"]');
          if (btn) btn.click();
        })()`);
        for (const screen of SCREENS) {
          await session.eval(`(() => {
            const btn = document.querySelector('[data-screen="${screen}"]');
            if (btn) btn.click();
            window.scrollTo(0, 0);
          })()`);
          await new Promise((r) => setTimeout(r, 120));
          const metrics = await session.eval(`({
            scrollW: document.documentElement.scrollWidth,
            clientW: document.documentElement.clientWidth,
            scrollH: document.documentElement.scrollHeight
          })`);
          if (metrics.scrollW > metrics.clientW + 1) {
            overflowIssues.push(`${dir.id}-${screen}-${theme}: scrollW=${metrics.scrollW} > clientW=${metrics.clientW}`);
          }
          const shot = await session.send("Page.captureScreenshot", {
            format: "png",
            captureBeyondViewport: false,
          });
          const outFile = path.join(OUT_DIR, `dir-${dir.id}-${screen}-${theme}.webp`);
          pngBufferToWebp(Buffer.from(shot.data, "base64"), outFile, 84);
          const sz = fs.statSync(outFile).size;
          console.log(`captured ${path.basename(outFile)} (${sz} B, scrollW=${metrics.scrollW}/${metrics.clientW})`);
        }
      }
    }

    console.log("\n=== Direction Verification ===");
    console.log(`External requests: ${externalRequests.length}`);
    console.log(`Console/page errors: ${consoleErrors.length}`);
    console.log(`Horizontal overflow at 1024x640: ${overflowIssues.length}`);
    if (externalRequests.length) console.log(externalRequests);
    if (consoleErrors.length) console.log(consoleErrors);
    if (overflowIssues.length) console.log(overflowIssues);
    if (externalRequests.length || consoleErrors.length || overflowIssues.length) {
      process.exitCode = 1;
    }
  } finally {
    if (session) await session.close();
    server.close();
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
