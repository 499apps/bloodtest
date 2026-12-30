const ALLOWED_SCREENSHOTS = new Set([
  "01-dashboard.png",
  "02-finding-dialog.png",
  "03-open-ports.png",
  "04-outdated-apps-cves.png",
]);

const RAW_BASE = "https://raw.githubusercontent.com/499apps/bloodtest/main/docs/assets/";

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname.startsWith("/screenshots/")) {
      const name = url.pathname.slice("/screenshots/".length);
      if (!ALLOWED_SCREENSHOTS.has(name) || (request.method !== "GET" && request.method !== "HEAD")) {
        return env.ASSETS.fetch(request);
      }
      const upstream = await fetch(`${RAW_BASE}${name}`, {
        cf: { cacheEverything: true, cacheTtl: 86400 },
      });
      if (!upstream.ok) {
        return new Response("Screenshot unavailable", {
          status: upstream.status === 404 ? 404 : 502,
          headers: {
            "Content-Type": "text/plain; charset=utf-8",
            "X-Content-Type-Options": "nosniff",
          },
        });
      }
      return new Response(request.method === "HEAD" ? null : upstream.body, {
        status: 200,
        headers: {
          "Content-Type": "image/png",
          "Cache-Control": "public, max-age=86400",
          "X-Content-Type-Options": "nosniff",
        },
      });
    }
    return env.ASSETS.fetch(request);
  },
};
