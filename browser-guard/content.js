// BloodTest Browser Guard content script: offline tech-support scam detection + cookie-banner rejector.
(async () => {
  const sample = (document.body?.innerText || "").slice(0, 4096);
  if (sample.length > 40) {
    chrome.runtime.sendMessage({ type: "check_scam", text: sample }, (res) => {
      if (res && res.verdict === "malicious") {
        const banner = document.createElement("div");
        banner.style.cssText = "position:fixed;top:0;left:0;right:0;z-index:2147483647;background:#dc2626;color:#fff;padding:12px 16px;font:600 14px system-ui,sans-serif;text-align:center;";
        banner.textContent = "BloodTest Warning: This page shows signs of a tech-support or phishing scam (score " + res.score + "). Do not call numbers or install remote-access tools.";
        document.documentElement.appendChild(banner);
      }
    });
  }

  // Best-effort GDPR cookie-consent auto-reject (zero tracking).
  const rejectLabels = ["reject all", "decline all", "deny all", "refuse all", "only essential"];
  for (const btn of document.querySelectorAll("button, a[role='button']")) {
    const label = (btn.innerText || "").trim().toLowerCase();
    if (rejectLabels.includes(label)) {
      btn.click();
      break;
    }
  }
})();
