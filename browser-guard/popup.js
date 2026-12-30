const toggle = document.getElementById("toggle");
const blocked = document.getElementById("blocked");
const urlIn = document.getElementById("url-in");
const urlOut = document.getElementById("url-out");

function renderToggle(on) {
  toggle.textContent = on ? "ON" : "OFF";
  toggle.classList.toggle("on", on);
}

chrome.runtime.sendMessage({ type: "get_state" }, (st) => {
  if (!st) return;
  renderToggle(st.enabled);
  blocked.textContent = String(st.blockedCount || 0);
});

toggle.onclick = () => {
  const next = toggle.textContent !== "ON";
  chrome.runtime.sendMessage({ type: "toggle_enabled", enabled: next }, (st) => {
    if (st) renderToggle(st.enabled);
  });
};

document.getElementById("btn-check").onclick = () => {
  const u = urlIn.value.trim();
  if (!u) return;
  chrome.runtime.sendMessage({ type: "check_url", url: u }, (res) => {
    if (!res) return;
    urlOut.textContent = "Verdict: " + res.verdict.toUpperCase() + " (score " + res.score + ")";
    urlOut.style.color = res.verdict === "malicious" ? "#f87171" : res.verdict === "suspicious" ? "#fbbf24" : "#4ade80";
  });
};
