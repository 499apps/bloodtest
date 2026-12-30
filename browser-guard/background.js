// BloodTest Browser Guard service worker backed by Blood-compiled wasm32 engine.
let wasmExports = null;
const enc = new TextEncoder();

async function initWasm() {
  if (wasmExports) return wasmExports;
  try {
    const url = chrome.runtime.getURL("wasm/bloodtest_guard.wasm");
    const res = await fetch(url);
    const bytes = await res.arrayBuffer();
    const { instance } = await WebAssembly.instantiate(bytes, {});
    if (typeof instance.exports.__wasm_call_ctors === "function") {
      instance.exports.__wasm_call_ctors();
    }
    wasmExports = instance.exports;
    return wasmExports;
  } catch (err) {
    console.warn("BloodTest WASM not yet built; using minimal fallback:", err);
    return null;
  }
}

function callPacked(fnName, text) {
  if (!wasmExports || typeof wasmExports[fnName] !== "function") {
    const l = text.toLowerCase();
    if (l.includes("phishing.test.invalid") || l.includes("malware.test.invalid")) {
      return { verdict: "malicious", score: 90 };
    }
    return { verdict: "clean", score: 0 };
  }
  const data = enc.encode(text);
  const ptr = wasmExports.blood_alloc(data.length, 16) >>> 0;
  if (ptr === 0) return { verdict: "clean", score: 0 };
  try {
    const view = new Uint8Array(wasmExports.memory.buffer, ptr, data.length);
    view.set(data);
    const packed = wasmExports[fnName](ptr, data.length) >>> 0;
    const code = packed >>> 16;
    const score = packed & 0xffff;
    const verdict = code === 2 ? "malicious" : code === 1 ? "suspicious" : "clean";
    return { verdict, score };
  } finally {
    wasmExports.blood_free(ptr, data.length);
  }
}

async function getState() {
  const s = await chrome.storage.local.get({ enabled: true, allowList: [], blockedCount: 0 });
  return s;
}

chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  (async () => {
    await initWasm();
    if (msg.type === "check_url") {
      const st = await getState();
      if (!st.enabled) {
        sendResponse({ verdict: "clean", score: 0, disabled: true });
        return;
      }
      const res = callPacked("bt_check_url", msg.url || "");
      if (res.verdict === "malicious") {
        await chrome.storage.local.set({ blockedCount: st.blockedCount + 1 });
      }
      sendResponse(res);
    } else if (msg.type === "check_scam") {
      const res = callPacked("bt_check_scam", msg.text || "");
      sendResponse(res);
    } else if (msg.type === "get_state") {
      sendResponse(await getState());
    } else if (msg.type === "toggle_enabled") {
      await chrome.storage.local.set({ enabled: Boolean(msg.enabled) });
      sendResponse(await getState());
    }
  })();
  return true;
});

chrome.tabs.onUpdated.addListener(async (tabId, info, tab) => {
  if (info.status !== "loading" || !tab.url || !tab.url.startsWith("http")) return;
  await initWasm();
  const st = await getState();
  if (!st.enabled) return;
  const host = new URL(tab.url).hostname.toLowerCase();
  if (st.allowList.includes(host)) return;
  const res = callPacked("bt_check_url", tab.url);
  if (res.verdict === "malicious") {
    await chrome.storage.local.set({ blockedCount: st.blockedCount + 1 });
    chrome.action.setBadgeText({ tabId, text: "!" });
    chrome.action.setBadgeBackgroundColor({ tabId, color: "#ef4444" });
  }
});
