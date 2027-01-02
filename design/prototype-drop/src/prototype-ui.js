// Stage 1 interactive state workbench for "The Drop" prototype.
// Strict CSP-safe: no inline scripts, no innerHTML with untrusted data, zero external requests.

import { createDropScene, computeDropPresentation } from "./scene.js";

const AREAS = [
  { id: "settings", label: "Settings", desc: "Windows safety switches" },
  { id: "ports", label: "Open doors", desc: "Ports open to your network" },
  { id: "startup", label: "Starts with Windows", desc: "Programs that launch automatically" },
  { id: "apps", label: "Apps", desc: "Installed apps with known updates" },
];

const STATUS_OPTIONS = [
  { value: "not_checked", label: "Not checked" },
  { value: "checking", label: "Checking…" },
  { value: "ok", label: "Checked — OK" },
  { value: "partial_ok", label: "Partly checked — OK so far" },
  { value: "attention", label: "Needs attention" },
  { value: "partial_attention", label: "Partly checked — needs attention" },
  { value: "action", label: "Action today" },
  { value: "partial_action", label: "Partly checked — action today" },
];

const PRESETS = {
  welcome: {
    label: "Welcome",
    headline: "Let's check your PC.",
    sub: "Private and free. Nothing leaves this PC unless you update the threat list. Works beside Microsoft Defender.",
    areas: { settings: "not_checked", ports: "not_checked", startup: "not_checked", apps: "not_checked" },
  },
  checking_1: {
    label: "Checkup 1/4",
    headline: "Looking at which doors are open…",
    sub: "1 of 4 areas checked so far. Final color appears when the checkup finishes.",
    areas: { settings: "ok", ports: "checking", startup: "not_checked", apps: "not_checked" },
  },
  checking_2: {
    label: "Checkup 2/4",
    headline: "Looking at which apps start with Windows…",
    sub: "2 of 4 areas checked so far. Final color appears when the checkup finishes.",
    areas: { settings: "ok", ports: "ok", startup: "checking", apps: "not_checked" },
  },
  all_good: {
    label: "All good (Teal)",
    headline: "We found nothing that needs your attention.",
    sub: "All 4 areas were checked today. No score warnings remain.",
    areas: { settings: "ok", ports: "ok", startup: "ok", apps: "ok" },
  },
  attention: {
    label: "Attention (Amber)",
    headline: "Your PC is in good shape. 2 things to look at.",
    sub: "All 4 areas checked. Nothing urgent today.",
    areas: { settings: "ok", ports: "attention", startup: "ok", apps: "attention" },
  },
  action: {
    label: "Action today (Coral)",
    headline: "1 thing needs action today.",
    sub: "All 4 areas checked. Start with the top card below.",
    areas: { settings: "ok", ports: "action", startup: "attention", apps: "ok" },
  },
  one_not_checked: {
    label: "1 area not checked",
    headline: "Checkup incomplete — no score shown.",
    sub: "3 of 4 areas checked. Starts with Windows could not be checked, so the drop cannot turn teal.",
    areas: { settings: "ok", ports: "ok", startup: "not_checked", apps: "ok" },
  },
  partial_finding: {
    label: "Partly checked + finding",
    headline: "1 thing to look at (partial checkup).",
    sub: "Open doors was only partly checked: its glass stays frosted, and its finding is still shown.",
    areas: { settings: "ok", ports: "partial_attention", startup: "ok", apps: "ok" },
  },
  nothing_checked: {
    label: "Nothing checked",
    headline: "Nothing was checked.",
    sub: "The drop stays frosted glass until a checkup runs.",
    areas: { settings: "not_checked", ports: "not_checked", startup: "not_checked", apps: "not_checked" },
  },
};

function toneText(tone) {
  if (tone === "good") return "Good — Teal";
  if (tone === "attention") return "Needs attention — Amber";
  if (tone === "action") return "Action today — Coral";
  if (tone === "unfinished") return "Incomplete — Pale blue-gray";
  return "Not checked — Frosted glass";
}

function fallbackImageFor(tone, theme) {
  const key = tone === "empty" ? "empty" : tone === "unfinished" ? "checking" : tone;
  return `./fallbacks/drop-${key}-${theme}.webp`;
}

function areaSummaryText(status) {
  const found = STATUS_OPTIONS.find((o) => o.value === status);
  return found ? found.label : status;
}

function init() {
  const root = document.documentElement;
  const canvas = document.getElementById("drop-canvas");
  const fallbackImg = document.getElementById("drop-fallback");
  const fallbackNote = document.getElementById("fallback-note");
  const statusBadge = document.getElementById("status-badge");
  const headlineEl = document.getElementById("stage-headline");
  const subEl = document.getElementById("stage-sub");
  const scoreEl = document.getElementById("score-readout");
  const fillReadout = document.getElementById("fill-readout");
  const drawsReadout = document.getElementById("hud-draws");
  const qualityReadout = document.getElementById("hud-quality");
  const areaButtonsHost = document.getElementById("area-buttons");
  const presetHost = document.getElementById("preset-buttons");
  const areaSelectsHost = document.getElementById("area-controls");
  const fillSlider = document.getElementById("manual-fill-slider");
  const fillAutoBtn = document.getElementById("manual-fill-auto");
  const themeBtn = document.getElementById("toggle-theme");
  const motionBtn = document.getElementById("toggle-motion");
  const disable3dBtn = document.getElementById("toggle-3d");
  const rippleBtn = document.getElementById("trigger-ripple");

  const prefersDark = window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches;
  const prefersReduced = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  const state = {
    theme: prefersDark ? "dark" : "light",
    reducedMotion: prefersReduced,
    disable3d: false,
    selectedArea: null,
    manualFill: null,
    activePreset: "attention",
    areas: {
      settings: { status: "ok" },
      ports: { status: "attention" },
      startup: { status: "ok" },
      apps: { status: "attention" },
    },
  };

  let sceneCtrl = null;
  let webglFailedReason = null;

  function syncThemeDom() {
    root.setAttribute("data-theme", state.theme);
    themeBtn.textContent = state.theme === "light" ? "Switch to Dark" : "Switch to Light";
    themeBtn.setAttribute("aria-pressed", String(state.theme === "dark"));
  }

  function syncMotionDom() {
    motionBtn.textContent = state.reducedMotion ? "Motion: Reduced" : "Motion: Full";
    motionBtn.setAttribute("aria-pressed", String(state.reducedMotion));
  }

  function sync3dDom() {
    const useFallback = state.disable3d || Boolean(webglFailedReason);
    disable3dBtn.textContent = state.disable3d ? "Turn on 3D" : "Turn off 3D";
    disable3dBtn.setAttribute("aria-pressed", String(state.disable3d));
    canvas.hidden = useFallback;
    fallbackImg.hidden = !useFallback;
    if (useFallback) {
      fallbackNote.hidden = false;
      fallbackNote.textContent = webglFailedReason
        ? `Still picture shown (${webglFailedReason}). Everything works without 3D.`
        : "3D turned off — showing the matching still picture from the real scene.";
    } else {
      fallbackNote.hidden = true;
    }
  }

  function syncReadouts() {
    const pres = computeDropPresentation(state);
    statusBadge.dataset.tone = pres.tone;
    statusBadge.textContent = toneText(pres.tone);

    const preset = state.activePreset ? PRESETS[state.activePreset] : null;
    if (preset) {
      headlineEl.textContent = preset.headline;
      subEl.textContent = preset.sub;
    } else if (pres.allComplete) {
      headlineEl.textContent =
        pres.tone === "good"
          ? "We found nothing that needs your attention."
          : pres.tone === "action"
            ? "Action needed today."
            : "A few things to look at.";
      subEl.textContent = "All 4 areas checked. Custom combination.";
    } else if (pres.fill <= 0.001) {
      headlineEl.textContent = "Nothing was checked.";
      subEl.textContent = "The drop stays frosted glass until a checkup runs.";
    } else {
      headlineEl.textContent = pres.hasAction
        ? "Action needed (checkup incomplete)."
        : pres.hasAttention
          ? "Something to look at (checkup incomplete)."
          : "Checkup incomplete — no score shown.";
      subEl.textContent = `${pres.checkedFull} full, ${pres.checkedPartial} partly checked of 4 areas.`;
    }

    if (pres.canShowScore) {
      const score = pres.tone === "good" ? 96 : pres.tone === "attention" ? 82 : 54;
      scoreEl.textContent = `${score}`;
      scoreEl.dataset.shown = "yes";
      scoreEl.setAttribute("aria-label", `Score ${score} out of 100`);
    } else {
      scoreEl.textContent = "—";
      scoreEl.dataset.shown = "no";
      scoreEl.setAttribute("aria-label", "No score until all 4 areas are checked");
    }

    fillReadout.textContent = `${Math.round(pres.fill * 100)}% full (${pres.checkedFull}/4 full${pres.checkedPartial ? `, ${pres.checkedPartial} partial` : ""})`;
    fallbackImg.src = fallbackImageFor(pres.tone, state.theme);
    fallbackImg.alt = `BloodTest glass drop showing ${toneText(pres.tone)}`;

    if (fillSlider) {
      fillSlider.value = String(Math.round(pres.fill * 100));
    }

    // Update area buttons & selects.
    for (const a of AREAS) {
      const btn = areaButtonsHost.querySelector(`[data-area="${a.id}"]`);
      const st = state.areas[a.id].status;
      if (btn) {
        btn.setAttribute("aria-pressed", String(state.selectedArea === a.id));
        const sub = btn.querySelector(".area-status");
        if (sub) sub.textContent = areaSummaryText(st);
        btn.dataset.status = st;
      }
      const sel = areaSelectsHost.querySelector(`[data-area-select="${a.id}"]`);
      if (sel && sel.value !== st) sel.value = st;
    }

    for (const b of presetHost.querySelectorAll("[data-preset]")) {
      b.setAttribute("aria-pressed", String(b.dataset.preset === state.activePreset));
    }

    if (sceneCtrl && !state.disable3d && !webglFailedReason) {
      sceneCtrl.setState({
        theme: state.theme,
        reducedMotion: state.reducedMotion,
        selectedArea: state.selectedArea,
        manualFill: state.manualFill,
        areas: state.areas,
      });
    }
  }

  // Build preset buttons.
  for (const [key, p] of Object.entries(PRESETS)) {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "chip-btn";
    btn.dataset.preset = key;
    btn.textContent = p.label;
    btn.addEventListener("click", () => {
      state.activePreset = key;
      state.manualFill = null;
      state.selectedArea = null;
      for (const a of AREAS) {
        state.areas[a.id] = { status: p.areas[a.id] };
      }
      syncReadouts();
    });
    presetHost.appendChild(btn);
  }

  // Build accessible HTML buttons corresponding to the 4 3D objects.
  const overviewBtn = document.createElement("button");
  overviewBtn.type = "button";
  overviewBtn.className = "area-btn";
  overviewBtn.dataset.area = "__overview";
  const ovTitle = document.createElement("strong");
  ovTitle.textContent = "Whole drop";
  const ovSub = document.createElement("span");
  ovSub.className = "area-status";
  ovSub.textContent = "Center view";
  overviewBtn.append(ovTitle, ovSub);
  overviewBtn.addEventListener("click", () => {
    state.selectedArea = null;
    syncReadouts();
  });
  areaButtonsHost.appendChild(overviewBtn);

  for (const a of AREAS) {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "area-btn";
    btn.dataset.area = a.id;
    const title = document.createElement("strong");
    title.textContent = a.label;
    const sub = document.createElement("span");
    sub.className = "area-status";
    sub.textContent = areaSummaryText(state.areas[a.id].status);
    btn.append(title, sub);
    btn.addEventListener("click", () => {
      state.selectedArea = state.selectedArea === a.id ? null : a.id;
      syncReadouts();
    });
    areaButtonsHost.appendChild(btn);

    const row = document.createElement("label");
    row.className = "ctrl-row";
    const span = document.createElement("span");
    span.textContent = a.label;
    const sel = document.createElement("select");
    sel.dataset.areaSelect = a.id;
    for (const opt of STATUS_OPTIONS) {
      const o = document.createElement("option");
      o.value = opt.value;
      o.textContent = opt.label;
      sel.appendChild(o);
    }
    sel.value = state.areas[a.id].status;
    sel.addEventListener("change", () => {
      state.activePreset = null;
      state.areas[a.id] = { status: sel.value };
      syncReadouts();
    });
    row.append(span, sel);
    areaSelectsHost.appendChild(row);
  }

  fillSlider.addEventListener("input", () => {
    state.activePreset = null;
    state.manualFill = Number(fillSlider.value) / 100;
    syncReadouts();
  });

  fillAutoBtn.addEventListener("click", () => {
    state.manualFill = null;
    syncReadouts();
  });

  themeBtn.addEventListener("click", () => {
    state.theme = state.theme === "light" ? "dark" : "light";
    syncThemeDom();
    syncReadouts();
  });

  motionBtn.addEventListener("click", () => {
    state.reducedMotion = !state.reducedMotion;
    syncMotionDom();
    syncReadouts();
  });

  disable3dBtn.addEventListener("click", () => {
    state.disable3d = !state.disable3d;
    sync3dDom();
    syncReadouts();
  });

  rippleBtn.addEventListener("click", () => {
    if (sceneCtrl && !state.disable3d && !webglFailedReason) {
      sceneCtrl.triggerRipple();
    }
  });

  // Periodically refresh idle-draw proof readout (does NOT trigger WebGL draws).
  setInterval(() => {
    if (!sceneCtrl || state.disable3d || webglFailedReason) {
      drawsReadout.textContent = "0 draws/s (3D off)";
      return;
    }
    const st = sceneCtrl.getStats();
    drawsReadout.textContent = `${st.drawsLastSecond} draws/s · ${st.totalDraws} total`;
    qualityReadout.textContent = `Quality: ${st.qualityTier}`;
  }, 500);

  syncThemeDom();
  syncMotionDom();

  sceneCtrl = createDropScene(canvas, {
    onFallback(reason) {
      webglFailedReason = reason;
      sync3dDom();
    },
    onStats(st) {
      drawsReadout.textContent = `${st.drawsLastSecond} draws/s · ${st.totalDraws} total`;
      qualityReadout.textContent = `Quality: ${st.qualityTier}`;
    },
  });

  // Expose safe read/control handle for automated verification & Stage 1 video capture.
  window.__BLOODTEST_DROP__ = {
    setPreset(key, opts) {
      const p = PRESETS[key];
      if (!p) throw new Error(`Unknown preset: ${key}`);
      state.activePreset = key;
      state.manualFill = null;
      state.selectedArea = null;
      for (const a of AREAS) state.areas[a.id] = { status: p.areas[a.id] };
      syncReadouts();
      if (opts?.instant && sceneCtrl) {
        sceneCtrl.setState(
          { theme: state.theme, reducedMotion: state.reducedMotion, selectedArea: null, manualFill: null, areas: state.areas },
          { instant: true }
        );
      }
    },
    setTheme(theme) {
      state.theme = theme === "dark" ? "dark" : "light";
      syncThemeDom();
      syncReadouts();
      if (sceneCtrl) sceneCtrl.setState({ theme: state.theme }, { instant: true });
    },
    setArea(id) {
      state.selectedArea = id || null;
      syncReadouts();
    },
    setDisable3d(flag) {
      state.disable3d = Boolean(flag);
      sync3dDom();
      syncReadouts();
    },
    triggerRipple() {
      if (sceneCtrl) sceneCtrl.triggerRipple();
    },
    getStats() {
      return sceneCtrl ? sceneCtrl.getStats() : { webglOk: false, totalDraws: 0, drawsLastSecond: 0 };
    },
    getPresentation() {
      return computeDropPresentation(state);
    },
    getState() {
      return { ...state, areas: { ...state.areas } };
    },
  };

  sync3dDom();
  syncReadouts();
}

if (document.readyState === "loading") {
  document.addEventListener("DOMContentLoaded", init);
} else {
  init();
}
