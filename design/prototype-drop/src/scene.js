// Single-canvas Three.js scene controller for "The Drop".
// Pure view layer: accepts a simple state object via setState(), never reads PC data.
// Zero network requests, zero HDR files, strict on-demand rendering (0 draws when idle or hidden).

import * as THREE from "three";
import { createDropObject, PALETTE } from "./drop-object.js";
import { AREA_LAYOUT, createOrbitObjects } from "./orbit-objects.js";

function buildStudioEnvironment(renderer, theme) {
  const envScene = new THREE.Scene();
  const isDark = theme === "dark";
  envScene.background = new THREE.Color(isDark ? 0x16202a : 0xf2efe9);

  // Large soft upper-left key softbox panel.
  const keyGeo = new THREE.PlaneGeometry(14, 10);
  const keyMat = new THREE.MeshBasicMaterial({
    color: isDark ? 0xe6eff6 : 0xffffff,
    side: THREE.DoubleSide,
  });
  const keyPanel = new THREE.Mesh(keyGeo, keyMat);
  keyPanel.position.set(-8, 6, 5);
  keyPanel.lookAt(0, 0, 0);
  envScene.add(keyPanel);

  // Faint right rim panel for crisp glass edge highlights.
  const rimGeo = new THREE.PlaneGeometry(7, 12);
  const rimMat = new THREE.MeshBasicMaterial({
    color: isDark ? 0x6ddccf : 0xddeef7,
    side: THREE.DoubleSide,
  });
  const rimPanel = new THREE.Mesh(rimGeo, rimMat);
  rimPanel.position.set(9, 2.5, -2);
  rimPanel.lookAt(0, 0, 0);
  envScene.add(rimPanel);

  // Soft overhead fill dome panel.
  const topGeo = new THREE.PlaneGeometry(18, 18);
  const topMat = new THREE.MeshBasicMaterial({
    color: isDark ? 0x263544 : 0xfaf7f2,
    side: THREE.DoubleSide,
  });
  const topPanel = new THREE.Mesh(topGeo, topMat);
  topPanel.position.set(0, 10, 0);
  topPanel.rotation.x = Math.PI / 2;
  envScene.add(topPanel);

  // Warm ground bounce.
  const botGeo = new THREE.PlaneGeometry(20, 20);
  const botMat = new THREE.MeshBasicMaterial({
    color: isDark ? 0x0b1117 : 0xe4dfd6,
    side: THREE.DoubleSide,
  });
  const botPanel = new THREE.Mesh(botGeo, botMat);
  botPanel.position.set(0, -6, 0);
  botPanel.rotation.x = -Math.PI / 2;
  envScene.add(botPanel);

  // Studio backdrop with negative-fill dark cards so clear glass edges catch crisp contrast.
  const negGeo = new THREE.PlaneGeometry(4.5, 14);
  const negMat = new THREE.MeshBasicMaterial({
    color: isDark ? 0x05080c : 0x384652,
    side: THREE.DoubleSide,
  });
  const negL = new THREE.Mesh(negGeo, negMat);
  negL.position.set(-10, 0, -4);
  negL.lookAt(0, 0, 0);
  envScene.add(negL);
  const negR = new THREE.Mesh(negGeo, negMat);
  negR.position.set(10, 0, -4);
  negR.lookAt(0, 0, 0);
  envScene.add(negR);

  const pmrem = new THREE.PMREMGenerator(renderer);
  const envRT = pmrem.fromScene(envScene, 0.035);
  pmrem.dispose();

  keyGeo.dispose(); keyMat.dispose();
  rimGeo.dispose(); rimMat.dispose();
  topGeo.dispose(); topMat.dispose();
  botGeo.dispose(); botMat.dispose();
  negGeo.dispose(); negMat.dispose();
  return envRT;
}

export function computeDropPresentation(state) {
  const areaIds = ["settings", "ports", "startup", "apps"];
  let checkedFull = 0;
  let checkedPartial = 0;
  let hasAttention = false;
  let hasAction = false;
  let anyChecking = false;

  for (const id of areaIds) {
    const s = state.areas?.[id]?.status || "not_checked";
    if (s === "ok" || s === "attention" || s === "action") checkedFull++;
    if (s === "partial_ok" || s === "partial_attention" || s === "partial_action") checkedPartial++;
    if (s === "attention" || s === "partial_attention") hasAttention = true;
    if (s === "action" || s === "partial_action") hasAction = true;
    if (s === "checking") anyChecking = true;
  }

  const allComplete = checkedFull === 4 && checkedPartial === 0 && !anyChecking;
  const fill = typeof state.manualFill === "number"
    ? Math.max(0, Math.min(1, state.manualFill))
    : Math.max(0, Math.min(1, (checkedFull + checkedPartial * 0.5) / 4));

  // Strict honesty rules:
  // - Action/Attention color shows even when incomplete.
  // - Teal shows ONLY when all 4 areas are fully checked and nothing needs attention.
  // - Incomplete with no findings uses pale blue-gray ("unfinished").
  let tone = "empty";
  if (fill <= 0.001 && !hasAction && !hasAttention) {
    tone = "empty";
  } else if (hasAction) {
    tone = "action";
  } else if (hasAttention) {
    tone = "attention";
  } else if (allComplete && fill >= 0.999) {
    tone = "good";
  } else {
    tone = "unfinished";
  }

  return {
    checkedFull,
    checkedPartial,
    allComplete,
    hasAction,
    hasAttention,
    anyChecking,
    fill,
    tone,
    canShowScore: allComplete,
    canShowTeal: tone === "good" && allComplete,
  };
}

export function createDropScene(canvas, { onFallback = () => {}, onStats = () => {} } = {}) {
  let renderer;
  try {
    renderer = new THREE.WebGLRenderer({
      canvas,
      antialias: true,
      alpha: false,
      powerPreference: "high-performance",
      preserveDrawingBuffer: true,
    });
  } catch (err) {
    onFallback(`WebGL unavailable: ${err.message}`);
    return null;
  }

  if (!renderer.getContext()) {
    onFallback("WebGL context could not be created.");
    return null;
  }

  renderer.localClippingEnabled = true;
  renderer.toneMapping = THREE.ACESFilmicToneMapping;
  renderer.toneMappingExposure = 1.05;
  renderer.outputColorSpace = THREE.SRGBColorSpace;

  const scene = new THREE.Scene();
  scene.background = new THREE.Color(PALETTE.light.bg);

  const camera = new THREE.PerspectiveCamera(34, 1, 0.1, 40);
  const DEFAULT_CAM_POS = new THREE.Vector3(0, 0.25, 8.6);
  const DEFAULT_CAM_LOOK = new THREE.Vector3(0, -0.08, 0);
  camera.position.copy(DEFAULT_CAM_POS);
  camera.lookAt(DEFAULT_CAM_LOOK);

  // Lights complementing the procedural studio PMREM environment.
  const keyLight = new THREE.DirectionalLight(PALETTE.light.keyLight, 2.0);
  keyLight.position.set(-4.5, 5.5, 4.2);
  scene.add(keyLight);

  const rimLight = new THREE.DirectionalLight(PALETTE.light.rimLight, 0.9);
  rimLight.position.set(5.2, 2.2, -3.5);
  scene.add(rimLight);

  const hemiLight = new THREE.HemisphereLight(0xffffff, 0xe8e2d8, 0.72);
  scene.add(hemiLight);

  // Soft seamless studio cyclorama (floor blends invisibly into background with fog).
  scene.fog = new THREE.Fog(PALETTE.light.bg, 11, 22);
  const floorGeo = new THREE.PlaneGeometry(36, 22);
  floorGeo.rotateX(-Math.PI / 2);
  const floorMat = new THREE.MeshBasicMaterial({
    color: PALETTE.light.bg,
    transparent: true,
    opacity: 0.0,
    depthWrite: false,
  });
  const floorMesh = new THREE.Mesh(floorGeo, floorMat);
  floorMesh.position.y = -1.52;
  scene.add(floorMesh);

  let envRT = buildStudioEnvironment(renderer, "light");
  scene.environment = envRT.texture;

  const drop = createDropObject();
  scene.add(drop.group);

  const orbits = createOrbitObjects();
  scene.add(orbits.root);

  let state = {
    theme: "light",
    reducedMotion: false,
    selectedArea: null,
    manualFill: null,
    areas: {
      settings: { status: "not_checked" },
      ports: { status: "not_checked" },
      startup: { status: "not_checked" },
      apps: { status: "not_checked" },
    },
  };

  let qualityTier = "high";
  let currentFill = 0;
  let targetFill = 0;
  let targetColorHex = PALETTE.light.liquidUnfinished;
  let rippleAmp = 0;
  let ripplePhase = 0;
  let targetTiltX = 0;
  let targetTiltY = 0;
  let currentTiltX = 0;
  let currentTiltY = 0;

  const targetCamPos = DEFAULT_CAM_POS.clone();
  const targetCamLook = DEFAULT_CAM_LOOK.clone();
  const currentCamLook = DEFAULT_CAM_LOOK.clone();

  let rafId = 0;
  let lastFrameTime = 0;
  let disposed = false;
  let contextLost = false;
  let totalDraws = 0;
  const drawTimestamps = [];
  let qualityMeasured = false;
  let firstSecondFrames = 0;
  let firstSecondStart = 0;

  function resize() {
    if (disposed || contextLost) return;
    const rect = canvas.getBoundingClientRect();
    const w = Math.max(1, Math.round(rect.width));
    const h = Math.max(1, Math.round(rect.height));
    const maxDpr = qualityTier === "high" ? 2 : qualityTier === "medium" ? 1.25 : 1;
    const dpr = Math.min(window.devicePixelRatio || 1, maxDpr);
    renderer.setPixelRatio(dpr);
    renderer.setSize(w, h, false);
    camera.aspect = w / h;
    camera.updateProjectionMatrix();
    requestRender();
  }

  function toneColor(tone, theme) {
    const p = PALETTE[theme];
    if (tone === "good") return p.liquidGood;
    if (tone === "attention") return p.liquidAttn;
    if (tone === "action") return p.liquidAct;
    return p.liquidUnfinished;
  }

  function applyTheme(theme) {
    const p = PALETTE[theme];
    scene.background.setHex(p.bg);
    scene.fog.color.setHex(p.bg);
    floorMat.color.setHex(p.bg);
    keyLight.color.setHex(p.keyLight);
    rimLight.color.setHex(p.rimLight);
    hemiLight.color.setHex(theme === "dark" ? 0x9cb4c8 : 0xffffff);
    hemiLight.groundColor.setHex(theme === "dark" ? 0x0d141c : 0xe4dfd6);
    hemiLight.intensity = theme === "dark" ? 0.52 : 0.72;
    const nextEnv = buildStudioEnvironment(renderer, theme);
    envRT.dispose();
    envRT = nextEnv;
    scene.environment = envRT.texture;
  }

  function setQuality(tier) {
    if (qualityTier === tier) return;
    qualityTier = tier;
    drop.setQuality(tier);
    const pres = computeDropPresentation(state);
    orbits.applyStates(state.areas, state.theme, state.selectedArea, qualityTier);
    targetColorHex = toneColor(pres.tone, state.theme);
    resize();
  }

  function setState(next, { triggerRipple = false, instant = false } = {}) {
    if (disposed) return;
    const themeChanged = next.theme && next.theme !== state.theme;
    const prevFill = currentFill;
    state = {
      ...state,
      ...next,
      areas: { ...state.areas, ...(next.areas || {}) },
    };

    if (themeChanged) {
      applyTheme(state.theme);
    }

    const pres = computeDropPresentation(state);
    targetFill = pres.fill;
    targetColorHex = toneColor(pres.tone, state.theme);

    if (triggerRipple && !state.reducedMotion) {
      rippleAmp = 1.0;
      ripplePhase = 0;
    } else if (Math.abs(targetFill - prevFill) > 0.08 && !state.reducedMotion) {
      rippleAmp = Math.max(rippleAmp, 0.58);
    }

    // Focus camera gently on selected area (< 450 ms damped) or return home.
    const layoutDef = state.selectedArea
      ? AREA_LAYOUT.find((a) => a.id === state.selectedArea)
      : null;
    if (layoutDef) {
      targetCamLook.set(layoutDef.pos[0] * 0.72, layoutDef.pos[1] * 0.65, layoutDef.pos[2] * 0.5);
      targetCamPos.set(layoutDef.pos[0] * 0.42, layoutDef.pos[1] * 0.35 + 0.35, 6.2);
    } else {
      targetCamLook.copy(DEFAULT_CAM_LOOK);
      targetCamPos.copy(DEFAULT_CAM_POS);
    }

    orbits.applyStates(state.areas, state.theme, state.selectedArea, qualityTier);

    if (instant || state.reducedMotion) {
      currentFill = targetFill;
      rippleAmp = 0;
      currentTiltX = 0;
      currentTiltY = 0;
      camera.position.copy(targetCamPos);
      currentCamLook.copy(targetCamLook);
      camera.lookAt(currentCamLook);
      drop.applyColor(targetColorHex, true);
      drop.updateLiquidGeometry(currentFill, 0, 0, state.theme);
      orbits.step(1, true);
      renderOnce();
      return;
    }

    requestRender();
  }

  function triggerRipple() {
    if (state.reducedMotion || disposed) return;
    rippleAmp = 1.0;
    ripplePhase = 0;
    requestRender();
  }

  function renderOnce() {
    if (disposed || contextLost || document.hidden) return;
    renderer.render(scene, camera);
    totalDraws++;
    const now = performance.now();
    drawTimestamps.push(now);
    while (drawTimestamps.length && now - drawTimestamps[0] > 1000) {
      drawTimestamps.shift();
    }
    onStats({
      totalDraws,
      drawsLastSecond: drawTimestamps.length,
      qualityTier,
      webglOk: !contextLost,
    });
  }

  function stepAndRender(now) {
    rafId = 0;
    if (disposed || contextLost || document.hidden) return;

    const dt = lastFrameTime ? Math.min(0.05, (now - lastFrameTime) / 1000) : 0.016;
    lastFrameTime = now;

    if (!qualityMeasured) {
      if (!firstSecondStart) firstSecondStart = now;
      firstSecondFrames++;
      if (now - firstSecondStart >= 1000) {
        qualityMeasured = true;
        if (firstSecondFrames < 18 && qualityTier === "high") {
          setQuality("low");
        } else if (firstSecondFrames < 32 && qualityTier === "high") {
          setQuality("medium");
        }
      }
    }

    let moving = false;

    // Fill level easing (slow, weighted glass feel).
    const fillDiff = targetFill - currentFill;
    if (Math.abs(fillDiff) > 0.002) {
      currentFill += fillDiff * Math.min(1, dt * 6.5);
      moving = true;
    } else {
      currentFill = targetFill;
    }

    // Ripple decay.
    if (rippleAmp > 0.008) {
      ripplePhase += dt * 7.2;
      rippleAmp *= Math.pow(0.24, dt);
      moving = true;
    } else {
      rippleAmp = 0;
    }

    // Liquid color transition.
    drop.applyColor(targetColorHex, false);
    if (drop.colorDelta() > 0.012) {
      moving = true;
    } else {
      drop.applyColor(targetColorHex, true);
    }

    drop.updateLiquidGeometry(currentFill, rippleAmp, ripplePhase, state.theme);

    // Subtle pointer tilt on hero drop (never spins!).
    const tx = state.reducedMotion ? 0 : targetTiltX;
    const ty = state.reducedMotion ? 0 : targetTiltY;
    const dx = tx - currentTiltX;
    const dy = ty - currentTiltY;
    if (Math.abs(dx) > 0.001 || Math.abs(dy) > 0.001) {
      currentTiltX += dx * Math.min(1, dt * 7.0);
      currentTiltY += dy * Math.min(1, dt * 7.0);
      moving = true;
    } else {
      currentTiltX = tx;
      currentTiltY = ty;
    }
    drop.group.rotation.y = currentTiltY * 0.14;
    drop.group.rotation.x = currentTiltX * 0.07;

    // Camera damping (< 450 ms focus shift).
    const camDist = camera.position.distanceTo(targetCamPos);
    const lookDist = currentCamLook.distanceTo(targetCamLook);
    if (camDist > 0.008 || lookDist > 0.008) {
      const ck = Math.min(1, dt * 9.5);
      camera.position.lerp(targetCamPos, ck);
      currentCamLook.lerp(targetCamLook, ck);
      camera.lookAt(currentCamLook);
      moving = true;
    } else {
      camera.position.copy(targetCamPos);
      currentCamLook.copy(targetCamLook);
      camera.lookAt(currentCamLook);
    }

    if (orbits.step(dt, false)) {
      moving = true;
    }

    renderOnce();

    if (moving) {
      rafId = requestAnimationFrame(stepAndRender);
    } else {
      lastFrameTime = 0;
    }
  }

  function requestRender() {
    if (disposed || contextLost || document.hidden) return;
    if (!rafId) {
      lastFrameTime = 0;
      rafId = requestAnimationFrame(stepAndRender);
    }
  }

  // Gentle pointer tilt listener (never spins).
  function onPointerMove(ev) {
    if (state.reducedMotion || disposed) return;
    const rect = canvas.getBoundingClientRect();
    if (rect.width <= 0 || rect.height <= 0) return;
    const nx = ((ev.clientX - rect.left) / rect.width) * 2 - 1;
    const ny = ((ev.clientY - rect.top) / rect.height) * 2 - 1;
    targetTiltY = Math.max(-1, Math.min(1, nx));
    targetTiltX = Math.max(-1, Math.min(1, ny * 0.6));
    requestRender();
  }

  function onPointerLeave() {
    targetTiltX = 0;
    targetTiltY = 0;
    requestRender();
  }

  function onVisibilityChange() {
    if (document.hidden && rafId) {
      cancelAnimationFrame(rafId);
      rafId = 0;
      lastFrameTime = 0;
    } else if (!document.hidden) {
      requestRender();
    }
  }

  function onContextLost(ev) {
    ev.preventDefault();
    contextLost = true;
    if (rafId) {
      cancelAnimationFrame(rafId);
      rafId = 0;
    }
    onFallback("Graphics context was lost.");
  }

  function onContextRestored() {
    contextLost = false;
    requestRender();
  }

  canvas.addEventListener("pointermove", onPointerMove);
  canvas.addEventListener("pointerleave", onPointerLeave);
  canvas.addEventListener("webglcontextlost", onContextLost);
  canvas.addEventListener("webglcontextrestored", onContextRestored);
  document.addEventListener("visibilitychange", onVisibilityChange);
  window.addEventListener("resize", resize);

  resize();
  setState(state, { instant: true });

  return {
    setState,
    setQuality,
    triggerRipple,
    forceRender: renderOnce,
    getStats: () => {
      const now = performance.now();
      while (drawTimestamps.length && now - drawTimestamps[0] > 1000) {
        drawTimestamps.shift();
      }
      return {
        totalDraws,
        drawsLastSecond: drawTimestamps.length,
        qualityTier,
        webglOk: !contextLost,
        rafActive: rafId !== 0,
        presentation: computeDropPresentation(state),
      };
    },
    dispose() {
      disposed = true;
      if (rafId) cancelAnimationFrame(rafId);
      canvas.removeEventListener("pointermove", onPointerMove);
      canvas.removeEventListener("pointerleave", onPointerLeave);
      canvas.removeEventListener("webglcontextlost", onContextLost);
      canvas.removeEventListener("webglcontextrestored", onContextRestored);
      document.removeEventListener("visibilitychange", onVisibilityChange);
      window.removeEventListener("resize", resize);
      drop.dispose();
      orbits.dispose();
      floorGeo.dispose();
      floorMat.dispose();
      envRT.dispose();
      renderer.dispose();
    },
  };
}
