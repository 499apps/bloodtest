// 4 distinct procedural glass + solid-accent orbit objects.
// Tuned with visible cool-slate glass edge tint so every silhouette reads clearly at 64 px in grayscale.

import * as THREE from "three";
import { PALETTE } from "./drop-object.js";

function createGlassMat(theme) {
  const p = PALETTE[theme];
  return new THREE.MeshPhysicalMaterial({
    color: new THREE.Color(p.glassTint),
    roughness: 0.14,
    metalness: 0.06,
    clearcoat: 1.0,
    clearcoatRoughness: 0.06,
    envMapIntensity: 1.15,
    transparent: true,
    opacity: 0.68,
  });
}

function createAccentMat(hex) {
  return new THREE.MeshPhysicalMaterial({
    color: new THREE.Color(hex),
    roughness: 0.22,
    metalness: 0.08,
    clearcoat: 0.72,
    clearcoatRoughness: 0.12,
    envMapIntensity: 0.9,
    emissive: new THREE.Color(hex),
    emissiveIntensity: 0.0,
  });
}

function buildPadlock(glassMat, accentMat) {
  const g = new THREE.Group();
  const shape = new THREE.Shape();
  const w = 0.28, h = 0.25, r = 0.08;
  shape.moveTo(-w + r, -h);
  shape.lineTo(w - r, -h);
  shape.quadraticCurveTo(w, -h, w, -h + r);
  shape.lineTo(w, h - r);
  shape.quadraticCurveTo(w, h, w - r, h);
  shape.lineTo(-w + r, h);
  shape.quadraticCurveTo(-w, h, -w, h - r);
  shape.lineTo(-w, -h + r);
  shape.quadraticCurveTo(-w, -h, -w + r, -h);

  const bodyGeo = new THREE.ExtrudeGeometry(shape, {
    depth: 0.20,
    bevelEnabled: true,
    bevelThickness: 0.045,
    bevelSize: 0.04,
    bevelSegments: 4,
  });
  bodyGeo.center();
  const body = new THREE.Mesh(bodyGeo, glassMat);
  body.position.y = -0.10;
  g.add(body);

  const shackleGeo = new THREE.TorusGeometry(0.175, 0.052, 16, 32, Math.PI);
  const shackle = new THREE.Mesh(shackleGeo, glassMat);
  shackle.position.y = 0.18;
  g.add(shackle);

  const dot = new THREE.Mesh(new THREE.CylinderGeometry(0.068, 0.068, 0.32, 20), accentMat);
  dot.rotation.x = Math.PI / 2;
  dot.position.set(0, -0.06, 0);
  g.add(dot);

  const slot = new THREE.Mesh(new THREE.BoxGeometry(0.058, 0.13, 0.32), accentMat);
  slot.position.set(0, -0.16, 0);
  g.add(slot);

  return g;
}

function buildDoor(glassMat, accentMat) {
  const g = new THREE.Group();
  const pillarGeo = new THREE.BoxGeometry(0.10, 0.72, 0.18);
  const left = new THREE.Mesh(pillarGeo, glassMat);
  left.position.set(-0.26, 0, 0);
  const right = new THREE.Mesh(pillarGeo, glassMat);
  right.position.set(0.26, 0, 0);
  const top = new THREE.Mesh(new THREE.BoxGeometry(0.62, 0.10, 0.18), glassMat);
  top.position.set(0, 0.34, 0);
  const bottom = new THREE.Mesh(new THREE.BoxGeometry(0.66, 0.07, 0.20), glassMat);
  bottom.position.set(0, -0.35, 0);
  g.add(left, right, top, bottom);

  const pivot = new THREE.Group();
  pivot.position.set(-0.20, -0.01, 0);
  pivot.rotation.y = 0.44;
  const panel = new THREE.Mesh(new THREE.BoxGeometry(0.38, 0.60, 0.075), accentMat);
  panel.position.set(0.19, 0, 0);
  const knob = new THREE.Mesh(new THREE.SphereGeometry(0.044, 16, 14), glassMat);
  knob.position.set(0.32, -0.02, 0.06);
  pivot.add(panel, knob);
  g.add(pivot);

  return g;
}

function buildRocket(glassMat, accentMat) {
  const g = new THREE.Group();
  const pts = [
    new THREE.Vector2(0.0, -0.32),
    new THREE.Vector2(0.12, -0.31),
    new THREE.Vector2(0.185, -0.14),
    new THREE.Vector2(0.205, 0.05),
    new THREE.Vector2(0.175, 0.24),
    new THREE.Vector2(0.09, 0.37),
    new THREE.Vector2(0.0, 0.45),
  ];
  const body = new THREE.Mesh(new THREE.LatheGeometry(pts, 32), glassMat);
  g.add(body);

  const nosePts = [
    new THREE.Vector2(0.178, 0.22),
    new THREE.Vector2(0.105, 0.35),
    new THREE.Vector2(0.0, 0.455),
  ];
  const nose = new THREE.Mesh(new THREE.LatheGeometry(nosePts, 28), accentMat);
  g.add(nose);

  const windowDot = new THREE.Mesh(new THREE.SphereGeometry(0.075, 20, 16), accentMat);
  windowDot.scale.set(1, 1, 0.5);
  windowDot.position.set(0, 0.06, 0.19);
  g.add(windowDot);

  const finShape = new THREE.Shape();
  finShape.moveTo(0, -0.05);
  finShape.lineTo(0.18, -0.26);
  finShape.lineTo(0.18, -0.32);
  finShape.lineTo(0, -0.24);
  finShape.closePath();
  const finGeo = new THREE.ExtrudeGeometry(finShape, {
    depth: 0.055,
    bevelEnabled: true,
    bevelThickness: 0.014,
    bevelSize: 0.014,
    bevelSegments: 2,
  });
  finGeo.translate(0, 0, -0.0275);

  for (let i = 0; i < 3; i++) {
    const fin = new THREE.Mesh(finGeo, i === 0 ? accentMat : glassMat);
    fin.position.set(Math.cos((i * Math.PI * 2) / 3) * 0.11, 0, Math.sin((i * Math.PI * 2) / 3) * 0.11);
    fin.rotation.y = -(i * Math.PI * 2) / 3;
    g.add(fin);
  }

  g.rotation.z = -0.24;
  return g;
}

function buildOpenBox(glassMat, accentMat) {
  const g = new THREE.Group();
  const base = new THREE.Mesh(new THREE.BoxGeometry(0.50, 0.36, 0.46), glassMat);
  base.position.y = -0.10;
  g.add(base);

  const core = new THREE.Mesh(new THREE.BoxGeometry(0.32, 0.24, 0.30), accentMat);
  core.position.y = 0.02;
  g.add(core);

  const lidPivot = new THREE.Group();
  lidPivot.position.set(0, 0.08, -0.23);
  lidPivot.rotation.x = -0.62;
  const lid = new THREE.Mesh(new THREE.BoxGeometry(0.54, 0.085, 0.50), glassMat);
  lid.position.set(0, 0.042, 0.23);
  const lidTab = new THREE.Mesh(new THREE.BoxGeometry(0.20, 0.095, 0.11), accentMat);
  lidTab.position.set(0, 0.046, 0.45);
  lidPivot.add(lid, lidTab);
  g.add(lidPivot);

  g.rotation.y = 0.45;
  g.rotation.x = 0.18;
  return g;
}

export const AREA_LAYOUT = [
  { id: "settings", label: "Settings", pos: [-2.55, 0.38, -0.30], builder: buildPadlock },
  { id: "ports", label: "Open doors", pos: [-1.45, -0.82, 0.72], builder: buildDoor },
  { id: "startup", label: "Starts with Windows", pos: [1.48, -0.78, 0.68], builder: buildRocket },
  { id: "apps", label: "Apps", pos: [2.52, 0.42, -0.28], builder: buildOpenBox },
];

export function createOrbitObjects() {
  const root = new THREE.Group();
  root.name = "orbit-objects";
  const items = new Map();

  for (const def of AREA_LAYOUT) {
    const glassMat = createGlassMat("light");
    const accentMat = createAccentMat(PALETTE.light.liquidUnfinished);
    const group = def.builder(glassMat, accentMat);
    group.name = `orbit-${def.id}`;
    group.position.set(def.pos[0], def.pos[1], def.pos[2]);

    const ringGeo = new THREE.RingGeometry(0.38, 0.46, 36);
    ringGeo.rotateX(-Math.PI / 2);
    const ringMat = new THREE.MeshBasicMaterial({
      color: PALETTE.light.liquidAttn,
      transparent: true,
      opacity: 0.0,
      side: THREE.DoubleSide,
      depthWrite: false,
    });
    const ring = new THREE.Mesh(ringGeo, ringMat);
    ring.position.y = -0.46;
    group.add(ring);

    root.add(group);
    items.set(def.id, {
      id: def.id,
      basePos: new THREE.Vector3(...def.pos),
      group,
      glassMat,
      accentMat,
      ringMat,
      ring,
      status: "not_checked",
      selected: false,
      targetAccent: new THREE.Color(PALETTE.light.liquidUnfinished),
      targetEmissive: 0.0,
      targetRingOpacity: 0.0,
    });
  }

  function applyStates(areas, theme, selectedId) {
    const p = PALETTE[theme];
    for (const [id, item] of items) {
      const st = areas?.[id] || { status: "not_checked" };
      item.status = st.status;
      item.selected = selectedId === id;

      const isFrosted =
        st.status === "not_checked" ||
        st.status === "partial_ok" ||
        st.status === "partial_attention" ||
        st.status === "partial_action";

      let accentHex = p.liquidUnfinished;
      let emissive = 0.0;
      let ringOp = 0.0;

      if (st.status === "checking") {
        accentHex = p.liquidUnfinished;
        emissive = theme === "dark" ? 0.25 : 0.08;
        ringOp = 0.55;
        item.ringMat.color.setHex(accentHex);
      } else if (st.status === "ok") {
        accentHex = p.liquidGood;
        emissive = theme === "dark" ? 0.16 : 0.0;
        ringOp = item.selected ? 0.6 : 0.0;
        item.ringMat.color.setHex(p.liquidGood);
      } else if (st.status === "partial_ok") {
        accentHex = p.liquidUnfinished;
        emissive = 0.0;
        ringOp = item.selected ? 0.45 : 0.2;
        item.ringMat.color.setHex(p.liquidUnfinished);
      } else if (st.status === "attention" || st.status === "partial_attention") {
        accentHex = p.liquidAttn;
        emissive = theme === "dark" ? 0.35 : 0.12;
        ringOp = item.selected ? 0.8 : 0.52;
        item.ringMat.color.setHex(p.liquidAttn);
      } else if (st.status === "action" || st.status === "partial_action") {
        accentHex = p.liquidAct;
        emissive = theme === "dark" ? 0.42 : 0.16;
        ringOp = item.selected ? 0.85 : 0.6;
        item.ringMat.color.setHex(p.liquidAct);
      } else {
        accentHex = theme === "dark" ? 0x627788 : 0x7a8d9c;
        emissive = 0.0;
        ringOp = item.selected ? 0.42 : 0.0;
        item.ringMat.color.setHex(accentHex);
      }

      item.glassMat.color.setHex(isFrosted ? p.frostTint : p.glassTint);
      item.glassMat.roughness = isFrosted ? 0.44 : 0.14;
      item.glassMat.opacity = isFrosted ? (theme === "dark" ? 0.62 : 0.72) : (theme === "dark" ? 0.52 : 0.64);

      item.targetAccent.setHex(accentHex);
      item.targetEmissive = emissive;
      item.targetRingOpacity = ringOp;
    }
  }

  function step(dt, instant = false) {
    let moving = false;
    const k = instant ? 1.0 : Math.min(1.0, dt * 8.0);
    for (const item of items.values()) {
      item.accentMat.color.lerp(item.targetAccent, k);
      item.accentMat.emissive.lerp(item.targetAccent, k);
      item.accentMat.emissiveIntensity += (item.targetEmissive - item.accentMat.emissiveIntensity) * k;
      item.ringMat.opacity += (item.targetRingOpacity - item.ringMat.opacity) * k;
      const targetScale = item.selected ? 1.22 : 1.0;
      const nextScale = item.group.scale.x + (targetScale - item.group.scale.x) * k;
      item.group.scale.setScalar(nextScale);

      if (
        Math.abs(item.accentMat.color.r - item.targetAccent.r) +
        Math.abs(item.accentMat.color.g - item.targetAccent.g) +
        Math.abs(item.accentMat.color.b - item.targetAccent.b) > 0.004 ||
        Math.abs(item.accentMat.emissiveIntensity - item.targetEmissive) > 0.005 ||
        Math.abs(item.ringMat.opacity - item.targetRingOpacity) > 0.005 ||
        Math.abs(nextScale - targetScale) > 0.003
      ) {
        moving = true;
      }
    }
    return moving;
  }

  function dispose() {
    root.traverse((obj) => {
      if (obj.geometry) obj.geometry.dispose();
    });
    for (const item of items.values()) {
      item.glassMat.dispose();
      item.accentMat.dispose();
      item.ringMat.dispose();
    }
  }

  return {
    root,
    items,
    applyStates,
    step,
    dispose,
  };
}
