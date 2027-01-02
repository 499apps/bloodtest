// Isolated hero 3D object ("The Drop") so the product symbol can be swapped in R10.
// Built procedurally with Three.js (no external models, textures, or HDR files).

import * as THREE from "three";

export const PALETTE = {
  light: {
    bg: 0xf7f5f1,
    floor: 0xf4f1ec,
    liquidUnfinished: 0x8ea4b4,
    liquidGood: 0x0b7a6b,
    liquidAttn: 0xa46200,
    liquidAct: 0xb3392b,
    glassTint: 0xdce6ea,
    glassAttenuation: 0xa7bec6,
    frostTint: 0xcbd5dc,
    keyLight: 0xfffaf2,
    rimLight: 0xc7e0f0,
    shadowOpacity: 0.16,
  },
  dark: {
    bg: 0x10161d,
    floor: 0x10161d,
    liquidUnfinished: 0x6f8494,
    liquidGood: 0x2fb39f,
    liquidAttn: 0xe69f33,
    liquidAct: 0xe66f60,
    glassTint: 0xc8d8e6,
    glassAttenuation: 0x5c7a8c,
    frostTint: 0x4b5e6e,
    keyLight: 0xe8f1f8,
    rimLight: 0x4fd1bd,
    shadowOpacity: 0.45,
  },
};

function dropRadiusAtT(t) {
  // Single C-infinity smooth teardrop curve (Piriform family):
  // perfect rounded hemispherical bottom (t=0), plump lower belly (~t=0.31),
  // gentle concave taper upward to a soft rounded apex (t=1). Zero ledges!
  if (t <= 0 || t >= 1) return 0.0;
  // u=0 bottom, u=1 top: r(t) = 1.98 * sqrt(t) * (1 - t)^0.92 * (0.92 + 0.16*(1-t))
  const r = 1.98 * Math.sqrt(t) * Math.pow(1 - t, 0.90) * (1.0 + 0.12 * (1 - t));
  return Math.max(0.0, r * 1.12);
}

function buildTeardropGeometry(scaleX, scaleY, radialSegs = 64, heightSegs = 56) {
  const pts = [];
  for (let i = 0; i <= heightSegs; i++) {
    const t = i / heightSegs;
    const r = i === 0 || i === heightSegs ? 0.0 : dropRadiusAtT(t) * scaleX;
    const y = (t - 0.45) * scaleY;
    pts.push(new THREE.Vector2(r, y));
  }
  const geo = new THREE.LatheGeometry(pts, radialSegs);

  // Subtle hand-made organic asymmetry.
  const pos = geo.attributes.position;
  for (let i = 0; i < pos.count; i++) {
    const x = pos.getX(i);
    const y = pos.getY(i);
    const z = pos.getZ(i);
    const r = Math.hypot(x, z);
    if (r > 0.002) {
      const ang = Math.atan2(z, x);
      const t = y / scaleY + 0.45;
      const wobble = 1.0 + 0.018 * Math.sin(ang * 2.0 + t * 2.5) + 0.009 * Math.cos(ang * 3.0 - t * 1.4);
      pos.setX(i, x * wobble);
      pos.setZ(i, z * wobble);
    }
  }
  geo.computeVertexNormals();
  return geo;
}

export function createDropObject() {
  const group = new THREE.Group();
  group.name = "hero-drop";

  const HEIGHT = 2.75;
  const RADIUS = 1.02;
  const INNER_HEIGHT = 2.38;
  const INNER_RADIUS = 0.85;
  const INNER_MIN_Y = -0.45 * INNER_HEIGHT;

  // Dynamic horizontal clip plane for the liquid volume.
  const clipPlane = new THREE.Plane(new THREE.Vector3(0, -1, 0), INNER_MIN_Y);

  // 1. Inner liquid volume — rich saturated deep liquid (not washed out).
  const liquidGeo = buildTeardropGeometry(INNER_RADIUS, INNER_HEIGHT, 56, 48);
  const liquidMat = new THREE.MeshPhysicalMaterial({
    color: new THREE.Color(PALETTE.light.liquidUnfinished),
    roughness: 0.16,
    metalness: 0.04,
    clearcoat: 0.85,
    clearcoatRoughness: 0.10,
    envMapIntensity: 0.65,
    side: THREE.DoubleSide,
    clippingPlanes: [clipPlane],
    clipShadows: true,
    transparent: false,
    opacity: 1.0,
    emissive: new THREE.Color(0x000000),
    emissiveIntensity: 0.0,
  });
  const liquidMesh = new THREE.Mesh(liquidGeo, liquidMat);
  liquidMesh.name = "drop-liquid";
  liquidMesh.renderOrder = 1;
  group.add(liquidMesh);

  // 2. Meniscus cap disc at the liquid surface (crisp reflective waterline + ripple).
  const meniscusGeo = new THREE.CircleGeometry(1, 56);
  meniscusGeo.rotateX(-Math.PI / 2);
  const meniscusBasePos = meniscusGeo.attributes.position.array.slice();
  const meniscusMat = new THREE.MeshPhysicalMaterial({
    color: new THREE.Color(PALETTE.light.liquidUnfinished).offsetHSL(0, -0.02, 0.11),
    roughness: 0.06,
    metalness: 0.05,
    clearcoat: 1.0,
    clearcoatRoughness: 0.03,
    envMapIntensity: 1.25,
    transparent: true,
    opacity: 0.96,
    side: THREE.DoubleSide,
  });
  const meniscusMesh = new THREE.Mesh(meniscusGeo, meniscusMat);
  meniscusMesh.name = "drop-meniscus";
  meniscusMesh.renderOrder = 2;
  group.add(meniscusMesh);

  // 3. Single delicate bright air bubble just below the meniscus.
  const bubbleGeo = new THREE.SphereGeometry(0.088, 24, 18);
  const bubbleMat = new THREE.MeshPhysicalMaterial({
    color: 0xffffff,
    roughness: 0.05,
    metalness: 0.0,
    clearcoat: 1.0,
    clearcoatRoughness: 0.02,
    transparent: true,
    opacity: 0.58,
    envMapIntensity: 1.6,
  });
  const bubbleMesh = new THREE.Mesh(bubbleGeo, bubbleMat);
  bubbleMesh.renderOrder = 3;
  group.add(bubbleMesh);

  // 4. Thick clear outer glass shell — subtle slate edge tint + physical clearcoat.
  const glassGeo = buildTeardropGeometry(RADIUS, HEIGHT, 64, 56);
  const glassMat = new THREE.MeshPhysicalMaterial({
    color: new THREE.Color(PALETTE.light.glassTint),
    roughness: 0.05,
    metalness: 0.02,
    ior: 1.44,
    reflectivity: 1.0,
    clearcoat: 1.0,
    clearcoatRoughness: 0.03,
    envMapIntensity: 1.35,
    transparent: true,
    opacity: 0.34,
    depthWrite: false,
    side: THREE.FrontSide,
  });
  const glassMesh = new THREE.Mesh(glassGeo, glassMat);
  glassMesh.name = "drop-glass";
  glassMesh.renderOrder = 4;
  group.add(glassMesh);

  // Crisp subtle Fresnel silhouette rim shader/shell so glass ALWAYS reads cleanly against #F7F5F1.
  const rimGeo = buildTeardropGeometry(RADIUS * 1.002, HEIGHT * 1.002, 56, 48);
  const rimMat = new THREE.ShaderMaterial({
    transparent: true,
    depthWrite: false,
    uniforms: {
      uColor: { value: new THREE.Color(0x3f5866) },
      uPower: { value: 2.1 },
      uStrength: { value: 0.52 },
    },
    vertexShader: `
      varying vec3 vNormalV;
      varying vec3 vViewPos;
      void main() {
        vec4 mvPos = modelViewMatrix * vec4(position, 1.0);
        vViewPos = -mvPos.xyz;
        vNormalV = normalize(normalMatrix * normal);
        gl_Position = projectionMatrix * mvPos;
      }
    `,
    fragmentShader: `
      uniform vec3 uColor;
      uniform float uPower;
      uniform float uStrength;
      varying vec3 vNormalV;
      varying vec3 vViewPos;
      void main() {
        vec3 n = normalize(vNormalV);
        vec3 v = normalize(vViewPos);
        float fres = pow(1.0 - max(0.0, dot(n, v)), uPower);
        float spec = pow(max(0.0, dot(reflect(-normalize(vec3(-0.55, 0.72, 0.45)), n), v)), 48.0);
        vec3 col = mix(uColor, vec3(1.0), spec * 0.9);
        float alpha = clamp(fres * uStrength + spec * 0.65, 0.0, 0.85);
        gl_FragColor = vec4(col, alpha);
      }
    `,
  });
  const rimMesh = new THREE.Mesh(rimGeo, rimMat);
  rimMesh.name = "drop-glass-rim";
  rimMesh.renderOrder = 5;
  group.add(rimMesh);

  // 5. Soft studio caustic + contact shadow on the seamless surface below.
  const causticCanvas = document.createElement("canvas");
  causticCanvas.width = 256;
  causticCanvas.height = 256;
  const ctx = causticCanvas.getContext("2d");
  const grad = ctx.createRadialGradient(128, 128, 8, 128, 128, 120);
  grad.addColorStop(0.0, "rgba(255,255,255,0.95)");
  grad.addColorStop(0.32, "rgba(255,255,255,0.55)");
  grad.addColorStop(0.68, "rgba(255,255,255,0.12)");
  grad.addColorStop(1.0, "rgba(255,255,255,0.0)");
  ctx.fillStyle = grad;
  ctx.fillRect(0, 0, 256, 256);
  const causticTex = new THREE.CanvasTexture(causticCanvas);

  const causticGeo = new THREE.PlaneGeometry(3.2, 2.5);
  causticGeo.rotateX(-Math.PI / 2);
  const causticMat = new THREE.MeshBasicMaterial({
    map: causticTex,
    color: new THREE.Color(0x0b7a6b),
    transparent: true,
    opacity: 0.28,
    depthWrite: false,
  });
  const causticMesh = new THREE.Mesh(causticGeo, causticMat);
  causticMesh.position.set(0.18, -1.48, 0.14);
  group.add(causticMesh);

  let qualityTier = "high";
  let lastFill = 0;
  let lastTheme = "light";
  const targetColor = new THREE.Color(PALETTE.light.liquidUnfinished);
  const currentColor = new THREE.Color(PALETTE.light.liquidUnfinished);

  function setQuality(tier) {
    qualityTier = tier;
    rimMesh.visible = tier !== "low";
  }

  function updateLiquidGeometry(fill, rippleAmp, ripplePhase, theme) {
    const p = PALETTE[theme];
    const clampedFill = Math.max(0, Math.min(1, fill));
    lastFill = clampedFill;
    lastTheme = theme;

    // Leave upper ~26% clear glass apex + meniscus visible even at 100% checkup completion (like p1-drop-v4!).
    const t = clampedFill <= 0.001 ? 0 : clampedFill * 0.72;
    const planeY = INNER_MIN_Y + t * INNER_HEIGHT;

    const showLiquid = clampedFill > 0.015;
    liquidMesh.visible = showLiquid;
    meniscusMesh.visible = showLiquid;
    bubbleMesh.visible = showLiquid && clampedFill > 0.16;

    clipPlane.constant = planeY + Math.sin(ripplePhase) * rippleAmp * 0.04;

    if (showLiquid) {
      const radiusAtLevel = Math.max(0.05, dropRadiusAtT(t) * INNER_RADIUS * 0.99);
      meniscusMesh.position.y = planeY;
      const pos = meniscusGeo.attributes.position;
      for (let i = 0; i < pos.count; i++) {
        const bx = meniscusBasePos[i * 3];
        const bz = meniscusBasePos[i * 3 + 2];
        const r = Math.hypot(bx, bz);
        const wave = rippleAmp > 0.001
          ? Math.sin(r * 9.5 - ripplePhase * 1.9) * rippleAmp * 0.048 * (1 - r * 0.4)
          : 0;
        const rimCurve = Math.pow(r, 4) * 0.028;
        pos.setXYZ(i, bx * radiusAtLevel, wave + rimCurve, bz * radiusAtLevel);
      }
      pos.needsUpdate = true;
      meniscusGeo.computeVertexNormals();

      bubbleMesh.position.set(radiusAtLevel * 0.34, planeY - 0.12, radiusAtLevel * 0.25);
      bubbleMesh.scale.setScalar(0.75 + clampedFill * 0.32);
    }

    const frosted = clampedFill <= 0.015;
    if (frosted) {
      glassMat.roughness = 0.44;
      glassMat.color.setHex(p.frostTint);
      glassMat.opacity = theme === "dark" ? 0.52 : 0.62;
      rimMat.uniforms.uColor.value.setHex(theme === "dark" ? 0x8aa1b2 : 0x5c7382);
      rimMat.uniforms.uStrength.value = theme === "dark" ? 0.55 : 0.46;
      causticMat.color.setHex(theme === "dark" ? 0x3f5261 : 0xb2bec7);
      causticMat.opacity = theme === "dark" ? 0.32 : 0.24;
    } else {
      glassMat.roughness = 0.05;
      glassMat.color.setHex(p.glassTint);
      glassMat.opacity = theme === "dark" ? 0.28 : 0.22;
      rimMat.uniforms.uColor.value.setHex(theme === "dark" ? 0x9ec5d8 : 0x3b5563);
      rimMat.uniforms.uStrength.value = theme === "dark" ? 0.64 : 0.52;
      causticMat.color.copy(currentColor);
      causticMat.opacity = theme === "dark" ? 0.42 : 0.28;
    }
  }

  function applyColor(hex, instant = false) {
    targetColor.setHex(hex);
    if (instant) {
      currentColor.copy(targetColor);
    } else {
      currentColor.lerp(targetColor, 0.18);
    }
    liquidMat.color.copy(currentColor);
    meniscusMat.color.copy(currentColor).offsetHSL(0, -0.02, lastTheme === "dark" ? 0.10 : 0.12);
    liquidMat.emissive.copy(currentColor);
    liquidMat.emissiveIntensity = lastTheme === "dark" ? 0.18 : 0.0;
    return !currentColor.equals(targetColor);
  }

  function colorDelta() {
    return (
      Math.abs(currentColor.r - targetColor.r) +
      Math.abs(currentColor.g - targetColor.g) +
      Math.abs(currentColor.b - targetColor.b)
    );
  }

  function dispose() {
    liquidGeo.dispose(); liquidMat.dispose();
    meniscusGeo.dispose(); meniscusMat.dispose();
    bubbleGeo.dispose(); bubbleMat.dispose();
    glassGeo.dispose(); glassMat.dispose();
    rimGeo.dispose(); rimMat.dispose();
    causticGeo.dispose(); causticMat.dispose(); causticTex.dispose();
  }

  return {
    group,
    setQuality,
    updateLiquidGeometry,
    applyColor,
    colorDelta,
    getFill: () => lastFill,
    dispose,
  };
}
