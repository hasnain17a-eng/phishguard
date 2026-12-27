const CIRCUMFERENCE = 2 * Math.PI * 52; // matches r="52" in index.html

const scanForm = document.getElementById("scan-form");
const urlInput = document.getElementById("url-input");
const scanBtn = document.getElementById("scan-btn");
const toggleL2 = document.getElementById("toggle-l2");
const toggleL3 = document.getElementById("toggle-l3");
const errorBanner = document.getElementById("error-banner");
const resultsSection = document.getElementById("results");

/* ============================================================
   1. Interactive 3D WebGL Scene (Three.js) — reacts to verdict
   ============================================================ */
let sceneAccentController = { setColor: () => {}, setSpeed: () => {} };

function init3DBackground() {
  const canvas = document.getElementById("bg-3d");
  if (!canvas || typeof THREE === "undefined") return;

  try {
    const renderer = new THREE.WebGLRenderer({ canvas, alpha: true, antialias: true });
    renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));
    renderer.setSize(window.innerWidth, window.innerHeight);

    const scene = new THREE.Scene();
    const camera = new THREE.PerspectiveCamera(55, window.innerWidth / window.innerHeight, 0.1, 100);
    camera.position.z = 11;

    // Group holding the central 3D cyber-shield core
    const coreGroup = new THREE.Group();
    coreGroup.position.set(0, 0.2, 0);
    scene.add(coreGroup);

    const accentColor = new THREE.Color(0x38bdf8);
    const targetColor = new THREE.Color(0x38bdf8);
    let spinBoost = 1;
    let targetSpinBoost = 1;

    // Outer wireframe icosahedron (3D cyber mesh)
    const outerGeo = new THREE.IcosahedronGeometry(3.4, 1);
    const outerMat = new THREE.MeshBasicMaterial({
      color: accentColor,
      wireframe: true,
      transparent: true,
      opacity: 0.22,
    });
    const outerMesh = new THREE.Mesh(outerGeo, outerMat);
    coreGroup.add(outerMesh);

    // Inner glowing octahedron core
    const innerGeo = new THREE.OctahedronGeometry(1.7, 0);
    const innerMat = new THREE.MeshBasicMaterial({
      color: 0x818cf8,
      wireframe: true,
      transparent: true,
      opacity: 0.35,
    });
    const innerMesh = new THREE.Mesh(innerGeo, innerMat);
    coreGroup.add(innerMesh);

    // Orbital torus rings
    const ringGeo = new THREE.TorusGeometry(4.6, 0.025, 16, 120);
    const ringMat = new THREE.MeshBasicMaterial({
      color: accentColor,
      transparent: true,
      opacity: 0.28,
    });
    const ring1 = new THREE.Mesh(ringGeo, ringMat);
    ring1.rotation.x = Math.PI / 2.6;
    coreGroup.add(ring1);

    const ring2 = new THREE.Mesh(ringGeo, ringMat);
    ring2.rotation.y = Math.PI / 3;
    ring2.rotation.x = -Math.PI / 4;
    ring2.scale.set(1.18, 1.18, 1.18);
    coreGroup.add(ring2);

    // Floating 3D starfield / particle network
    const particleCount = 420;
    const positions = new Float32Array(particleCount * 3);
    for (let i = 0; i < particleCount; i++) {
      positions[i * 3] = (Math.random() - 0.5) * 32;
      positions[i * 3 + 1] = (Math.random() - 0.5) * 20;
      positions[i * 3 + 2] = (Math.random() - 0.5) * 20 - 2;
    }
    const particleGeo = new THREE.BufferGeometry();
    particleGeo.setAttribute("position", new THREE.BufferAttribute(positions, 3));
    const particleMat = new THREE.PointsMaterial({
      color: accentColor,
      size: 0.075,
      transparent: true,
      opacity: 0.6,
    });
    const particles = new THREE.Points(particleGeo, particleMat);
    scene.add(particles);

    // Smooth mouse parallax
    let mouseX = 0;
    let mouseY = 0;
    window.addEventListener("mousemove", (e) => {
      mouseX = (e.clientX / window.innerWidth - 0.5) * 2;
      mouseY = (e.clientY / window.innerHeight - 0.5) * 2;
    });

    window.addEventListener("resize", () => {
      camera.aspect = window.innerWidth / window.innerHeight;
      camera.updateProjectionMatrix();
      renderer.setSize(window.innerWidth, window.innerHeight);
    });

    sceneAccentController = {
      setColor(hex) {
        targetColor.set(hex);
      },
      setSpeed(mult) {
        targetSpinBoost = mult;
      },
    };

    const clock = new THREE.Clock();
    function animate() {
      requestAnimationFrame(animate);
      const dt = clock.getDelta();

      accentColor.lerp(targetColor, 0.04);
      outerMat.color.copy(accentColor);
      ringMat.color.copy(accentColor);
      particleMat.color.copy(accentColor);

      spinBoost += (targetSpinBoost - spinBoost) * 0.05;

      outerMesh.rotation.y += dt * 0.16 * spinBoost;
      outerMesh.rotation.x += dt * 0.08 * spinBoost;

      innerMesh.rotation.y -= dt * 0.34 * spinBoost;
      innerMesh.rotation.z += dt * 0.18 * spinBoost;

      ring1.rotation.z += dt * 0.12 * spinBoost;
      ring2.rotation.z -= dt * 0.09 * spinBoost;

      particles.rotation.y += dt * 0.025;

      // Subtle camera parallax following mouse
      camera.position.x += (mouseX * 1.15 - camera.position.x) * 0.04;
      camera.position.y += (-mouseY * 0.75 - camera.position.y) * 0.04;
      camera.lookAt(scene.position);

      renderer.render(scene, camera);
    }
    animate();
  } catch {
    // WebGL unavailable — CSS background still looks great.
  }
}

/* ============================================================
   2. CSS 3D Perspective Tilt on Cards
   ============================================================ */
function init3DTiltCards() {
  const cards = document.querySelectorAll(".tilt-card");
  cards.forEach((card) => {
    card.addEventListener("mousemove", (e) => {
      const rect = card.getBoundingClientRect();
      const px = (e.clientX - rect.left) / rect.width;
      const py = (e.clientY - rect.top) / rect.height;
      const rotY = (px - 0.5) * 9;
      const rotX = (0.5 - py) * 7;
      card.style.transform = `rotateX(${rotX}deg) rotateY(${rotY}deg) translateZ(6px)`;
      card.style.setProperty("--mx", `${px * 100}%`);
      card.style.setProperty("--my", `${py * 100}%`);
    });
    card.addEventListener("mouseleave", () => {
      card.style.transform = "rotateX(0deg) rotateY(0deg) translateZ(0px)";
    });
  });
}

/* ============================================================
   3. PhishGuard UI Logic
   ============================================================ */
function showError(msg) {
  errorBanner.textContent = msg;
  errorBanner.classList.remove("hidden");
}

function clearError() {
  errorBanner.textContent = "";
  errorBanner.classList.add("hidden");
}

function renderKVGrid(container, entries) {
  container.innerHTML = "";
  for (const [key, val] of entries) {
    const item = document.createElement("div");
    item.className = "kv-item";
    const kEl = document.createElement("div");
    kEl.className = "kv-key";
    kEl.textContent = key;
    const vEl = document.createElement("div");
    vEl.className = "kv-val";
    vEl.textContent = val === null || val === undefined || val === "" ? "—" : String(val);
    item.appendChild(kEl);
    item.appendChild(vEl);
    container.appendChild(item);
  }
}

function renderList(ul, items, emptyText) {
  ul.innerHTML = "";
  if (!items || items.length === 0) {
    const li = document.createElement("li");
    li.textContent = emptyText;
    ul.appendChild(li);
    return;
  }
  for (const text of items) {
    const li = document.createElement("li");
    li.textContent = text;
    ul.appendChild(li);
  }
}

function updateGauge(score, label) {
  const arc = document.getElementById("gauge-arc");
  const scoreEl = document.getElementById("score-value");
  const badge = document.getElementById("verdict-badge");
  const note = document.getElementById("verdict-note");

  const clamped = Math.max(0, Math.min(100, Number(score) || 0));
  arc.style.strokeDashoffset = String(CIRCUMFERENCE * (1 - clamped / 100));

  // Smooth count-up animation for the score number
  let current = 0;
  const step = Math.max(1, Math.ceil(clamped / 24));
  const timer = setInterval(() => {
    current = Math.min(clamped, current + step);
    scoreEl.textContent = String(current);
    if (current >= clamped) clearInterval(timer);
  }, 22);

  badge.className = "verdict-badge";
  if (label === "High risk") {
    arc.style.stroke = "#ef4444";
    badge.classList.add("verdict-high");
    note.textContent = "Multiple strong phishing indicators were triggered.";
    sceneAccentController.setColor(0xef4444);
  } else if (label === "Suspicious") {
    arc.style.stroke = "#f59e0b";
    badge.classList.add("verdict-suspicious");
    note.textContent = "Proceed cautiously and double-check the domain.";
    sceneAccentController.setColor(0xf59e0b);
  } else {
    arc.style.stroke = "#22c55e";
    badge.classList.add("verdict-low");
    note.textContent = "Low risk from completed checks — not a guarantee of safety.";
    sceneAccentController.setColor(0x22c55e);
  }
  badge.textContent = label;
}

function renderResults(data) {
  const { risk, normalized_url, phishing_probability, url_features, domain_check, page_check } = data;
  const scores = risk.layer_scores || { url_model: 0, domain_check: 0, page_check: 0 };

  updateGauge(risk.score, risk.label);
  document.getElementById("normalized-url").textContent = normalized_url || data.input_url;

  document.getElementById("l1-pts").textContent = `${scores.url_model} / 60`;
  document.getElementById("l1-fill").style.width = `${Math.min(100, (scores.url_model / 60) * 100)}%`;

  document.getElementById("l2-pts").textContent = `${scores.domain_check} / 20`;
  document.getElementById("l2-fill").style.width = `${Math.min(100, (scores.domain_check / 20) * 100)}%`;

  document.getElementById("l3-pts").textContent = `${scores.page_check} / 25`;
  document.getElementById("l3-fill").style.width = `${Math.min(100, (scores.page_check / 25) * 100)}%`;

  renderList(
    document.getElementById("reasons-list"),
    risk.reasons,
    "No strong phishing indicators were triggered by the completed checks."
  );

  const skippedBlock = document.getElementById("skipped-block");
  if (risk.skipped_checks && risk.skipped_checks.length > 0) {
    skippedBlock.classList.remove("hidden");
    renderList(document.getElementById("skipped-list"), risk.skipped_checks, "");
  } else {
    skippedBlock.classList.add("hidden");
  }

  // Layer 1 tab
  const l1Entries = [
    ["phishing_probability", `${(phishing_probability * 100).toFixed(2)}%`],
    ...Object.entries(url_features || {}),
  ];
  renderKVGrid(document.getElementById("l1-grid"), l1Entries);

  // Layer 2 tab
  if (!domain_check) {
    renderKVGrid(document.getElementById("l2-grid"), [["status", "Disabled by user"]]);
  } else {
    const w = domain_check.whois || {};
    const s = domain_check.ssl || {};
    renderKVGrid(document.getElementById("l2-grid"), [
      ["hostname", domain_check.hostname],
      ["whois_status", w.status],
      ["domain_age_days", w.age_days],
      ["created_on", w.creation_date],
      ["ssl_status", s.status],
      ["ssl_issuer", s.issuer],
      ["ssl_expires", s.expires],
      ["ssl_days_left", s.days_until_expiry],
      ["error", domain_check.error || w.error || s.error || "None"],
    ]);
  }

  // Layer 3 tab
  if (!page_check) {
    renderKVGrid(document.getElementById("l3-grid"), [["status", "Disabled by user"]]);
  } else {
    renderKVGrid(document.getElementById("l3-grid"), [
      ["status", page_check.status],
      ["http_status", page_check.status_code],
      ["redirects", page_check.redirects],
      ["page_title", page_check.page_title],
      ["has_password_field", page_check.has_password_field],
      ["external_forms", (page_check.external_form_actions || []).length],
      ["brand_mismatches", (page_check.brand_mismatches || []).join(", ") || "None"],
      ["error", page_check.error || "None"],
    ]);
  }

  resultsSection.classList.remove("hidden");
  resultsSection.scrollIntoView({ behavior: "smooth", block: "start" });
}

async function analyzeUrl(rawUrl) {
  clearError();
  scanBtn.disabled = true;
  scanBtn.classList.add("loading");
  scanBtn.querySelector(".btn-label").textContent = "Scanning…";
  sceneAccentController.setSpeed(3.2);
  sceneAccentController.setColor(0x38bdf8);

  try {
    const res = await fetch("/api/analyze", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        url: rawUrl,
        use_layer2: toggleL2.checked,
        use_layer3: toggleL3.checked,
      }),
    });
    const data = await res.json();
    if (!res.ok) {
      showError(data.error || "Failed to analyze URL.");
      return;
    }
    renderResults(data);
  } catch {
    showError("Could not reach the PhishGuard Flask server.");
  } finally {
    scanBtn.disabled = false;
    scanBtn.classList.remove("loading");
    scanBtn.querySelector(".btn-label").textContent = "Analyze URL";
    sceneAccentController.setSpeed(1);
  }
}

async function loadMetrics() {
  try {
    const res = await fetch("/api/metrics");
    if (!res.ok) return;
    const data = await res.json();
    const bestName = data.best_model_name;
    const m = data.models && data.models[bestName];
    if (!m) return;

    const badge = document.getElementById("model-badge");
    badge.innerHTML = `<span class="live-dot"></span> ${bestName} · ${(m.accuracy * 100).toFixed(1)}% Acc`;
    document.getElementById("stat-model").textContent = bestName;
    document.getElementById("stat-acc").textContent = `${(m.accuracy * 100).toFixed(2)}%`;
    document.getElementById("stat-prec").textContent = `${(m.precision_phishing * 100).toFixed(2)}%`;
    document.getElementById("stat-rec").textContent = `${(m.recall_phishing * 100).toFixed(2)}%`;
    document.getElementById("stat-f1").textContent = `${(m.f1_phishing * 100).toFixed(2)}%`;
  } catch {
    document.getElementById("model-badge").textContent = "Model ready";
  }
}

scanForm.addEventListener("submit", (e) => {
  e.preventDefault();
  const val = urlInput.value.trim();
  if (!val) {
    showError("Please enter a URL to analyze.");
    return;
  }
  analyzeUrl(val);
});

document.querySelectorAll(".chip").forEach((chip) => {
  chip.addEventListener("click", () => {
    urlInput.value = chip.dataset.url;
    analyzeUrl(chip.dataset.url);
  });
});

document.querySelectorAll(".tab").forEach((tab) => {
  tab.addEventListener("click", () => {
    document.querySelectorAll(".tab").forEach((t) => t.classList.remove("active"));
    document.querySelectorAll(".tab-panel").forEach((p) => p.classList.remove("active"));
    tab.classList.add("active");
    document.getElementById(tab.dataset.tab).classList.add("active");
  });
});

init3DBackground();
init3DTiltCards();
loadMetrics();
