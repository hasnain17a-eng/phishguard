const CIRCUMFERENCE = 2 * Math.PI * 52; // matches r="52" in index.html

const scanForm = document.getElementById("scan-form");
const urlInput = document.getElementById("url-input");
const scanBtn = document.getElementById("scan-btn");
const toggleL2 = document.getElementById("toggle-l2");
const toggleL3 = document.getElementById("toggle-l3");
const errorBanner = document.getElementById("error-banner");
const resultsSection = document.getElementById("results");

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
  scoreEl.textContent = String(clamped);

  badge.className = "verdict-badge";
  if (label === "High risk") {
    arc.style.stroke = "#ef4444";
    badge.classList.add("verdict-high");
    note.textContent = "Multiple strong phishing indicators were triggered.";
  } else if (label === "Suspicious") {
    arc.style.stroke = "#f59e0b";
    badge.classList.add("verdict-suspicious");
    note.textContent = "Proceed cautiously and double-check the domain.";
  } else {
    arc.style.stroke = "#22c55e";
    badge.classList.add("verdict-low");
    note.textContent = "Low risk from completed checks — not a guarantee of safety.";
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
  } catch (err) {
    showError("Could not reach the PhishGuard Flask server.");
  } finally {
    scanBtn.disabled = false;
    scanBtn.classList.remove("loading");
    scanBtn.querySelector(".btn-label").textContent = "Analyze URL";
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

    document.getElementById("model-badge").textContent = `${bestName} · ${(m.accuracy * 100).toFixed(1)}% Acc`;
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

loadMetrics();
