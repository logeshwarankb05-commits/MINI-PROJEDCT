"use strict";

const urlInput     = document.getElementById("url-input");
const scanBtn      = document.getElementById("scan-btn");
const urlHint      = document.getElementById("url-hint");
const apiStatus    = document.getElementById("api-status");

const loadingSection = document.getElementById("loading-section");
const resultsSection = document.getElementById("results-section");
const errorCard      = document.getElementById("error-card");
const errorMsg       = document.getElementById("error-msg");

// ── Health Check ──────────────────────────────────────────────
async function checkHealth() {
  try {
    const res  = await fetch("/api/health");
    const data = await res.json();
    const { googleSafeBrowsing, virusTotal } = data.apiKeys || {};
    if (googleSafeBrowsing && virusTotal) {
      apiStatus.textContent = "All APIs active";
      apiStatus.className   = "api-badge ok";
    } else if (googleSafeBrowsing || virusTotal) {
      apiStatus.textContent = "Partial API config";
      apiStatus.className   = "api-badge warn";
    } else {
      apiStatus.textContent = "APIs not configured";
      apiStatus.className   = "api-badge";
    }
  } catch {
    apiStatus.textContent = "Server offline";
    apiStatus.className   = "api-badge";
  }
}

// ── Client-side input validation ──────────────────────────────
function validateInput(raw) {
  if (!raw) return "Please enter a URL.";
  const stripped = raw.replace(/^https?:\/\//i, "").split("/")[0];
  if (!stripped.includes(".")) {
    return `"${stripped}" is not a valid domain. Try "${stripped}.com" instead.`;
  }
  return null;
}

// ── Loading Steps ─────────────────────────────────────────────
let stepInterval = null;
const steps = Array.from(document.querySelectorAll(".loader-step"));

function startLoadingSteps() {
  let idx = 0;
  steps.forEach((s) => s.classList.remove("active", "done"));
  steps[0].classList.add("active");
  idx = 1;
  stepInterval = setInterval(() => {
    if (idx <= steps.length) {
      steps.forEach((s, i) => {
        if (i < idx)  { s.classList.remove("active"); s.classList.add("done"); }
        if (i === idx){ s.classList.add("active"); s.classList.remove("done"); }
        if (i > idx)  { s.classList.remove("active", "done"); }
      });
      idx++;
    }
  }, 2200);
}

function stopLoadingSteps() {
  clearInterval(stepInterval);
  steps.forEach((s) => { s.classList.remove("active"); s.classList.add("done"); });
}

// ── Panel visibility ──────────────────────────────────────────
function showLoading() {
  hideAll();
  loadingSection.classList.remove("hidden");
  startLoadingSteps();
}
function showResults() {
  hideAll();
  resultsSection.classList.remove("hidden");
}
function showError(msg, isDomain = false) {
  hideAll();
  errorCard.classList.remove("hidden");
  errorCard.classList.toggle("error--domain", isDomain);
  errorMsg.textContent = msg;
}
function hideAll() {
  loadingSection.classList.add("hidden");
  resultsSection.classList.add("hidden");
  errorCard.classList.add("hidden");
  errorCard.classList.remove("error--domain");
}

// ── Risk colors ───────────────────────────────────────────────
const RISK_COLORS = {
  safe: "#22c55e", moderate: "#f59e0b", high: "#f97316", dangerous: "#ef4444",
};

// ── Score card ────────────────────────────────────────────────
function renderScoreCard(data) {
  const { risk, analyzedUrl, analyzedAt, ipAddress } = data;
  const color = RISK_COLORS[risk.level] || "#38bdf8";
  const circumference = 314;

  document.getElementById("result-url").textContent  = analyzedUrl;
  document.getElementById("score-label").textContent = risk.label;
  document.getElementById("score-label").style.color = color;
  document.getElementById("score-sub").textContent   = `Risk score: ${risk.score}/100`;
  document.getElementById("result-ts").textContent   = `Scanned at ${new Date(analyzedAt).toLocaleTimeString()}`;

  // Show IP address if available
  const scoreLeft = document.querySelector(".score-left");
  const existingIp = document.getElementById("score-ip-line");
  if (existingIp) existingIp.remove();
  if (ipAddress) {
    const ipEl = document.createElement("div");
    ipEl.id = "score-ip-line";
    ipEl.className = "score-ip";
    ipEl.innerHTML = `🌐 Resolved IP: <span>${ipAddress}</span>`;
    scoreLeft.appendChild(ipEl);
  }

  const ringFill = document.getElementById("ring-fill");
  ringFill.style.stroke = color;
  const offset = circumference - (risk.score / 100) * circumference;
  requestAnimationFrame(() => { ringFill.style.strokeDashoffset = offset; });

  const scoreEl = document.getElementById("score-number");
  scoreEl.style.color = color;
  let current = 0;
  const target = risk.score;
  const timer = setInterval(() => {
    current = Math.min(current + Math.ceil(target / 56), target);
    scoreEl.textContent = current;
    if (current >= target) clearInterval(timer);
  }, 16);
}

// ── Helpers ───────────────────────────────────────────────────
function setBadge(id, text, cls) {
  const el = document.getElementById("badge-" + id);
  if (el) { el.textContent = text; el.className = "check-badge badge--" + cls; }
}
function setMsg(id, text) {
  const el = document.getElementById("msg-" + id);
  if (el) el.textContent = text;
}
function setCardStatus(id, status) {
  const el = document.getElementById("card-" + id);
  if (el) el.dataset.status = status;
}
function buildDetails(id, rows) {
  const el = document.getElementById("details-" + id);
  if (!el) return;
  el.innerHTML = rows.map(({ key, val, valClass }) =>
    `<div class="detail-row">
      <span class="detail-key">${key}</span>
      <span class="detail-val ${valClass || ""}">${val}</span>
    </div>`
  ).join("");
}

// ── Renderers ─────────────────────────────────────────────────
function renderSSL(ssl) {
  const status = ssl.error ? "error" : ssl.valid ? "ok" : "critical";
  setBadge("ssl", ssl.error ? "Error" : ssl.valid ? "Valid" : "Invalid", status);
  setMsg("ssl", ssl.message);
  setCardStatus("ssl", status);
  if (!ssl.error) {
    buildDetails("ssl", [
      { key: "Issuer",         val: ssl.issuer || "—" },
      { key: "Valid From",     val: ssl.validFrom || "—" },
      { key: "Valid To",       val: ssl.validTo   || "—" },
      { key: "Days Remaining", val: ssl.daysRemaining != null ? ssl.daysRemaining + " days" : "—",
        valClass: ssl.daysRemaining < 30 ? "val--warn" : "val--ok" },
    ]);
  }
}

function renderHTTPS(https) {
  setBadge("https", https.isHttps ? "Secure" : "Insecure", https.isHttps ? "ok" : "critical");
  setMsg("https", https.message);
  setCardStatus("https", https.status);
}

function renderDomainAge(domain) {
  const status = domain.error && !domain.creationDate ? "error" : domain.isNew ? "warning" : "ok";
  setBadge("domain", domain.isNew ? "New Domain" : domain.error ? "Unknown" : "Established", status);
  setMsg("domain", domain.message);
  setCardStatus("domain", status);
  if (domain.creationDate) {
    buildDetails("domain", [
      { key: "Created",   val: domain.creationDate },
      { key: "Age",       val: domain.ageInYears + " years (" + domain.ageInDays + " days)" },
      { key: "Risk Flag", val: domain.isNew ? "⚠ New domain" : "✓ Established",
        valClass: domain.isNew ? "val--warn" : "val--ok" },
    ]);
  }
}

function renderPorts(ports) {
  const status = ports.hasCriticalPorts ? "critical" : ports.hasHighRiskPorts ? "warning" : "ok";
  setBadge("ports",
    ports.openCount === 0    ? "No Threats"  :
    ports.hasCriticalPorts   ? "Critical"    : `${ports.openCount} Open`,
    status
  );
  setMsg("ports", ports.message);
  setCardStatus("ports", status);
  const el = document.getElementById("details-ports");
  if (!el) return;
  if (ports.openPortDetails?.length > 0) {
    el.innerHTML = `<div class="port-tags">${ports.openPortDetails.map((p) =>
      `<span class="port-tag port-tag--${p.risk}" title="${p.reason}">${p.port}/${p.service}</span>`
    ).join("")}</div>`;
  }
}

function renderKeywords(kw) {
  const status = kw.hasCritical ? "critical" : kw.hasHighSeverity ? "warning" : kw.count > 0 ? "warning" : "ok";
  setBadge("keywords", kw.count > 0 ? `${kw.count} Found` : "Clean", status);
  setMsg("keywords", kw.message);
  setCardStatus("keywords", status);
  const el = document.getElementById("details-keywords");
  if (!el) return;
  if (kw.suspiciousFound?.length > 0) {
    el.innerHTML = `<div class="port-tags">${kw.suspiciousFound.map((item) =>
      `<span class="kw-tag" title="${item.reason}">${item.category}: ${item.match}</span>`
    ).join("")}</div>`;
  }
}

function renderGoogle(google) {
  const status =
    google.status === "skipped" ? "skipped" :
    google.isThreat             ? "threat"  :
    google.status === "error"   ? "error"   : "ok";
  setBadge("google",
    google.status === "skipped" ? "Skipped" :
    google.isThreat             ? "Threat!" :
    google.status === "error"   ? "Error"   : "Clean",
    status
  );
  setMsg("google", google.message);
  setCardStatus("google", status);
  if (google.threats?.length > 0) {
    buildDetails("google", google.threats.map((t) => ({
      key: "Threat Type", val: t.type, valClass: "val--bad",
    })));
  }
}

function renderVirusTotal(vt) {
  const status =
    vt.status === "skipped" ? "skipped"   :
    vt.malicious > 0        ? "malicious" :
    vt.suspicious > 0       ? "warning"   :
    vt.status === "error"   ? "error"     :
    vt.status === "pending" ? "warning"   : "ok";
  setBadge("vt",
    vt.status === "skipped" ? "Skipped"                       :
    vt.malicious > 0        ? `${vt.positives}/${vt.total} Flagged`    :
    vt.suspicious > 0       ? `${vt.positives}/${vt.total} Suspicious` :
    vt.status === "error"   ? "Error"                         :
    vt.status === "pending" ? "Pending"                       :
                              `0/${vt.total} Clean`,
    status
  );
  setMsg("vt", vt.message);
  setCardStatus("vt", status);
  const wrap = document.getElementById("vt-bar-wrap");
  if (!wrap) return;
  if (vt.total > 0) {
    wrap.classList.remove("hidden");
    const pct = (n) => ((n / vt.total) * 100).toFixed(1) + "%";
    document.getElementById("vt-bar-malicious").style.width  = pct(vt.malicious  || 0);
    document.getElementById("vt-bar-suspicious").style.width = pct(vt.suspicious || 0);
    document.getElementById("vt-bar-harmless").style.width   = pct(vt.harmless   || 0);
    document.getElementById("vt-bar-undetected").style.width = pct(vt.undetected || 0);
    document.getElementById("vt-n-malicious").textContent    = vt.malicious  || 0;
    document.getElementById("vt-n-suspicious").textContent   = vt.suspicious || 0;
    document.getElementById("vt-n-harmless").textContent     = vt.harmless   || 0;
    document.getElementById("vt-n-undetected").textContent   = vt.undetected || 0;
  } else {
    wrap.classList.add("hidden");
  }
}

function renderAll(data) {
  renderScoreCard(data);
  renderSSL(data.checks.ssl);
  renderHTTPS(data.checks.https);
  renderDomainAge(data.checks.domainAge);
  renderPorts(data.checks.ports);
  renderKeywords(data.checks.keywords);
  renderGoogle(data.checks.googleSafeBrowsing);
  renderVirusTotal(data.checks.virusTotal);
  showResults();
}

// ── Main scan ─────────────────────────────────────────────────
async function runScan() {
  const raw = urlInput.value.trim();

  const validationError = validateInput(raw);
  if (validationError) {
    urlHint.textContent = validationError;
    urlInput.focus();
    return;
  }

  urlHint.textContent = "";
  scanBtn.disabled = true;
  scanBtn.querySelector(".btn-text").textContent = "Scanning";
  showLoading();

  try {
    const res  = await fetch("/api/analyze", {
      method:  "POST",
      headers: { "Content-Type": "application/json" },
      body:    JSON.stringify({ url: raw }),
    });
    const data = await res.json();
    stopLoadingSteps();

    if (!data.success) {
      // Check if it's a domain-not-found error
      const isDomain = data.error && data.error.includes("does not exist");
      showError(data.error || "Analysis failed.", isDomain);
      return;
    }
    renderAll(data);
  } catch (err) {
    stopLoadingSteps();
    showError("Could not connect to the server. Make sure it is running with: npm start");
    console.error("[app] Fetch error:", err);
  } finally {
    scanBtn.disabled = false;
    scanBtn.querySelector(".btn-text").textContent = "Scan";
  }
}

// ── Events ────────────────────────────────────────────────────
scanBtn.addEventListener("click", runScan);
urlInput.addEventListener("keydown", (e) => { if (e.key === "Enter") runScan(); });
urlInput.addEventListener("input",   ()  => { if (urlHint.textContent) urlHint.textContent = ""; });
document.getElementById("scan-again-btn").addEventListener("click", () => {
  hideAll();
  urlInput.value = "";
  urlInput.focus();
  window.scrollTo({ top: 0, behavior: "smooth" });
});

checkHealth();