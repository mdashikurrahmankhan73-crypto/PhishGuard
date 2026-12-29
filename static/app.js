const singleForm = document.getElementById("single-form");
const urlInput = document.getElementById("url-input");
const clearBtn = document.getElementById("clear-btn");
const scanBtn = document.getElementById("scan-btn");
const liveToggle = document.getElementById("live-check-toggle");
const errorBanner = document.getElementById("error-banner");
const dbBadge = document.getElementById("db-badge");

const authGuestActions = document.getElementById("auth-guest-actions");
const authUserActions = document.getElementById("auth-user-actions");
const userNamePill = document.getElementById("user-name-pill");
const openLoginBtn = document.getElementById("open-login-btn");
const openRegisterBtn = document.getElementById("open-register-btn");
const openApiKeyBtn = document.getElementById("open-apikey-btn");
const logoutBtn = document.getElementById("logout-btn");

const authModal = document.getElementById("auth-modal");
const authForm = document.getElementById("auth-form");
const authNameField = document.getElementById("auth-name-field");
const authNameInput = document.getElementById("auth-name-input");
const authEmailInput = document.getElementById("auth-email-input");
const authPasswordInput = document.getElementById("auth-password-input");
const authError = document.getElementById("auth-error");
const authSubmitBtn = document.getElementById("auth-submit-btn");
const closeAuthBtn = document.getElementById("close-auth-btn");

const apiKeyModal = document.getElementById("apikey-modal");
const apiKeyValue = document.getElementById("api-key-value");
const apiCurlSnippet = document.getElementById("api-curl-snippet");
const copyApiKeyBtn = document.getElementById("copy-apikey-btn");
const closeApiKeyBtn = document.getElementById("close-apikey-btn");

const resultSection = document.getElementById("result-section");
const gaugeArc = document.getElementById("gauge-arc");
const scoreNumber = document.getElementById("score-number");
const verdictBadge = document.getElementById("verdict-badge");
const verdictSummary = document.getElementById("verdict-summary");
const parsedGrid = document.getElementById("parsed-grid");
const liveCheckBox = document.getElementById("live-check-box");
const liveCheckContent = document.getElementById("live-check-content");
const signalsList = document.getElementById("signals-list");
const signalsCount = document.getElementById("signals-count");
const exportJsonBtn = document.getElementById("export-json-btn");

const bulkForm = document.getElementById("bulk-form");
const bulkInput = document.getElementById("bulk-input");
const bulkLiveToggle = document.getElementById("bulk-live-toggle");
const bulkScanBtn = document.getElementById("bulk-scan-btn");
const bulkResultSection = document.getElementById("bulk-result-section");
const bulkTbody = document.getElementById("bulk-tbody");
const bulkCountPill = document.getElementById("bulk-count-pill");
const exportCsvBtn = document.getElementById("export-csv-btn");

const uploadForm = document.getElementById("upload-form");
const fileInput = document.getElementById("file-input");
const fileLabelText = document.getElementById("file-label-text");
const uploadLiveToggle = document.getElementById("upload-live-toggle");
const uploadBtn = document.getElementById("upload-btn");

const recordsTbody = document.getElementById("records-tbody");
const recordsTableWrap = document.getElementById("records-table-wrap");
const recordsGuestLock = document.getElementById("records-guest-lock");
const lockSignInBtn = document.getElementById("lock-signin-btn");
const usageSubtitle = document.getElementById("usage-subtitle");
const searchRecordsInput = document.getElementById("search-records-input");
const refreshRecordsBtn = document.getElementById("refresh-records-btn");

const editModal = document.getElementById("edit-modal");
const editForm = document.getElementById("edit-form");
const editRecordId = document.getElementById("edit-record-id");
const editUrlInput = document.getElementById("edit-url-input");
const editNoteInput = document.getElementById("edit-note-input");
const cancelEditBtn = document.getElementById("cancel-edit-btn");

let currentUser = null;
let authMode = "login";
let lastSingleReport = null;
let lastBulkResults = [];
let currentRecords = [];

// Tabs
document.querySelectorAll(".tab-btn").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.querySelectorAll(".tab-btn").forEach((b) => b.classList.remove("active"));
    document.querySelectorAll(".tab-panel").forEach((p) => p.classList.remove("active"));
    btn.classList.add("active");
    document.getElementById(`tab-${btn.dataset.tab}`).classList.add("active");
    hideError();
  });
});

// Auth Modal Controls
function openAuthModal(mode = "login") {
  authMode = mode;
  document.querySelectorAll(".auth-tab-btn").forEach((b) => {
    b.classList.toggle("active", b.dataset.authMode === mode);
  });
  authNameField.classList.toggle("hidden", mode === "login");
  authNameInput.required = mode === "register";
  authSubmitBtn.textContent = mode === "login" ? "Sign In" : "Create Free Account";
  authError.classList.add("hidden");
  authModal.classList.remove("hidden");
}

document.querySelectorAll(".auth-tab-btn").forEach((btn) => {
  btn.addEventListener("click", () => openAuthModal(btn.dataset.authMode));
});

openLoginBtn.addEventListener("click", () => openAuthModal("login"));
openRegisterBtn.addEventListener("click", () => openAuthModal("register"));
lockSignInBtn.addEventListener("click", () => openAuthModal("register"));
closeAuthBtn.addEventListener("click", () => authModal.classList.add("hidden"));

openApiKeyBtn.addEventListener("click", () => {
  if (!currentUser) return;
  apiKeyValue.textContent = currentUser.api_key;
  const origin = window.location.origin;
  apiCurlSnippet.textContent = `curl -X POST ${origin}/api/analyze \\\n  -H "Content-Type: application/json" \\\n  -H "X-API-Key: ${currentUser.api_key}" \\\n  -d '{"url": "https://paypa1.com/signin"}'`;
  apiKeyModal.classList.remove("hidden");
});

closeApiKeyBtn.addEventListener("click", () => apiKeyModal.classList.add("hidden"));
copyApiKeyBtn.addEventListener("click", async () => {
  if (!currentUser) return;
  await navigator.clipboard.writeText(currentUser.api_key);
  copyApiKeyBtn.textContent = "Copied!";
  setTimeout(() => { copyApiKeyBtn.textContent = "Copy"; }, 1500);
});

logoutBtn.addEventListener("click", async () => {
  await fetch("/api/auth/logout", { method: "POST" });
  currentUser = null;
  await refreshSession();
});

authForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  authError.classList.add("hidden");
  const endpoint = authMode === "login" ? "/api/auth/login" : "/api/auth/register";
  const payload = {
    email: authEmailInput.value.trim(),
    password: authPasswordInput.value,
  };
  if (authMode === "register") payload.name = authNameInput.value.trim();

  try {
    const res = await fetch(endpoint, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || "Authentication failed.");
    authModal.classList.add("hidden");
    authForm.reset();
    await refreshSession();
  } catch (err) {
    authError.textContent = err.message;
    authError.classList.remove("hidden");
  }
});

// Presets
document.querySelectorAll(".preset-chip").forEach((chip) => {
  chip.addEventListener("click", () => {
    urlInput.value = chip.dataset.url;
    runSingleScan(chip.dataset.url);
  });
});

clearBtn.addEventListener("click", () => {
  urlInput.value = "";
  urlInput.focus();
  hideError();
});

fileInput.addEventListener("change", () => {
  const f = fileInput.files[0];
  fileLabelText.innerHTML = f
    ? `Selected: <strong>${escapeHtml(f.name)}</strong>`
    : 'Choose a <strong>.txt</strong> or <strong>.csv</strong> file containing URLs (max 100 per upload)';
});

singleForm.addEventListener("submit", (e) => {
  e.preventDefault();
  runSingleScan(urlInput.value);
});

bulkForm.addEventListener("submit", (e) => {
  e.preventDefault();
  runBulkScan();
});

uploadForm.addEventListener("submit", (e) => {
  e.preventDefault();
  runFileUpload();
});

refreshRecordsBtn.addEventListener("click", () => loadRecords(searchRecordsInput.value));
searchRecordsInput.addEventListener("input", () => loadRecords(searchRecordsInput.value));
cancelEditBtn.addEventListener("click", () => editModal.classList.add("hidden"));

editForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  const id = editRecordId.value;
  try {
    const res = await fetch(`/api/records/${id}`, {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        url: editUrlInput.value.trim(),
        note: editNoteInput.value.trim(),
      }),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || "Update failed.");
    editModal.classList.add("hidden");
    await loadRecords(searchRecordsInput.value);
  } catch (err) {
    showError(err.message);
  }
});

exportJsonBtn.addEventListener("click", () => {
  if (!lastSingleReport) return;
  const blob = new Blob([JSON.stringify(lastSingleReport, null, 2)], { type: "application/json" });
  downloadBlob(blob, "phishguard-report.json");
});

exportCsvBtn.addEventListener("click", () => {
  if (!lastBulkResults.length) return;
  const rows = [["URL", "Score", "Verdict", "Top Signal"]];
  for (const r of lastBulkResults) {
    const topSig = r.signals && r.signals.length ? r.signals[0].name : (r.error || "None");
    rows.push([
      `"${String(r.url || "").replace(/"/g, '""')}"`,
      String(r.score ?? 0),
      `"${String(r.verdict || r.error || "")}"`,
      `"${String(topSig).replace(/"/g, '""')}"`,
    ]);
  }
  downloadBlob(new Blob([rows.map((r) => r.join(",")).join("\n")], { type: "text/csv;charset=utf-8" }), "phishguard-bulk.csv");
});

function downloadBlob(blob, filename) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

function showError(msg) {
  errorBanner.textContent = msg;
  errorBanner.classList.remove("hidden");
}

function hideError() {
  errorBanner.classList.add("hidden");
}

async function refreshSession() {
  try {
    const res = await fetch("/api/auth/me");
    const data = await res.json();
    dbBadge.textContent = data.db_backend === "postgres" ? "DB: Cloud PostgreSQL" : "DB: Local SQLite";
    if (data.authenticated && data.user) {
      currentUser = data.user;
      authGuestActions.classList.add("hidden");
      authUserActions.classList.remove("hidden");
      userNamePill.textContent = `${currentUser.name} (${currentUser.plan.toUpperCase()})`;
      recordsGuestLock.classList.add("hidden");
      recordsTableWrap.classList.remove("hidden");
      const used = data.usage?.saved_records ?? 0;
      const limit = data.usage?.limit;
      usageSubtitle.textContent = limit
        ? `Private workspace — ${used} / ${limit} saved records used (${currentUser.plan.toUpperCase()} plan)`
        : `Private workspace — ${used} saved records (PRO plan)`;
      await loadRecords(searchRecordsInput.value);
    } else {
      currentUser = null;
      authGuestActions.classList.remove("hidden");
      authUserActions.classList.add("hidden");
      recordsGuestLock.classList.remove("hidden");
      recordsTableWrap.classList.add("hidden");
      usageSubtitle.textContent = "Private workspace per customer account — Sign in to save and manage records";
    }
  } catch (err) {
    showError("Could not connect to server.");
  }
}

async function runSingleScan(rawUrl) {
  const trimmed = rawUrl.trim();
  if (!trimmed) {
    showError("Please enter a URL to analyze.");
    return;
  }
  hideError();
  scanBtn.disabled = true;
  scanBtn.querySelector(".btn-label").textContent = "Analyzing...";

  try {
    const res = await fetch("/api/analyze", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url: trimmed, live_check: liveToggle.checked, save: Boolean(currentUser) }),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || "Failed to analyze URL.");
    lastSingleReport = data;
    renderSingleResult(data);
    if (currentUser) await refreshSession();
  } catch (err) {
    showError(err.message);
  } finally {
    scanBtn.disabled = false;
    scanBtn.querySelector(".btn-label").textContent = "Analyze URL";
  }
}

function renderSingleResult(data) {
  resultSection.classList.remove("hidden");
  bulkResultSection.classList.add("hidden");

  const score = data.score ?? 0;
  const maxArc = 188.5;
  const offset = maxArc - (score / 100) * maxArc;

  let color = "var(--safe)";
  if (data.risk_level === "critical") color = "var(--danger)";
  else if (data.risk_level === "warning") color = "var(--warn)";

  gaugeArc.style.strokeDashoffset = String(offset);
  gaugeArc.style.stroke = color;
  scoreNumber.textContent = String(score);
  scoreNumber.style.color = color;

  verdictBadge.textContent = data.verdict;
  verdictBadge.className = `verdict-badge ${data.risk_level}`;
  verdictSummary.textContent = data.summary;

  const p = data.parsed || {};
  const fields = [
    ["Scheme", p.scheme || "-"],
    ["Hostname", p.host || "-"],
    ["Registrable Domain", p.registrable_domain || "-"],
    ["Subdomains", p.subdomains || "(none)"],
    ["TLD", p.tld ? `.${p.tld}` : "-"],
    ["Path", p.path || "/"],
  ];
  parsedGrid.innerHTML = fields
    .map(([label, val]) => `
      <div class="kv-item">
        <div class="kv-label">${escapeHtml(label)}</div>
        <div class="kv-val">${escapeHtml(String(val))}</div>
      </div>
    `)
    .join("");

  if (data.live_check && data.live_check.checked) {
    liveCheckBox.classList.remove("hidden");
    const lc = data.live_check;
    const liveFields = [
      ["DNS Resolved", lc.dns_resolved ? "Yes" : "No"],
      ["IP Addresses", (lc.ip_addresses || []).join(", ") || "-"],
      ["TLS Valid", lc.tls_valid === null ? "Not checked" : (lc.tls_valid ? "Valid" : "Invalid")],
      ["TLS Issuer", lc.tls_issuer || "-"],
    ];
    liveCheckContent.innerHTML = liveFields
      .map(([label, val]) => `
        <div class="kv-item">
          <div class="kv-label">${escapeHtml(label)}</div>
          <div class="kv-val">${escapeHtml(String(val))}</div>
        </div>
      `)
      .join("");
  } else {
    liveCheckBox.classList.add("hidden");
  }

  const signals = data.signals || [];
  signalsCount.textContent = `${signals.length} signal${signals.length === 1 ? "" : "s"}`;
  signalsList.innerHTML = !signals.length
    ? `<p class="empty-note">No suspicious signals triggered.</p>`
    : signals
        .map((s) => `
          <div class="signal-item ${escapeHtml(s.severity)}">
            <div>
              <div class="signal-title">${escapeHtml(s.name)}</div>
              <div class="signal-desc">${escapeHtml(s.description)}</div>
            </div>
            <div class="signal-delta">${s.score_delta > 0 ? `+${s.score_delta}` : "INFO"}</div>
          </div>
        `)
        .join("");
}

async function runBulkScan() {
  if (!currentUser) {
    openAuthModal("login");
    return;
  }
  const urls = bulkInput.value.split(/\r?\n/).map((u) => u.trim()).filter(Boolean);
  if (!urls.length) {
    showError("Paste at least one URL for bulk scanning.");
    return;
  }
  hideError();
  bulkScanBtn.disabled = true;
  bulkScanBtn.textContent = "Scanning...";

  try {
    const res = await fetch("/api/batch-analyze", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ urls, live_check: bulkLiveToggle.checked, save: true }),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || "Bulk scan failed.");
    lastBulkResults = data.results || [];
    renderBulkResults(lastBulkResults);
    await refreshSession();
  } catch (err) {
    showError(err.message);
  } finally {
    bulkScanBtn.disabled = false;
    bulkScanBtn.textContent = "Scan & Save All";
  }
}

async function runFileUpload() {
  if (!currentUser) {
    openAuthModal("login");
    return;
  }
  const file = fileInput.files[0];
  if (!file) {
    showError("Please choose a .txt or .csv file first.");
    return;
  }
  hideError();
  uploadBtn.disabled = true;
  uploadBtn.textContent = "Uploading & Scanning...";

  try {
    const content = await file.text();
    const res = await fetch("/api/upload", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        filename: file.name,
        content,
        live_check: uploadLiveToggle.checked,
      }),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || "Upload failed.");
    await refreshSession();
  } catch (err) {
    showError(err.message);
  } finally {
    uploadBtn.disabled = false;
    uploadBtn.textContent = "Upload, Scan & Save";
  }
}

function renderBulkResults(results) {
  resultSection.classList.add("hidden");
  bulkResultSection.classList.remove("hidden");
  bulkCountPill.textContent = `${results.length} URL${results.length === 1 ? "" : "s"}`;

  bulkTbody.innerHTML = results
    .map((r) => {
      const topSig = r.signals && r.signals.length ? r.signals[0].name : (r.error || "No threats");
      const badgeClass = r.risk_level === "critical" || r.risk_level === "warning" ? r.risk_level : "safe";
      return `
        <tr>
          <td class="kv-val">${escapeHtml(r.url)}</td>
          <td><strong>${escapeHtml(String(r.score ?? 0))}</strong></td>
          <td><span class="verdict-badge ${badgeClass}">${escapeHtml(r.verdict || "ERROR")}</span></td>
          <td>${escapeHtml(topSig)}</td>
        </tr>
      `;
    })
    .join("");
}

async function loadRecords(query = "") {
  if (!currentUser) return;
  try {
    const res = await fetch(`/api/records?q=${encodeURIComponent(query)}`);
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || "Failed to load records.");
    currentRecords = data.records || [];
    renderRecords(currentRecords);
  } catch (err) {
    recordsTbody.innerHTML = `<tr><td colspan="6" class="empty-note">${escapeHtml(err.message)}</td></tr>`;
  }
}

function renderRecords(records) {
  if (!records.length) {
    recordsTbody.innerHTML = `<tr><td colspan="6" class="empty-note">No saved records found. Scan or upload URLs above.</td></tr>`;
    return;
  }
  recordsTbody.innerHTML = records
    .map((rec) => {
      const badgeClass = rec.risk_level === "critical" || rec.risk_level === "warning" ? rec.risk_level : "safe";
      return `
        <tr>
          <td>#${escapeHtml(String(rec.id))}</td>
          <td class="kv-val">${escapeHtml(rec.url)}</td>
          <td><strong>${escapeHtml(String(rec.score))}</strong></td>
          <td><span class="verdict-badge ${badgeClass}">${escapeHtml(rec.verdict)}</span></td>
          <td>${escapeHtml(rec.note || "-")}</td>
          <td>
            <div class="action-group">
              <button type="button" class="edit-btn" data-id="${rec.id}">Edit</button>
              <button type="button" class="danger-btn" data-id="${rec.id}">Delete</button>
            </div>
          </td>
        </tr>
      `;
    })
    .join("");

  recordsTbody.querySelectorAll(".edit-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      const rec = currentRecords.find((r) => String(r.id) === btn.dataset.id);
      if (!rec) return;
      editRecordId.value = String(rec.id);
      editUrlInput.value = rec.url;
      editNoteInput.value = rec.note || "";
      editModal.classList.remove("hidden");
    });
  });

  recordsTbody.querySelectorAll(".danger-btn").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const id = btn.dataset.id;
      try {
        const res = await fetch(`/api/records/${id}`, { method: "DELETE" });
        if (!res.ok) throw new Error("Failed to delete record.");
        await refreshSession();
      } catch (err) {
        showError(err.message);
      }
    });
  });
}

function escapeHtml(str) {
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

refreshSession();
