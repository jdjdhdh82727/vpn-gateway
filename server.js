const crypto = require("node:crypto");
const express = require("express");
const speakeasy = require("speakeasy");
const QRCode = require("qrcode");

const app = express();
const PORT = Number(process.env.PORT || 8080);
const HOST = process.env.HOST || "0.0.0.0";

const COUNTRIES = [
  { code: "US", name: "United States", flag: "🇺🇸", region: "North America" },
  { code: "DE", name: "Germany", flag: "🇩🇪", region: "Europe" },
  { code: "GB", name: "United Kingdom", flag: "🇬🇧", region: "Europe" },
  { code: "NL", name: "Netherlands", flag: "🇳🇱", region: "Europe" },
  { code: "JP", name: "Japan", flag: "🇯🇵", region: "Asia-Pacific" },
  { code: "SG", name: "Singapore", flag: "🇸🇬", region: "Asia-Pacific" },
  { code: "CA", name: "Canada", flag: "🇨🇦", region: "North America" },
  { code: "FR", name: "France", flag: "🇫🇷", region: "Europe" },
  { code: "CH", name: "Switzerland", flag: "🇨🇭", region: "Europe" },
  { code: "MD", name: "Moldova", flag: "🇲🇩", region: "Europe" }
];

const SUPPORTED_CODES = COUNTRIES.map((c) => c.code);
const COUNTRY_MAP = new Map(COUNTRIES.map((c) => [c.code, c]));

const OCTET_BASE = {
  US: [104, 28],
  DE: [185, 220],
  GB: [178, 62],
  NL: [145, 131],
  JP: [153, 127],
  SG: [128, 199],
  CA: [192, 99],
  FR: [163, 172],
  CH: [193, 134],
  MD: [185, 182]
};

const sessions = new Map();
const ipPools = new Map();

// --- Speakeasy TOTP 2FA State & Helpers (with Replay Protection) ---
const TOTP_WINDOW = 1; // +/- 1 step (30s each)
const TOTP_STEP_SECONDS = 30;

const twoFactorAuth = {
  enabled: false,
  verified: false,
  pendingSecretBase32: null,
  secretBase32: null,
  issuer: "VPN Gateway Manager",
  accountName: "gateway-admin",
  otpauthUrl: null,
  usedSteps: new Set(),
  updatedAt: new Date().toISOString()
};

function getCurrentTimeStep(timestampMs = Date.now()) {
  return Math.floor(timestampMs / 1000 / TOTP_STEP_SECONDS);
}

function pruneOldUsedSteps(currentStep) {
  const minKeepStep = currentStep - (TOTP_WINDOW + 4);
  for (const step of twoFactorAuth.usedSteps) {
    if (step < minKeepStep) {
      twoFactorAuth.usedSteps.delete(step);
    }
  }
}

function generateTotpWithSpeakeasy(base32Secret) {
  if (!base32Secret) return null;
  return speakeasy.totp({
    secret: base32Secret,
    encoding: "base32",
    step: TOTP_STEP_SECONDS,
    digits: 6
  });
}

function verifyTotpWithSpeakeasy(base32Secret, rawOtp, { consumeStep = true } = {}) {
  const otp = typeof rawOtp === "string" ? rawOtp.trim() : "";
  if (!/^\d{6}$/.test(otp)) {
    return { valid: false, reason: "invalid OTP" };
  }
  if (!base32Secret) {
    return { valid: false, reason: "invalid OTP" };
  }

  const currentStep = getCurrentTimeStep();
  pruneOldUsedSteps(currentStep);

  // Check exact current step first (offset 0), then adjacent window steps
  const offsetsToCheck = [0];
  for (let offset = -TOTP_WINDOW; offset <= TOTP_WINDOW; offset++) {
    if (offset !== 0) offsetsToCheck.push(offset);
  }

  for (const offset of offsetsToCheck) {
    const candidateStep = currentStep + offset;
    const matches = speakeasy.totp.verify({
      secret: base32Secret,
      encoding: "base32",
      token: otp,
      step: TOTP_STEP_SECONDS,
      digits: 6,
      window: 0,
      time: candidateStep * TOTP_STEP_SECONDS
    });

    if (matches) {
      if (twoFactorAuth.usedSteps.has(candidateStep)) {
        return { valid: false, reason: "OTP already used", step: candidateStep, delta: offset };
      }
      if (consumeStep) {
        twoFactorAuth.usedSteps.add(candidateStep);
      }
      return { valid: true, step: candidateStep, delta: offset };
    }
  }

  return { valid: false, reason: "OTP expired" };
}

function extractOtp(req) {
  if (typeof req.query.otp === "string" && req.query.otp.trim()) {
    return req.query.otp.trim();
  }
  if (req.body && typeof req.body.otp === "string" && req.body.otp.trim()) {
    return req.body.otp.trim();
  }
  return "";
}

function requireOtpWhen2faEnabled(req, res, next) {
  if (!twoFactorAuth.enabled) {
    return next();
  }

  const rawQueryOtp = typeof req.query.otp === "string" ? req.query.otp.trim() : "";
  if (!rawQueryOtp) {
    return res.status(401).json({
      error: "2FA OTP query parameter is required when two-factor authentication is enabled",
      code: "2FA_OTP_REQUIRED",
      twoFactorEnabled: true
    });
  }

  const check = verifyTotpWithSpeakeasy(twoFactorAuth.secretBase32, rawQueryOtp, { consumeStep: true });
  if (!check.valid) {
    return res.status(400).json({
      error: check.reason, // "invalid OTP", "OTP expired", or "OTP already used"
      providedOtp: rawQueryOtp,
      twoFactorEnabled: true
    });
  }

  req.verifiedOtp = rawQueryOtp;
  req.verifiedStep = check.step;
  next();
}

// --- VPN Pool & Session Helpers ---
function randomOctet(min, max) {
  return crypto.randomInt(min, max + 1);
}

function generateIps(code, count = 10) {
  const [b0, b1] = OCTET_BASE[code] || [10, 200];
  const existing = ipPools.get(code) || [];
  const pool = [...existing];
  const seen = new Set(pool.map((entry) => entry.ip));
  let attempts = 0;
  while (pool.length < existing.length + count && attempts < count * 25) {
    attempts++;
    const b2 = randomOctet(1, 254);
    const b3 = randomOctet(1, 254);
    const ip = `${b0}.${b1}.${b2}.${b3}`;
    if (!seen.has(ip)) {
      seen.add(ip);
      pool.push({
        ip,
        cidr: `${ip}/32`,
        countryCode: code,
        allocatedAt: new Date().toISOString()
      });
    }
  }
  return pool.slice(-Math.max(count, existing.length));
}

for (const code of SUPPORTED_CODES) {
  sessions.set(code, {
    countryCode: code,
    exists: false,
    state: "none",
    sessionId: null,
    assignedIp: null,
    message: null,
    updatedAt: new Date().toISOString()
  });
  ipPools.set(code, generateIps(code, 10));
}

app.use(express.json());
app.use((req, res, next) => {
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type, Accept");
  if (req.method === "OPTIONS") {
    return res.sendStatus(204);
  }
  next();
});

function requireValidCountry(req, res, next) {
  const rawCode = typeof req.query.countryCode === "string" ? req.query.countryCode : "";
  const normalized = rawCode.trim().toUpperCase();
  if (!normalized || !COUNTRY_MAP.has(normalized)) {
    return res.status(400).json({
      error: `countryCode must be one of the supported ISO codes: ${SUPPORTED_CODES.join(", ")}`,
      provided: rawCode || null,
      supportedCodes: SUPPORTED_CODES
    });
  }
  req.countryCode = normalized;
  next();
}

function applySessionAction(action, code, rawCountryQuery) {
  const current = sessions.get(code);
  const pool = ipPools.get(code) || generateIps(code, 10);
  const pickedIp = current.assignedIp || (pool[0] && pool[0].ip) || "10.0.0.1";
  let nextState = current.state;
  let exists = current.exists;
  let sessionId = current.sessionId;
  let message = "";

  if (action === "create") {
    exists = true;
    nextState = "created";
    sessionId = sessionId || `sess_${code.toLowerCase()}_${crypto.randomBytes(3).toString("hex")}`;
    message = "VPN session created";
  } else if (action === "connect") {
    exists = true;
    nextState = "connected";
    sessionId = sessionId || `sess_${code.toLowerCase()}_${crypto.randomBytes(3).toString("hex")}`;
    message = "VPN connected";
  } else if (action === "disconnect") {
    nextState = "disconnected";
    message = "VPN disconnected";
  }

  const updated = {
    countryCode: code,
    country: COUNTRY_MAP.get(code),
    query: { countryCode: rawCountryQuery },
    action,
    exists,
    state: nextState,
    sessionId,
    assignedIp: pickedIp,
    message,
    updatedAt: new Date().toISOString()
  };
  sessions.set(code, updated);
  return updated;
}

function renderDashboardHtml() {
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>VPN Gateway Manager Dashboard</title>
  <link rel="preconnect" href="https://fonts.googleapis.com" />
  <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin />
  <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;600;700&family=JetBrains+Mono:wght@400;600&display=swap" rel="stylesheet" />
  <style>
    :root {
      --bg: #0b1020;
      --panel: #131b2e;
      --panel-2: #19243d;
      --text: #e6edf7;
      --muted: #93a4c3;
      --accent: #38bdf8;
      --ok: #22c55e;
      --border: #263554;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: "Inter", system-ui, -apple-system, sans-serif;
      background: var(--bg);
      color: var(--text);
      padding: 24px;
    }
    .wrap { max-width: 1120px; margin: 0 auto; }
    header {
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: center;
      gap: 12px;
      margin-bottom: 20px;
    }
    h1 { margin: 0; font-size: 1.5rem; font-weight: 700; }
    .sub { color: var(--muted); font-size: 0.9rem; }
    .badge {
      display: inline-flex;
      align-items: center;
      gap: 8px;
      background: var(--panel);
      border: 1px solid var(--border);
      padding: 6px 12px;
      border-radius: 999px;
      font-size: 0.85rem;
    }
    .dot { width: 9px; height: 9px; border-radius: 50%; background: var(--ok); }
    .grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(320px, 1fr));
      gap: 16px;
      margin-bottom: 20px;
    }
    .card {
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 16px;
    }
    .card h2 { margin: 0 0 12px; font-size: 1.05rem; }
    .row {
      display: flex;
      flex-wrap: wrap;
      gap: 8px;
      margin-bottom: 10px;
      align-items: center;
    }
    select, input, button {
      background: var(--panel-2);
      color: var(--text);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 8px 12px;
      font-size: 0.9rem;
      font-family: inherit;
    }
    button { cursor: pointer; font-weight: 600; }
    button:hover { background: #223254; }
    button.primary { background: #0284c7; border-color: #0ea5e9; }
    button.primary:hover { background: #0369a1; }
    button.connect { background: #15803d; border-color: #22c55e; }
    button.connect:hover { background: #166534; }
    button.disconnect { background: #991b1b; border-color: #ef4444; }
    button.disconnect:hover { background: #7f1d1d; }
    .countries {
      display: grid;
      grid-template-columns: repeat(auto-fill, minmax(220px, 1fr));
      gap: 10px;
    }
    .country-card {
      background: var(--panel-2);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 12px;
      display: flex;
      flex-direction: column;
      gap: 8px;
    }
    .country-head {
      display: flex;
      justify-content: space-between;
      align-items: center;
      cursor: pointer;
    }
    .country-actions { display: flex; gap: 6px; }
    .country-actions button { padding: 5px 9px; font-size: 0.78rem; }
    .flag { font-size: 1.25rem; margin-right: 8px; }
    .state-pill {
      font-size: 0.75rem;
      padding: 2px 7px;
      border-radius: 999px;
      background: #0f172a;
      border: 1px solid var(--border);
      color: var(--muted);
    }
    .state-connected { color: #4ade80; border-color: #16a34a; }
    .state-disconnected { color: #fca5a5; border-color: #dc2626; }
    .state-created { color: #7dd3fc; border-color: #0284c7; }
    .qr-box {
      display: none;
      margin-top: 10px;
      padding: 10px;
      background: var(--panel-2);
      border: 1px solid var(--border);
      border-radius: 10px;
      font-size: 0.85rem;
    }
    .qr-box img {
      display: block;
      width: 168px;
      height: 168px;
      background: #fff;
      padding: 6px;
      border-radius: 8px;
      margin-top: 8px;
    }
    .mono { font-family: "JetBrains Mono", ui-monospace, monospace; font-size: 0.8rem; word-break: break-all; }
    pre {
      font-family: "JetBrains Mono", ui-monospace, monospace;
      background: #070b16;
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 14px;
      overflow: auto;
      max-height: 360px;
      font-size: 0.85rem;
      line-height: 1.45;
      margin: 0;
    }
  </style>
</head>
<body>
  <div class="wrap">
    <header>
      <div>
        <h1>VPN Gateway Manager</h1>
        <div class="sub">Express Gateway API, Speakeasy TOTP 2FA &amp; Session Control Dashboard</div>
      </div>
      <div class="badge"><span class="dot"></span><span id="healthStatus">Checking /api/healthz...</span></div>
    </header>

    <div class="grid">
      <div class="card">
        <h2>Session &amp; Gateway Actions</h2>
        <div class="row">
          <label for="countrySelect">Country:</label>
          <select id="countrySelect"></select>
        </div>
        <div class="row">
          <button class="primary" onclick="runAction('create')">Create Session</button>
          <button class="connect" onclick="runAction('connect')">Connect VPN</button>
          <button class="disconnect" onclick="runAction('disconnect')">Disconnect VPN</button>
          <button onclick="runStatus()">Status</button>
        </div>
        <div class="sub">When 2FA is enabled, Connect and Disconnect send <code>?otp=...</code> from the OTP box.</div>
      </div>

      <div class="card">
        <h2>IP Pool &amp; Delay Test</h2>
        <div class="row">
          <label for="ipCount">IP Count:</label>
          <input id="ipCount" type="number" min="1" max="100" value="10" style="width: 84px;" />
          <button class="primary" onclick="generateIpPool()">Generate IPs</button>
        </div>
        <div class="row">
          <label for="sleepMs">Sleep (ms):</label>
          <input id="sleepMs" type="number" min="0" max="10000" value="100" style="width: 96px;" />
          <button onclick="testSleep()">Test Delay</button>
          <button onclick="checkHealth()">Healthz</button>
        </div>
      </div>

      <div class="card">
        <h2>Two-Factor Authentication (Speakeasy TOTP)</h2>
        <div class="row">
          <span>2FA State:</span>
          <span id="tfaBadge" class="state-pill">disabled</span>
          <span id="tfaVerifiedBadge" class="state-pill">unverified</span>
          <button onclick="refresh2faStatus()">2FA Status</button>
        </div>
        <div class="row">
          <button class="primary" onclick="enable2fa()">Enable 2FA (QR)</button>
          <label for="otpInput">OTP:</label>
          <input id="otpInput" type="text" inputmode="numeric" maxlength="6" placeholder="123456" style="width: 96px;" />
          <button class="connect" onclick="verifyEnable2fa()">Verify &amp; Enable</button>
          <button class="disconnect" onclick="unenable2fa()">Unenable 2FA</button>
        </div>
        <div id="qrBox" class="qr-box">
          <div><strong>Scan QR Code</strong> — Base32 Secret: <span id="qrSecret" class="mono"></span></div>
          <div>Current Speakeasy OTP: <span id="liveOtp" class="mono"></span></div>
          <img id="qrImg" alt="TOTP 2FA QR Code" />
        </div>
      </div>
    </div>

    <div class="card" style="margin-bottom: 20px;">
      <h2>Supported Countries (10)</h2>
      <div id="countryGrid" class="countries"></div>
    </div>

    <div class="card">
      <h2>API Response</h2>
      <pre id="output">Ready.</pre>
    </div>
  </div>

  <script>
    const outEl = document.getElementById("output");
    const selectEl = document.getElementById("countrySelect");
    const gridEl = document.getElementById("countryGrid");
    const healthEl = document.getElementById("healthStatus");
    const tfaBadgeEl = document.getElementById("tfaBadge");
    const tfaVerifiedBadgeEl = document.getElementById("tfaVerifiedBadge");
    const otpInputEl = document.getElementById("otpInput");
    const qrBoxEl = document.getElementById("qrBox");
    const qrImgEl = document.getElementById("qrImg");
    const qrSecretEl = document.getElementById("qrSecret");
    const liveOtpEl = document.getElementById("liveOtp");

    const stateMap = new Map();
    let cachedCountries = [];

    function show(data) {
      outEl.textContent = JSON.stringify(data, null, 2);
    }

    async function api(path, method = "GET") {
      const res = await fetch(path, { method, headers: { Accept: "application/json" } });
      const json = await res.json();
      show({ status: res.status, body: json });
      return { status: res.status, body: json };
    }

    function updateTfaUi(statusBody) {
      const enabled = Boolean(statusBody && statusBody.enabled);
      const verified = Boolean(statusBody && statusBody.verified);
      tfaBadgeEl.textContent = enabled ? "enabled" : "disabled";
      tfaBadgeEl.className = enabled ? "state-pill state-connected" : "state-pill state-disconnected";
      tfaVerifiedBadgeEl.textContent = verified ? "verified" : "unverified";
      tfaVerifiedBadgeEl.className = verified ? "state-pill state-created" : "state-pill";

      if (statusBody && statusBody.currentOtp) {
        liveOtpEl.textContent = statusBody.currentOtp;
      }
      if (statusBody && statusBody.qrDataUrl) {
        qrBoxEl.style.display = "block";
        qrImgEl.src = statusBody.qrDataUrl;
        qrSecretEl.textContent = statusBody.secret || statusBody.pendingSecret || "";
      } else if (!enabled && (!statusBody || !statusBody.pendingSecret)) {
        qrBoxEl.style.display = "none";
      }
    }

    async function refresh2faStatus() {
      const r = await api("/api/2fa/status");
      if (r.body) updateTfaUi(r.body);
      return r;
    }

    async function enable2fa() {
      const r = await api("/api/2fa/enable", "POST");
      if (r.status === 200 && r.body) {
        updateTfaUi(r.body);
        if (r.body.currentOtp && !otpInputEl.value) {
          otpInputEl.value = r.body.currentOtp;
        }
      }
      return r;
    }

    async function verifyEnable2fa() {
      const otp = encodeURIComponent(otpInputEl.value.trim());
      const r = await api("/api/2fa/verify?otp=" + otp, "POST");
      if (r.body) updateTfaUi(r.body);
      return r;
    }

    async function unenable2fa() {
      const otp = encodeURIComponent(otpInputEl.value.trim());
      const r = await api("/api/2fa/unenable?otp=" + otp, "POST");
      if (r.body) updateTfaUi(r.body);
      return r;
    }

    async function checkHealth() {
      const r = await api("/api/healthz");
      healthEl.textContent = r.status === 200 ? "API Healthy (/api/healthz)" : "API Degraded";
    }

    function renderCountries(list) {
      gridEl.innerHTML = "";
      for (const c of list) {
        const st = stateMap.get(c.code) || "none";
        const pillClass =
          st === "connected"
            ? "state-pill state-connected"
            : st === "disconnected"
              ? "state-pill state-disconnected"
              : st === "created"
                ? "state-pill state-created"
                : "state-pill";
        const card = document.createElement("div");
        card.className = "country-card";
        card.innerHTML =
          '<div class="country-head" onclick="selectAndStatus(\\'' + c.code + '\\')">' +
          '<span><span class="flag">' + c.flag + '</span><strong>' + c.code + '</strong> ' + c.name + '</span>' +
          '<span class="' + pillClass + '">' + st + '</span>' +
          '</div>' +
          '<div class="country-actions">' +
          '<button class="connect" onclick="quickAction(\\'' + c.code + '\\', \\'connect\\')">Connect VPN</button>' +
          '<button class="disconnect" onclick="quickAction(\\'' + c.code + '\\', \\'disconnect\\')">Disconnect VPN</button>' +
          '</div>';
        gridEl.appendChild(card);
      }
    }

    async function loadCountries() {
      const r = await api("/api/vpn/countries");
      cachedCountries = r.body.countries || [];
      selectEl.innerHTML = "";
      for (const c of cachedCountries) {
        const opt = document.createElement("option");
        opt.value = c.code;
        opt.textContent = c.flag + " " + c.code + " — " + c.name;
        selectEl.appendChild(opt);
      }
      renderCountries(cachedCountries);
    }

    function selectedCountry() {
      return encodeURIComponent(selectEl.value);
    }

    function buildActionUrl(action, code) {
      let url = "/api/vpn/" + action + "?countryCode=" + encodeURIComponent(code);
      if (action === "connect" || action === "disconnect") {
        const otp = otpInputEl.value.trim();
        if (otp) {
          url += "&otp=" + encodeURIComponent(otp);
        }
      }
      return url;
    }

    async function runAction(action) {
      const code = selectEl.value;
      const r = await api(buildActionUrl(action, code), "POST");
      if (r.status === 200 && r.body.state) {
        stateMap.set(code, r.body.state);
        renderCountries(cachedCountries);
      }
      return r;
    }

    async function quickAction(code, action) {
      selectEl.value = code;
      const r = await api(buildActionUrl(action, code), "POST");
      if (r.status === 200 && r.body.state) {
        stateMap.set(code, r.body.state);
        renderCountries(cachedCountries);
      }
    }

    async function selectAndStatus(code) {
      selectEl.value = code;
      await runStatus();
    }

    async function runStatus() {
      const code = selectEl.value;
      const r = await api("/api/vpn/status?countryCode=" + encodeURIComponent(code), "GET");
      if (r.status === 200 && r.body.state) {
        stateMap.set(code, r.body.state);
        renderCountries(cachedCountries);
      }
      return r;
    }

    function generateIpPool() {
      const count = encodeURIComponent(document.getElementById("ipCount").value || "10");
      return api("/api/vpn/ip?countryCode=" + selectedCountry() + "&count=" + count, "POST");
    }

    function testSleep() {
      const ms = encodeURIComponent(document.getElementById("sleepMs").value || "100");
      return api("/api/vpn/test/sleep?ms=" + ms, "GET");
    }

    checkHealth();
    loadCountries();
    refresh2faStatus();
  </script>
</body>
</html>`;
}

// --- 2FA Routes (Speakeasy + QRCode) ---
app.get("/api/2fa/status", (req, res) => {
  const activeSecret = twoFactorAuth.secretBase32 || twoFactorAuth.pendingSecretBase32;
  const currentStep = getCurrentTimeStep();
  res.json({
    enabled: twoFactorAuth.enabled,
    verified: twoFactorAuth.verified,
    hasPendingSecret: Boolean(twoFactorAuth.pendingSecretBase32),
    issuer: twoFactorAuth.issuer,
    accountName: twoFactorAuth.accountName,
    otpauthUrl: twoFactorAuth.otpauthUrl,
    currentOtp: generateTotpWithSpeakeasy(activeSecret),
    currentStep,
    usedStepsCount: twoFactorAuth.usedSteps.size,
    updatedAt: twoFactorAuth.updatedAt
  });
});

app.post("/api/2fa/enable", async (req, res) => {
  try {
    const accountName =
      typeof req.query.account === "string" && req.query.account.trim()
        ? req.query.account.trim()
        : twoFactorAuth.accountName;

    const generated = speakeasy.generateSecret({
      length: 20,
      name: `${twoFactorAuth.issuer}:${accountName}`,
      issuer: twoFactorAuth.issuer
    });

    const otpauthUrl = generated.otpauth_url;
    const qrDataUrl = await QRCode.toDataURL(otpauthUrl, {
      errorCorrectionLevel: "M",
      margin: 2,
      width: 220
    });

    twoFactorAuth.accountName = accountName;
    twoFactorAuth.pendingSecretBase32 = generated.base32;
    twoFactorAuth.otpauthUrl = otpauthUrl;
    twoFactorAuth.verified = false;
    twoFactorAuth.usedSteps.clear();
    twoFactorAuth.updatedAt = new Date().toISOString();

    res.json({
      ok: true,
      message: "2FA setup initiated with speakeasy. Verify an OTP via /api/2fa/verify?otp=XXXXXX to enable.",
      enabled: twoFactorAuth.enabled,
      verified: twoFactorAuth.verified,
      secret: generated.base32,
      otpauthUrl,
      qrDataUrl,
      currentOtp: generateTotpWithSpeakeasy(generated.base32),
      updatedAt: twoFactorAuth.updatedAt
    });
  } catch (err) {
    res.status(500).json({ error: "Failed to generate QR code for 2FA", details: err.message });
  }
});

app.post("/api/2fa/verify", (req, res) => {
  const otp = extractOtp(req);
  const targetSecret = twoFactorAuth.pendingSecretBase32 || twoFactorAuth.secretBase32;

  if (!targetSecret) {
    return res.status(400).json({
      error: "No 2FA secret found. Call POST /api/2fa/enable first.",
      enabled: twoFactorAuth.enabled,
      verified: twoFactorAuth.verified
    });
  }

  const check = verifyTotpWithSpeakeasy(targetSecret, otp, { consumeStep: true });
  if (!check.valid) {
    return res.status(400).json({
      error: check.reason, // "invalid OTP", "OTP expired", or "OTP already used"
      providedOtp: otp || null,
      enabled: twoFactorAuth.enabled,
      verified: twoFactorAuth.verified
    });
  }

  twoFactorAuth.secretBase32 = targetSecret;
  twoFactorAuth.pendingSecretBase32 = null;
  twoFactorAuth.enabled = true;
  twoFactorAuth.verified = true;
  twoFactorAuth.updatedAt = new Date().toISOString();

  res.json({
    ok: true,
    message: "Two-factor authentication verified and enabled",
    enabled: twoFactorAuth.enabled,
    verified: twoFactorAuth.verified,
    step: check.step,
    updatedAt: twoFactorAuth.updatedAt
  });
});

app.post("/api/2fa/unenable", (req, res) => {
  if (!twoFactorAuth.enabled) {
    return res.status(403).json({
      error: "Two-factor authentication is not enabled",
      code: "2FA_NOT_ENABLED",
      enabled: false,
      verified: twoFactorAuth.verified
    });
  }

  const otp = extractOtp(req);
  const check = verifyTotpWithSpeakeasy(twoFactorAuth.secretBase32, otp, { consumeStep: true });
  if (!check.valid) {
    return res.status(400).json({
      error: check.reason, // "invalid OTP", "OTP expired", or "OTP already used"
      providedOtp: otp || null,
      enabled: twoFactorAuth.enabled,
      verified: twoFactorAuth.verified
    });
  }

  twoFactorAuth.enabled = false;
  twoFactorAuth.verified = false;
  twoFactorAuth.secretBase32 = null;
  twoFactorAuth.pendingSecretBase32 = null;
  twoFactorAuth.otpauthUrl = null;
  twoFactorAuth.usedSteps.clear();
  twoFactorAuth.updatedAt = new Date().toISOString();

  res.json({
    ok: true,
    message: "Two-factor authentication disabled",
    enabled: twoFactorAuth.enabled,
    verified: twoFactorAuth.verified,
    updatedAt: twoFactorAuth.updatedAt
  });
});

// --- Existing Gateway & Health Routes ---
app.get("/", (req, res) => {
  res.type("html").send(renderDashboardHtml());
});

app.get("/api/healthz", (req, res) => {
  res.json({
    status: "ok",
    service: "vpn-gateway-manager",
    twoFactorEnabled: twoFactorAuth.enabled,
    twoFactorVerified: twoFactorAuth.verified,
    uptimeSeconds: Math.floor(process.uptime()),
    timestamp: new Date().toISOString()
  });
});

app.get("/api/vpn/countries", (req, res) => {
  res.json({ count: COUNTRIES.length, countries: COUNTRIES });
});

app.post("/api/vpn/create", requireValidCountry, (req, res) => {
  res.json(applySessionAction("create", req.countryCode, req.query.countryCode));
});

app.post("/api/vpn/connect", requireValidCountry, requireOtpWhen2faEnabled, (req, res) => {
  res.json({
    ...applySessionAction("connect", req.countryCode, req.query.countryCode),
    twoFactorVerified: twoFactorAuth.enabled,
    verifiedStep: req.verifiedStep
  });
});

app.post("/api/vpn/disconnect", requireValidCountry, requireOtpWhen2faEnabled, (req, res) => {
  res.json({
    ...applySessionAction("disconnect", req.countryCode, req.query.countryCode),
    twoFactorVerified: twoFactorAuth.enabled,
    verifiedStep: req.verifiedStep
  });
});

app.get("/api/vpn/status", requireValidCountry, (req, res) => {
  const code = req.countryCode;
  const current = sessions.get(code);
  res.json({
    ...current,
    country: COUNTRY_MAP.get(code),
    query: { countryCode: req.query.countryCode },
    poolSize: (ipPools.get(code) || []).length
  });
});

app.get("/api/vpn/test/sleep", async (req, res) => {
  const rawMs = typeof req.query.ms === "string" ? req.query.ms : "100";
  const parsedMs = Number(rawMs);
  const clampedMs = Number.isFinite(parsedMs) ? Math.max(0, Math.min(10000, Math.floor(parsedMs))) : 100;
  await new Promise((resolve) => setTimeout(resolve, clampedMs));
  res.json({
    ok: true,
    query: { ms: req.query.ms ?? null },
    requestedMs: rawMs,
    sleptMs: clampedMs,
    timestamp: new Date().toISOString()
  });
});

app.post("/api/vpn/ip", requireValidCountry, (req, res) => {
  const code = req.countryCode;
  const rawCount = typeof req.query.count === "string" ? req.query.count : "10";
  const parsedCount = Number(rawCount);
  const count = Number.isFinite(parsedCount) ? Math.max(1, Math.min(100, Math.floor(parsedCount))) : 10;
  const generated = generateIps(code, count);
  ipPools.set(code, generated);
  res.json({
    countryCode: code,
    country: COUNTRY_MAP.get(code),
    query: { countryCode: req.query.countryCode, count: req.query.count ?? null },
    requestedCount: count,
    count: generated.length,
    ips: generated.map((item) => item.ip),
    pool: generated
  });
});

app.use((req, res) => {
  if (req.accepts("html") && !req.path.startsWith("/api/")) {
    return res.status(404).type("html").send(`<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>404 Not Found — VPN Gateway Manager</title>
  <link rel="preconnect" href="https://fonts.googleapis.com" />
  <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin />
  <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;600;700&family=JetBrains+Mono:wght@400;600&display=swap" rel="stylesheet" />
  <style>
    body { margin: 0; min-height: 100vh; display: grid; place-items: center; background: #0b1020; color: #e6edf7; font-family: "Inter", system-ui, sans-serif; padding: 24px; }
    .box { max-width: 480px; background: #131b2e; border: 1px solid #263554; border-radius: 12px; padding: 24px; text-align: center; }
    h1 { margin: 0 0 8px; font-size: 2rem; font-family: "JetBrains Mono", monospace; color: #38bdf8; }
    p { margin: 0 0 16px; color: #93a4c3; }
    code { font-family: "JetBrains Mono", monospace; color: #e6edf7; }
    a { display: inline-block; color: #e6edf7; background: #0284c7; text-decoration: none; padding: 8px 14px; border-radius: 8px; font-weight: 600; }
  </style>
</head>
<body>
  <div class="box">
    <h1>404 Not Found</h1>
    <p>No route matched <code>${req.method} ${req.path}</code>.</p>
    <a href="/">Back to Dashboard</a>
  </div>
</body>
</html>`);
  }
  res.status(404).json({ error: "404 Page Not Found", path: req.path, method: req.method });
});

app.listen(PORT, HOST, () => {
  console.log(`VPN Gateway Manager running at http://${HOST}:${PORT}`);
});
