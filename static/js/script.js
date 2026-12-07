/**
 * SCAM GUARD AI - Client-Side Application Script
 * Detect Before You Trust.
 * Handles Universal Omni-Scanning (Links, Websites, SMS, Phone Numbers),
 * Instant Deep Website Intelligence, SPA navigation, and Community Reports.
 */

// Global state for Omni-Scanner
let currentOmniType = "auto";

// Preset Omni-Scanner Samples
const OMNI_SAMPLES = {
  sbi_typosquat: "https://sbi-online-kyc-verify.xyz/login?account_id=blocked",
  electricity_sms: "Dear Consumer, your electricity power will be disconnected tonight at 9:30 PM from the power office because your previous bill was not updated. Immediately call electricity officer at 9876543210.",
  suspicious_mobile: "+91-98765-43210",
  official_bank: "https://onlinesbi.sbi",
  official_header: "AD-SBIIN"
};

// Preset SMS Scenarios
const SMS_SAMPLES = {
  electricity: "Dear Consumer, your electricity power will be cut off tonight at 9:30 PM from the electricity office because your previous month bill was not updated. Please immediately contact our power officer at 9876543210. Failure to call will cause permanent power disconnection.",
  bank_kyc: "SBI Alert: Your NetBanking account will be blocked within 24 hours due to pending KYC verification. Please click the link to update your PAN and Aadhaar immediately: https://sbi-online-kyc-verify.xyz/auth",
  lottery: "CONGRATULATIONS! Your mobile number has won a cash prize of Rs. 25,00,000 in KBC Jio Lucky Draw 2026. To claim your lottery amount, WhatsApp your photo, Aadhaar card, and processing fee of Rs 1,500 to 9123456789.",
  job_scam: "Exciting Work From Home! Earn Rs 3,000 to Rs 8,000 per day simply by liking YouTube videos and rating hotels on Google. No experience required. Join our official Telegram VIP task group @DailyTasksEarn to collect your Rs 200 joining bonus immediately.",
  otp_trap: "URGENT: Your Axis Bank debit card is frozen. An OTP has been sent to your mobile. Share this One Time Password immediately with our verification officer to prevent permanent deactivation.",
  genuine_bank: "Dear Customer, INR 1,500.00 debited from A/C XX4821 on 22-NOV-26 10:15 at POS STORE. Avl Bal: INR 28,450.50. If not done by you, SMS BLOCK to 567676. Never share your OTP or UPI PIN with anyone - State Bank of India.",
  family_message: "Hi Rahul, Mom said dinner will be ready by 8:30 PM. Don't forget to bring the office documents from the stationery shop on your way home."
};

// Preset URL Scenarios
const URL_SAMPLES = {
  sbi_typosquat: "https://sbi-online-kyc-verify.xyz/login?ref=sms_alert",
  ip_address: "http://192.168.1.50/netbanking/login.php?customer_id=update",
  free_recharge: "https://free-recharge-reward.top/claim-free-recharge?mob=98765",
  subdomain_trap: "https://hdfcbank.com.fake-auth-server.xyz/verify/account",
  official_sbi: "https://onlinesbi.sbi",
  official_gov: "https://cybercrime.gov.in"
};

// Preset Phone Scenarios
const PHONE_SAMPLES = {
  personal_mobile: "+91-98765-43210",
  international_wangiri: "+92-300-1234567",
  registered_header: "AD-SBIIN",
  toll_free: "1800-123-4567"
};

// Initialize on DOM Ready
document.addEventListener("DOMContentLoaded", () => {
  setupNavigation();
  fetchStats();
  loadReports();
  loadEducationalCases();

  // Set today's date in report modal
  const dateInput = document.getElementById("modalReportDate");
  if (dateInput) {
    const today = new Date().toISOString().split("T")[0];
    dateInput.value = today;
  }
});

/* ==========================================================================
   NAVIGATION & UI CONTROLS
   ========================================================================== */
function setupNavigation() {
  const navButtons = document.querySelectorAll(".sidebar-nav .nav-item");
  const mobileMenuBtn = document.getElementById("mobileMenuBtn");
  const sidebar = document.getElementById("sidebar");

  navButtons.forEach(btn => {
    btn.addEventListener("click", () => {
      const targetSection = btn.getAttribute("data-section");
      switchSection(targetSection);
      if (window.innerWidth <= 992) {
        sidebar.classList.remove("open");
      }
    });
  });

  if (mobileMenuBtn) {
    mobileMenuBtn.addEventListener("click", () => {
      sidebar.classList.toggle("open");
    });
  }
}

function switchSection(sectionId) {
  // Update sidebar active buttons
  document.querySelectorAll(".sidebar-nav .nav-item").forEach(btn => {
    if (btn.getAttribute("data-section") === sectionId) {
      btn.classList.add("active");
    } else {
      btn.classList.remove("active");
    }
  });

  // Update section views
  document.querySelectorAll(".page-section").forEach(sec => {
    sec.classList.remove("active");
  });

  const activeSection = document.getElementById(`section-${sectionId}`);
  if (activeSection) {
    activeSection.classList.add("active");
  }

  // Update Topbar Breadcrumb
  const breadcrumb = document.getElementById("currentBreadcrumb");
  if (breadcrumb) {
    const titles = {
      "dashboard": "Dashboard & Omni-Scan",
      "url-checker": "Website Link Checker",
      "live-inspector": "Safe Live Website Inspector",
      "sms-detector": "SMS Scam Detector",
      "phone-checker": "Phone Number Inspector",
      "voice-analyzer": "AI Voice Scam Analyzer",
      "upi-safety": "UPI Payment Safety Suite",
      "community-reports": "Community Scam Reports",
      "awareness-centre": "Scam Awareness Centre",
      "settings": "Settings & Privacy"
    };
    breadcrumb.textContent = titles[sectionId] || "Module View";
  }

  window.scrollTo({ top: 0, behavior: "smooth" });
}

/* ==========================================================================
   STATISTICS & METRICS
   ========================================================================== */
async function fetchStats() {
  try {
    const res = await fetch("/api/stats");
    const data = await res.json();
    if (data.success && data.stats) {
      const s = data.stats;
      animateCounter("stat-total-scans", s.total_scans);
      animateCounter("stat-sms-scans", s.sms_scans);
      animateCounter("stat-url-scans", s.url_scans);
      animateCounter("stat-community-reports", s.community_reports_count);
    }
  } catch (err) {
    console.error("Failed to load statistics:", err);
  }
}

function animateCounter(elementId, targetValue) {
  const el = document.getElementById(elementId);
  if (!el) return;
  const current = parseInt(el.textContent.replace(/,/g, "")) || 0;
  const increment = Math.max(1, Math.ceil(Math.abs(targetValue - current) / 20));
  
  let val = current;
  const timer = setInterval(() => {
    if (val < targetValue) {
      val = Math.min(targetValue, val + increment);
      el.textContent = val.toLocaleString();
    } else if (val > targetValue) {
      val = Math.max(targetValue, val - increment);
      el.textContent = val.toLocaleString();
    } else {
      clearInterval(timer);
    }
  }, 25);
}

/* ==========================================================================
   UNIVERSAL OMNI-SCANNER (FRONT & CENTER)
   ========================================================================== */
function setOmniType(type, btn) {
  currentOmniType = type;
  document.querySelectorAll(".type-pill-btn").forEach(b => b.classList.remove("active"));
  if (btn) btn.classList.add("active");

  const textarea = document.getElementById("omniInput");
  if (!textarea) return;

  if (type === "url") {
    textarea.placeholder = "Paste a website link or domain (e.g. sbi-kyc-verify.xyz/login or http://192.168.1.50)...";
  } else if (type === "sms") {
    textarea.placeholder = "Paste an SMS or chat message to analyze for urgency, fake bank alerts, and OTP traps...";
  } else if (type === "phone") {
    textarea.placeholder = "Paste a phone number or SMS sender ID (e.g. +91-9876543210 or AD-SBIIN)...";
  } else {
    textarea.placeholder = "Paste any website link (e.g. sbi-kyc.xyz), SMS message, or phone number here... Press Enter or click 'Scan & Analyze Now'";
  }
}

function loadOmniSample(sampleKey) {
  const textarea = document.getElementById("omniInput");
  if (textarea && OMNI_SAMPLES[sampleKey]) {
    textarea.value = OMNI_SAMPLES[sampleKey];
    textarea.focus();
    // Auto-scan on sample select
    runUniversalScan();
  }
}

function clearOmniInput() {
  const textarea = document.getElementById("omniInput");
  if (textarea) textarea.value = "";
  document.getElementById("omniResultsBox").style.display = "none";
}

function handleOmniKeyDown(e) {
  if (e.key === "Enter" && !e.shiftKey) {
    e.preventDefault();
    runUniversalScan();
  }
}

async function runUniversalScan() {
  const inputEl = document.getElementById("omniInput");
  const rawInput = inputEl ? inputEl.value.trim() : "";
  const btn = document.getElementById("btnOmniScan");
  const spinner = document.getElementById("omniSpinner");
  const resultsBox = document.getElementById("omniResultsBox");

  if (!rawInput) {
    alert("Please paste a website link, SMS text, or phone number to analyze.");
    return;
  }

  spinner.style.display = "inline-block";
  btn.disabled = true;

  try {
    const response = await fetch("/api/analyze/universal", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        input: rawInput,
        type: currentOmniType
      })
    });
    const data = await response.json();

    if (data.success && data.result) {
      renderUniversalResult(data.detected_type, data.result);
      fetchStats();
    } else {
      alert(data.error || "Failed to analyze input.");
    }
  } catch (err) {
    console.error(err);
    alert("Server error connecting to Universal Scam Scanner.");
  } finally {
    spinner.style.display = "none";
    btn.disabled = false;
  }
}

function renderEntityIntelligenceCard(prefix, res, defaultCategory) {
  const catEl = document.getElementById(`${prefix}EntityCategory`);
  const aboutEl = document.getElementById(`${prefix}WhatItIsAbout`);
  const whyEl = document.getElementById(`${prefix}WhyItIsUsed`);
  const whatForEl = document.getElementById(`${prefix}WhatItIsFor`);

  if (catEl) catEl.textContent = res.category || defaultCategory || "Verified Assessment";
  if (aboutEl) aboutEl.textContent = res.what_it_is_about || res.summary_statement || "No detailed summary available.";
  if (whyEl) whyEl.textContent = res.why_it_is_used || "Operational context and intent evaluated by heuristic threat analyzer.";
  if (whatForEl) whatForEl.textContent = res.what_it_is_for || "Functional objectives and threat mechanisms assessed.";
}

function renderUniversalResult(type, res) {
  const resultsBox = document.getElementById("omniResultsBox");
  const badge = document.getElementById("omniRiskBadge");
  const typeBadge = document.getElementById("omniDetectedTypeBadge");
  const verdict = document.getElementById("omniSafetyVerdict");
  const scoreNum = document.getElementById("omniRiskScore");
  const scoreBar = document.getElementById("omniScoreBar");
  const narrativeBox = document.getElementById("omniNarrativeBox");
  const websiteProfileSection = document.getElementById("omniWebsiteProfileSection");
  const websiteProfileGrid = document.getElementById("omniWebsiteProfileGrid");
  const findingsTitle = document.getElementById("omniFindingsTitle");
  const findingsList = document.getElementById("omniFindingsList");
  const actionsList = document.getElementById("omniActionsList");

  // Threat badge & Verdict
  badge.className = `badge-risk ${res.badge_class}`;
  badge.textContent = res.risk_level;

  // Sound feedback for real-time threat detection
  playAcousticAlert(res.badge_class === "danger");

  const typeLabels = { "url": "Website / Link", "sms": "SMS Message", "phone": "Phone Number" };
  typeBadge.textContent = typeLabels[type] || "Detected Input";

  // Toggle live sandbox escalation button for URLs
  const escalateBtn = document.getElementById("btnOmniEscalateLive");
  if (escalateBtn) {
    escalateBtn.style.display = (type === "url") ? "inline-flex" : "none";
  }

  verdict.textContent = res.safety_verdict || res.summary_statement || "Threat Analysis Completed";
  verdict.style.color = (res.badge_class === "danger" || res.badge_class === "warning") ? "#dc2626" : "#0f172a";

  // Score
  scoreNum.textContent = res.risk_score;
  scoreNum.style.color = res.badge_class === "danger" ? "var(--danger-red)" : (res.badge_class === "warning" ? "var(--warning-amber)" : "var(--success-green)");
  scoreBar.style.width = `${res.risk_score}%`;
  scoreBar.style.backgroundColor = scoreNum.style.color;

  // Complete Entity Intelligence Summary (What it is about, Why it is used, What it is for)
  renderEntityIntelligenceCard("omni", res, type === "url" ? "Website Link Analysis" : (type === "phone" ? "Telecom Identifier Analysis" : "Message Threat Analysis"));

  // Executive narrative + Live Website Content Summary (observed from actual page)
  let narrativeHTML = "";
  if (res.website_summary) {
    narrativeHTML += `<div style="margin-bottom: 0.75rem; padding: 0.75rem; background: rgba(0, 240, 255, 0.08); border-left: 3px solid var(--cyan-accent); border-radius: 4px;">
      <strong style="color: var(--cyan-accent);">Live Website Content Summary (Observed Directly from Page):</strong><br>
      <span>${escapeHTML(res.website_summary)}</span>
    </div>`;
  }
  if (res.summary_narrative) {
    narrativeHTML += res.summary_narrative;
    narrativeBox.innerHTML = narrativeHTML;
    narrativeBox.style.display = "block";
  } else {
    narrativeHTML += `<strong>Summary:</strong> ${escapeHTML(res.summary_statement || "")}`;
    narrativeBox.innerHTML = narrativeHTML;
    narrativeBox.style.display = "block";
  }

  // Complete Website Profile (When type is URL)
  if (type === "url" && res.website_profile) {
    const wp = res.website_profile;
    websiteProfileSection.style.display = "block";
    websiteProfileGrid.innerHTML = `
      <div class="profile-stat-box">
        <span class="profile-stat-label">Domain Name</span>
        <span class="profile-stat-value">${escapeHTML(wp.domain)}</span>
      </div>
      <div class="profile-stat-box">
        <span class="profile-stat-label">Protocol Security</span>
        <span class="profile-stat-value" style="color: ${wp.protocol.includes('HTTPS') ? 'var(--cyan-accent)' : 'var(--danger-red)'};">${escapeHTML(wp.protocol)}</span>
      </div>
      <div class="profile-stat-box">
        <span class="profile-stat-label">Extension / TLD</span>
        <span class="profile-stat-value" style="color: ${wp.is_suspicious_tld ? 'var(--danger-red)' : '#fff'};">${escapeHTML(wp.tld)} ${wp.is_suspicious_tld ? '(High-Risk)' : ''}</span>
      </div>
      <div class="profile-stat-box">
        <span class="profile-stat-label">Impersonated Brand Target</span>
        <span class="profile-stat-value" style="color: ${wp.impersonated_brand !== 'None Detected' ? 'var(--danger-red)' : 'var(--success-green)'};">${escapeHTML(wp.impersonated_brand)}</span>
      </div>
      <div class="profile-stat-box">
        <span class="profile-stat-label">Subdomain Depth</span>
        <span class="profile-stat-value">${wp.subdomain_depth} level(s)</span>
      </div>
      <div class="profile-stat-box">
        <span class="profile-stat-label">Official Registry Status</span>
        <span class="profile-stat-value" style="color: ${wp.is_official_verified ? 'var(--success-green)' : 'var(--warning-amber)'};">${wp.is_official_verified ? '✅ Verified Official' : '⚠️ Unverified Third-Party'}</span>
      </div>
    `;
  } else {
    websiteProfileSection.style.display = "none";
  }

  // Findings & Indicators
  findingsList.innerHTML = "";
  if (type === "url" || type === "phone") {
    findingsTitle.textContent = "Structural Forensics & Indicators";
    if (res.findings && res.findings.length > 0) {
      res.findings.forEach(f => {
        const item = document.createElement("div");
        const borderColor = f.severity === "critical" || f.severity === "high" ? "var(--danger-red)" : (f.severity === "medium" ? "var(--warning-amber)" : (f.severity === "success" ? "var(--success-green)" : "var(--blue-electric)"));
        item.style.cssText = `background: rgba(0,0,0,0.25); padding: 0.85rem 1rem; border-radius: var(--radius-sm); border-left: 3px solid ${borderColor};`;
        item.innerHTML = `
          <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 0.25rem;">
            <strong style="color: #fff; font-size: 0.88rem;">${escapeHTML(f.indicator)}</strong>
            <span style="font-size: 0.72rem; text-transform: uppercase; color: ${borderColor}; font-weight: 700;">${escapeHTML(f.severity)}</span>
          </div>
          <p style="font-size: 0.82rem; color: #94a3b8; margin: 0;">${escapeHTML(f.detail)}</p>
        `;
        findingsList.appendChild(item);
      });
    }
  } else {
    // SMS findings
    findingsTitle.textContent = "Threat Factors & Suspicious Triggers";
    if (res.score_breakdown && res.score_breakdown.length > 0) {
      res.score_breakdown.forEach(item => {
        const row = document.createElement("div");
        row.style.cssText = "background: rgba(0,0,0,0.25); padding: 0.6rem 0.85rem; border-radius: var(--radius-sm); font-size: 0.84rem; color: #cbd5e1; border-left: 3px solid var(--danger-red);";
        row.innerHTML = `<span style="color: var(--cyan-accent); font-family: var(--font-mono);">•</span> ${escapeHTML(item)}`;
        findingsList.appendChild(row);
      });
    }
    if (res.suspicious_phrases_found && res.suspicious_phrases_found.length > 0) {
      const tagContainer = document.createElement("div");
      tagContainer.style.cssText = "display: flex; flex-wrap: wrap; gap: 0.4rem; margin-top: 0.5rem;";
      res.suspicious_phrases_found.forEach(p => {
        const tag = document.createElement("span");
        tag.className = "phrase-tag";
        tag.textContent = `"${p}"`;
        tagContainer.appendChild(tag);
      });
      findingsList.appendChild(tagContainer);
    }
  }

  // Safety recommendations
  actionsList.innerHTML = "";
  const actions = res.recommended_actions || res.safety_recommendations || [];
  if (actions.length > 0) {
    actions.forEach(action => {
      const li = document.createElement("li");
      li.innerHTML = `
        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
          <polyline points="9 11 12 14 22 4"></polyline>
          <path d="M21 12v7a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h11"></path>
        </svg>
        <span>${escapeHTML(action)}</span>
      `;
      actionsList.appendChild(li);
    });
  }

  resultsBox.style.display = "block";
  resultsBox.scrollIntoView({ behavior: "smooth", block: "nearest" });
}

/* ==========================================================================
   MODULE: WEBSITE LINK CHECKER
   ========================================================================== */
function loadUrlSample(sampleKey) {
  const input = document.getElementById("urlInput");
  if (input && URL_SAMPLES[sampleKey]) {
    input.value = URL_SAMPLES[sampleKey];
    input.focus();
    analyzeURL();
  }
}

function clearUrlInput() {
  const input = document.getElementById("urlInput");
  if (input) input.value = "";
  document.getElementById("urlResults").style.display = "none";
}

async function analyzeURL() {
  const input = document.getElementById("urlInput");
  const rawUrl = input ? input.value.trim() : "";
  const btn = document.getElementById("btnAnalyzeUrl");
  const spinner = document.getElementById("urlSpinner");

  if (!rawUrl) {
    alert("Please enter a website link or domain name to inspect.");
    return;
  }

  spinner.style.display = "inline-block";
  btn.disabled = true;

  try {
    const response = await fetch("/api/analyze/url", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url: rawUrl })
    });
    const data = await response.json();

    if (data.success && data.result) {
      renderUrlResult(data.result);
      fetchStats();
    } else {
      alert(data.error || "Failed to inspect URL.");
    }
  } catch (err) {
    console.error(err);
    alert("Server error connecting to URL inspector.");
  } finally {
    spinner.style.display = "none";
    btn.disabled = false;
  }
}

function renderUrlResult(res) {
  const resultsBox = document.getElementById("urlResults");
  const badge = document.getElementById("urlRiskBadge");
  const statement = document.getElementById("urlSummaryStatement");
  const parsedHost = document.getElementById("urlParsedHost");
  const scoreNum = document.getElementById("urlRiskScore");
  const scoreBar = document.getElementById("urlScoreBar");
  const profileGrid = document.getElementById("urlProfileGrid");
  const findingsContainer = document.getElementById("urlFindingsContainer");
  const actionsList = document.getElementById("urlActionsList");

  badge.className = `badge-risk ${res.badge_class}`;
  badge.textContent = res.risk_level;
  statement.textContent = res.summary_statement;
  parsedHost.textContent = `${res.protocol} // ${res.parsed_hostname}`;

  scoreNum.textContent = res.risk_score;
  scoreNum.style.color = res.badge_class === "danger" ? "var(--danger-red)" : (res.badge_class === "warning" ? "var(--warning-amber)" : "var(--success-green)");
  scoreBar.style.width = `${res.risk_score}%`;
  scoreBar.style.backgroundColor = scoreNum.style.color;

  // Complete Entity Intelligence Summary (What it is about, Why it is used, What it is for)
  renderEntityIntelligenceCard("url", res, "Website & Domain Forensics");

  if (res.website_profile) {
    const wp = res.website_profile;
    profileGrid.innerHTML = `
      <div class="profile-stat-box"><span class="profile-stat-label">Domain</span><span class="profile-stat-value">${escapeHTML(wp.domain)}</span></div>
      <div class="profile-stat-box"><span class="profile-stat-label">Protocol</span><span class="profile-stat-value">${escapeHTML(wp.protocol)}</span></div>
      <div class="profile-stat-box"><span class="profile-stat-label">TLD</span><span class="profile-stat-value">${escapeHTML(wp.tld)}</span></div>
      <div class="profile-stat-box"><span class="profile-stat-label">Target Brand</span><span class="profile-stat-value">${escapeHTML(wp.impersonated_brand)}</span></div>
    `;
  }

  findingsContainer.innerHTML = "";
  if (res.findings && res.findings.length > 0) {
    res.findings.forEach(f => {
      const item = document.createElement("div");
      const borderColor = f.severity === "critical" || f.severity === "high" ? "var(--danger-red)" : (f.severity === "medium" ? "var(--warning-amber)" : (f.severity === "success" ? "var(--success-green)" : "var(--blue-electric)"));
      item.style.cssText = `background: rgba(0,0,0,0.25); padding: 0.85rem 1rem; border-radius: var(--radius-sm); border-left: 3px solid ${borderColor};`;
      item.innerHTML = `
        <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 0.25rem;">
          <strong style="color: #fff; font-size: 0.88rem;">${escapeHTML(f.indicator)}</strong>
          <span style="font-size: 0.72rem; text-transform: uppercase; color: ${borderColor}; font-weight: 700;">${escapeHTML(f.severity)}</span>
        </div>
        <p style="font-size: 0.82rem; color: #94a3b8; margin: 0;">${escapeHTML(f.detail)}</p>
      `;
      findingsContainer.appendChild(item);
    });
  }

  actionsList.innerHTML = "";
  if (res.recommended_actions && res.recommended_actions.length > 0) {
    res.recommended_actions.forEach(action => {
      const li = document.createElement("li");
      li.innerHTML = `
        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
          <polyline points="9 11 12 14 22 4"></polyline>
          <path d="M21 12v7a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h11"></path>
        </svg>
        <span>${escapeHTML(action)}</span>
      `;
      actionsList.appendChild(li);
    });
  }

  resultsBox.style.display = "block";
  resultsBox.scrollIntoView({ behavior: "smooth", block: "nearest" });
}

/* ==========================================================================
   MODULE: SMS SCAM DETECTOR
   ========================================================================= */
function loadSmsSample(sampleKey) {
  const textarea = document.getElementById("smsInput");
  if (textarea && SMS_SAMPLES[sampleKey]) {
    textarea.value = SMS_SAMPLES[sampleKey];
    textarea.focus();
    analyzeSMS();
  }
}

function clearSmsInput() {
  const textarea = document.getElementById("smsInput");
  if (textarea) textarea.value = "";
  document.getElementById("smsResults").style.display = "none";
}

async function analyzeSMS() {
  const input = document.getElementById("smsInput");
  const msg = input ? input.value.trim() : "";
  const btn = document.getElementById("btnAnalyzeSms");
  const spinner = document.getElementById("smsSpinner");

  if (!msg) {
    alert("Please enter or paste an SMS message to analyze.");
    return;
  }

  spinner.style.display = "inline-block";
  btn.disabled = true;

  try {
    const response = await fetch("/api/analyze/sms", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ message: msg })
    });
    const data = await response.json();

    if (data.success && data.result) {
      renderSmsResult(data.result);
      fetchStats();
    } else {
      alert(data.error || "Failed to analyze message.");
    }
  } catch (err) {
    console.error(err);
    alert("Server error connecting to SMS analysis engine.");
  } finally {
    spinner.style.display = "none";
    btn.disabled = false;
  }
}

function renderSmsResult(res) {
  const resultsBox = document.getElementById("smsResults");
  const badge = document.getElementById("smsRiskBadge");
  const statement = document.getElementById("smsSummaryStatement");
  const scoreNum = document.getElementById("smsRiskScore");
  const scoreBar = document.getElementById("smsScoreBar");
  const explanation = document.getElementById("smsScoreExplanation");
  const breakdownList = document.getElementById("smsBreakdownList");
  const phrasesList = document.getElementById("smsPhrasesList");
  const actionsList = document.getElementById("smsActionsList");

  badge.className = `badge-risk ${res.badge_class}`;
  badge.textContent = res.risk_level;
  statement.textContent = res.summary_statement;

  scoreNum.textContent = res.risk_score;
  scoreNum.style.color = res.badge_class === "danger" ? "var(--danger-red)" : (res.badge_class === "warning" ? "var(--warning-amber)" : "var(--success-green)");
  scoreBar.style.width = `${res.risk_score}%`;
  scoreBar.style.backgroundColor = scoreNum.style.color;

  // Complete Entity Intelligence Summary (What it is about, Why it is used, What it is for)
  renderEntityIntelligenceCard("sms", res, "Message Threat Analysis");

  explanation.textContent = res.score_calculation_explanation;
  if (res.verification_layers && res.verification_layers.length > 0) {
    explanation.innerHTML = `<div>${escapeHTML(res.score_calculation_explanation)}</div>` +
      `<div style="margin-top:0.75rem; padding:0.75rem; background:#f8fafc; border:1px solid #cbd5e1; border-radius:6px;">
        <strong style="color:#0f172a; font-size:0.84rem; display:block; margin-bottom:0.4rem;">Multi-Verification Layer</strong>` +
        res.verification_layers.map(v => {
          const c = v.status === "FAIL" ? "#dc2626" : (v.status === "WARN" ? "#d97706" : "#059669");
          return `<div style="display:flex; justify-content:space-between; font-size:0.8rem; padding:0.25rem 0; border-top:1px solid #e2e8f0;">
            <span style="color:#0f172a; font-weight:600;">${escapeHTML(v.layer)}</span>
            <span style="color:${c}; font-weight:700;">${escapeHTML(v.status)}</span>
          </div><div style="font-size:0.76rem; color:#475569; margin-bottom:0.2rem;">${escapeHTML(v.detail)}</div>`;
        }).join("") +
      `</div>`;
  }
  breakdownList.innerHTML = "";
  if (res.score_breakdown && res.score_breakdown.length > 0) {
    res.score_breakdown.forEach(item => {
      const row = document.createElement("div");
      row.innerHTML = `<span style="color: var(--cyan-accent); font-family: var(--font-mono);">•</span> ${escapeHTML(item)}`;
      breakdownList.appendChild(row);
    });
  }

  phrasesList.innerHTML = "";
  if (res.suspicious_phrases_found && res.suspicious_phrases_found.length > 0) {
    res.suspicious_phrases_found.forEach(phrase => {
      const span = document.createElement("span");
      span.className = "phrase-tag";
      span.textContent = `"${phrase}"`;
      phrasesList.appendChild(span);
    });
  } else {
    phrasesList.innerHTML = `<span style="font-size: 0.82rem; color: var(--text-dim);">No explicit suspicious trigger phrases flagged.</span>`;
  }

  actionsList.innerHTML = "";
  if (res.recommended_actions && res.recommended_actions.length > 0) {
    res.recommended_actions.forEach(action => {
      const li = document.createElement("li");
      li.innerHTML = `
        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
          <polyline points="9 11 12 14 22 4"></polyline>
          <path d="M21 12v7a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h11"></path>
        </svg>
        <span>${escapeHTML(action)}</span>
      `;
      actionsList.appendChild(li);
    });
  }

  resultsBox.style.display = "block";
  resultsBox.scrollIntoView({ behavior: "smooth", block: "nearest" });
}

/* ==========================================================================
   MODULE: PHONE NUMBER INSPECTOR
   ========================================================================== */
function loadPhoneSample(sampleKey) {
  const input = document.getElementById("phoneInput");
  if (input && PHONE_SAMPLES[sampleKey]) {
    input.value = PHONE_SAMPLES[sampleKey];
    input.focus();
    analyzePhone();
  }
}

function clearPhoneInput() {
  const input = document.getElementById("phoneInput");
  if (input) input.value = "";
  document.getElementById("phoneResults").style.display = "none";
}

async function analyzePhone() {
  const input = document.getElementById("phoneInput");
  const rawNum = input ? input.value.trim() : "";
  const btn = document.getElementById("btnAnalyzePhone");
  const spinner = document.getElementById("phoneSpinner");

  if (!rawNum) {
    alert("Please enter a phone number or sender ID to inspect.");
    return;
  }

  spinner.style.display = "inline-block";
  btn.disabled = true;

  try {
    const response = await fetch("/api/analyze/phone", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ number: rawNum })
    });
    const data = await response.json();

    if (data.success && data.result) {
      renderPhoneResult(data.result);
      fetchStats();
    } else {
      alert(data.error || "Failed to inspect phone number.");
    }
  } catch (err) {
    console.error(err);
    alert("Server error connecting to Phone Number Inspector.");
  } finally {
    spinner.style.display = "none";
    btn.disabled = false;
  }
}

function renderPhoneResult(res) {
  const resultsBox = document.getElementById("phoneResults");
  const badge = document.getElementById("phoneRiskBadge");
  const statement = document.getElementById("phoneSummaryStatement");
  const numType = document.getElementById("phoneNumberType");
  const scoreNum = document.getElementById("phoneRiskScore");
  const findingsContainer = document.getElementById("phoneFindingsContainer");
  const actionsList = document.getElementById("phoneActionsList");

  badge.className = `badge-risk ${res.badge_class}`;
  badge.textContent = res.risk_level;
  statement.textContent = res.summary_statement;
  numType.textContent = `${res.number_type} (${res.origin})`;

  scoreNum.textContent = res.risk_score;
  scoreNum.style.color = res.badge_class === "danger" ? "var(--danger-red)" : (res.badge_class === "warning" ? "var(--warning-amber)" : "var(--success-green)");

  // Complete Entity Intelligence Summary (What it is about, Why it is used, What it is for)
  renderEntityIntelligenceCard("phone", res, "Telecom Identifier Analysis");

  findingsContainer.innerHTML = "";
  if (res.verification_layers && res.verification_layers.length > 0) {
    const layerBox = document.createElement("div");
    layerBox.style.cssText = "margin-bottom: 1rem; padding: 0.85rem 1rem; background: #f8fafc; border: 1px solid #cbd5e1; border-radius: 6px;";
    layerBox.innerHTML = `<strong style="color: #0f172a; font-size: 0.85rem; display: block; margin-bottom: 0.5rem;">Multi-Verification Layer</strong>` +
      res.verification_layers.map(v => {
        const c = v.status === "FAIL" ? "#dc2626" : (v.status === "WARN" ? "#d97706" : "#059669");
        return `<div style="display:flex; justify-content:space-between; align-items:center; padding:0.35rem 0; border-top:1px solid #e2e8f0; font-size:0.82rem;">
          <span style="color:#0f172a; font-weight:600;">${escapeHTML(v.layer)}</span>
          <span style="color:${c}; font-weight:700;">${escapeHTML(v.status)}</span>
        </div><div style="font-size:0.78rem; color:#475569; margin-bottom:0.25rem;">${escapeHTML(v.detail)}</div>`;
      }).join("");
    findingsContainer.appendChild(layerBox);
  }
  if (res.findings && res.findings.length > 0) {
    res.findings.forEach(f => {
      const item = document.createElement("div");
      const borderColor = f.severity === "critical" || f.severity === "high" ? "var(--danger-red)" : (f.severity === "medium" ? "var(--warning-amber)" : "var(--success-green)");
      item.style.cssText = `background: #f8fafc; padding: 0.85rem 1rem; border-radius: var(--radius-sm); border: 1px solid #e2e8f0; border-left: 3px solid ${borderColor};`;
      item.innerHTML = `
        <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 0.25rem;">
          <strong style="color: #0f172a; font-size: 0.88rem;">${escapeHTML(f.indicator)}</strong>
          <span style="font-size: 0.72rem; text-transform: uppercase; color: ${borderColor}; font-weight: 700;">${escapeHTML(f.severity)}</span>
        </div>
        <p style="font-size: 0.82rem; color: #475569; margin: 0;">${escapeHTML(f.detail)}</p>
      `;
      findingsContainer.appendChild(item);
    });
  }

  actionsList.innerHTML = "";
  if (res.safety_recommendations && res.safety_recommendations.length > 0) {
    res.safety_recommendations.forEach(action => {
      const li = document.createElement("li");
      li.innerHTML = `
        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
          <polyline points="9 11 12 14 22 4"></polyline>
          <path d="M21 12v7a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h11"></path>
        </svg>
        <span>${escapeHTML(action)}</span>
      `;
      actionsList.appendChild(li);
    });
  }

  resultsBox.style.display = "block";
  resultsBox.scrollIntoView({ behavior: "smooth", block: "nearest" });
}

/* ==========================================================================
   MODULE: AI VOICE SCAM ANALYZER (EXPERIMENTAL)
   ========================================================================== */
function clearVoiceInput() {
  document.getElementById("voiceFileInput").value = "";
  document.getElementById("voiceTranscriptInput").value = "";
  document.getElementById("voiceResults").style.display = "none";
}

async function simulateVoiceTest(presetKey) {
  const spinner = document.getElementById("voiceSpinner");
  const btn = document.getElementById("btnAnalyzeVoice");

  spinner.style.display = "inline-block";
  btn.disabled = true;

  const formData = new FormData();
  formData.append("sample_preset", presetKey);

  try {
    const response = await fetch("/api/analyze/voice", {
      method: "POST",
      body: formData
    });
    const data = await response.json();
    if (data.success && data.result) {
      renderVoiceResult(data.result);
      fetchStats();
    } else {
      alert(data.error || "Failed to analyze voice scenario.");
    }
  } catch (err) {
    console.error(err);
    alert("Server error analyzing voice sample.");
  } finally {
    spinner.style.display = "none";
    btn.disabled = false;
  }
}

async function analyzeVoiceFile() {
  const fileInput = document.getElementById("voiceFileInput");
  const transcriptInput = document.getElementById("voiceTranscriptInput");
  const spinner = document.getElementById("voiceSpinner");
  const btn = document.getElementById("btnAnalyzeVoice");

  if (!fileInput.files || fileInput.files.length === 0) {
    if (!transcriptInput.value.trim()) {
      alert("Please upload an audio file or select one of the demonstration simulation scenarios.");
      return;
    }
  }

  spinner.style.display = "inline-block";
  btn.disabled = true;

  const formData = new FormData();
  if (fileInput.files.length > 0) {
    formData.append("audio_file", fileInput.files[0]);
  }
  formData.append("transcript", transcriptInput.value.trim());

  try {
    const response = await fetch("/api/analyze/voice", {
      method: "POST",
      body: formData
    });
    const data = await response.json();
    if (data.success && data.result) {
      renderVoiceResult(data.result);
      fetchStats();
    } else {
      alert(data.error || "Failed to analyze voice file.");
    }
  } catch (err) {
    console.error(err);
    alert("Server error processing voice analysis.");
  } finally {
    spinner.style.display = "none";
    btn.disabled = false;
  }
}

function renderVoiceResult(res) {
  const resultsBox = document.getElementById("voiceResults");
  const badge = document.getElementById("voiceRiskBadge");
  const statement = document.getElementById("voiceSummaryStatement");
  const scoreNum = document.getElementById("voiceRiskScore");
  const metadataContainer = document.getElementById("voiceMetadataContainer");
  const keywordsList = document.getElementById("voiceKeywordsList");
  const actionsList = document.getElementById("voiceActionsList");

  badge.className = `badge-risk ${res.badge_class}`;
  badge.textContent = res.risk_level;
  statement.textContent = res.summary_statement;
  scoreNum.textContent = res.risk_score;

  metadataContainer.innerHTML = `
    <div><span style="color: var(--text-dim); font-size: 0.75rem;">FILE NAME:</span><br><strong style="color: #fff; font-size: 0.85rem;">${escapeHTML(res.filename)}</strong></div>
    <div><span style="color: var(--text-dim); font-size: 0.75rem;">AUDIO FORMAT:</span><br><strong style="color: var(--cyan-accent); font-size: 0.85rem;">${escapeHTML(res.format)}</strong></div>
    <div><span style="color: var(--text-dim); font-size: 0.75rem;">FILE SIZE:</span><br><strong style="color: #fff; font-size: 0.85rem;">${res.file_size_kb} KB</strong></div>
    <div><span style="color: var(--text-dim); font-size: 0.75rem;">CHANNELS:</span><br><strong style="color: #fff; font-size: 0.85rem;">${escapeHTML(String(res.audio_metadata.channels))}</strong></div>
    <div><span style="color: var(--text-dim); font-size: 0.75rem;">SAMPLE RATE:</span><br><strong style="color: #fff; font-size: 0.85rem;">${escapeHTML(String(res.audio_metadata.sample_rate))}</strong></div>
    <div><span style="color: var(--text-dim); font-size: 0.75rem;">DURATION:</span><br><strong style="color: #fff; font-size: 0.85rem;">${escapeHTML(String(res.audio_metadata.duration_seconds))}s</strong></div>
  `;

  keywordsList.innerHTML = "";
  if (res.detected_keywords && res.detected_keywords.length > 0) {
    res.detected_keywords.forEach(kw => {
      const span = document.createElement("span");
      span.className = "phrase-tag";
      span.textContent = `🚨 ${kw}`;
      keywordsList.appendChild(span);
    });
  } else {
    keywordsList.innerHTML = `<span style="font-size: 0.82rem; color: var(--text-dim);">No digital arrest or emergency kidnapping keywords detected in transcript.</span>`;
  }

  actionsList.innerHTML = "";
  if (res.safety_recommendations && res.safety_recommendations.length > 0) {
    res.safety_recommendations.forEach(action => {
      const li = document.createElement("li");
      li.innerHTML = `
        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
          <polyline points="9 11 12 14 22 4"></polyline>
          <path d="M21 12v7a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h11"></path>
        </svg>
        <span>${escapeHTML(action)}</span>
      `;
      actionsList.appendChild(li);
    });
  }

  resultsBox.style.display = "block";
  resultsBox.scrollIntoView({ behavior: "smooth", block: "nearest" });
}

/* ==========================================================================
   MODULE: UPI PAYMENT SAFETY CHECKLIST
   ========================================================================== */
async function evaluateChecklist() {
  const pinReceive = document.getElementById("checkPinReceive").checked;
  const remoteApp = document.getElementById("checkRemoteApp").checked;
  const scanQr = document.getElementById("checkScanQr").checked;
  const googleNum = document.getElementById("checkGoogleNum").checked;
  const urgentPressure = document.getElementById("checkUrgentPressure").checked;

  const payload = {
    answers: {
      entering_pin_to_receive: pinReceive,
      remote_access_app: remoteApp,
      scanning_unknown_qr: scanQr,
      unverified_customer_care: googleNum,
      urgent_demands: urgentPressure
    }
  };

  try {
    const res = await fetch("/api/upi/checklist", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload)
    });
    const data = await res.json();

    if (data.success && data.evaluation) {
      renderChecklistVerdict(data.evaluation);
    }
  } catch (err) {
    console.error("Checklist evaluation error:", err);
  }
}

function renderChecklistVerdict(ev) {
  const box = document.getElementById("checklistVerdictBox");
  const badge = document.getElementById("checklistBadge");
  const scoreText = document.getElementById("checklistRiskScoreText");
  const warningsList = document.getElementById("checklistWarningsList");

  badge.className = `badge-risk ${ev.badge_class}`;
  badge.textContent = ev.verdict;
  scoreText.textContent = `Calculated Danger Score: ${ev.risk_score} / 100`;

  warningsList.innerHTML = "";
  if (ev.critical_flags && ev.critical_flags.length > 0) {
    ev.critical_flags.forEach(flag => {
      const item = document.createElement("div");
      item.style.cssText = "background: rgba(239, 68, 68, 0.15); border: 1px solid var(--danger-red); border-radius: var(--radius-sm); padding: 0.75rem;";
      item.innerHTML = `
        <div style="color: #fca5a5; font-weight: 700; font-size: 0.88rem; margin-bottom: 0.2rem;">⚠️ ${escapeHTML(flag.title)} (${escapeHTML(flag.severity)})</div>
        <div style="color: #cbd5e1; font-size: 0.82rem;">${escapeHTML(flag.message)}</div>
      `;
      warningsList.appendChild(item);
    });
  } else {
    warningsList.innerHTML = `
      <div style="background: rgba(16, 185, 129, 0.12); border: 1px solid var(--success-green); border-radius: var(--radius-sm); padding: 0.75rem; color: #6ee7b7; font-size: 0.84rem;">
        ✅ No active red flags toggled. Still verify the recipient's registered bank name on your UPI screen before typing your PIN.
      </div>
    `;
  }

  box.style.display = "block";
}

/* ==========================================================================
   MODULE: COMMUNITY SCAM REPORTS
   ========================================================================== */
function openReportModal() {
  document.getElementById("reportModal").style.display = "flex";
}

function closeReportModal() {
  document.getElementById("reportModal").style.display = "none";
}

window.addEventListener("click", (e) => {
  const modal = document.getElementById("reportModal");
  if (e.target === modal) {
    closeReportModal();
  }
});

async function loadReports() {
  const container = document.getElementById("communityReportsContainer");
  const categoryFilter = document.getElementById("reportCategoryFilter").value;
  const searchQuery = document.getElementById("reportSearchInput").value;

  try {
    const url = `/api/reports?category=${encodeURIComponent(categoryFilter)}&search=${encodeURIComponent(searchQuery)}`;
    const res = await fetch(url);
    const data = await res.json();

    if (data.success && data.reports) {
      renderReportsList(data.reports);
    }
  } catch (err) {
    console.error("Failed to load community reports:", err);
  }
}

function handleReportSearch(e) {
  if (e.key === "Enter") {
    loadReports();
  }
}

function renderReportsList(reports) {
  const container = document.getElementById("communityReportsContainer");
  container.innerHTML = "";

  if (reports.length === 0) {
    container.innerHTML = `
      <div style="text-align: center; padding: 2rem; color: var(--text-dim);">
        No reports found matching your filter criteria.
      </div>
    `;
    return;
  }

  reports.forEach(r => {
    const card = document.createElement("div");
    card.className = "community-report-card";
    const statusClass = r.status.toLowerCase().includes("verified") ? "verified" : "pending";

    card.innerHTML = `
      <div class="report-header">
        <span class="report-category-pill">${escapeHTML(r.category)}</span>
        <span class="report-status-badge ${statusClass}">${escapeHTML(r.status)}</span>
      </div>
      <div class="report-title">${escapeHTML(r.title)}</div>
      <div class="report-desc">${escapeHTML(r.description)}</div>
      ${r.suspicious_entity ? `<div style="font-size: 0.8rem; color: var(--text-muted); font-family: var(--font-mono);">Suspicious Handle / Link: <span style="color: #fca5a5;">${escapeHTML(r.suspicious_entity)}</span></div>` : ""}
      <div class="report-meta">
        <div>📍 ${escapeHTML(r.location)} | 📅 ${escapeHTML(r.incident_date)}</div>
        <button class="upvote-btn" onclick="upvoteReport(${r.id}, this)">
          <span>▲ Helpful</span>
          <strong>(${r.upvotes})</strong>
        </button>
      </div>
    `;
    container.appendChild(card);
  });
}

async function submitCommunityReport(e) {
  e.preventDefault();
  const category = document.getElementById("modalReportCategory").value;
  const title = document.getElementById("modalReportTitle").value.trim();
  const entity = document.getElementById("modalReportEntity").value.trim();
  const date = document.getElementById("modalReportDate").value;
  const location = document.getElementById("modalReportLocation").value.trim();
  const desc = document.getElementById("modalReportDesc").value.trim();

  const fullText = (title + " " + desc + " " + entity).toLowerCase();
  if (/(pin|otp|password|cvv)\s*[:=]?\s*\d{3,}/.test(fullText)) {
    alert("Privacy Protection: Please remove any private OTPs, passwords, or PINs before submitting your report.");
    return;
  }

  const payload = {
    category: category,
    title: title,
    suspicious_entity: entity,
    incident_date: date,
    location: location,
    description: desc
  };

  try {
    const res = await fetch("/api/reports/submit", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload)
    });
    const data = await res.json();

    if (data.success) {
      alert("Your report has been submitted successfully and marked 'Pending Moderation'. Thank you for protecting the community!");
      closeReportModal();
      document.getElementById("communityReportForm").reset();
      loadReports();
      fetchStats();
    } else {
      alert(data.error || "Failed to submit report.");
    }
  } catch (err) {
    console.error("Report submit error:", err);
    alert("Server error submitting community report.");
  }
}

async function upvoteReport(reportId, btn) {
  try {
    const res = await fetch(`/api/reports/upvote/${reportId}`, { method: "POST" });
    const data = await res.json();
    if (data.success) {
      loadReports();
    }
  } catch (err) {
    console.error("Upvote error:", err);
  }
}

/* ==========================================================================
   MODULE: SCAM AWARENESS CENTRE
   ========================================================================== */
async function loadEducationalCases() {
  const container = document.getElementById("educationalCasesContainer");
  if (!container) return;

  try {
    const res = await fetch("/api/educational/cases");
    const data = await res.json();

    if (data.success && data.cases) {
      container.innerHTML = "";
      data.cases.forEach(item => {
        const card = document.createElement("div");
        card.className = "case-card";
        card.innerHTML = `
          <div class="case-top">
            <span class="case-badge">${escapeHTML(item.badge)}</span>
            <h4>${escapeHTML(item.title)}</h4>
            <div class="case-source">🏛️ Source: ${escapeHTML(item.source)} (${escapeHTML(item.advisory_ref)})</div>
            <p class="case-desc"><strong>Pattern:</strong> ${escapeHTML(item.summary)}</p>
            <p class="case-desc" style="font-size: 0.83rem; color: #94a3b8;"><strong>Modus Operandi:</strong> ${escapeHTML(item.modus_operandi)}</p>
          </div>
          <div class="case-guidance">
            <strong>Official Guidance:</strong> ${escapeHTML(item.official_guidance)}
          </div>
        `;
        container.appendChild(card);
      });
    }
  } catch (err) {
    console.error("Failed to load educational cases:", err);
  }
}

/* ==========================================================================
   THREAT REPORT PRINTING & INCIDENT DOCUMENTATION
   ========================================================================== */

// Print Specimen Threat Report & Evidence Certificate
function printThreatReport() {
  window.print();
}

// Copy Summary with Visual Toast
function copyThreatSummary() {
  const narrativeBox = document.getElementById("omniNarrativeBox");
  const verdict = document.getElementById("omniSafetyVerdict");
  const scoreNum = document.getElementById("omniRiskScore");

  if (!verdict) return;

  const textToCopy = `SCAM GUARD AI THREAT REPORT\nVerdict: ${verdict.textContent}\nRisk Score: ${scoreNum ? scoreNum.textContent : 'N/A'}/100\n${narrativeBox ? narrativeBox.innerText : ''}\nVerified via SCAM GUARD AI (Detect Before You Trust).`;

  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(textToCopy).then(() => {
      showToast("Threat Report Summary copied to clipboard!");
    }).catch(() => {
      fallbackCopy(textToCopy);
    });
  } else {
    fallbackCopy(textToCopy);
  }
}

function fallbackCopy(text) {
  const el = document.createElement("textarea");
  el.value = text;
  document.body.appendChild(el);
  el.select();
  document.execCommand("copy");
  document.body.removeChild(el);
  showToast("Threat Report Summary copied to clipboard!");
}

function showToast(msg) {
  const existing = document.querySelector(".toast-notice");
  if (existing) existing.remove();

  const toast = document.createElement("div");
  toast.className = "toast-notice";
  toast.innerHTML = `<span>🛡️</span> <strong>${escapeHTML(msg)}</strong>`;
  document.body.appendChild(toast);

  setTimeout(() => {
    toast.style.transition = "opacity 0.4s ease";
    toast.style.opacity = "0";
    setTimeout(() => toast.remove(), 400);
  }, 3000);
}

// Synthetic Acoustic Chime / Audio Alert Feedback
function playAcousticAlert(isScam) {
  try {
    const AudioContext = window.AudioContext || window.webkitAudioContext;
    if (!AudioContext) return;
    const ctx = new AudioContext();

    const osc = ctx.createOscillator();
    const gain = ctx.createGain();

    osc.type = isScam ? "sawtooth" : "sine";
    osc.frequency.setValueAtTime(isScam ? 880 : 523.25, ctx.currentTime);
    if (isScam) {
      osc.frequency.exponentialRampToValueAtTime(440, ctx.currentTime + 0.3);
    } else {
      osc.frequency.exponentialRampToValueAtTime(659.25, ctx.currentTime + 0.2);
    }

    gain.gain.setValueAtTime(0.15, ctx.currentTime);
    gain.gain.exponentialRampToValueAtTime(0.01, ctx.currentTime + 0.35);

    osc.connect(gain);
    gain.connect(ctx.destination);

    osc.start();
    osc.stop(ctx.currentTime + 0.35);
  } catch (e) {
    // AudioContext blocked by browser policy until gesture
  }
}

/* Utility: Escape HTML for security */
function escapeHTML(str) {
  if (!str) return "";
  return String(str).replace(/[&<>'"]/g, 
    tag => ({
      '&': '&amp;',
      '<': '&lt;',
      '>': '&gt;',
      "'": '&#39;',
      '"': '&quot;'
    }[tag] || tag)
  );
}

/* ==========================================================================
   MODULE: SAFE LIVE WEBSITE INSPECTOR (DISPOSABLE SANDBOXED BROWSER)
   ========================================================================== */

let currentLiveScreenshotBase64 = null;

function clearLiveUrlInput() {
  const input = document.getElementById("liveUrlInput");
  if (input) input.value = "";
  const resultsBox = document.getElementById("liveInspectResults");
  if (resultsBox) resultsBox.style.display = "none";
}

function handleLiveUrlKeyDown(e) {
  if (e.key === "Enter") {
    e.preventDefault();
    runLiveInspection();
  }
}

function escalateToLiveInspection() {
  const omniInput = document.getElementById("omniInput");
  const raw = omniInput ? omniInput.value.trim() : "";
  if (!raw) return;

  switchSection("live-inspector");
  const liveInput = document.getElementById("liveUrlInput");
  if (liveInput) {
    liveInput.value = raw;
    runLiveInspection();
  }
}

function escalateUrlToLiveInspection() {
  const urlInput = document.getElementById("urlInput");
  const raw = urlInput ? urlInput.value.trim() : "";
  if (!raw) return;

  switchSection("live-inspector");
  const liveInput = document.getElementById("liveUrlInput");
  if (liveInput) {
    liveInput.value = raw;
    runLiveInspection();
  }
}

async function runLiveInspection() {
  const input = document.getElementById("liveUrlInput");
  const rawUrl = input ? input.value.trim() : "";
  const btn = document.getElementById("btnLiveInspect");
  const spinner = document.getElementById("liveInspectSpinner");

  if (!rawUrl) {
    alert("Please enter a website URL (HTTP/HTTPS) to inspect.");
    return;
  }

  spinner.style.display = "inline-block";
  btn.disabled = true;

  try {
    const res = await fetch("/api/inspect/live", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url: rawUrl })
    });
    const data = await res.json();

    if (data.success && data.report) {
      renderLiveInspectionReport(data.report);
      fetchStats();
    } else {
      alert(data.error || "Live website inspection could not be performed.");
    }
  } catch (err) {
    console.error("Live inspection error:", err);
    alert("Server communication error while initiating sandboxed browser inspection.");
  } finally {
    spinner.style.display = "none";
    btn.disabled = false;
  }
}

async function runLiveDemo(scenarioKey) {
  const btn = document.getElementById("btnLiveInspect");
  const spinner = document.getElementById("liveInspectSpinner");
  const liveInput = document.getElementById("liveUrlInput");

  spinner.style.display = "inline-block";
  btn.disabled = true;

  try {
    const res = await fetch("/api/inspect/demo", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ scenario: scenarioKey })
    });
    const data = await res.json();

    if (data.success && data.report) {
      if (liveInput) liveInput.value = data.report.inspected_url || "";
      renderLiveInspectionReport(data.report);
    } else {
      alert(data.error || "Demo inspection failed.");
    }
  } catch (err) {
    console.error("Demo scenario error:", err);
    alert("Error executing controlled demonstration inspection.");
  } finally {
    spinner.style.display = "none";
    btn.disabled = false;
  }
}

function renderLiveInspectionReport(rep) {
  const resultsBox = document.getElementById("liveInspectResults");
  const riskBadge = document.getElementById("liveRiskBadge");
  const statusPill = document.getElementById("liveVerifiedStatusPill");
  const pageTitle = document.getElementById("livePageTitle");
  const inspectedHost = document.getElementById("liveInspectedHost");
  const scoreNum = document.getElementById("liveRiskScore");
  const scoreBar = document.getElementById("liveScoreBar");
  const narrativeBox = document.getElementById("liveSummaryNarrative");
  const addressBar = document.getElementById("liveBrowserAddressBar");
  const screenshotImg = document.getElementById("liveScreenshotImg");
  const screenshotPlaceholder = document.getElementById("liveScreenshotPlaceholder");
  const networkGrid = document.getElementById("liveNetworkProfileGrid");
  const domMetricsGrid = document.getElementById("liveDomMetricsGrid");
  const findingsContainer = document.getElementById("liveFindingsContainer");
  const actionsList = document.getElementById("liveActionsList");

  // Exact categories required by specification: LOW RISK, CAUTION, HIGH RISK, UNKNOWN
  const riskLevel = rep.risk_level || "UNKNOWN";
  riskBadge.textContent = riskLevel;

  if (riskLevel === "HIGH RISK") {
    riskBadge.className = "badge-risk danger";
    scoreNum.style.color = "var(--danger-red)";
    scoreBar.style.backgroundColor = "var(--danger-red)";
    playAcousticAlert(true);
  } else if (riskLevel === "CAUTION") {
    riskBadge.className = "badge-risk warning";
    scoreNum.style.color = "var(--warning-amber)";
    scoreBar.style.backgroundColor = "var(--warning-amber)";
    playAcousticAlert(false);
  } else if (riskLevel === "LOW RISK") {
    riskBadge.className = "badge-risk success";
    scoreNum.style.color = "var(--success-green)";
    scoreBar.style.backgroundColor = "var(--success-green)";
    playAcousticAlert(false);
  } else {
    // UNKNOWN
    riskBadge.className = "badge-risk";
    riskBadge.style.background = "rgba(148, 163, 184, 0.2)";
    riskBadge.style.color = "#94a3b8";
    riskBadge.style.border = "1px solid #94a3b8";
    scoreNum.style.color = "#94a3b8";
    scoreBar.style.backgroundColor = "#94a3b8";
  }

  scoreNum.textContent = rep.risk_score;
  scoreBar.style.width = `${rep.risk_score}%`;

  statusPill.textContent = rep.is_demo_scenario ? "Controlled Simulation" : "Sandbox Worker Verified";
  pageTitle.textContent = rep.page_title || "Inspected Website Document";
  inspectedHost.textContent = `${rep.protocol || 'HTTP'} // ${rep.hostname || 'Unknown Host'} (${rep.resolved_ip || 'Resolved'})`;

  // Summary narrative
  narrativeBox.innerHTML = `<strong>Executive Assessment:</strong> ${escapeHTML(rep.summary_statement || "")}`;
  addressBar.textContent = rep.inspected_url || "https://...";

  // Screenshot rendering
  currentLiveScreenshotBase64 = rep.screenshot_base64;
  if (rep.screenshot_base64) {
    screenshotImg.src = rep.screenshot_base64;
    screenshotImg.style.display = "block";
    screenshotPlaceholder.style.display = "none";
  } else {
    screenshotImg.style.display = "none";
    screenshotPlaceholder.style.display = "block";
  }

  // Network & Threat Intel diagnostics grid
  const ti = rep.threat_intelligence || {};
  networkGrid.innerHTML = `
    <div class="profile-stat-box">
      <span class="profile-stat-label">Destination Host</span>
      <span class="profile-stat-value">${escapeHTML(rep.hostname || "")}</span>
    </div>
    <div class="profile-stat-box">
      <span class="profile-stat-label">Resolved IP Address</span>
      <span class="profile-stat-value" style="font-family: var(--font-mono);">${escapeHTML(rep.resolved_ip || "")}</span>
    </div>
    <div class="profile-stat-box">
      <span class="profile-stat-label">Threat Intel Verdict</span>
      <span class="profile-stat-value" style="color: ${ti.reputation_verdict === 'MALICIOUS' ? 'var(--danger-red)' : (ti.is_official ? 'var(--success-green)' : 'var(--cyan-accent)')};">${escapeHTML(ti.reputation_status || "Evaluated")}</span>
    </div>
    <div class="profile-stat-box">
      <span class="profile-stat-label">SSRF Protection</span>
      <span class="profile-stat-value" style="color: var(--success-green);">✅ Verified Public Route</span>
    </div>
  `;

  // DOM Metrics Grid
  const dm = rep.dom_metrics || {};
  domMetricsGrid.innerHTML = `
    <div class="dom-metric-box">
      <div class="dom-metric-number">${dm.forms_count || 0}</div>
      <div class="dom-metric-label">HTML Forms</div>
    </div>
    <div class="dom-metric-box">
      <div class="dom-metric-number" style="color: ${(dm.password_forms || 0) > 0 ? 'var(--danger-red)' : 'var(--cyan-accent)'};">${dm.password_forms || 0}</div>
      <div class="dom-metric-label">Password Inputs</div>
    </div>
    <div class="dom-metric-box">
      <div class="dom-metric-number" style="color: ${(dm.otp_forms || 0) > 0 ? 'var(--danger-red)' : 'var(--cyan-accent)'};">${dm.otp_forms || 0}</div>
      <div class="dom-metric-label">OTP / PIN Fields</div>
    </div>
    <div class="dom-metric-box">
      <div class="dom-metric-number" style="color: ${(dm.external_forms || 0) > 0 ? 'var(--warning-amber)' : 'var(--cyan-accent)'};">${dm.external_forms || 0}</div>
      <div class="dom-metric-label">Cross-Domain Posts</div>
    </div>
    <div class="dom-metric-box">
      <div class="dom-metric-number">${dm.iframes_count || 0}</div>
      <div class="dom-metric-label">Embedded Frames</div>
    </div>
  `;

  // Findings Dossier
  findingsContainer.innerHTML = "";
  if (rep.findings && rep.findings.length > 0) {
    rep.findings.forEach(f => {
      const card = document.createElement("div");
      const sev = (f.severity || "INFO").toUpperCase();
      const borderColor = (sev === "CRITICAL" || sev === "HIGH") ? "var(--danger-red)" : (sev === "MEDIUM" ? "var(--warning-amber)" : (sev === "LOW" ? "var(--success-green)" : "var(--blue-electric)"));
      
      card.style.cssText = `background: rgba(0,0,0,0.3); border-radius: var(--radius-sm); border-left: 4px solid ${borderColor}; padding: 0.9rem 1.1rem;`;
      card.innerHTML = `
        <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 0.35rem;">
          <div style="display: flex; align-items: center; gap: 0.5rem;">
            <strong style="color: #fff; font-size: 0.92rem;">${escapeHTML(f.warning || "")}</strong>
          </div>
          <span style="font-size: 0.72rem; color: ${borderColor}; font-weight: 700; text-transform: uppercase;">${escapeHTML(sev)}</span>
        </div>
        <div style="font-size: 0.78rem; color: var(--text-dim); margin-bottom: 0.35rem;">
          Category: <span style="color: var(--cyan-accent);">${escapeHTML(f.category || "General")}</span>
        </div>
        <div class="finding-evidence-box">
          <span style="color: var(--text-dim); font-size: 0.72rem; display: block; margin-bottom: 0.15rem;">SUPPORTING EVIDENCE:</span>
          ${escapeHTML(f.evidence || "No raw code evidence captured.")}
        </div>
        <p style="font-size: 0.82rem; color: #cbd5e1; margin: 0.45rem 0 0 0;">
          <strong>Action:</strong> ${escapeHTML(f.recommendation || "")}
        </p>
      `;
      findingsContainer.appendChild(card);
    });
  }

  // Safety Recommendations
  actionsList.innerHTML = "";
  const recs = rep.safety_recommendations || [];
  recs.forEach(r => {
    const li = document.createElement("li");
    li.innerHTML = `
      <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
        <polyline points="9 11 12 14 22 4"></polyline>
        <path d="M21 12v7a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h11"></path>
      </svg>
      <span>${escapeHTML(r)}</span>
    `;
    actionsList.appendChild(li);
  });

  resultsBox.style.display = "block";
  resultsBox.scrollIntoView({ behavior: "smooth", block: "start" });
}

function expandScreenshotModal() {
  const modal = document.getElementById("screenshotModal");
  const modalImg = document.getElementById("modalScreenshotImg");
  if (modal && modalImg && currentLiveScreenshotBase64) {
    modalImg.src = currentLiveScreenshotBase64;
    modal.style.display = "flex";
  } else {
    alert("No screenshot available to enlarge.");
  }
}

function closeScreenshotModal(e) {
  if (e && e.target && e.target.id !== "screenshotModal" && !e.target.classList.contains("btn")) {
    return;
  }
  const modal = document.getElementById("screenshotModal");
  if (modal) modal.style.display = "none";
}
