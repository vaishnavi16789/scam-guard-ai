# SCAM GUARD AI
> **"Detect Before You Trust."**  
> AI-Based Intelligent Scam Detection and Prevention Assistant  
> *Next-Generation Autonomous Threat Detection, Cyber Intelligence & Public Safety Platform*

---

## 🛡️ Project Overview

**SCAM GUARD AI** is an intelligent, offline-capable, and privacy-preserving cybersecurity assistant designed to safeguard everyday citizens from the surging wave of digital financial fraud, smishing (SMS phishing), typosquatted bank portals, "Digital Arrest" extortion calls, and deceitful UPI collection schemes.

With rapid digitisation in India and globally, cybercriminals exploit cognitive panic and unverified trust. **SCAM GUARD AI** acts as an instant pre-transaction and pre-click verification shield, providing transparent, explainable risk assessments before users share sensitive credentials or authorize payments.

---

## ⚡ Instant Universal Threat Scanner (Front & Center)

As soon as you launch the application, you are greeted with the **Universal Threat Scanner** front-and-center on the homepage:

- **Single Unified Area:** Paste any **Website Link, URL, SMS Message, or Phone Number**.
- **Auto-Type Intelligence:** Automatically identifies whether your input is a web link, an SMS message, or a phone number/sender ID (with manual selector pills available).
- **Instant Analysis:** Simply hit Enter or click **"Scan & Analyze Now"** for an immediate, comprehensive intelligence report.
- **Complete Website Profile:** When a website or link is entered, it provides a comprehensive forensic breakdown:
  - Domain & Hostname
  - Protocol Security (HTTP vs. HTTPS reality)
  - TLD Extension Risk (`.xyz`, `.top`, `.online`, etc.)
  - Target Brand Impersonation flags (SBI, HDFC, ICICI, Amazon, etc.)
  - Subdomain nesting & structural path flags
  - Official public registry status
  - Clear **Safety Verdict** (`DANGEROUS SCAM / PHISHING PORTAL`, `SUSPICIOUS`, or `SAFE TO USE / OFFICIAL DOMAIN`)

---

## 🚀 All Features & Modules

### 1. ⚡ Universal Omni-Scanner (Homepage)
- High-visibility cyber terminal allowing users to paste any link, website, SMS, or phone number directly upon opening.
- Immediate analysis with auto-type detection, safety verdicts, executive narrative summaries, and actionable advice.

### 2. 🌐 Website Link Checker (Structural URL Forensics)
- Safe, non-intrusive inspection: Evaluates links **without visiting or executing untrusted code**, preventing drive-by malware.
- Forensics analyzed:
  - **Typosquatting & Impersonation:** Levenshtein and keyword checks against high-value targets (SBI, HDFC, ICICI, Amazon, Flipkart, India Post, Income Tax, Paytm).
  - **Raw IP Address Hosts:** Flags direct IPv4 addresses (`http://192.168.1.50/login`).
  - **High-Risk TLDs:** Flags transient, heavily-abused domains (`.xyz`, `.top`, `.buzz`, `.club`, `.work`).
  - **Subdomain Nesting:** Identifies brand spoofing inside subdomains (e.g., `hdfcbank.com.fake-server.xyz`).
  - **Credential Path Keywords:** Detects `/kyc`, `/pan`, `/verify`, `/account-blocked` in query paths.
  - **HTTPS Reality Check:** Demystifies the misconception that the SSL padlock implies legitimacy; explains that over 80% of active phishing sites utilize free SSL certificates.

### 3. 🔬 Safe Live Website Inspector (Disposable Sandboxed Browser Worker)
- **Isolated Sandbox Execution:** Opens suspect URLs in a clean, disposable headless browser container (`--headless=new`, ephemeral user data directory purged immediately on exit).
- **Strict SSRF Guard:** Enforces strict HTTP/HTTPS validation and resolves hostnames/redirects to block loopback (`127.0.0.1`), private RFC1918 subnets (`10.x`, `192.168.x`), cloud metadata (`169.254.169.254`), and internal names (`localhost`, `*.internal`). Re-validates every redirect hop before execution.
- **Threat Intelligence Reputation:** Matches domains against curated cyber intelligence feeds and official public infrastructure registries.
- **Rendered DOM & Visual Forensics:** Passively analyzes rendered HTML to detect:
  - **Brand Impersonation:** Posing as major banking/government brands on unauthorized hosts.
  - **Credential Harvesting Forms:** Password, OTP, and PIN inputs submitting to cross-domain or unencrypted endpoints.
  - **Secret Exfiltration Triggers:** Explicit requests for OTPs, UPI PINs, or ATM PINs in page text.
  - **Suspicious Payment Demands:** Deceptive UPI links (`upi://pay`), VPA collection handles, or advance registration fee demands.
  - **Psychological Urgency & Coercion:** Countdown timers, power cutoff ultimatums, and fake "Digital Arrest" warnings.
  - **Redirect Hijacking:** Meta refresh tags and client-side redirect scripts.
- **Live Visual Screenshot:** Captures 1280x800 sandboxed page renders with an interactive zoom lightbox.
- **Standardized Risk Verdicts:** Strictly categorizes as `LOW RISK`, `CAUTION`, `HIGH RISK`, or `UNKNOWN` (honestly reporting when websites are unreachable or fail verification).
- **Controlled Testing Scenarios:** Includes built-in safe demonstration presets (Phishing simulation, official portal, SSRF attack probe, unreachable domain).

### 4. 📱 SMS Scam Detector (Smishing Engine)
- Rule-based, weighted heuristic Natural Language Processing (NLP) engine evaluating 6 core threat vectors:
  1. **Urgency & Coercive Pressure:** Electricity cutoff threats, account frozen warnings, court notices.
  2. **Credential Theft:** Demands for OTPs, UPI PINs, passwords, netbanking secrets, or AnyDesk downloads.
  3. **Financial Bait & Fake Lotteries:** KBC rewards, Jio prize draws, zero-interest loans.
  4. **Fake Job & Task Scams:** Telegram task groups, YouTube video liking, daily work-from-home deposits.
  5. **Impersonation:** Deceptive claims of representing SBI, HDFC, Mumbai Police, CBI, India Post, or TRAI.
  6. **Suspicious Call-to-Actions:** Demands to install APKs or call personal 10-digit mobile numbers.
- **Explainable Threat Score:** Transparent 0–100 mathematical breakdown with point-by-point factor attribution.

### 5. 📞 Phone Number Scam Inspector
- Inspects telephone numbers, WhatsApp contact numbers, and TRAI banking SMS headers.
- Detects personal 10-digit mobile SIMs falsely claiming to represent government or banking institutions.
- Identifies high-risk international callback numbers (Wangiri fraud) and verifies registered institutional headers (`AD-SBIIN`, `VM-HDFCBK`).

### 6. 🎙️ AI Voice Scam Analyzer (Acoustic & Threat Inspection)
- **Experimental Status & Honest Scientific Disclosure:** Clearly explains that production-grade voice cloning and deepfake detection require large-scale deep neural networks (e.g., RawNet2, AASIST).
- Analyzes uploaded `.wav`, `.mp3`, `.m4a`, or `.ogg` audio files and extracts acoustic header metadata (sample rate, channels, bit-depth, duration).
- Scans transcripts for high-stress extortion triggers (e.g., "Digital Arrest", "Customs department", "Stay on video call", "Urgent bail").

### 7. 💳 UPI Payment Safety Suite
- **The Golden UPI Rule Banner:** *"UPI PIN is entered ONLY to SEND money. You NEVER need to enter your PIN or scan a QR code to RECEIVE money."*
- **Interactive Pre-Transaction Checklist:** Live evaluation of impending transfers; flags:
  - Entering UPI PIN to "receive" money.
  - Remote screen sharing software (AnyDesk, TeamViewer).
  - Scanning unknown QR codes sent via WhatsApp/OLX.
  - Numbers retrieved from unverified Google Maps listings.
  - High urgency or pressure tactics.
- Instant verdict calculation (`DANGEROUS TRANSACTION - ABORT`, `WARNING`, or `SAFE`).

### 8. 👥 Community Scam Reports Portal
- SQLite-backed community cyber intelligence repository.
- Citizen submission form capturing category, title, suspicious entity (sanitized), date, location, and description.
- **Privacy Protection Filter:** Automatically blocks submissions containing sensitive tokens like passwords, OTPs, or CVVs.
- **Moderation Workflow:** All community reports default to `'Pending Moderation'` to prevent false accusations or harassment.

### 9. 📚 Scam Awareness Centre (Verified Indian Cybercrime Cases)
- Documented case studies and advisories citing authentic public warnings from:
  - **Ministry of Home Affairs (MHA) & I4C** (Digital Arrest Extortion Scheme).
  - **Central Bureau of Investigation (CBI)** (Fake Police Video Call Operations).
  - **Reserve Bank of India (RBI)** (BE(A)WARE Cyber Security Bulletin, Task Fraud).
  - **National Payments Corporation of India (NPCI)** (UPI QR Code Safety).
  - **Indian Computer Emergency Response Team (CERT-In)** (Bank KYC Smishing).

### 10. ⚙️ Settings & Privacy Transparency
- Detailed mathematical formulation of detection scoring.
- Comprehensive privacy policy: No raw messages archived, no credential logging, 100% offline-ready local execution.

---

## 💻 Technology Stack

| Layer | Technology | Details |
|---|---|---|
| **Frontend** | HTML5, CSS3, ES6 JavaScript | Cyberpunk Dark Navy (`#070b19`) + Electric Cyan (`#00f0ff`) theme, glassmorphism cards, inline SVG icons, responsive flex/grid |
| **Backend** | Python 3.13, Flask 3.1.3 | Modular REST API, JSON serialization, URL parsing, regex tokenization |
| **Live Browser Sandbox** | Headless Chrome / Edge (`--headless=new`) | Ephemeral user data directory container, passive rendering, visual screenshot capture (1280x800) |
| **Network & SSRF Guard** | Python `ipaddress` & `socket` | Blocks loopback (`127.0.0.1`), private RFC1918, link-local metadata, carrier-grade NAT, internal hostnames |
| **Database** | SQLite 3 | Lightweight, zero-config relational store for community reports & scan counters |
| **Security / Privacy** | In-Memory Processing | Zero retention of analyzed messages; automated privacy filters blocking credentials |
| **APIs** | 100% Free / Local | **Zero paid APIs, zero external API keys, zero cloud dependencies** |

---

## 📁 Project Directory Structure

```text
SCAM_GUARD_AI/
│
├── app.py                      # Flask backend application & REST API endpoints
├── live_inspector.py           # Safe Sandboxed Browser Worker, SSRF Guard & DOM Forensics
├── scam_detector.py            # Heuristic NLP SMS & chat scam detection engine
├── url_checker.py              # Structural URL forensics, typosquatting & domain profiler
├── phone_checker.py            # Phone number & TRAI SMS header inspector
├── voice_analyzer.py           # Audio parameter inspector & transcript scanner
├── database.py                 # SQLite schema, CRUD operations, & baseline seed data
├── requirements.txt            # Python dependencies (Flask, flask-cors)
├── README.md                   # Complete system documentation & user guide
│
├── templates/
│   └── index.html              # Modern, responsive single-page application dashboard
│
├── static/
│   ├── css/
│   │   └── style.css           # Cybersecurity dark theme, animations, & layout
│   ├── js/
│   │   └── script.js           # Client-side routing, API integrations, & presets
│   └── screenshots/            # Sandboxed visual screenshot repository
│
└── tests/
    └── test_detection.py       # Automated test suite (30 comprehensive unit tests)
```

---

## ⚡ Installation & Running Instructions

### Step 1: Open Terminal / PowerShell in Project Directory
```powershell
cd "c:\Users\acer\Desktop\scam guard ai"
```

### Step 2: Install Dependencies
```powershell
pip install -r requirements.txt
```

### Step 3: Run the Automated Test Suite (30 Tests)
```powershell
python -m unittest tests/test_detection.py
```
*Expected Output:*
```text
Ran 30 tests in 0.825s
OK
```

### Step 4: Launch the SCAM GUARD AI Application
```powershell
python app.py
```
*Terminal Output:*
```text
=============================================================
  SCAM GUARD AI - Intelligent Detection & Prevention Assistant
  Tagline: Detect Before You Trust.
  Universal Omni-Scanner Active (Links, SMS, Websites, Numbers)
  Starting server at http://127.0.0.1:5000 ...
=============================================================
```

### Step 5: Open in Your Browser
Visit:  
👉 **[http://127.0.0.1:5000](http://127.0.0.1:5000)**
*Terminal Output:*
```text
=============================================================
  SCAM GUARD AI - Intelligent Detection & Prevention Assistant
  Tagline: Detect Before You Trust.
  Universal Omni-Scanner Active (Links, SMS, Websites, Numbers)
  Starting server at http://127.0.0.1:5000 ...
=============================================================
```

### Step 5: Open in Your Browser
Visit:  
👉 **[http://127.0.0.1:5000](http://127.0.0.1:5000)**

---

*SCAM GUARD AI — Detect Before You Trust.*  
*Empowering citizens with explainable, transparent digital defense.*
