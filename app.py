"""
SCAM GUARD AI - Main Flask Application Backend
Modular, modern, lightweight, and offline-ready cybersecurity assistant.
Features Universal Instant Omni-Scanner for Links, Websites, SMS, and Phone Numbers.
"""

import os
import re
from flask import Flask, render_template, request, jsonify
from flask_cors import CORS

import database
from scam_detector import SMSScamDetector
from url_checker import URLLinkChecker
from phone_checker import PhoneNumberChecker
from voice_analyzer import VoiceScamAnalyzer
from live_inspector import LiveWebsiteInspector

# Initialize Flask app
app = Flask(__name__, template_folder="templates", static_folder="static")
CORS(app)

# Ensure database is initialized with tables & initial baseline sample reports
database.init_db()

# Initialize core detection engines
sms_detector = SMSScamDetector()
url_checker = URLLinkChecker()
phone_checker = PhoneNumberChecker()
voice_analyzer = VoiceScamAnalyzer()
live_inspector = LiveWebsiteInspector()


def detect_input_type(text: str) -> str:
    """
    Intelligently classify input as 'url', 'phone', or 'sms'.
    """
    cleaned = text.strip()

    # 1. Check if it's an explicit URL or domain
    if re.match(r"^https?://", cleaned, re.IGNORECASE):
        return "url"

    # Domain-like string (e.g. sbi-kyc.xyz or google.com/search) with no inner spaces
    if " " not in cleaned and re.search(r"^[a-zA-Z0-9-]+\.[a-zA-Z]{2,}(/.*)?$", cleaned):
        return "url"

    # Raw IP address
    if " " not in cleaned and re.match(r"^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)(:|\/|$)", cleaned):
        return "url"

    # 2. Check if it's an official SMS Header (e.g., AD-SBIIN, VM-HDFCBK)
    if re.match(r"^[A-Z]{2}-[A-Z]{3,7}$", cleaned, re.IGNORECASE):
        return "phone"

    # 3. Check if it's a telephone / mobile number
    digits_only = re.sub(r"[\s\-\+\(\)]", "", cleaned)
    if digits_only.isdigit() and 7 <= len(digits_only) <= 15 and len(cleaned.split()) <= 2:
        return "phone"

    # 4. Otherwise treat as an SMS or text message
    return "sms"


# Documented Real-Life Indian Cybercrime Advisories (Official Sources)
EDUCATIONAL_CASES = [
    {
        "id": 1,
        "title": "Digital Arrest Extortion Scheme",
        "source": "Ministry of Home Affairs (MHA) & Central Bureau of Investigation (CBI)",
        "advisory_ref": "MHA Indian Cyber Crime Coordination Centre (I4C) Advisory",
        "category": "Impersonation & Fear Tactics",
        "summary": "Fraudsters contact victims via Skype or WhatsApp video calls dressed in fake police/CBI uniforms, displaying counterfeit arrest warrants and official emblems.",
        "modus_operandi": "Victims are told that a parcel containing narcotics/fake passports was seized in their name. Fraudsters enforce a fake 'Digital Arrest', forcing the victim to remain continuously on camera for days, ultimately demanding fund transfers to 'RBI verification accounts' for clearance.",
        "official_guidance": "The Government of India and law enforcement agencies NEVER enforce 'Digital Arrest' via video calls. No police or court demands fund transfers for investigation clearance. Dial 1930 immediately.",
        "badge": "High Priority Advisory"
    },
    {
        "id": 2,
        "title": "Electricity / Utility Bill Disconnection SMS",
        "source": "State Power Distribution Companies & National Cyber Crime Reporting Portal",
        "advisory_ref": "DISCOM Public Consumer Warning",
        "category": "Smishing & Urgency Scam",
        "summary": "Targeted SMS stating 'Dear Customer, your electricity power will be disconnected tonight at 9:30 PM due to unpaid previous month bill. Call Electricity Officer on +91-XXXXXXXXXX immediately.'",
        "modus_operandi": "When panic-stricken victims call the 10-digit number, they are asked to download a remote screen-sharing application (such as AnyDesk or TeamViewer QuickSupport) or pay a nominal Rs 10 charge through a malicious web link, leading to complete account compromise.",
        "official_guidance": "Power utility boards never send disconnection notices via personal 10-digit mobile numbers, nor do they instruct users to download screen sharing apps. Pay utility bills only via authorized consumer portals.",
        "badge": "Common Smishing Scam"
    },
    {
        "id": 3,
        "title": "Part-Time Task & Telegram Work-From-Home Fraud",
        "source": "Reserve Bank of India (RBI) & Cyber Police Advisories",
        "advisory_ref": "RBI Cyber Security Awareness Bulletin (BE(A)WARE)",
        "category": "Prepaid Task & Investment Fraud",
        "summary": "Unsolicited WhatsApp/Telegram offers promising Rs 2,000 to Rs 8,000 daily for liking YouTube videos, reviewing hotels, or rating Google Maps locations.",
        "modus_operandi": "Initial payouts of Rs 150 to Rs 500 are credited to gain trust. The victim is then added to a VIP Telegram group and instructed to invest larger sums (e.g. Rs 5,000 to Rs 2,00,000) for guaranteed 30%-50% bonus commissions. Once funds are transferred, withdrawals are frozen and further 'tax fees' are demanded.",
        "official_guidance": "No genuine company offers lavish salaries for simple social media likes, nor do employers demand advance deposits for tasks. Never send money to unlock purported earnings.",
        "badge": "Mass Financial Fraud"
    },
    {
        "id": 4,
        "title": "UPI 'Scan QR Code to Receive Money' Fraud",
        "source": "National Payments Corporation of India (NPCI) & RBI",
        "advisory_ref": "NPCI / UPI Safety Guidelines",
        "category": "Payment Gateway Deception",
        "summary": "Scammers pose as buyers on classified platforms (OLX, Quikr, Facebook Marketplace) and send a QR code claiming it will transfer money into the seller's account.",
        "modus_operandi": "Victims are instructed: 'Scan this QR code and enter your UPI PIN to collect the advance payment.' In reality, UPI PIN is ONLY entered to DEBIT money from an account. Entering a PIN always authorizes money OUT, never IN.",
        "official_guidance": "GOLDEN RULE: You NEVER need to enter your UPI PIN or scan a QR code to RECEIVE money. Money sent to you is credited directly into your linked bank account.",
        "badge": "Critical UPI Rule"
    },
    {
        "id": 5,
        "title": "Counterfeit Bank KYC / PAN Card Update Smishing",
        "source": "Indian Computer Emergency Response Team (CERT-In)",
        "advisory_ref": "CERT-In Vulnerability & Phishing Advisory",
        "category": "Credential Harvesting",
        "summary": "Messages impersonating major banks (SBI, HDFC, ICICI, PNB) claiming netbanking or ATM cards will be blocked unless PAN/KYC is updated via a provided link.",
        "modus_operandi": "The link leads to a clone website mimicking the official bank portal with typosquatted URLs (e.g. sbi-kyc-service.xyz). The fake form collects user ID, password, date of birth, and triggers an OTP which the victim enters on the spoofed portal.",
        "official_guidance": "Banks never send SMS containing links to update KYC details. Official bank SMS headers use registered 6-character sender IDs (e.g. AD-SBIIN, VM-HDFCBK), never standard 10-digit mobile numbers.",
        "badge": "Phishing Alert"
    }
]


# Front-end routing
@app.route("/")
def index():
    """Render the single-page application dashboard."""
    return render_template("index.html")


# API: Statistics and metrics
@app.route("/api/stats", methods=["GET"])
def get_stats():
    """Retrieve scan statistics and report counts."""
    stats = database.get_stats()
    return jsonify({
        "success": True,
        "stats": stats
    })


# API: UNIVERSAL OMNI-SCANNER (Handles Links, Websites, SMS, and Phone Numbers)
@app.route("/api/analyze/universal", methods=["POST"])
def analyze_universal():
    """
    Intelligently analyzes any input string (URL/link, SMS message, or Phone number).
    Auto-detects the target type unless specified by the user.
    """
    data = request.get_json() or {}
    raw_input = data.get("input", "").strip()
    forced_type = data.get("type", "auto").strip().lower()

    if not raw_input:
        return jsonify({
            "success": False,
            "error": "Please paste a website link, SMS text, or phone number to analyze."
        }), 400

    target_type = forced_type if forced_type in ["url", "sms", "phone"] else detect_input_type(raw_input)

    if target_type == "url":
        result = url_checker.analyze(raw_input)
        try:
            live_report = live_inspector.inspect(raw_input)
            if live_report and live_report.get("success"):
                result["live_inspection"] = {
                    "risk_level": live_report.get("risk_level"),
                    "risk_score": live_report.get("risk_score"),
                    "page_title": live_report.get("page_title"),
                    "meta_description": live_report.get("meta_description"),
                    "website_summary": live_report.get("website_summary"),
                    "summary_statement": live_report.get("summary_statement"),
                    "screenshot_base64": live_report.get("screenshot_base64"),
                    "inspected_url": live_report.get("inspected_url")
                }
                # Prefer genuine live content summary & purpose if available
                if live_report.get("website_summary"):
                    result["website_summary"] = live_report.get("website_summary")
                if live_report.get("what_it_is_about"):
                    result["what_it_is_about"] = live_report.get("what_it_is_about")
                if live_report.get("why_it_is_used"):
                    result["why_it_is_used"] = live_report.get("why_it_is_used")
                if live_report.get("what_it_is_for"):
                    result["what_it_is_for"] = live_report.get("what_it_is_for")
                if live_report.get("risk_level") == "HIGH RISK":
                    result["risk_level"] = "HIGH RISK"
                    result["risk_score"] = max(result.get("risk_score", 0), live_report.get("risk_score", 0))
        except Exception as e:
            result["what_it_is_about"] = f"Live content for {raw_input} could not be retrieved ({e})."
            result["why_it_is_used"] = "Cannot determine from live page because the website did not return rendered content."
            result["what_it_is_for"] = "Verification incomplete — do not assume safety without direct confirmation."
        if "risk_level" in result and result["risk_level"] != "NO INPUT":
            database.increment_metric("url", result["risk_level"])
    elif target_type == "phone":
        result = phone_checker.analyze(raw_input)
        if "risk_level" in result and result["risk_level"] != "NO INPUT":
            database.increment_metric("phone", result["risk_level"])
    else:  # SMS
        result = sms_detector.analyze(raw_input)
        if "risk_level" in result and result["risk_level"] != "NO INPUT":
            database.increment_metric("sms", result["risk_level"])

    return jsonify({
        "success": True,
        "detected_type": target_type,
        "result": result
    })


# API: SMS Scam Detector
@app.route("/api/analyze/sms", methods=["POST"])
def analyze_sms():
    """Analyze SMS text for scam indicators."""
    data = request.get_json() or {}
    message = data.get("message", "").strip()

    if not message:
        return jsonify({
            "success": False,
            "error": "Please provide an SMS message or text string to analyze."
        }), 400

    result = sms_detector.analyze(message)

    if "risk_level" in result and result["risk_level"] != "NO INPUT":
        database.increment_metric("sms", result["risk_level"])

    return jsonify({
        "success": True,
        "result": result
    })


# API: Website Link Checker
@app.route("/api/analyze/url", methods=["POST"])
def analyze_url():
    """Analyze a website URL for phishing and typosquatting heuristics."""
    data = request.get_json() or {}
    raw_url = data.get("url", "").strip()

    if not raw_url:
        return jsonify({
            "success": False,
            "error": "Please provide a valid website URL or domain to inspect."
        }), 400

    result = url_checker.analyze(raw_url)
    try:
        live_report = live_inspector.inspect(raw_url)
        if live_report and live_report.get("success"):
            if live_report.get("website_summary"):
                result["website_summary"] = live_report.get("website_summary")
            if live_report.get("what_it_is_about"):
                result["what_it_is_about"] = live_report.get("what_it_is_about")
            if live_report.get("why_it_is_used"):
                result["why_it_is_used"] = live_report.get("why_it_is_used")
            if live_report.get("what_it_is_for"):
                result["what_it_is_for"] = live_report.get("what_it_is_for")
            if live_report.get("risk_level") == "HIGH RISK":
                result["risk_level"] = "HIGH RISK"
                result["risk_score"] = max(result.get("risk_score", 0), live_report.get("risk_score", 0))
    except Exception:
        pass

    if "risk_level" in result and result["risk_level"] != "NO INPUT":
        database.increment_metric("url", result["risk_level"])

    return jsonify({
        "success": True,
        "result": result
    })


# API: SAFE LIVE WEBSITE INSPECTION (Disposable Sandboxed Browser Worker)
@app.route("/api/inspect/live", methods=["POST"])
def inspect_live_website():
    """
    Inspects submitted website in an isolated, disposable browser sandbox.
    Performs SSRF validation, redirect re-validation, threat intelligence lookup,
    and deep DOM content inspection.
    """
    data = request.get_json() or {}
    raw_url = data.get("url", "").strip()

    if not raw_url:
        return jsonify({
            "success": False,
            "error": "Please provide a valid website URL to inspect."
        }), 400

    report = live_inspector.inspect(raw_url)

    if report.get("risk_level") in ("LOW RISK", "CAUTION", "HIGH RISK"):
        database.increment_metric("url", report["risk_level"])

    return jsonify({
        "success": True,
        "report": report
    })


# API: SAFE CONTROLLED DEMONSTRATION INSPECTION
@app.route("/api/inspect/demo", methods=["POST"])
def inspect_demo_scenario():
    """
    Runs controlled demonstration inspection scenarios (Phishing simulation,
    authentic portal, SSRF attack probe, unreachable domain).
    """
    data = request.get_json() or {}
    scenario_key = data.get("scenario", "phishing_sbi").strip()

    report = live_inspector.run_controlled_demo(scenario_key)

    return jsonify({
        "success": True,
        "report": report
    })


# API: Phone Number Scam Inspector
@app.route("/api/analyze/phone", methods=["POST"])
def analyze_phone():
    """Analyze a phone number or sender ID."""
    data = request.get_json() or {}
    raw_number = (data.get("number") or data.get("phone") or "").strip()

    if not raw_number:
        return jsonify({
            "success": False,
            "error": "Please provide a phone number or sender ID to inspect."
        }), 400

    result = phone_checker.analyze(raw_number)

    if "risk_level" in result and result["risk_level"] != "NO INPUT":
        database.increment_metric("phone", result["risk_level"])

    return jsonify({
        "success": True,
        "result": result
    })


# API: AI Voice Scam Analyzer (Experimental)
@app.route("/api/analyze/voice", methods=["POST"])
def analyze_voice():
    """Experimental voice scam file inspector with acoustic and keyword heuristics."""
    transcript_text = request.form.get("transcript", "")
    sample_preset = request.form.get("sample_preset", "")

    file = request.files.get("audio_file")

    if sample_preset:
        sample_scenarios = {
            "digital_arrest": {
                "filename": "sample_extortion_digital_arrest.wav",
                "bytes": b"RIFF\x24\x08\x00\x00WAVEfmt \x10\x00\x00\x00\x01\x00\x01\x00\x44\xac\x00\x00\x88\x58\x01\x00\x02\x00\x10\x00data\x00\x08\x00\x00" + b"\x00" * 2000,
                "transcript": "This is Inspector Sharma from Mumbai Crime Branch. Your Aadhaar is linked to a parcel with 16 fake passports. You are under Digital Arrest. Stay on video call and transfer verification funds to the RBI clearance account."
            },
            "kidnap_panic": {
                "filename": "sample_family_emergency_deepfake.wav",
                "bytes": b"RIFF\x24\x08\x00\x00WAVEfmt \x10\x00\x00\x00\x01\x00\x01\x00\x44\xac\x00\x00\x88\x58\x01\x00\x02\x00\x10\x00data\x00\x08\x00\x00" + b"\x00" * 2000,
                "transcript": "Mom, please help me! I am in police station after an accident. They took my phone. Send Rs 50,000 immediately to this number for urgent bail!"
            },
            "normal_voicemail": {
                "filename": "sample_normal_voicemail.wav",
                "bytes": b"RIFF\x24\x08\x00\x00WAVEfmt \x10\x00\x00\x00\x01\x00\x01\x00\x44\xac\x00\x00\x88\x58\x01\x00\x02\x00\x10\x00data\x00\x08\x00\x00" + b"\x00" * 2000,
                "transcript": "Hi Dr. Verma, this is Priya from Sunshine Clinic confirming your dental checkup tomorrow at 4:30 PM. Please give us a call back if you need to reschedule."
            }
        }
        selected = sample_scenarios.get(sample_preset, sample_scenarios["digital_arrest"])
        result = voice_analyzer.analyze_audio_file(selected["filename"], selected["bytes"], selected["transcript"])
    elif file and file.filename:
        filename = file.filename
        file_bytes = file.read()
        result = voice_analyzer.analyze_audio_file(filename, file_bytes, transcript_text)
    else:
        return jsonify({
            "success": False,
            "error": "Please upload an audio file or select a demonstration voice sample."
        }), 400

    if "risk_level" in result:
        database.increment_metric("voice", result["risk_level"])

    return jsonify({
        "success": True,
        "result": result
    })


# API: Interactive UPI Payment Safety Checklist Evaluator
@app.route("/api/upi/checklist", methods=["POST"])
def evaluate_upi_checklist():
    """
    Evaluates user answers on interactive UPI transaction safety questions.
    Returns calculated safety score, critical warnings, and step-by-step guidance.
    """
    data = request.get_json() or {}
    answers = data.get("answers", {})

    critical_flags = []
    risk_score = 0

    if answers.get("entering_pin_to_receive") is True:
        critical_flags.append({
            "severity": "CRITICAL DANGER",
            "title": "Entering UPI PIN to Receive Money",
            "message": "STOP IMMEDIATELY! You NEVER enter your UPI PIN to receive money. Entering your PIN authorizes money to LEAVE your account."
        })
        risk_score += 50

    if answers.get("remote_access_app") is True:
        critical_flags.append({
            "severity": "CRITICAL DANGER",
            "title": "Remote Access App Installed",
            "message": "DO NOT PROCEED! Fraudsters use AnyDesk, TeamViewer, or RustDesk to see your screen and siphon your bank funds."
        })
        risk_score += 40

    if answers.get("scanning_unknown_qr") is True:
        critical_flags.append({
            "severity": "HIGH WARNING",
            "title": "Scanning QR Code from Unknown Sender",
            "message": "Scanning a QR code received via WhatsApp, OLX, or SMS is almost always a debit trap disguised as an advance payment."
        })
        risk_score += 25

    if answers.get("unverified_customer_care") is True:
        critical_flags.append({
            "severity": "HIGH WARNING",
            "title": "Phone Number Found on Google Maps / Search",
            "message": "Never trust customer care numbers from Google search or Google Maps. Scammers edit business profiles with their own contact numbers."
        })
        risk_score += 20

    if answers.get("urgent_demands") is True:
        critical_flags.append({
            "severity": "CAUTION",
            "title": "High Urgency or Pressure Tactics",
            "message": "Scammers rush you so you don't read the screen details. Take time to read recipient name and amount."
        })
        risk_score += 15

    if risk_score >= 50:
        verdict = "DANGEROUS TRANSACTION - ABORT"
        badge_class = "danger"
    elif risk_score > 0:
        verdict = "HIGH SUSPICION - VERIFY CAREFULLY"
        badge_class = "warning"
    else:
        verdict = "SAFE TRANSACTION PROTOCOL"
        badge_class = "success"

    return jsonify({
        "success": True,
        "evaluation": {
            "verdict": verdict,
            "badge_class": badge_class,
            "risk_score": min(100, risk_score),
            "critical_flags": critical_flags,
            "safe_rules": [
                "Rule 1: UPI PIN is ONLY entered to DEBIT money from your account, never to credit or receive.",
                "Rule 2: Never install remote screen sharing apps (AnyDesk, TeamViewer, RustDesk) at someone's request.",
                "Rule 3: Always check the beneficiary's registered name on the UPI payment confirmation screen before entering PIN.",
                "Rule 4: Do not scan QR codes received via chat messages for advance payments."
            ]
        }
    })


# API: Community Scam Reports
@app.route("/api/reports", methods=["GET"])
def get_reports():
    """Retrieve community scam reports."""
    category = request.args.get("category", "All")
    search = request.args.get("search", "")

    reports = database.get_all_reports(category=category, search=search)
    return jsonify({
        "success": True,
        "reports": reports,
        "count": len(reports)
    })


@app.route("/api/reports/submit", methods=["POST"])
def submit_report():
    """Submit a new community scam report with privacy validation."""
    data = request.get_json() or {}

    category = data.get("category", "").strip()
    title = data.get("title", "").strip()
    description = data.get("description", "").strip()
    suspicious_entity = data.get("suspicious_entity", "").strip()
    incident_date = data.get("incident_date", "").strip()
    location = data.get("location", "").strip()

    if not category or not title or not description or not incident_date:
        return jsonify({
            "success": False,
            "error": "Category, title, description, and incident date are required fields."
        }), 400

    combined_text = f"{title} {description} {suspicious_entity}".lower()
    if re.search(r"\b(otp|pin|password|cvv|secret)\s*:\s*[0-9a-zA-Z]{4,}", combined_text):
        return jsonify({
            "success": False,
            "error": "Privacy Protection: Please remove any private OTPs, passwords, or PINs before submitting your report."
        }), 400

    safe_title = re.sub(r"[<>]", "", title)[:120]
    safe_desc = re.sub(r"[<>]", "", description)[:1000]
    safe_entity = re.sub(r"[<>]", "", suspicious_entity)[:100]
    safe_location = re.sub(r"[<>]", "", location)[:80]

    report_id = database.add_community_report(
        category=category,
        title=safe_title,
        description=safe_desc,
        suspicious_entity=safe_entity,
        incident_date=incident_date,
        location=safe_location
    )

    return jsonify({
        "success": True,
        "message": "Report submitted successfully. It has been marked as 'Pending Moderation' to protect community privacy.",
        "report_id": report_id
    })


@app.route("/api/reports/upvote/<int:report_id>", methods=["POST"])
def upvote_report(report_id):
    """Upvote an educational or community report."""
    database.upvote_report(report_id)
    return jsonify({"success": True})


# API: Educational Case Studies
@app.route("/api/educational/cases", methods=["GET"])
def get_educational_cases():
    """Retrieve verified Indian cybercrime case studies and official advisories."""
    return jsonify({
        "success": True,
        "cases": EDUCATIONAL_CASES
    })


if __name__ == "__main__":
    print("=============================================================")
    print("  SCAM GUARD AI - Intelligent Detection & Prevention Assistant")
    print("  Tagline: Detect Before You Trust.")
    print("  Universal Omni-Scanner Active (Links, SMS, Websites, Numbers)")
    print("  Starting server at http://127.0.0.1:5000 ...")
    print("=============================================================")
    app.run(host="127.0.0.1", port=5000, debug=False)
