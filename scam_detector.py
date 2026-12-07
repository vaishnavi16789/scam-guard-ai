"""
SCAM GUARD AI - SMS Scam Detector Module
Rule-based heuristic NLP scam detection engine.
Analyzes urgency, credential theft, financial bait, job scams, impersonation, and suspicious URLs.
Provides complete intelligence on:
1. What the message is about
2. Why it is used
3. What it is for
4. Structural and threat forensics
"""

import re
from typing import Dict, List, Any


class SMSScamDetector:
    """
    Intelligent heuristic scam detector for SMS and chat messages.
    Uses regex intent categorization, weighted threat scoring, and explainable safety advice.
    """

    RULES = {
        "urgency_threat": {
            "name": "Urgent Threat or Pressure Tactics",
            "weight": 25,
            "patterns": [
                r"\b(immediately|urgent|urgently|within \d+\s*(hours?|hrs?|mins?))\b",
                r"\b(electricity|power|bijli)\s+(cut\s*off|disconnected|suspended|blackout)\b",
                r"\b(account|sim|card|services?)\s+(blocked|suspended|deactivated|closed|frozen)\b",
                r"\b(today night|tonight)\s+(at\s*\d+|\b)",
                r"\b(warrant|arrest|fir|police|cbi|ed|narcotics|customs)\b",
                r"\b(legal action|court notice|penalty|fine)\b",
                r"\b(last notice|final warning|expire today|action required)\b"
            ],
            "description": "Uses artificial urgency or panic inducing threats to force an emotional reaction without thinking."
        },
        "credential_harvesting": {
            "name": "Credential & Sensitive Data Request",
            "weight": 35,
            "patterns": [
                r"\b(share|send|enter|verify|provide)\s+(otp|one\s*time\s*password|pin|upi\s*pin|cvv|password)\b",
                r"\b(otp|one\s*time\s*password)\s+(is|is required|mandatory|verification)\b",
                r"\b(pan\s*card|aadhaar|debit\s*card\s*number|netbanking\s*password)\b",
                r"\b(update\s+kyc|kyc\s+suspended|kyc\s+update|complete\s+kyc|submit\s+documents)\b",
                r"\b(download\s+(anydesk|teamviewer|rustdesk|quicksupport))\b"
            ],
            "description": "Attempts to steal private authentication credentials such as OTPs, UPI PINs, passwords, or remote screen sharing access."
        },
        "financial_lure_lottery": {
            "name": "Financial Bait / Lottery / Cash Prize",
            "weight": 25,
            "patterns": [
                r"\b(congratulations|congrats)\b.*(won|winner|lottery|prize|reward|gift)",
                r"\b(kbc|kaun banega crorepati|jio lottery|lucky draw)\b",
                r"\b(crore|lakhs?|rs\.?\s*\d{4,}|inr\s*\d{4,})\s*(cash|bonus|credited|won|approved)\b",
                r"\b(instant loan|pre-approved loan|zero interest|no cibil)\b",
                r"\b(claim now|collect reward|cashback credited|refund pending)\b",
                r"\b(subsidy|pm\s*yojana|free recharge|gift voucher)\b"
            ],
            "description": "Offers unrealistic financial returns, fake lotteries, or loans to entice the victim into paying advance fees or clicking malicious links."
        },
        "fake_job_offers": {
            "name": "Fake Job / Task / Easy Money Scam",
            "weight": 25,
            "patterns": [
                r"\b(part[-\s]*time\s*job|work\s*from\s*home|daily\s*income|earn\s*daily)\b",
                r"\b(earn\s*(rs\.?|inr)?\s*\d{3,}\s*(to|-)?\s*\d{3,}\s*(daily|per day|day))\b",
                r"\b(youtube\s*like|telegram\s*(task|group|channel)|subscribe\s*videos?)\b",
                r"\b(hotel\s*review|google\s*review\s*job|rating\s*tasks?)\b",
                r"\b(prepaid\s*task|deposit\s*funds|vip\s*salary)\b"
            ],
            "description": "Promises substantial daily earnings for minimal tasks (like YouTube video reviews or Telegram channel tasks), eventually demanding prepaid deposits."
        },
        "impersonation": {
            "name": "Brand / Authority Impersonation",
            "weight": 20,
            "patterns": [
                r"\b(sbi|hdfc|icici|axis|pnb|canara|bank of baroda)\s+(alert|notice|customer|support)\b",
                r"\b(trai|telecom|department of telecommunications|dot)\b",
                r"\b(mumbai police|delhi police|cyber crime department|cbi officer)\b",
                r"\b(india post|speed post|blue dart|delhivery|fedex|dhl)\s+(parcel|delivery|address failed)\b",
                r"\b(income tax department|refund approved|income tax refund)\b"
            ],
            "description": "Falsely poses as legitimate banking institutions, government authorities, or parcel couriers to establish unearned trust."
        },
        "suspicious_call_to_action": {
            "name": "High-Risk Call to Action or Link",
            "weight": 20,
            "patterns": [
                r"\b(click here|click link|visit\s+https?://|tap on link)\b",
                r"\b(call\s+(immediately|now|officer)?\s*(\+91[-\s]*)?[6-9]\d{9})\b",
                r"\b(install\s*apk|download\s*app|update\s*file)\b",
                r"\b(open\s+link|verify\s+at)\b"
            ],
            "description": "Pushes the user to click an unverified link, call an unauthorized personal mobile number, or install third-party application files."
        }
    }

    BENIGN_PATTERNS = [
        r"\b(credited to|debited from|avl bal|available balance|inr\s*\d+(\.\d{2})?\s*debited)\b",
        r"\b(never share your otp|bank never asks for otp|do not share with anyone)\b",
        r"\b(ref no|utr no|txn id|transaction id:?\s*[a-zA-Z0-9]+)\b"
    ]

    URL_REGEX = re.compile(
        r"(https?://(?:www\.|(?!www))[a-zA-Z0-9][a-zA-Z0-9-]+[a-zA-Z0-9]\.[^\s]{2,}|www\.[a-zA-Z0-9][a-zA-Z0-9-]+[a-zA-Z0-9]\.[^\s]{2,}|https?://[^\s]+)",
        re.IGNORECASE
    )

    PHONE_REGEX = re.compile(r"(?:\+91[-\s]?)?[6-9]\d{9}")

    def analyze(self, message: str) -> Dict[str, Any]:
        """
        Analyze a text/SMS message and produce risk classification, score, breakdown,
        and complete information on what it is about, why it is used, and what it is for.
        """
        if not message or not message.strip():
            return {
                "error": "Empty message provided. Please enter an SMS or text message to analyze.",
                "risk_level": "NO INPUT",
                "risk_score": 0
            }

        text = message.strip()
        text_lower = text.lower()

        matched_categories = []
        suspicious_phrases = []
        total_raw_score = 0
        score_breakdown = []

        # 1. Rule matching across all security categories
        for cat_key, cat_data in self.RULES.items():
            cat_matches = []
            for pattern in cat_data["patterns"]:
                found = re.findall(pattern, text_lower, re.IGNORECASE)
                if found:
                    for item in found:
                        matched_str = item if isinstance(item, str) else (item[0] if item[0] else str(item))
                        if matched_str and matched_str not in cat_matches:
                            cat_matches.append(matched_str)

            if cat_matches:
                weight = cat_data["weight"]
                cat_score = min(weight * 1.5, weight + (len(cat_matches) - 1) * 5)
                total_raw_score += cat_score

                matched_categories.append({
                    "category_id": cat_key,
                    "category_name": cat_data["name"],
                    "description": cat_data["description"],
                    "detected_triggers": cat_matches,
                    "score_contribution": round(cat_score, 1)
                })
                suspicious_phrases.extend(cat_matches)
                score_breakdown.append(f"+{round(cat_score, 1)} pts: {cat_data['name']} ({', '.join(cat_matches[:3])})")

        # 2. Extract embedded URLs and phone numbers
        extracted_urls = self.URL_REGEX.findall(text)
        extracted_phones = self.PHONE_REGEX.findall(text)

        if extracted_urls:
            url_penalty = 15
            total_raw_score += url_penalty
            score_breakdown.append(f"+{url_penalty} pts: Embedded external link detected ({len(extracted_urls)} link(s))")

        has_impersonation = any(c["category_id"] == "impersonation" for c in matched_categories)
        has_urgency = any(c["category_id"] == "urgency_threat" for c in matched_categories)
        has_credential = any(c["category_id"] == "credential_harvesting" for c in matched_categories)
        has_job = any(c["category_id"] == "fake_job_offers" for c in matched_categories)
        has_lottery = any(c["category_id"] == "financial_lure_lottery" for c in matched_categories)

        if extracted_phones and (has_impersonation or has_urgency):
            combo_penalty = 15
            total_raw_score += combo_penalty
            score_breakdown.append(f"+{combo_penalty} pts: Critical indicator: Official entity requesting contact via personal mobile number")

        # 3. Check for benign security awareness text
        if "never share your otp" in text_lower or "do not share with anyone" in text_lower:
            if not extracted_urls and not has_urgency and not has_credential:
                dampener = 25
                total_raw_score = max(0, total_raw_score - dampener)
                score_breakdown.append(f"-{dampener} pts: Legitimate security advisory phrase ('Never share OTP') identified")

        # Cap calculated score between 0 and 100
        risk_score = min(100, max(0, int(round(total_raw_score))))

        # Risk Category Assignment
        if risk_score >= 60 or (has_credential and (has_urgency or extracted_urls)):
            risk_level = "HIGH RISK"
            safety_verdict = "CONFIRMED FRAUDULENT / SMISHING TRAP"
            badge_class = "danger"
            summary_statement = "Severe scam indicators detected. Highly likely to be a fraudulent phishing or extortion attempt."
        elif risk_score >= 25:
            risk_level = "SUSPICIOUS"
            safety_verdict = "SUSPICIOUS MESSAGE - CAUTION REQUIRED"
            badge_class = "warning"
            summary_statement = "Suspicious patterns detected. Exercise caution and do not click links or share details."
        else:
            risk_level = "NO CLEAR WARNING SIGNS DETECTED"
            safety_verdict = "NO SUSPICIOUS PATTERNS DETECTED"
            badge_class = "success"
            summary_statement = "No known prominent scam patterns detected in this message."

        # Derive What it is about, Why it is used, What it is for
        what_it_is_about, why_it_is_used, what_it_is_for, category_label = self._derive_sms_profile(
            text_lower, has_urgency, has_credential, has_job, has_lottery, has_impersonation, extracted_urls, extracted_phones
        )

        recommendations = self._generate_recommendations(risk_level, matched_categories, extracted_urls, extracted_phones)
        feature_vector = self.extract_feature_vector(text, matched_categories, extracted_urls, extracted_phones)
        verification_layers = [
            {
                "layer": "Layer 1: Linguistic & Urgency Analysis",
                "status": "FAIL" if (has_urgency or has_credential or has_impersonation) else "PASS",
                "detail": f"Detected {len(suspicious_phrases)} suspicious phrase(s) across {len(matched_categories)} threat category(ies)." if suspicious_phrases else "No high-pressure urgency or credential harvesting phrases detected."
            },
            {
                "layer": "Layer 2: Embedded URL & Phone Cross-Check",
                "status": "WARN" if (extracted_urls or extracted_phones) else "PASS",
                "detail": f"Found {len(extracted_urls)} URL(s) and {len(extracted_phones)} phone number(s) inside message." if (extracted_urls or extracted_phones) else "No external links or callback numbers embedded."
            },
            {
                "layer": "Layer 3: Composite Threat Scoring",
                "status": "FAIL" if risk_score >= 60 else ("WARN" if risk_score >= 25 else "PASS"),
                "detail": f"Final weighted risk score: {risk_score}/100 ({risk_level})."
            }
        ]

        return {
            "risk_level": risk_level,
            "safety_verdict": safety_verdict,
            "badge_class": badge_class,
            "risk_score": risk_score,
            "category": category_label,
            "what_it_is_about": what_it_is_about,
            "why_it_is_used": why_it_is_used,
            "what_it_is_for": what_it_is_for,
            "summary_statement": summary_statement,
            "score_calculation_explanation": (
                f"Calculated from category weights (urgency, credentials, impersonation, job bait) "
                f"and structural indicators. {len(score_breakdown)} factor(s) evaluated."
            ),
            "score_breakdown": score_breakdown,
            "suspicious_phrases_found": list(set(suspicious_phrases)),
            "matched_categories": matched_categories,
            "extracted_urls": extracted_urls,
            "extracted_phones": extracted_phones,
            "verification_layers": verification_layers,
            "recommended_actions": recommendations,
            "feature_vector_ml_ready": feature_vector,
            "disclaimer": "SCAM GUARD AI provides heuristic risk assessments. Never claim absolute safety without independent verification through official channels."
        }

    def _derive_sms_profile(self, text: str, urgency: bool, cred: bool, job: bool, lottery: bool, impersonation: bool, urls: List[str], phones: List[str]):
        """Derive What it is about, Why it is used, What it is for for messages."""
        if "electricity" in text or "bijli" in text or "power" in text:
            category = "Utility Disconnection Smishing Attack"
            about = "An electricity bill disconnection ultimatum claiming your power supply will be cut off tonight unless you contact an unauthorized phone number."
            why = "Crafted by cybercriminals to induce extreme immediate panic. By threatening disconnection at a specific time (e.g. 9:30 PM), it forces victims to act impulsively without verifying their official power bill."
            what_for = "Engineered to compel the victim into calling the scammer's private mobile number, where they are instructed to install remote screen-sharing software (like AnyDesk) or pay a fake token charge to compromise bank accounts."
            return about, why, what_for, category

        if cred or ("kyc" in text and ("bank" in text or "sbi" in text or "hdfc" in text or "account" in text)):
            category = "Bank Credential & KYC Phishing"
            about = "A deceptive bank alert stating your netbanking account, debit card, or PAN card is suspended due to pending KYC verification."
            why = "Used by fraudsters to exploit trust in financial institutions. It threatens loss of access to funds to force the victim into clicking a link or providing security credentials."
            what_for = "Created to harvest private netbanking usernames, passwords, card CVVs, and One-Time Passwords (OTPs) so attackers can log in and drain the victim's money."
            return about, why, what_for, category

        if lottery or "kbc" in text or "lucky draw" in text or "won" in text:
            category = "Lottery & Cash Prize Advance-Fee Scam"
            about = "An unsolicited notification falsely declaring that your mobile number has won a substantial cash prize or lottery jackpot (e.g. KBC Jio Lucky Draw)."
            why = "Leverages excitement and greed to manipulate the recipient into believing they have unexpectedly acquired wealth without buying a ticket."
            what_for = "Designed to trick victims into transferring upfront 'registration fees', 'processing charges', or 'GST tax clearance' to the attacker's UPI account before realizing no prize exists."
            return about, why, what_for, category

        if job or "telegram" in text or "youtube like" in text:
            category = "Prepaid Task & Work-From-Home Fraud"
            about = "An unsolicited job solicitation promising high daily income (₹3,000–₹8,000) for trivial tasks like liking YouTube videos or writing Google reviews."
            why = "Designed to recruit victims into organized Telegram fraud groups by offering nominal initial payouts to manufacture artificial trust."
            what_for = "Engineered to transition victims from free tasks to 'prepaid investment tasks' where they are coerced into transferring tens of thousands of rupees that are subsequently frozen."
            return about, why, what_for, category

        if "debited from" in text or "credited to" in text:
            category = "Banking Transaction Notification"
            about = "A routine automated banking transaction debit or credit alert for an account."
            why = "Sent by licensed financial institutions to keep cardholders informed of real-time account debits, ATM withdrawals, or POS merchant payments."
            what_for = "Serves as an official financial audit record and alerts the consumer immediately in case of unauthorized account activity."
            return about, why, what_for, category

        category = "General Communication / Text Message"
        about = "A standard text message or peer-to-peer chat communication without prominent automated fraud signatures."
        why = "Used for interpersonal messaging, conversational updates, or informational notifications."
        what_for = "General human-to-human communication. Standard digital vigilance should always be maintained."
        return about, why, what_for, category

    def _generate_recommendations(self, risk_level: str, matched_categories: List[Dict], urls: List[str], phones: List[str]) -> List[str]:
        actions = []
        has_credential = any(c["category_id"] == "credential_harvesting" for c in matched_categories)
        has_urgency = any(c["category_id"] == "urgency_threat" for c in matched_categories)
        has_job = any(c["category_id"] == "fake_job_offers" for c in matched_categories)
        has_lottery = any(c["category_id"] == "financial_lure_lottery" for c in matched_categories)

        if risk_level == "HIGH RISK":
            actions.append("DO NOT click any links, download files, or install APK applications from this message.")
            if has_credential:
                actions.append("NEVER share your OTP, UPI PIN, or bank passwords. Banks, electricity boards, and police NEVER ask for these.")
            if has_urgency:
                actions.append("Disregard threats of immediate electricity disconnection or SIM block. Contact the official customer care directly from their official bill or website.")
            if phones:
                actions.append(f"Do not call the mobile number ({', '.join(phones[:2])}) mentioned in the SMS.")
            actions.append("Report cybercrime immediately to the National Cyber Crime Reporting Portal (cybercrime.gov.in) or dial 1930.")
        elif risk_level == "SUSPICIOUS":
            if has_job:
                actions.append("Beware of Telegram and YouTube like/review task scams. Legitimate companies never charge security deposits for work-from-home tasks.")
            if has_lottery:
                actions.append("Remember: If you did not buy a lottery ticket, you have not won a lottery. Never pay 'tax' or 'processing fees' to receive a prize.")
            if urls:
                actions.append("Check the link thoroughly using our 'Website Link Checker' before opening it in any browser.")
            actions.append("Verify the sender's identity through official independent channels (e.g. Bank app or official portal).")
        else:
            actions.append("While no immediate scam flags were triggered, always remain vigilant with unverified messages.")
            actions.append("Never share sensitive personal credentials (OTP/PIN) under any circumstances.")
            actions.append("Always verify sender headers (e.g. Official bank SMS headers usually start with 6 characters like 'AD-SBIBNK' or 'VM-HDFCBK').")

        return actions

    def extract_feature_vector(self, text: str, matched_categories: List[Dict], urls: List[str], phones: List[str]) -> Dict[str, Any]:
        cat_ids = [c["category_id"] for c in matched_categories]
        return {
            "char_length": len(text),
            "word_count": len(text.split()),
            "has_url": int(len(urls) > 0),
            "url_count": len(urls),
            "has_phone": int(len(phones) > 0),
            "phone_count": len(phones),
            "has_urgency": int("urgency_threat" in cat_ids),
            "has_credential_intent": int("credential_harvesting" in cat_ids),
            "has_financial_lure": int("financial_lure_lottery" in cat_ids),
            "has_job_scam_intent": int("fake_job_offers" in cat_ids),
            "has_impersonation": int("impersonation" in cat_ids),
            "has_action_cta": int("suspicious_call_to_action" in cat_ids),
            "all_caps_ratio": round(sum(1 for c in text if c.isupper()) / max(1, len(text)), 3),
            "exclamation_count": text.count("!"),
            "question_count": text.count("?")
        }
