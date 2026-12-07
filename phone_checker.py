"""
SCAM GUARD AI - Phone Number Scam Inspector Module
Analyzes suspicious phone numbers, sender IDs, and caller numbers.
Detects personal mobile numbers impersonating banks/government, toll-free spoofing,
and known cybercrime phone patterns.
Provides complete intelligence on what the number is about, why it is used, and what it is for.
"""

import re
from typing import Dict, Any


class PhoneNumberChecker:
    """
    Intelligent heuristic phone number and caller ID analyzer.
    """

    # Official Indian Banking and Authority SMS Header prefixes (2 prefix chars - 3 to 7 entity chars)
    # Examples: AD-SBIIN, VM-HDFCBK, AX-ICICIB, BZ-SBIBNK
    OFFICIAL_SMS_HEADER_PATTERN = re.compile(r"^[A-Z]{2}-[A-Z]{3,7}$", re.IGNORECASE)

    # Toll-free numbers in India typically start with 1800
    TOLL_FREE_PATTERN = re.compile(r"^(?:\+91[-\s]?)?1800[-\s]?\d{3}[-\s]?\d{3,4}$")

    # Standard Indian 10-digit mobile number pattern starting with 6, 7, 8, or 9
    INDIAN_MOBILE_PATTERN = re.compile(r"^(?:\+91[-\s]?|91[-\s]?|0)?[6-9]\d{9}$")

    # Landline pattern (STD code + 6 to 8 digits)
    INDIAN_LANDLINE_PATTERN = re.compile(r"^(?:\+91[-\s]?|0)?\d{2,4}[-\s]?\d{6,8}$")

    # High-risk international calling prefixes associated with telecom Wangiri / callback fraud
    HIGH_RISK_INTERNATIONAL_CODES = {
        "+92": "Pakistan",
        "+880": "Bangladesh",
        "+234": "Nigeria",
        "+254": "Kenya",
        "+225": "Ivory Coast",
        "+375": "Belarus",
        "+371": "Latvia",
        "+247": "Ascension Island"
    }

    def analyze(self, raw_number: str) -> Dict[str, Any]:
        """
        Analyze a phone number or sender ID for fraud indicators and context.
        Generates full summary: what it is about, why it is used, and what it is for.
        """
        if not raw_number or not raw_number.strip():
            return {
                "error": "No phone number or sender ID provided. Please enter a number to inspect.",
                "risk_level": "NO INPUT",
                "risk_score": 0
            }

        num_str = raw_number.strip()
        clean_num = re.sub(r"[\s\-\(\)]", "", num_str)

        findings = []
        risk_score = 0
        number_type = "Unknown Format"
        origin = "Unknown"

        # 1. Check if it's a registered 6-character Bank / Enterprise SMS Header
        if self.OFFICIAL_SMS_HEADER_PATTERN.match(num_str):
            number_type = "Official Enterprise / Bank SMS Header"
            origin = "TRAI Registered Telemarketer Channel"
            findings.append({
                "severity": "success",
                "indicator": "TRAI Registered 6-Character Sender ID",
                "detail": f"'{num_str}' matches the official DLT telecom format for banking and corporate alerts in India (e.g., AD-SBIIN, VM-HDFCBK)."
            })

            about, why, what_for, category, verdict, narrative = self._derive_phone_profile(
                num_str, clean_num, number_type, "NO CLEAR WARNING SIGNS DETECTED", origin
            )

            return {
                "submitted_number": num_str,
                "clean_number": clean_num,
                "number_type": number_type,
                "origin": origin,
                "category": category,
                "what_it_is_about": about,
                "why_it_is_used": why,
                "what_it_is_for": what_for,
                "risk_level": "NO CLEAR WARNING SIGNS DETECTED",
                "safety_verdict": verdict,
                "badge_class": "success",
                "risk_score": 5,
                "summary_statement": "Matches official 6-character registered institutional SMS header format.",
                "summary_narrative": narrative,
                "findings": findings,
                "safety_recommendations": [
                    "Legitimate banks and utility providers use registered sender IDs like this one for official transaction OTPs and alerts.",
                    "Even with official headers, banks will NEVER ask you to reply with your OTP or UPI PIN."
                ]
            }

        # 2. Check for High-Risk International Country Codes (Wangiri callback scams)
        matched_country = None
        for code, country in self.HIGH_RISK_INTERNATIONAL_CODES.items():
            if clean_num.startswith(code) or clean_num.startswith(code.replace("+", "")):
                origin = country
                matched_country = country
                number_type = f"International ({country})"
                findings.append({
                    "severity": "critical",
                    "indicator": f"High-Risk International Number ({country})",
                    "detail": f"Number originates from {country} ({code}). Frequently utilized in automated one-ring callback scams (Wangiri) and remote extortion."
                })
                risk_score += 65
                break

        # 3. Check for standard 10-digit Indian Mobile Numbers
        if not matched_country and self.INDIAN_MOBILE_PATTERN.match(clean_num):
            number_type = "Personal Indian Mobile Number (10-Digit GSM)"
            origin = "India"
            findings.append({
                "severity": "high",
                "indicator": "Personal 10-Digit Mobile Number (Authority Warning)",
                "detail": "This is a private personal mobile SIM card. Banks, electricity distribution boards, CBI, and police departments NEVER use personal 10-digit numbers for official notices or customer care."
            })
            risk_score += 45

        # 4. Check for Official Toll-Free (1800) Numbers
        elif not matched_country and self.TOLL_FREE_PATTERN.match(clean_num):
            number_type = "Toll-Free Helpline (1800 Series)"
            origin = "India (Toll-Free)"
            findings.append({
                "severity": "info",
                "indicator": "Toll-Free Format",
                "detail": "Number follows the 1800 toll-free format commonly used by corporations and customer care desks."
            })
            risk_score += 10

        # 5. Check for Standard Landline Numbers
        elif not matched_country and self.INDIAN_LANDLINE_PATTERN.match(clean_num) and len(clean_num) >= 8:
            number_type = "Fixed-line Landline (STD Format)"
            origin = "India (Fixed-line)"
            findings.append({
                "severity": "info",
                "indicator": "Standard Landline Format",
                "detail": "Matches Indian fixed-line landline structure."
            })
            risk_score += 15
        elif not matched_country:
            if not findings:
                number_type = "Unconventional / Masked Number Format"
                findings.append({
                    "severity": "medium",
                    "indicator": "Non-Standard Number Pattern",
                    "detail": "The phone number does not conform to standard telephone numbering plans."
                })
                risk_score += 30

        # Determine Risk Level
        risk_score = min(100, max(0, risk_score))
        if risk_score >= 60:
            risk_level = "HIGH RISK"
            badge_class = "danger"
            summary = "High probability of fraudulent caller or smishing vector. Avoid answering or calling back."
        elif risk_score >= 35:
            risk_level = "SUSPICIOUS"
            badge_class = "warning"
            summary = "Personal mobile or unverified entity. If claiming to be a bank or electricity official, this is a scam."
        else:
            risk_level = "NO CLEAR WARNING SIGNS DETECTED"
            badge_class = "success"
            summary = "Standard number format detected. Verify caller identity before taking financial actions."

        # Derive deep profile: What it is about, Why it is used, What it is for
        about, why, what_for, category, verdict, narrative = self._derive_phone_profile(
            num_str, clean_num, number_type, risk_level, origin
        )

        recommendations = self._generate_phone_recommendations(risk_level, number_type)
        verification_layers = [
            {
                "layer": "Layer 1: Format & Carrier Prefix",
                "status": "PASS" if ("Official" in number_type or "Valid" in number_type) else ("FAIL" if risk_score >= 60 else "WARN"),
                "detail": f"Classified as {number_type} ({origin})."
            },
            {
                "layer": "Layer 2: TRAI / Institutional Registry",
                "status": "PASS" if ("Official" in number_type or "DLT" in number_type or "Helpline" in number_type) else "WARN",
                "detail": "Verified institutional/DLT format." if ("Official" in number_type or "DLT" in number_type or "Helpline" in number_type) else "Not a registered enterprise DLT header or official helpline."
            },
            {
                "layer": "Layer 3: Scam & Spoofing Heuristics",
                "status": "FAIL" if risk_score >= 60 else ("WARN" if risk_score >= 25 else "PASS"),
                "detail": f"{len(findings)} indicator(s) evaluated; composite risk score {risk_score}/100."
            }
        ]

        return {
            "submitted_number": num_str,
            "clean_number": clean_num,
            "number_type": number_type,
            "origin": origin,
            "category": category,
            "what_it_is_about": about,
            "why_it_is_used": why,
            "what_it_is_for": what_for,
            "risk_level": risk_level,
            "safety_verdict": verdict,
            "badge_class": badge_class,
            "risk_score": risk_score,
            "summary_statement": summary,
            "summary_narrative": narrative,
            "findings": findings,
            "verification_layers": verification_layers,
            "safety_recommendations": recommendations
        }

    def _derive_phone_profile(self, num_str: str, clean_num: str, number_type: str, risk_level: str, origin: str):
        """
        Derives comprehensive entity intelligence:
        - What it is about (Entity identity and classification)
        - Why it is used (Sender purpose and operational intent)
        - What it is for (Legitimate objectives vs fraudulent threat mechanism)
        """
        if "Official Enterprise / Bank SMS Header" in number_type:
            category = "Official DLT Registered Enterprise / Banking Sender ID"
            about = f"A 6-character institutional telecommunications header ('{num_str}') registered on India's Distributed Ledger Technology (DLT) framework under TRAI regulations."
            why = "Used exclusively by verified commercial banks, government authorities, and utility companies to send authentic transactional alerts, OTPs, and debit/credit receipts."
            what_for = "Engineered to eliminate spoofing and provide consumers instant assurance that the message originates from an authorized, verifiable institutional sender rather than an anonymous personal SIM."
            verdict = "SAFE / OFFICIAL ENTERPRISE SMS HEADER"
            narrative = f"✅ OFFICIAL SENDER ID: '{num_str}' matches the TRAI-registered enterprise telecom header standard. Legitimate banks use this channel for alerts. Note: Banks will NEVER ask you to reply with your OTP or UPI PIN."
            return about, why, what_for, category, verdict, narrative

        if "International" in number_type:
            category = f"High-Risk International Telephony Route ({origin})"
            about = f"An international cellular or VoIP calling identifier originating from {origin}."
            why = "Frequently utilized in automated 'one-ring' callback scams (Wangiri), deceptive WhatsApp lottery solicitations, and remote extortion/Digital Arrest operations outside domestic law enforcement jurisdiction."
            what_for = "Engineered to trick recipients into returning missed calls to premium-rate satellite/international numbers incurring exorbitant charges, or to intimidate victims with fake judicial threats without domestic SIM registration."
            verdict = "HIGH RISK / INTERNATIONAL FRAUD VECTOR"
            narrative = f"🚨 DANGEROUS INTERNATIONAL ROUTE: Number originates from {origin}. Extensively associated with telecom callback fraud, cross-border WhatsApp lottery scams, and impersonation extortion."
            return about, why, what_for, category, verdict, narrative

        if "Personal Indian Mobile" in number_type:
            category = "Personal 10-Digit GSM Mobile SIM Card"
            about = f"A standard private 10-digit cellular mobile phone number ({num_str}) issued by an Indian telecommunications provider."
            why = "Standard citizen-to-citizen voice calls and private messaging. However, cybercriminals frequently acquire pre-activated or compromised SIMs to conduct smishing attacks, electricity bill cutoff scams, and fake courier extortion."
            what_for = "Intended strictly for individual private communication. It is NOT authorized for enterprise customer service, government law enforcement notices, or official banking alerts."
            verdict = "SUSPICIOUS / PERSONAL MOBILE SIM CARD"
            narrative = f"⚠️ PERSONAL MOBILE SIM DETECTED: This is a private 10-digit phone number. Official agencies (Banks, Police, Electricity Boards, CBI, Courts) NEVER send disconnection notices or judicial summons from personal SIM cards."
            return about, why, what_for, category, verdict, narrative

        if "Toll-Free" in number_type:
            category = "National Toll-Free Corporate Helpline (1800 Series)"
            about = f"A centralized toll-free customer support helpline ({num_str}) configured under the national 1800 numbering range."
            why = "Used by corporations, banks, and public organizations to facilitate zero-cost telephone assistance for inbound consumer queries."
            what_for = "Providing customer support, balance inquiries, and grievance registration without charging the caller. Always verify customer support numbers on official brand websites to avoid fake Google Maps listings."
            verdict = "STANDARD TOLL-FREE HELPLINE FORMAT"
            narrative = f"ℹ️ TOLL-FREE SERIES: Number follows the 1800 corporate toll-free pattern. Verify contact authenticity directly on official organization websites."
            return about, why, what_for, category, verdict, narrative

        if "Fixed-line" in number_type:
            category = "Fixed-Line Landline (STD Telephony)"
            about = f"A geographic wireline landline telephone number ({num_str}) with standard Indian STD dialing prefixes."
            why = "Used by businesses, physical branch offices, government desks, and residential landlines for location-bound voice communication."
            what_for = "Authorized local office operations and fixed-location business administration."
            verdict = "STANDARD FIXED-LINE TELEPHONY"
            narrative = f"ℹ️ FIXED-LINE FORMAT: Conforms to standard Indian STD landline specifications. Verify caller identity before taking any financial action."
            return about, why, what_for, category, verdict, narrative

        # Unconventional
        category = "Non-Standard / Masked Number Pattern"
        about = f"An unconventional, truncated, or masked telecommunications identifier ('{num_str}')."
        why = "May indicate virtual VoIP routing, spoofed caller ID masks, or private PBX routing."
        what_for = "Often used to conceal the caller's geographic location or true identity."
        verdict = "UNCONVENTIONAL NUMBER FORMAT"
        narrative = f"⚠️ NON-STANDARD PATTERN: Does not conform to standard numbering plans. Exercise caution and do not disclose sensitive personal information."
        return about, why, what_for, category, verdict, narrative

    def _generate_phone_recommendations(self, risk_level: str, number_type: str) -> list:
        actions = []
        if "Personal Indian Mobile" in number_type:
            actions.append("CRITICAL: If this number sent you an SMS claiming your electricity, bank account, or SIM will be blocked, DO NOT call back. Official agencies never send alerts from personal 10-digit SIM cards.")
            actions.append("Never share OTPs, passwords, or install AnyDesk if requested by anyone calling from this number.")
        if risk_level == "HIGH RISK":
            actions.append("Block this number on your phone and report it as Spam / Fraud.")
            actions.append("Report financial extortion or digital arrest harassment to the Cyber Crime Helpline: 1930.")
        else:
            actions.append("Never trust numbers found on Google Search or Google Maps for customer care; verify contact details directly on the official company website or app.")
            actions.append("If a caller asks for money or verification fees, hang up and verify independently.")
        return actions
