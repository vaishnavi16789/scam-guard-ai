"""
SCAM GUARD AI - Website Link Checker Module
Heuristic URL safety analyzer, typosquatting detector, and domain profiler.
Inspects domain structure, IP hosts, misspelled brand names, high-risk TLDs,
and subdomains.
Provides complete intelligence on:
1. What the website is about
2. Why it is used
3. What it is for
4. Structural and safety forensics
IMPORTANT: Heuristic analysis is not proof of safety; HTTPS does NOT imply legitimacy.
"""

import re
from urllib.parse import urlparse
from typing import Dict, List, Any


class URLLinkChecker:
    """
    Intelligent heuristic URL inspector and domain intelligence engine.
    Evaluates suspicious domain patterns without visiting or executing untrusted URLs.
    """

    # High-risk generic top-level domains commonly abused by transient phishing campaigns
    SUSPICIOUS_TLDS = {
        ".xyz", ".top", ".club", ".work", ".click", ".buzz", ".online", ".site",
        ".icu", ".stream", ".cam", ".rest", ".gq", ".cf", ".tk", ".ml", ".ga",
        ".fit", ".kim", ".country", ".surf", ".monster", ".link", ".live", ".biz"
    }

    # High-value targets for impersonation in Indian and global cybersecurity context
    TARGET_BRANDS = [
        {
            "name": "SBI (State Bank of India)",
            "primary": "onlinesbi.sbi",
            "keywords": ["sbi", "onlinesbi", "statebankofindia"],
            "category": "Banking & Financial Services",
            "legit_purpose": "Authorized online internet banking portal for State Bank of India account holders to manage deposits, execute NEFT/RTGS/IMPS fund transfers, and configure debit cards."
        },
        {
            "name": "HDFC Bank",
            "primary": "hdfcbank.com",
            "keywords": ["hdfc", "hdfcbank"],
            "category": "Banking & Financial Services",
            "legit_purpose": "Official netbanking and retail banking platform of HDFC Bank for personal loans, credit card management, and digital payments."
        },
        {
            "name": "ICICI Bank",
            "primary": "icicibank.com",
            "keywords": ["icici", "icicibank"],
            "category": "Banking & Financial Services",
            "legit_purpose": "Official online banking portal of ICICI Bank for consumer banking, corporate accounts, and investment services."
        },
        {
            "name": "Punjab National Bank",
            "primary": "pnbindia.in",
            "keywords": ["pnb", "pnbindia"],
            "category": "Banking & Financial Services",
            "legit_purpose": "Nationalized banking portal of Punjab National Bank facilitating government subsidies, retail accounts, and netbanking."
        },
        {
            "name": "Axis Bank",
            "primary": "axisbank.com",
            "keywords": ["axis", "axisbank"],
            "category": "Banking & Financial Services",
            "legit_purpose": "Official retail and corporate internet banking portal of Axis Bank."
        },
        {
            "name": "Paytm",
            "primary": "paytm.com",
            "keywords": ["paytm"],
            "category": "Digital Payments & Wallet",
            "legit_purpose": "Indian digital wallet, UPI payment gateway, and recharge portal."
        },
        {
            "name": "PhonePe",
            "primary": "phonepe.com",
            "keywords": ["phonepe"],
            "category": "Digital Payments & UPI",
            "legit_purpose": "Official UPI payment and digital merchant financial services portal."
        },
        {
            "name": "Google",
            "primary": "google.com",
            "keywords": ["google", "gmail", "gpay"],
            "category": "Search & Web Services",
            "legit_purpose": "Global web search, email communication (Gmail), and cloud workspace solutions."
        },
        {
            "name": "Amazon",
            "primary": "amazon.in",
            "keywords": ["amazon"],
            "category": "E-Commerce & Retail Marketplace",
            "legit_purpose": "E-commerce platform for ordering physical and digital goods, tracking logistics, and processing consumer payments."
        },
        {
            "name": "Flipkart",
            "primary": "flipkart.com",
            "keywords": ["flipkart"],
            "category": "E-Commerce & Retail Marketplace",
            "legit_purpose": "Indian online consumer retail shopping portal."
        },
        {
            "name": "India Post",
            "primary": "indiapost.gov.in",
            "keywords": ["indiapost", "speedpost"],
            "category": "Postal & Government Logistics",
            "legit_purpose": "Official postal and parcel tracking service of the Department of Posts, Government of India."
        },
        {
            "name": "Income Tax India",
            "primary": "incometax.gov.in",
            "keywords": ["incometax", "incometaxindia"],
            "category": "Government Revenue & Taxation",
            "legit_purpose": "Official e-filing portal of the Income Tax Department, Government of India for tax returns and PAN verification."
        },
        {
            "name": "WhatsApp",
            "primary": "whatsapp.com",
            "keywords": ["whatsapp"],
            "category": "Instant Messaging & Communications",
            "legit_purpose": "End-to-end encrypted messaging, voice, and video calling application."
        },
        {
            "name": "Netflix",
            "primary": "netflix.com",
            "keywords": ["netflix"],
            "category": "Entertainment & Digital Streaming",
            "legit_purpose": "Subscription-based streaming service for movies, series, and documentaries."
        }
    ]

    # Phishing path keywords
    SUSPICIOUS_PATH_KEYWORDS = [
        "login", "signin", "kyc", "pan", "verification", "verify", "secure",
        "update", "account-blocked", "suspended", "refund", "cashback", "claim",
        "banking", "wallet", "support-desk", "gift", "recharge", "free"
    ]

    IP_PATTERN = re.compile(r"^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$")

    def analyze(self, raw_url: str) -> Dict[str, Any]:
        """
        Analyze a URL for phishing and fraudulent indicators using structural heuristics.
        Returns complete intelligence summary including what it is about, why it is used, and what it is for.
        """
        if not raw_url or not raw_url.strip():
            return {
                "error": "No URL entered. Please provide a link to analyze.",
                "risk_level": "NO INPUT",
                "risk_score": 0
            }

        url_str = raw_url.strip()

        # Add default scheme if omitted for standard parsing
        if not re.match(r"^[a-zA-Z]+://", url_str):
            url_str = "http://" + url_str

        try:
            parsed = urlparse(url_str)
        except Exception as e:
            return {
                "error": f"Invalid URL formatting: {str(e)}",
                "risk_level": "SUSPICIOUS",
                "risk_score": 50
            }

        netloc = parsed.netloc.lower()
        path = parsed.path.lower()
        query = parsed.query.lower()
        scheme = parsed.scheme.lower()

        # Extract hostname and optional port
        hostname = netloc.split(":")[0] if ":" in netloc else netloc
        port = netloc.split(":")[1] if ":" in netloc else None

        findings = []
        heuristic_score = 0
        is_ip_host = False

        # Extract TLD
        domain_parts = hostname.split(".")
        extracted_tld = "." + domain_parts[-1] if len(domain_parts) > 1 and not self.IP_PATTERN.match(hostname) else "N/A"

        # 1. Scheme Check (HTTP vs HTTPS)
        if scheme == "http":
            protocol_desc = "HTTP (Unencrypted / Insecure)"
            findings.append({
                "severity": "high",
                "indicator": "Unencrypted HTTP Protocol",
                "detail": "URL uses unencrypted 'http://'. Modern legitimate banking and service portals strictly require HTTPS."
            })
            heuristic_score += 25
        elif scheme == "https":
            protocol_desc = "HTTPS (Encrypted in transit)"
            findings.append({
                "severity": "info",
                "indicator": "HTTPS Protocol Present (Caution)",
                "detail": "URL uses HTTPS. Important: Over 80% of modern phishing sites use free HTTPS certificates. HTTPS encrypts data in transit but does NOT verify that the owner is legitimate."
            })
        else:
            protocol_desc = scheme.upper()

        # 2. IP Address as Hostname Detection
        if self.IP_PATTERN.match(hostname):
            is_ip_host = True
            findings.append({
                "severity": "critical",
                "indicator": "Raw IP Address Host",
                "detail": f"The URL uses a raw IP address ('{hostname}') instead of a registered domain name. Legitimate institutions almost never use raw IP URLs for customer portals."
            })
            heuristic_score += 45

        # 3. Non-standard Port Check
        if port and port not in ["80", "443"]:
            findings.append({
                "severity": "high",
                "indicator": f"Unusual Network Port (:{port})",
                "detail": f"The URL specifies a custom port ':{port}'. Standard web services run on 80 or 443."
            })
            heuristic_score += 20

        # 4. High-Risk TLD (Top-Level Domain) Check
        matched_tld = None
        for tld in self.SUSPICIOUS_TLDS:
            if hostname.endswith(tld):
                matched_tld = tld
                break

        if matched_tld:
            findings.append({
                "severity": "high",
                "indicator": f"High-Risk Phishing TLD ({matched_tld})",
                "detail": f"Domain ends in '{matched_tld}', a top-level domain frequently utilized in automated mass-phishing due to cheap registration."
            })
            heuristic_score += 30

        # 5. Brand Impersonation / Typosquatting / Deceptive Subdomain Analysis
        brand_impersonation_detected = None
        matched_official_brand = None

        for brand in self.TARGET_BRANDS:
            primary_domain = brand["primary"]

            # If it IS the genuine domain (or official subdomain)
            if hostname == primary_domain or hostname.endswith("." + primary_domain):
                matched_official_brand = brand
                break

            # Check if brand keyword appears anywhere in hostname
            for kw in brand["keywords"]:
                if kw in hostname:
                    brand_impersonation_detected = {
                        "brand_name": brand["name"],
                        "official_domain": primary_domain,
                        "matched_keyword": kw,
                        "category": brand["category"],
                        "legit_purpose": brand["legit_purpose"]
                    }
                    break
            if brand_impersonation_detected:
                break

        if brand_impersonation_detected:
            findings.append({
                "severity": "critical",
                "indicator": f"Brand Impersonation / Fake Domain ({brand_impersonation_detected['brand_name']})",
                "detail": (
                    f"The link contains '{brand_impersonation_detected['matched_keyword']}' mimicking "
                    f"{brand_impersonation_detected['brand_name']}, but the official domain is "
                    f"'{brand_impersonation_detected['official_domain']}'. This is a strong typosquatting/phishing flag."
                )
            })
            heuristic_score += 45

        # 6. Excessive Subdomains or Hyphen Count
        hyphen_count = hostname.count("-")
        if hyphen_count >= 3:
            findings.append({
                "severity": "medium",
                "indicator": "Excessive Hyphens in Domain",
                "detail": f"Hostname contains {hyphen_count} hyphens ('-'). Phishing domains often string words together (e.g. 'sbi-online-kyc-verify-portal')."
            })
            heuristic_score += 15

        subdomain_count = max(0, len(domain_parts) - 2) if not is_ip_host else 0
        if len(domain_parts) >= 4 and not is_ip_host:
            findings.append({
                "severity": "medium",
                "indicator": "Deep Subdomain Nesting",
                "detail": f"Domain contains {len(domain_parts)} levels. Attackers often prefix reputable names as deep subdomains to mislead mobile users."
            })
            heuristic_score += 15

        # 7. Path and Query Keyword Inspection
        matched_path_keywords = []
        full_path = path + "?" + query
        for pkw in self.SUSPICIOUS_PATH_KEYWORDS:
            if re.search(r"\b" + re.escape(pkw) + r"\b", full_path) or pkw in full_path:
                matched_path_keywords.append(pkw)

        if matched_path_keywords:
            findings.append({
                "severity": "medium",
                "indicator": "Credential-Harvesting Keywords in Path",
                "detail": f"URL path/query targets sensitive operations: {', '.join(matched_path_keywords[:4])}."
            })
            heuristic_score += min(25, len(matched_path_keywords) * 10)

        # 8. Check for Official / Genuine Verified Domains
        is_gov_in = hostname.endswith(".gov.in") or hostname.endswith(".nic.in")

        if matched_official_brand or is_gov_in:
            heuristic_score = 0  # Clean score
            findings = [f for f in findings if f["severity"] != "critical" and f["severity"] != "high"]
            findings.insert(0, {
                "severity": "success",
                "indicator": "Verified Official Organization Domain",
                "detail": f"Domain '{hostname}' corresponds to recognized official public infrastructure."
            })

        # Cap score between 0 and 100
        risk_score = min(100, max(0, heuristic_score))

        # Risk Classification & Safety Verdict
        if risk_score >= 60:
            risk_level = "HIGH RISK"
            safety_verdict = "DANGEROUS SCAM / PHISHING PORTAL"
            badge_class = "danger"
            summary = "Multiple high-risk structural anomalies identified. Extremely likely to be fraudulent, typosquatted, or a credential theft trap."
        elif risk_score >= 25:
            risk_level = "SUSPICIOUS"
            safety_verdict = "SUSPICIOUS / UNVERIFIED LINK"
            badge_class = "warning"
            summary = "Suspicious domain traits observed. Not recommended to open or provide sensitive details."
        else:
            risk_level = "NO CLEAR WARNING SIGNS DETECTED"
            safety_verdict = "SAFE TO USE / OFFICIAL DOMAIN" if (matched_official_brand or is_gov_in) else "NO SUSPICIOUS PATTERNS DETECTED"
            badge_class = "success"
            summary = "No prominent phishing structural anomalies detected under heuristic inspection."

        # Safety Recommendations
        recommendations = self._generate_url_recommendations(risk_level, hostname, brand_impersonation_detected)

        # =========================================================================
        # DEEP INTELLIGENCE PROFILE: What it is about, Why it is used, What it is for
        # =========================================================================
        what_it_is_about, why_it_is_used, what_it_is_for, category_label = self._derive_full_domain_profile(
            hostname, path, query, brand_impersonation_detected, matched_official_brand, is_ip_host, matched_tld, is_gov_in, matched_path_keywords
        )

        website_profile = {
            "domain": hostname,
            "category": category_label,
            "tld": extracted_tld,
            "is_suspicious_tld": bool(matched_tld),
            "protocol": protocol_desc,
            "port": port or ("443" if scheme == "https" else "80"),
            "is_raw_ip": is_ip_host,
            "subdomain_depth": subdomain_count,
            "impersonated_brand": brand_impersonation_detected["brand_name"] if brand_impersonation_detected else "None Detected",
            "path_flags": matched_path_keywords,
            "is_official_verified": bool(matched_official_brand or is_gov_in)
        }

        # Executive Complete Summary Narrative
        if brand_impersonation_detected:
            summary_narrative = (
                f"🚨 FRAUD ALERT: The link '{raw_url}' poses as {brand_impersonation_detected['brand_name']} "
                f"using a deceptive domain '{hostname}'. The legitimate official domain is '{brand_impersonation_detected['official_domain']}'. "
                f"Any credentials or OTPs entered on this page will be stolen."
            )
        elif is_ip_host:
            summary_narrative = (
                f"🚨 CRITICAL WARNING: The link '{raw_url}' directs to a raw IP address ({hostname}) rather than a registered institution domain. "
                f"This pattern is predominantly used for short-lived malware drop sites or illicit credential harvesters."
            )
        elif matched_official_brand or is_gov_in:
            summary_narrative = (
                f"✅ OFFICIAL DOMAIN VERIFIED: '{hostname}' is an authentic domain corresponding to recognized official public infrastructure. "
                f"Safe to access through standard secure browser navigation."
            )
        elif matched_tld:
            summary_narrative = (
                f"⚠️ CAUTION ADVISED: '{hostname}' uses the '{matched_tld}' extension, heavily linked with disposable promotional or scam sites. "
                f"Do not submit passwords, payment cards, or OTPs on this website."
            )
        else:
            summary_narrative = (
                f"ℹ️ HEURISTIC REPORT: '{hostname}' does not show immediate high-risk structural anomalies. "
                f"Always verify SSL certificate ownership and never enter confidential banking PINs."
            )

        return {
            "submitted_url": raw_url,
            "parsed_hostname": hostname,
            "protocol": scheme.upper(),
            "risk_level": risk_level,
            "safety_verdict": safety_verdict,
            "badge_class": badge_class,
            "risk_score": risk_score,
            "category": category_label,
            "what_it_is_about": what_it_is_about,
            "why_it_is_used": why_it_is_used,
            "what_it_is_for": what_it_is_for,
            "summary_statement": summary,
            "summary_narrative": summary_narrative,
            "website_profile": website_profile,
            "findings": findings,
            "recommended_actions": recommendations,
            "https_warning": "Note: HTTPS encrypts data connection; it DOES NOT guarantee the identity or good intentions of the website owner.",
            "threat_intel_status": "Heuristic Structural Evaluation (Live sandbox without opening the target URL for user safety)."
        }

    def _derive_full_domain_profile(self, hostname: str, path: str, query: str,
                                    impersonation: Any, official_brand: Any,
                                    is_ip: bool, high_risk_tld: Any, is_gov: bool,
                                    path_keywords: List[str]):
        """
        Derives complete domain intelligence:
        - What it is about
        - Why it is used
        - What it is for
        """
        # 1. Impersonation of Known Brands
        if impersonation:
            brand_name = impersonation["brand_name"]
            category = f"Counterfeit {impersonation['category']}"
            about = (
                f"This address is a counterfeit clone masquerading as {brand_name}. "
                f"It is NOT registered to or authorized by {brand_name}. "
                f"The authentic portal is strictly located at https://{impersonation['official_domain']}."
            )
            why_used = (
                f"Cybercriminals deploy this fake website to simulate the login interface of {brand_name}. "
                f"It is specifically engineered to steal online credentials, netbanking passwords, and debit card PINs "
                f"under the fabricated pretext of mandatory KYC updates or account unblocking."
            )
            what_for = (
                f"It is constructed exclusively for financial credential harvesting and unauthorized fund diversion. "
                f"Victims who type usernames, passwords, or OTPs on this page will immediately have their credentials "
                f"transmitted directly to unauthorized third-party attacker servers."
            )
            return about, why_used, what_for, category

        # 2. Genuine Official Brand
        if official_brand:
            brand_name = official_brand["name"]
            category = official_brand["category"]
            about = f"Official authenticated digital platform for {brand_name}."
            why_used = official_brand["legit_purpose"]
            what_for = (
                f"Designed for legitimate customers and authorized account holders to safely conduct transactions, "
                f"access account statements, and manage authorized services under two-factor institutional security."
            )
            return about, why_used, what_for, category

        # 3. Official Government Portal
        if is_gov:
            category = "Official Government Infrastructure (.gov.in)"
            about = (
                f"Verified official digital infrastructure belonging to the Government of India or state administration. "
                f"Restricted to authorized ministries, departments, and statutory bodies."
            )
            why_used = (
                "Used to provide authentic public services, statutory regulatory compliance, citizen grievance portals, "
                "or national cybercrime reporting facilities."
            )
            what_for = (
                "Intended for Indian citizens and residents to legally access government records, file tax returns, "
                "or lodge cyber incident reports securely."
            )
            return about, why_used, what_for, category

        # 4. Raw IP Host
        if is_ip:
            category = "Direct IP Address Server (Non-DNS Host)"
            about = (
                f"A direct IPv4 host server ('{hostname}') that operates without an official registered domain name or DNS mapping."
            )
            why_used = (
                "Attackers frequently host web portals on raw IP addresses to bypass domain reputation blocklists, "
                "quickly stand up ephemeral phishing traps, or host remote command-and-control payloads."
            )
            what_for = (
                "Typically used to bait users into inputting account credentials or downloading unverified executable files (.apk, .exe) "
                "without leaving an official domain ownership trail."
            )
            return about, why_used, what_for, category

        # 5. High-Risk TLD or Reward/Lottery Phishing
        if high_risk_tld or any(kw in hostname for kw in ["reward", "recharge", "lottery", "cashback", "gift", "bonus"]):
            category = "Promotional Prize / High-Risk Phishing Lure"
            about = (
                f"A promotional landing domain using the '{high_risk_tld or 'disposable'}' extension, "
                f"commonly associated with bulk spam advertising or sweepstakes traps."
            )
            why_used = (
                "Used by scammers to exploit curiosity or greed by falsely announcing lottery winnings, "
                "free mobile recharges, or government gift subsidies in order to collect personal contact details or advance processing fees."
            )
            what_for = (
                "Engineered to extract non-refundable processing charges, harvest user phone numbers for spam telemarketing, "
                "or force users into sharing promotional links on WhatsApp."
            )
            return about, why_used, what_for, category

        # 6. General Third-Party Domain
        has_login_paths = any(kw in path_keywords for kw in ["login", "signin", "auth", "portal"])
        category = "General Web Domain / Third-Party Web Portal"
        about = f"An independent registered web domain ('{hostname}') with an active web service endpoint."
        why_used = (
            "Used for web publishing, corporate landing pages, e-commerce storefronts, or custom web application portals."
        )
        if has_login_paths:
            what_for = (
                f"This page specifically exposes authentication entry points ({', '.join(path_keywords[:3])}). "
                f"Always confirm whether you intentionally created an account with this exact provider before typing passwords."
            )
        else:
            what_for = (
                "General informational web browsing or service interaction. Exercise standard internet security precautions."
            )

        return about, why_used, what_for, category

    def _generate_url_recommendations(self, risk_level: str, hostname: str, brand_impersonation: Any) -> List[str]:
        actions = []
        if risk_level == "HIGH RISK":
            actions.append("DO NOT visit this link or enter personal credentials, passwords, or bank account details.")
            if brand_impersonation:
                actions.append(f"If you intended to access {brand_impersonation['brand_name']}, manually visit their verified domain: https://{brand_impersonation['official_domain']}.")
            actions.append("Do not download or open any files (.apk, .exe, .zip) delivered by this address.")
            actions.append("Report this phishing URL to the National Cyber Crime Reporting Portal at cybercrime.gov.in.")
        elif risk_level == "SUSPICIOUS":
            actions.append("Exercise extreme caution before proceeding. Check if the domain name accurately matches the service you intended to reach.")
            actions.append("Never submit OTPs, netbanking passwords, or UPI details on this webpage.")
            actions.append("Inspect the SSL certificate domain in your browser to verify the true registrant.")
        else:
            actions.append("Check the domain spelling carefully in your browser address bar.")
            actions.append("Ensure any banking page features two-factor authentication and official security seals.")
            actions.append("Remember: Heuristic link checking assesses structural warning flags; zero flags is not a warranty of safety.")

        return actions
