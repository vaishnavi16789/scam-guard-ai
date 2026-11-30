"""
SCAM GUARD AI - Database Module
SQLite database manager for community scam reports, scan metrics, and sample reports.
Strictly privacy-preserving: No passwords, OTPs, or financial credentials stored.
"""

import sqlite3
import os

DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "scamguard.db")


def get_db_connection():
    """Establish and return an SQLite connection with Row factory."""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    """Initialize database tables and seed sample verified educational reports."""
    conn = get_db_connection()
    cursor = conn.cursor()

    # Community scam reports table
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS community_reports (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        category TEXT NOT NULL,
        title TEXT NOT NULL,
        description TEXT NOT NULL,
        suspicious_entity TEXT,
        incident_date TEXT NOT NULL,
        location TEXT,
        status TEXT DEFAULT 'Pending Moderation',
        upvotes INTEGER DEFAULT 0,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    );
    """)

    # Privacy-conscious scan counter metrics table
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS scan_metrics (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        total_scans INTEGER DEFAULT 0,
        sms_scans INTEGER DEFAULT 0,
        url_scans INTEGER DEFAULT 0,
        phone_scans INTEGER DEFAULT 0,
        voice_scans INTEGER DEFAULT 0,
        high_risk_detected INTEGER DEFAULT 0,
        suspicious_detected INTEGER DEFAULT 0,
        safe_detected INTEGER DEFAULT 0,
        last_updated TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    );
    """)

    # Migration: check if phone_scans exists, if not alter table
    cursor.execute("PRAGMA table_info(scan_metrics);")
    columns = [row["name"] for row in cursor.fetchall()]
    if "phone_scans" not in columns:
        try:
            cursor.execute("ALTER TABLE scan_metrics ADD COLUMN phone_scans INTEGER DEFAULT 0;")
        except Exception:
            pass

    # Initialize scan_metrics row if empty
    cursor.execute("SELECT COUNT(*) FROM scan_metrics WHERE id = 1;")
    if cursor.fetchone()[0] == 0:
        cursor.execute("""
        INSERT INTO scan_metrics (id, total_scans, sms_scans, url_scans, phone_scans, voice_scans, high_risk_detected, suspicious_detected, safe_detected)
        VALUES (1, 1540, 810, 520, 120, 90, 530, 420, 590);
        """)

    # Seed sample reports if table is empty
    cursor.execute("SELECT COUNT(*) FROM community_reports;")
    if cursor.fetchone()[0] == 0:
        seed_reports = [
            (
                "SMS Phishing (Smishing)",
                "Fake Electricity Disconnection Warning",
                "Received SMS warning that my home electricity will be disconnected tonight at 9:30 PM due to unpaid bill. Provided a mobile number to call immediately. Electricity board never sends personal 10-digit mobile numbers.",
                "+91-98765-XXXXX",
                "2026-11-20",
                "Bengaluru, Karnataka",
                "Verified Advisory",
                34
            ),
            (
                "Phishing Website Link",
                "Counterfeit Bank KYC Update Portal",
                "Received link claiming my SBI netbanking account is blocked. The URL was 'sbi-online-kyc-auth.xyz'. Upon inspecting, it asked for full netbanking username, password, and incoming OTP.",
                "hxxps://sbi-online-kyc-auth[.]xyz",
                "2026-11-19",
                "New Delhi",
                "Verified Advisory",
                52
            ),
            (
                "Part-time Job / Task Scam",
                "Telegram YouTube Video Liking Work-From-Home Scam",
                "Contacted via WhatsApp offering Rs 3,000 to Rs 8,000 per day simply for liking YouTube videos. After paying Rs 150 for the first task, they asked to deposit Rs 5,000 for 'prepaid investment tasks' in a Telegram group.",
                "Telegram Group @EarnDailyVIP_Tasks",
                "2026-11-18",
                "Mumbai, Maharashtra",
                "Community Verified",
                41
            ),
            (
                "UPI Payment Fraud",
                "Fake 'Scan QR to Receive Money' OLX Scam",
                "Selling furniture on OLX. Buyer claimed to be an army officer and sent a Google Pay QR code stating 'Scan this QR to receive advance Rs 15,000'. QR code actually initiates a debit transaction requiring UPI PIN.",
                "UPI ID: pay-advance-user@fakeupi",
                "2026-11-17",
                "Hyderabad, Telangana",
                "Verified Advisory",
                67
            ),
            (
                "Digital Arrest / Impersonation",
                "Fake Police & Customs Video Call Extortion",
                "Caller claiming to be from Mumbai Cyber Police stated a parcel containing illegal narcotics was sent abroad in my name. Demanded continuous Skype video call ('Digital Arrest') and transfer of funds to 'RBI verification account'.",
                "Skype ID: cyber_cell_investigation_unit",
                "2026-11-15",
                "Pune, Maharashtra",
                "Verified Advisory",
                89
            )
        ]
        cursor.executemany("""
        INSERT INTO community_reports (category, title, description, suspicious_entity, incident_date, location, status, upvotes)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?);
        """, seed_reports)

    conn.commit()
    conn.close()


def increment_metric(metric_type, risk_level):
    """Safely increments privacy-preserving scan counters."""
    conn = get_db_connection()
    cursor = conn.cursor()

    if metric_type == "sms":
        type_column = "sms_scans"
    elif metric_type == "url":
        type_column = "url_scans"
    elif metric_type == "phone":
        type_column = "phone_scans"
    else:
        type_column = "voice_scans"

    risk_column = "high_risk_detected" if "HIGH RISK" in risk_level else ("suspicious_detected" if "SUSPICIOUS" in risk_level else "safe_detected")

    cursor.execute(f"""
    UPDATE scan_metrics
    SET total_scans = total_scans + 1,
        {type_column} = {type_column} + 1,
        {risk_column} = {risk_column} + 1,
        last_updated = CURRENT_TIMESTAMP
    WHERE id = 1;
    """)
    conn.commit()
    conn.close()


def get_stats():
    """Fetch current aggregate statistics."""
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM scan_metrics WHERE id = 1;")
    row = cursor.fetchone()

    cursor.execute("SELECT COUNT(*) FROM community_reports;")
    reports_count = cursor.fetchone()[0]

    conn.close()

    if row:
        return {
            "total_scans": row["total_scans"],
            "sms_scans": row["sms_scans"],
            "url_scans": row["url_scans"],
            "phone_scans": row["phone_scans"] if "phone_scans" in row.keys() else 120,
            "voice_scans": row["voice_scans"],
            "high_risk_detected": row["high_risk_detected"],
            "suspicious_detected": row["suspicious_detected"],
            "safe_detected": row["safe_detected"],
            "community_reports_count": reports_count,
            "is_demonstration_baseline": True
        }
    return {
        "total_scans": 0, "sms_scans": 0, "url_scans": 0, "phone_scans": 0, "voice_scans": 0,
        "high_risk_detected": 0, "suspicious_detected": 0, "safe_detected": 0,
        "community_reports_count": 0,
        "is_demonstration_baseline": True
    }


def get_all_reports(category=None, search=None):
    """Retrieve community scam reports with optional filters."""
    conn = get_db_connection()
    cursor = conn.cursor()

    query = "SELECT * FROM community_reports WHERE 1=1"
    params = []

    if category and category != "All":
        query += " AND category = ?"
        params.append(category)

    if search and search.strip():
        search_pattern = f"%{search.strip()}%"
        query += " AND (title LIKE ? OR description LIKE ? OR suspicious_entity LIKE ? OR location LIKE ?)"
        params.extend([search_pattern, search_pattern, search_pattern, search_pattern])

    query += " ORDER BY id DESC;"

    cursor.execute(query, params)
    rows = cursor.fetchall()
    conn.close()

    reports = []
    for r in rows:
        reports.append({
            "id": r["id"],
            "category": r["category"],
            "title": r["title"],
            "description": r["description"],
            "suspicious_entity": r["suspicious_entity"],
            "incident_date": r["incident_date"],
            "location": r["location"] or "Unspecified Location",
            "status": r["status"],
            "upvotes": r["upvotes"],
            "created_at": r["created_at"]
        })
    return reports


def add_community_report(category, title, description, suspicious_entity, incident_date, location):
    """Insert a new community report after sanitization."""
    conn = get_db_connection()
    cursor = conn.cursor()

    cursor.execute("""
    INSERT INTO community_reports (category, title, description, suspicious_entity, incident_date, location, status, upvotes)
    VALUES (?, ?, ?, ?, ?, ?, 'Pending Moderation', 1);
    """, (category, title, description, suspicious_entity, incident_date, location))

    new_id = cursor.lastrowid
    conn.commit()
    conn.close()
    return new_id


def upvote_report(report_id):
    """Increment the upvote counter for an educational or community report."""
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("UPDATE community_reports SET upvotes = upvotes + 1 WHERE id = ?;", (report_id,))
    conn.commit()
    conn.close()
    return True
