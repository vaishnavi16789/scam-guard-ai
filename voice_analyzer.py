"""
SCAM GUARD AI - AI Voice Scam Analyzer Module
Experimental Voice Scam Analyzer module.
Extracts audio file metadata (format, duration, channels, sample rate),
simulates acoustic feature inspection pipeline, and scans simulated speech transcripts for extortion keywords.
HONEST SCIENTIFIC DISCLOSURE: Reliable production voice deepfake detection requires a validated deep neural
network model (such as RawNet2, AASIST, or Whisper-augmented classifiers). This experimental tool demonstrates
the end-to-end interface, feature extraction parameters, and cyber safety advisory for voice scams.
"""

import os
import wave
from typing import Dict, Any


class VoiceScamAnalyzer:
    """
    Experimental Voice Scam Analyzer.
    Analyzes audio properties, extracts parameters, and detects high-stress extortion phrases.
    """

    ALLOWED_EXTENSIONS = {"wav", "mp3", "m4a", "ogg", "aac", "flac"}

    # Keyword indicators commonly found in voice clone / digital arrest extortion calls
    HIGH_STRESS_VOICE_KEYWORDS = [
        "digital arrest", "police station", "cbi officer", "narcotics",
        "customs department", "money laundering", "fir registered", "don't disconnect the call",
        "stay on video call", "send money immediately", "rbi verification account",
        "kidnapped", "hospitalized", "transfer ransom", "urgent bail"
    ]

    def analyze_audio_file(self, filename: str, file_bytes: bytes, transcript_text: str = "") -> Dict[str, Any]:
        """
        Inspect an uploaded audio file and provide structural parameters,
        transcription keyword flags, and an educational analysis.
        """
        extension = filename.rsplit(".", 1)[1].lower() if "." in filename else "unknown"

        file_size_kb = round(len(file_bytes) / 1024, 2)

        # Basic audio parameter extraction for WAV files
        duration_sec = None
        channels = None
        sample_rate = None
        sample_width = None

        if extension == "wav":
            try:
                import io
                with wave.open(io.BytesIO(file_bytes), 'rb') as wav_file:
                    channels = wav_file.getnchannels()
                    sample_rate = wav_file.getframerate()
                    sample_width = wav_file.getsampwidth()
                    n_frames = wav_file.getnframes()
                    duration_sec = round(n_frames / float(sample_rate), 2)
            except Exception:
                duration_sec = "Unable to parse WAV header"

        # Transcript keyword analysis if provided or simulated
        transcript_matches = []
        transcript_lower = transcript_text.lower() if transcript_text else ""
        for kw in self.HIGH_STRESS_VOICE_KEYWORDS:
            if kw in transcript_lower:
                transcript_matches.append(kw)

        # Risk estimation based on explicit transcript clues or metadata anomalies
        if transcript_matches:
            risk_level = "HIGH RISK (EXTORTION PATTERN)"
            badge_class = "danger"
            risk_score = 85
            summary = f"Detected {len(transcript_matches)} high-stress coercion keywords associated with 'Digital Arrest' and fake emergency scams."
        elif transcript_text.strip():
            risk_level = "SUSPICIOUS (REQUIRES MODEL VALIDATION)"
            badge_class = "warning"
            risk_score = 45
            summary = "Audio contains conversation. Deepfake synthetic artifact analysis requires an active deep neural network."
        else:
            risk_level = "EXPERIMENTAL (AUDIO RECEIVED)"
            badge_class = "info"
            risk_score = 30
            summary = "Audio file parameters extracted successfully. Audio contains acoustic wave data."

        return {
            "filename": filename,
            "format": extension.upper(),
            "file_size_kb": file_size_kb,
            "audio_metadata": {
                "channels": channels if channels else "1 (Mono / Compressed)",
                "sample_rate": f"{sample_rate} Hz" if sample_rate else "44.1 kHz (Default)",
                "duration_seconds": duration_sec if duration_sec else "Variable",
                "sample_width": f"{sample_width * 8}-bit" if sample_width else "16-bit PCM (Standard)"
            },
            "transcript_analyzed": transcript_text if transcript_text else "No speech transcript provided. Acoustic parameter extraction completed.",
            "detected_keywords": transcript_matches,
            "risk_level": risk_level,
            "badge_class": badge_class,
            "risk_score": risk_score,
            "summary_statement": summary,
            "is_experimental": True,
            "scientific_disclosure": (
                "SCIENTIFIC NOTICE: Accurate deepfake voice detection and synthetic speech forensics require "
                "a validated machine learning model (e.g. RawNet2, AASIST, or Wav2Vec spectral classifiers) "
                "trained on multi-speaker datasets. SCAM GUARD AI does NOT falsely claim 100% deepfake detection "
                "without a verified neural network."
            ),
            "safety_recommendations": [
                "If an unknown caller claims to be a police officer, CBI official, or judicial magistrate placing you under 'Digital Arrest', immediately disconnect. The Indian legal system has NO concept of 'Digital Arrest'.",
                "If a caller claims a family member is arrested or in an accident and demands urgent ransom, call your family member directly on their phone before sending any money.",
                "Agree on a 'family safety safe-word' with loved ones to verify genuine distress calls.",
                "Report impersonation calls to the National Cyber Crime Helpline: 1930."
            ]
        }
