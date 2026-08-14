"""
Text analysis module for phishing detection.

Analyzes text content for phishing indicators including urgency,
credential requests, financial pressure, and impersonation attempts.
"""

import re
from typing import Dict, List, Any
from app.core.logging import get_logger

logger = get_logger(__name__)


class TextAnalyzer:
    """
    Analyzes text content for phishing-related features.

    Detects various linguistic patterns commonly found in phishing attempts.
    """

    # Urgency indicators with severity weights
    URGENCY_PATTERNS = {
        "immediate": (r"\b(immediately|urgent|urgently|asap|right now)\b", 0.8),
        "deadline": (r"\b(within\s+\d+\s*(hours?|days?)|deadline|expire|expires)\b", 0.7),
        "threat": (r"\b(account\s+(will\s+be\s+)?(closed|suspended|terminated)|lose\s+access)\b", 0.9),
        "action_required": (r"\b(act\s+now|take\s+action|verify\s+now|confirm\s+now)\b", 0.7),
        "limited_time": (r"\b(limited\s+time|last\s+chance|final\s+notice|ending\s+soon)\b", 0.6),
    }

    # Credential request patterns
    CREDENTIAL_PATTERNS = {
        "password": (r"\b(password|passwd|pwd|passcode)\b", 0.9),
        "login": (r"\b(login|log\s*in|sign\s*in|credentials)\b", 0.7),
        "otp": (r"\b(otp|one[- ]?time\s+(code|password)|verification\s+code|2fa)\b", 0.95),
        "banking": (r"\b(bank\s+account|routing\s+number|account\s+number|credit\s+card)\b", 0.85),
        "personal_info": (r"\b(ssn|social\s+security|date\s+of\s+birth|driver'?s?\s+license)\b", 0.9),
        "payment": (r"\b(payment\s+info|billing\s+information|update\s+payment)\b", 0.8),
    }

    # Financial pressure patterns
    FINANCIAL_PATTERNS = {
        "money_transfer": (r"\b(money\s+transfer|wire\s+transfer|send\s+money)\b", 0.8),
        "refund": (r"\b(refund|reimbursement|compensation)\b", 0.6),
        "invoice": (r"\b(invoice|payment\s+due|overdue|outstanding\s+balance)\b", 0.7),
        "prize": (r"\b(won|winner|lottery|prize|claim\s+your)\b", 0.75),
        "investment": (r"\b(investment|crypto|bitcoin|returns|profit)\b", 0.7),
    }

    # Impersonation patterns - organizations commonly spoofed
    IMPERSONATION_PATTERNS = {
        "bank": (r"\b(bank|banking|credit\s+union|financial\s+institution)\b", 0.7),
        "tech_company": (r"\b(microsoft|apple|google|amazon|paypal|netflix)\b", 0.6),
        "delivery": (r"\b(fedex|ups|dhl|usps|delivery|package|shipment)\b", 0.65),
        "government": (r"\b(irs|tax|government|social\s+security|dmv|passport)\b", 0.8),
        "employer": (r"\b(hr|human\s+resources|payroll|it\s+department|ceo|executive)\b", 0.7),
        "support": (r"\b(customer\s+support|tech\s+support|help\s+desk|service\s+team)\b", 0.5),
    }

    # Suspicious greeting patterns
    GREETING_PATTERNS = {
        "generic": (r"\b(dear\s+(customer|user|member|sir|madam)|hello\s+(there)?)\b", 0.5),
        "no_name": (r"^(?!.*\b(your|you'r)\b).*$", 0.3),  # No personalization
    }

    def __init__(self):
        """Initialize the text analyzer."""
        self._compile_patterns()

    def _compile_patterns(self):
        """Pre-compile regex patterns for performance."""
        self.compiled_urgency = {
            name: (re.compile(pattern, re.IGNORECASE), weight)
            for name, (pattern, weight) in self.URGENCY_PATTERNS.items()
        }
        self.compiled_credentials = {
            name: (re.compile(pattern, re.IGNORECASE), weight)
            for name, (pattern, weight) in self.CREDENTIAL_PATTERNS.items()
        }
        self.compiled_financial = {
            name: (re.compile(pattern, re.IGNORECASE), weight)
            for name, (pattern, weight) in self.FINANCIAL_PATTERNS.items()
        }
        self.compiled_impersonation = {
            name: (re.compile(pattern, re.IGNORECASE), weight)
            for name, (pattern, weight) in self.IMPERSONATION_PATTERNS.items()
        }

    def analyze(self, text: str) -> Dict[str, Any]:
        """
        Analyze text content for phishing indicators.

        Args:
            text: The text content to analyze

        Returns:
            Dictionary containing analysis results with scores and detected patterns
        """
        if not text or not isinstance(text, str):
            return self._empty_result()

        # Clean text for analysis
        clean_text = text.strip()

        # Calculate scores for each category
        urgency_result = self._analyze_patterns(clean_text, self.compiled_urgency)
        credential_result = self._analyze_patterns(clean_text, self.compiled_credentials)
        financial_result = self._analyze_patterns(clean_text, self.compiled_financial)
        impersonation_result = self._analyze_patterns(
            clean_text, self.compiled_impersonation
        )

        # Calculate overall text risk score
        text_risk_score = self._calculate_text_risk(
            urgency_result, credential_result, financial_result, impersonation_result
        )

        return {
            "urgency_score": urgency_result["score"],
            "urgency_detected": urgency_result["detected"],
            "urgency_patterns": urgency_result["patterns"],
            "credential_request_score": credential_result["score"],
            "credential_request_detected": credential_result["detected"],
            "credential_patterns": credential_result["patterns"],
            "financial_pressure_score": financial_result["score"],
            "financial_pressure_detected": financial_result["detected"],
            "financial_patterns": financial_result["patterns"],
            "impersonation_score": impersonation_result["score"],
            "impersonation_detected": impersonation_result["detected"],
            "impersonation_patterns": impersonation_result["patterns"],
            "text_risk_score": text_risk_score,
        }

    def _analyze_patterns(
        self, text: str, compiled_patterns: Dict[str, tuple]
    ) -> Dict[str, Any]:
        """
        Analyze text against a set of compiled patterns.

        Args:
            text: Text to analyze
            compiled_patterns: Dictionary of compiled regex patterns with weights

        Returns:
            Dictionary with score, detection flag, and matched patterns
        """
        detected_patterns = []
        total_weight = 0.0
        max_possible_weight = sum(
            weight for _, (_, weight) in compiled_patterns.items()
        )

        for name, (pattern, weight) in compiled_patterns.items():
            matches = pattern.findall(text)
            if matches:
                detected_patterns.append(
                    {"category": name, "matches": len(matches), "weight": weight}
                )
                total_weight += weight * min(len(matches), 3)  # Cap at 3 matches

        # Normalize score to 0-1 range
        if max_possible_weight > 0:
            score = min(1.0, total_weight / max_possible_weight)
        else:
            score = 0.0

        return {
            "score": round(score, 3),
            "detected": len(detected_patterns) > 0,
            "patterns": detected_patterns,
        }

    def _calculate_text_risk(
        self,
        urgency: Dict,
        credentials: Dict,
        financial: Dict,
        impersonation: Dict,
    ) -> float:
        """
        Calculate overall text risk score from component scores.

        Args:
            urgency: Urgency analysis result
            credentials: Credential request analysis result
            financial: Financial pressure analysis result
            impersonation: Impersonation analysis result

        Returns:
            Overall text risk score (0-100)
        """
        # Weight different factors based on their importance
        weights = {
            "urgency": 0.20,
            "credentials": 0.35,  # Highest weight - direct credential requests are very suspicious
            "financial": 0.25,
            "impersonation": 0.20,
        }

        weighted_score = (
            urgency["score"] * weights["urgency"]
            + credentials["score"] * weights["credentials"]
            + financial["score"] * weights["financial"]
            + impersonation["score"] * weights["impersonation"]
        )

        return round(weighted_score * 100, 2)

    def _empty_result(self) -> Dict[str, Any]:
        """Return empty result structure for invalid input."""
        return {
            "urgency_score": 0.0,
            "urgency_detected": False,
            "urgency_patterns": [],
            "credential_request_score": 0.0,
            "credential_request_detected": False,
            "credential_patterns": [],
            "financial_pressure_score": 0.0,
            "financial_pressure_detected": False,
            "financial_patterns": [],
            "impersonation_score": 0.0,
            "impersonation_detected": False,
            "impersonation_patterns": [],
            "text_risk_score": 0.0,
        }

    def get_reasons(self, analysis_result: Dict[str, Any]) -> List[Dict[str, str]]:
        """
        Generate human-readable reasons from analysis results.

        Args:
            analysis_result: Result from analyze() method

        Returns:
            List of reason dictionaries with category, severity, and message
        """
        reasons = []

        if analysis_result.get("credential_request_detected"):
            reasons.append(
                {
                    "category": "credential_request",
                    "severity": "high",
                    "message": "The message asks the recipient to provide sensitive credentials or personal information.",
                }
            )

        if analysis_result.get("urgency_detected"):
            severity = (
                "high"
                if analysis_result.get("urgency_score", 0) > 0.7
                else "medium"
            )
            reasons.append(
                {
                    "category": "urgency",
                    "severity": severity,
                    "message": "The message uses urgent language to pressure the recipient into quick action.",
                }
            )

        if analysis_result.get("financial_pressure_detected"):
            reasons.append(
                {
                    "category": "financial_pressure",
                    "severity": "medium",
                    "message": "The message contains language related to financial transactions or monetary incentives.",
                }
            )

        if analysis_result.get("impersonation_detected"):
            reasons.append(
                {
                    "category": "impersonation",
                    "severity": "medium",
                    "message": "The message appears to impersonate a trusted organization or service.",
                }
            )

        return reasons
