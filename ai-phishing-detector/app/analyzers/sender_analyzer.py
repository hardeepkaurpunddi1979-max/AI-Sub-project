"""
Sender analysis module for phishing detection.

Analyzes sender email addresses for suspicious characteristics,
domain reputation indicators, and potential impersonation attempts.
"""

import re
from typing import Dict, List, Any, Optional
from app.core.logging import get_logger
from app.core.security import validate_email

logger = get_logger(__name__)


class SenderAnalyzer:
    """
    Analyzes sender email addresses for phishing-related features.

    Examines domain characteristics, lookalike patterns, and suspicious
    indicators in sender information.
    """

    # Free email providers that might be suspicious in certain contexts
    FREE_EMAIL_PROVIDERS = {
        "gmail.com",
        "yahoo.com",
        "hotmail.com",
        "outlook.com",
        "aol.com",
        "icloud.com",
        "mail.com",
        "protonmail.com",
        "yandex.com",
    }

    # Common organization domains for impersonation detection
    ORGANIZATION_DOMAINS = {
        "microsoft": ["microsoft.com", "office365.com", "outlook.com"],
        "apple": ["apple.com", "icloud.com", "me.com"],
        "google": ["google.com", "gmail.com", "youtube.com"],
        "amazon": ["amazon.com", "amazonaws.com"],
        "paypal": ["paypal.com", "paypal-inc.com"],
        "netflix": ["netflix.com"],
        "bank_generic": ["chase.com", "bofa.com", "wellsfargo.com", "citi.com"],
        "delivery": ["fedex.com", "ups.com", "dhl.com", "usps.com"],
    }

    # Suspicious character patterns
    SUSPICIOUS_PATTERNS = [
        r"[0-9]+-[0-9]+",  # Numbers separated by hyphens
        r"support[0-9]+",  # support followed by numbers
        r"service[0-9]+",  # service followed by numbers
    ]

    def __init__(self):
        """Initialize the sender analyzer."""
        pass

    def analyze(
        self, sender_email: Optional[str], context: Optional[str] = None
    ) -> Dict[str, Any]:
        """
        Analyze sender email for phishing indicators.

        Args:
            sender_email: The sender's email address
            context: Optional context about expected sender (e.g., "Microsoft")

        Returns:
            Dictionary containing analysis results with scores and detected features
        """
        if not sender_email or not isinstance(sender_email, str):
            return self._empty_result()

        if not validate_email(sender_email):
            return {
                "sender_email": sender_email,
                "is_valid": False,
                "email_risk_score": 50.0,
                "reasons": ["Invalid email format"],
            }

        sender_email = sender_email.lower().strip()

        # Extract components
        local_part, domain = self._extract_components(sender_email)

        # Analyze components
        domain_features = self._analyze_domain(domain)
        local_features = self._analyze_local_part(local_part)
        impersonation_features = self._check_impersonation(domain, context)

        # Calculate overall sender risk score
        sender_risk_score = self._calculate_sender_risk(
            domain_features, local_features, impersonation_features
        )

        return {
            "sender_email": sender_email,
            "is_valid": True,
            "local_part": local_part,
            "domain": domain,
            "domain_features": domain_features,
            "local_features": local_features,
            "impersonation_features": impersonation_features,
            "sender_risk_score": sender_risk_score,
        }

    def _extract_components(self, email: str) -> tuple:
        """Extract local part and domain from email."""
        if "@" not in email:
            return "", ""

        parts = email.rsplit("@", 1)
        return parts[0], parts[1]

    def _analyze_domain(self, domain: str) -> Dict[str, Any]:
        """Analyze domain characteristics."""
        if not domain:
            return {}

        # Check if it's a free email provider
        is_free_provider = domain in self.FREE_EMAIL_PROVIDERS

        # Count subdomains
        parts = domain.split(".")
        subdomain_count = len(parts) - 2 if len(parts) > 2 else 0

        # Check for suspicious TLD
        tld = f".{parts[-1]}" if parts else ""
        suspicious_tlds = {".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top"}
        is_suspicious_tld = tld.lower() in suspicious_tlds

        # Check for hyphens
        has_hyphens = "-" in domain

        # Check for numbers in domain
        has_numbers = bool(re.search(r"\d", domain))

        # Calculate domain entropy
        domain_entropy = self._calculate_entropy(domain)

        # Check for typosquatting patterns
        common_typos = {
            "micros0ft": "microsoft",
            "paypa1": "paypal",
            "g00gle": "google",
            "arnazon": "amazon",
            "netfl1x": "netflix",
        }
        is_typo = domain.lower() in common_typos

        return {
            "is_free_provider": is_free_provider,
            "subdomain_count": subdomain_count,
            "has_many_subdomains": subdomain_count >= 2,
            "is_suspicious_tld": is_suspicious_tld,
            "has_hyphens": has_hyphens,
            "has_numbers": has_numbers,
            "domain_entropy": round(domain_entropy, 3),
            "high_entropy": domain_entropy > 3.5,
            "is_typo_domain": is_typo,
        }

    def _analyze_local_part(self, local_part: str) -> Dict[str, Any]:
        """Analyze local part of email (before @)."""
        if not local_part:
            return {}

        # Check length
        is_very_long = len(local_part) > 30
        is_very_short = len(local_part) < 3

        # Check for suspicious patterns
        has_suspicious_pattern = any(
            re.search(pattern, local_part) for pattern in self.SUSPICIOUS_PATTERNS
        )

        # Check for generic/support-like names
        generic_names = [
            "support",
            "service",
            "admin",
            "info",
            "contact",
            "help",
            "security",
            "noreply",
            "no-reply",
        ]
        is_generic = any(name in local_part.lower() for name in generic_names)

        # Check for urgency words
        urgency_words = ["urgent", "alert", "notice", "warning", "immediate"]
        has_urgency = any(word in local_part.lower() for word in urgency_words)

        # Check for excessive special characters
        special_chars = sum(1 for c in local_part if c in "._-")
        excessive_special = special_chars > 4

        return {
            "length": len(local_part),
            "is_very_long": is_very_long,
            "is_very_short": is_very_short,
            "has_suspicious_pattern": has_suspicious_pattern,
            "is_generic": is_generic,
            "has_urgency_words": has_urgency,
            "special_char_count": special_chars,
            "excessive_special_chars": excessive_special,
        }

    def _check_impersonation(
        self, domain: str, context: Optional[str] = None
    ) -> Dict[str, Any]:
        """Check for potential impersonation of known organizations."""
        if not domain:
            return {}

        domain_lower = domain.lower()
        base_domain = ".".join(domain.split(".")[-2:]) if "." in domain else domain

        # Check against known organization domains
        potential_impersonations = []
        for org_name, org_domains in self.ORGANIZATION_DOMAINS.items():
            for org_domain in org_domains:
                # Exact match - not impersonation
                if base_domain == org_domain:
                    continue

                # Check for lookalikes
                if self._is_lookalike(base_domain, org_domain):
                    potential_impersonations.append(
                        {"organization": org_name, "target_domain": org_domain}
                    )

        # Check if context matches domain
        context_mismatch = False
        if context:
            context_lower = context.lower()
            # If context mentions an organization but domain doesn't match
            for org_name, org_domains in self.ORGANIZATION_DOMAINS.items():
                if org_name in context_lower:
                    if not any(org_domain in base_domain for org_domain in org_domains):
                        context_mismatch = True
                        break

        return {
            "potential_impersonations": potential_impersonations,
            "has_potential_impersonation": len(potential_impersonations) > 0,
            "context_mismatch": context_mismatch,
        }

    def _is_lookalike(self, domain1: str, domain2: str) -> bool:
        """
        Check if two domains are lookalikes (potential typosquatting).

        Args:
            domain1: First domain
            domain2: Second domain

        Returns:
            True if domains appear to be lookalikes
        """
        if not domain1 or not domain2:
            return False

        d1 = domain1.lower().replace(".", "")
        d2 = domain2.lower().replace(".", "")

        # Exact match
        if d1 == d2:
            return False  # Not a lookalike, it's the same

        # Check Levenshtein distance (simple implementation)
        distance = self._levenshtein_distance(d1, d2)

        # If very similar (distance <= 2) and similar length
        length_diff = abs(len(d1) - len(d2))
        if distance <= 2 and length_diff <= 1:
            return True

        # Check for common character substitutions
        substitutions = [
            ("0", "o"),
            ("1", "l"),
            ("1", "i"),
            ("3", "e"),
            ("5", "s"),
            ("7", "t"),
        ]

        for sub_from, sub_to in substitutions:
            modified_d1 = d1.replace(sub_from, sub_to)
            if modified_d1 == d2:
                return True

        return False

    def _levenshtein_distance(self, s1: str, s2: str) -> int:
        """Calculate Levenshtein distance between two strings."""
        if len(s1) < len(s2):
            return self._levenshtein_distance(s2, s1)

        if len(s2) == 0:
            return len(s1)

        previous_row = range(len(s2) + 1)
        for i, c1 in enumerate(s1):
            current_row = [i + 1]
            for j, c2 in enumerate(s2):
                insertions = previous_row[j + 1] + 1
                deletions = current_row[j] + 1
                substitutions = previous_row[j] + (c1 != c2)
                current_row.append(min(insertions, deletions, substitutions))
            previous_row = current_row

        return previous_row[-1]

    def _calculate_entropy(self, text: str) -> float:
        """Calculate Shannon entropy of a string."""
        import math

        if not text:
            return 0.0

        freq = {}
        for char in text:
            freq[char] = freq.get(char, 0) + 1

        length = len(text)
        entropy = 0.0
        for count in freq.values():
            probability = count / length
            if probability > 0:
                entropy -= probability * math.log2(probability)

        return entropy

    def _calculate_sender_risk(
        self,
        domain_features: Dict,
        local_features: Dict,
        impersonation_features: Dict,
    ) -> float:
        """
        Calculate overall sender risk score.

        Args:
            domain_features: Domain analysis results
            local_features: Local part analysis results
            impersonation_features: Impersonation check results

        Returns:
            Overall sender risk score (0-100)
        """
        risk_factors = []
        weights = []

        # Domain factors
        if domain_features.get("is_suspicious_tld"):
            risk_factors.append(0.8)
            weights.append(0.20)
        if domain_features.get("high_entropy"):
            risk_factors.append(0.6)
            weights.append(0.15)
        if domain_features.get("is_typo_domain"):
            risk_factors.append(0.9)
            weights.append(0.25)
        if domain_features.get("has_hyphens"):
            risk_factors.append(0.4)
            weights.append(0.10)

        # Local part factors
        if local_features.get("has_suspicious_pattern"):
            risk_factors.append(0.7)
            weights.append(0.15)
        if local_features.get("has_urgency_words"):
            risk_factors.append(0.6)
            weights.append(0.10)

        # Impersonation factors (highest weight)
        if impersonation_features.get("has_potential_impersonation"):
            risk_factors.append(0.95)
            weights.append(0.30)
        if impersonation_features.get("context_mismatch"):
            risk_factors.append(0.7)
            weights.append(0.20)

        # Calculate weighted average
        if not risk_factors or not weights:
            return 0.0

        total_weight = sum(weights)
        if total_weight == 0:
            return 0.0

        weighted_sum = sum(
            factor * weight for factor, weight in zip(risk_factors, weights)
        )

        return round((weighted_sum / total_weight) * 100, 2)

    def _empty_result(self) -> Dict[str, Any]:
        """Return empty result structure for invalid input."""
        return {
            "sender_email": "",
            "is_valid": False,
            "local_part": "",
            "domain": "",
            "domain_features": {},
            "local_features": {},
            "impersonation_features": {},
            "sender_risk_score": 0.0,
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
        domain_features = analysis_result.get("domain_features", {})
        local_features = analysis_result.get("local_features", {})
        impersonation_features = analysis_result.get("impersonation_features", {})

        if impersonation_features.get("has_potential_impersonation"):
            reasons.append(
                {
                    "category": "impersonation",
                    "severity": "high",
                    "message": "The sender domain appears to impersonate a known organization.",
                }
            )

        if impersonation_features.get("context_mismatch"):
            reasons.append(
                {
                    "category": "impersonation",
                    "severity": "medium",
                    "message": "The sender domain does not match the expected organization.",
                }
            )

        if domain_features.get("is_typo_domain"):
            reasons.append(
                {
                    "category": "suspicious_sender",
                    "severity": "high",
                    "message": "The sender domain contains common typosquatting patterns.",
                }
            )

        if domain_features.get("is_suspicious_tld"):
            reasons.append(
                {
                    "category": "suspicious_sender",
                    "severity": "medium",
                    "message": "The sender uses a top-level domain commonly associated with suspicious activity.",
                }
            )

        if local_features.get("has_urgency_words"):
            reasons.append(
                {
                    "category": "urgency",
                    "severity": "medium",
                    "message": "The sender address contains urgency-inducing words.",
                }
            )

        if local_features.get("has_suspicious_pattern"):
            reasons.append(
                {
                    "category": "suspicious_sender",
                    "severity": "medium",
                    "message": "The sender address contains suspicious character patterns.",
                }
            )

        return reasons
