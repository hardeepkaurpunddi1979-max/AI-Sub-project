"""
Feature extraction module for phishing detection.

Combines features from all analyzers into a unified feature vector
suitable for machine learning classification.
"""

from typing import Dict, List, Any, Optional
import numpy as np
from app.analyzers.text_analyzer import TextAnalyzer
from app.analyzers.url_analyzer import URLAnalyzer
from app.analyzers.sender_analyzer import SenderAnalyzer
from app.core.logging import get_logger

logger = get_logger(__name__)


class FeatureExtractor:
    """
    Extracts and combines features from multiple analyzers.

    Provides a unified interface for feature extraction that can be used
    by the ML classifier or the hybrid scoring system.
    """

    # Feature names for the combined feature vector
    FEATURE_NAMES = [
        # Text features (6)
        "urgency_score",
        "credential_request_score",
        "financial_pressure_score",
        "impersonation_score",
        "text_risk_score",
        "text_length",
        # URL features (8)
        "url_risk_score",
        "url_is_ip",
        "url_has_misleading_subdomain",
        "url_has_suspicious_tld",
        "url_has_punycode",
        "url_has_login_path",
        "url_has_redirect_param",
        "url_count",
        # Sender features (5)
        "sender_risk_score",
        "sender_is_typo",
        "sender_has_impersonation",
        "sender_context_mismatch",
        "sender_is_free_provider",
    ]

    def __init__(self):
        """Initialize the feature extractor with analyzers."""
        self.text_analyzer = TextAnalyzer()
        self.url_analyzer = URLAnalyzer()
        self.sender_analyzer = SenderAnalyzer()

    def extract_features(
        self,
        content: str,
        urls: Optional[List[str]] = None,
        sender_email: Optional[str] = None,
        sender_context: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Extract all features from the input content.

        Args:
            content: The text content to analyze
            urls: Optional list of URLs found in content
            sender_email: Optional sender email address
            sender_context: Optional context about expected sender

        Returns:
            Dictionary containing all extracted features and analysis results
        """
        # Run all analyzers
        text_analysis = self.text_analyzer.analyze(content)

        # Analyze URLs
        url_analyses = []
        if urls:
            for url in urls[:10]:  # Limit to 10 URLs
                url_analysis = self.url_analyzer.analyze(url)
                url_analyses.append(url_analysis)

        # Analyze sender
        sender_analysis = self.sender_analyzer.analyze(sender_email, sender_context)

        # Combine URL features
        url_features = self._combine_url_features(url_analyses)

        # Build complete feature set
        features = {
            # Text features
            "urgency_score": text_analysis.get("urgency_score", 0.0),
            "credential_request_score": text_analysis.get(
                "credential_request_score", 0.0
            ),
            "financial_pressure_score": text_analysis.get(
                "financial_pressure_score", 0.0
            ),
            "impersonation_score": text_analysis.get("impersonation_score", 0.0),
            "text_risk_score": text_analysis.get("text_risk_score", 0.0) / 100.0,
            "text_length": len(content) if content else 0,
            # URL features
            "url_risk_score": url_features["max_risk_score"],
            "url_is_ip": url_features["has_ip_address"],
            "url_has_misleading_subdomain": url_features["has_misleading_subdomain"],
            "url_has_suspicious_tld": url_features["has_suspicious_tld"],
            "url_has_punycode": url_features["has_punycode"],
            "url_has_login_path": url_features["has_login_path"],
            "url_has_redirect_param": url_features["has_redirect_param"],
            "url_count": len(urls) if urls else 0,
            # Sender features
            "sender_risk_score": sender_analysis.get("sender_risk_score", 0.0) / 100.0,
            "sender_is_typo": sender_analysis.get("domain_features", {}).get(
                "is_typo_domain", False
            ),
            "sender_has_impersonation": sender_analysis.get(
                "impersonation_features", {}
            ).get("has_potential_impersonation", False),
            "sender_context_mismatch": sender_analysis.get(
                "impersonation_features", {}
            ).get("context_mismatch", False),
            "sender_is_free_provider": sender_analysis.get("domain_features", {}).get(
                "is_free_provider", False
            ),
        }

        return {
            "features": features,
            "text_analysis": text_analysis,
            "url_analyses": url_analyses,
            "sender_analysis": sender_analysis,
            "feature_vector": self._to_vector(features),
        }

    def _combine_url_features(self, url_analyses: List[Dict]) -> Dict[str, Any]:
        """
        Combine features from multiple URL analyses.

        Args:
            url_analyses: List of URL analysis results

        Returns:
            Combined URL features
        """
        if not url_analyses:
            return {
                "max_risk_score": 0.0,
                "has_ip_address": False,
                "has_misleading_subdomain": False,
                "has_suspicious_tld": False,
                "has_punycode": False,
                "has_login_path": False,
                "has_redirect_param": False,
            }

        # Take maximum risk score and any detected suspicious features
        max_risk = max(
            (a.get("url_risk_score", 0) for a in url_analyses), default=0.0
        )

        has_ip = any(
            a.get("domain_features", {}).get("is_ip_address", False)
            for a in url_analyses
        )
        has_misleading = any(
            a.get("domain_features", {}).get("has_misleading_subdomain", False)
            for a in url_analyses
        )
        has_suspicious_tld = any(
            a.get("domain_features", {}).get("is_suspicious_tld", False)
            for a in url_analyses
        )
        has_punycode = any(
            a.get("domain_features", {}).get("has_punycode", False)
            for a in url_analyses
        )
        has_login = any(
            a.get("content_features", {}).get("has_login_path", False)
            for a in url_analyses
        )
        has_redirect = any(
            a.get("content_features", {}).get("has_redirect_param", False)
            for a in url_analyses
        )

        return {
            "max_risk_score": max_risk / 100.0,  # Normalize to 0-1
            "has_ip_address": has_ip,
            "has_misleading_subdomain": has_misleading,
            "has_suspicious_tld": has_suspicious_tld,
            "has_punycode": has_punycode,
            "has_login_path": has_login,
            "has_redirect_param": has_redirect,
        }

    def _to_vector(self, features: Dict[str, Any]) -> np.ndarray:
        """
        Convert feature dictionary to numpy array.

        Args:
            features: Feature dictionary

        Returns:
            Numpy array of feature values
        """
        vector = []
        for name in self.FEATURE_NAMES:
            value = features.get(name, 0)
            # Convert boolean to numeric
            if isinstance(value, bool):
                value = 1.0 if value else 0.0
            vector.append(float(value))

        return np.array(vector, dtype=np.float32)

    def get_feature_names(self) -> List[str]:
        """Get the list of feature names."""
        return self.FEATURE_NAMES.copy()

    def get_feature_count(self) -> int:
        """Get the number of features."""
        return len(self.FEATURE_NAMES)

    def get_reasons(
        self,
        text_analysis: Dict,
        url_analyses: List[Dict],
        sender_analysis: Dict,
    ) -> List[Dict[str, str]]:
        """
        Get human-readable reasons from all analyses.

        Args:
            text_analysis: Text analysis result
            url_analyses: List of URL analysis results
            sender_analysis: Sender analysis result

        Returns:
            Combined list of reasons from all analyzers
        """
        reasons = []

        # Get text reasons
        text_reasons = self.text_analyzer.get_reasons(text_analysis)
        reasons.extend(text_reasons)

        # Get URL reasons (from highest risk URL)
        if url_analyses:
            # Sort by risk score and get reasons from top URL
            sorted_urls = sorted(
                url_analyses,
                key=lambda x: x.get("url_risk_score", 0),
                reverse=True,
            )
            url_reasons = self.url_analyzer.get_reasons(sorted_urls[0])
            reasons.extend(url_reasons)

        # Get sender reasons
        sender_reasons = self.sender_analyzer.get_reasons(sender_analysis)
        reasons.extend(sender_reasons)

        return reasons
