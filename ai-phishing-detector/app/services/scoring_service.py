"""
Scoring service for combining multiple risk signals.

Implements a configurable weighted scoring system that combines
text analysis, URL analysis, sender analysis, and ML predictions
into a unified risk score.
"""

from typing import Dict, Any, Optional
from app.core.config import settings
from app.core.logging import get_logger

logger = get_logger(__name__)


class ScoringService:
    """
    Combines multiple risk signals into a unified score.

    Uses configurable weights to balance different analysis components.
    """

    def __init__(
        self,
        url_weight: Optional[float] = None,
        text_weight: Optional[float] = None,
        ml_weight: Optional[float] = None,
        sender_weight: Optional[float] = None,
    ):
        """
        Initialize the scoring service.

        Args:
            url_weight: Weight for URL analysis (default from config)
            text_weight: Weight for text analysis (default from config)
            ml_weight: Weight for ML prediction (default from config)
            sender_weight: Weight for sender analysis (default from config)
        """
        self.url_weight = url_weight or settings.URL_WEIGHT
        self.text_weight = text_weight or settings.TEXT_WEIGHT
        self.ml_weight = ml_weight or settings.ML_WEIGHT
        self.sender_weight = sender_weight or settings.SENDER_WEIGHT

        # Normalize weights to sum to 1.0
        total = (
            self.url_weight
            + self.text_weight
            + self.ml_weight
            + self.sender_weight
        )
        if total > 0:
            self.url_weight /= total
            self.text_weight /= total
            self.ml_weight /= total
            self.sender_weight /= total

    def calculate_score(
        self,
        text_analysis: Dict[str, Any],
        url_analysis: Dict[str, Any],
        sender_analysis: Dict[str, Any],
        ml_prediction: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """
        Calculate the overall risk score from all analyses.

        Args:
            text_analysis: Results from text analyzer
            url_analysis: Combined results from URL analyzer(s)
            sender_analysis: Results from sender analyzer
            ml_prediction: Optional ML prediction results

        Returns:
            Dictionary containing risk score and breakdown
        """
        # Get component scores (normalized to 0-1 range)
        text_score = text_analysis.get("text_risk_score", 0) / 100.0
        url_score = url_analysis.get("url_risk_score", 0) / 100.0
        sender_score = sender_analysis.get("sender_risk_score", 0) / 100.0

        # ML score (if available)
        ml_score = 0.0
        ml_available = False
        if ml_prediction and ml_prediction.get("model_available"):
            ml_available = True
            if ml_prediction.get("prediction") == 1:
                # Phishing predicted - use confidence as score
                ml_score = ml_prediction.get("confidence", 0.5)
            else:
                # Legitimate predicted - inverse confidence
                ml_score = 1.0 - ml_prediction.get("confidence", 0.5)

        # Calculate weighted score
        if ml_available:
            risk_score = (
                text_score * self.text_weight
                + url_score * self.url_weight
                + sender_score * self.sender_weight
                + ml_score * self.ml_weight
            )
        else:
            # Redistribute ML weight to other components if ML unavailable
            total_weight = self.text_weight + self.url_weight + self.sender_weight
            if total_weight > 0:
                risk_score = (
                    text_score * (self.text_weight / total_weight)
                    + url_score * (self.url_weight / total_weight)
                    + sender_score * (self.sender_weight / total_weight)
                )
            else:
                risk_score = 0.0

        # Convert to 0-100 scale
        final_score = round(risk_score * 100, 2)

        # Determine classification based on score
        classification, risk_level = self._classify_score(final_score)

        return {
            "risk_score": final_score,
            "classification": classification,
            "risk_level": risk_level,
            "ml_available": ml_available,
            "score_breakdown": {
                "text_component": round(text_score * 100, 2),
                "url_component": round(url_score * 100, 2),
                "sender_component": round(sender_score * 100, 2),
                "ml_component": round(ml_score * 100, 2) if ml_available else None,
            },
            "weights": {
                "text_weight": round(self.text_weight, 3),
                "url_weight": round(self.url_weight, 3),
                "sender_weight": round(self.sender_weight, 3),
                "ml_weight": round(self.ml_weight, 3) if ml_available else None,
            },
        }

    def _classify_score(self, score: float) -> tuple[str, str]:
        """
        Classify a risk score into categories.

        Args:
            score: Risk score (0-100)

        Returns:
            Tuple of (classification, risk_level)
        """
        if score >= 75:
            return "likely_phishing", "CRITICAL"
        elif score >= 50:
            return "likely_phishing", "HIGH"
        elif score >= 25:
            return "suspicious", "MEDIUM"
        else:
            return "likely_legitimate", "LOW"

    def get_recommendations(
        self,
        classification: str,
        risk_score: float,
        reasons: list[dict],
    ) -> list[str]:
        """
        Generate recommendations based on analysis results.

        Args:
            classification: Result classification
            risk_score: Overall risk score
            reasons: List of detected reasons

        Returns:
            List of recommendation strings
        """
        recommendations = []

        # Base recommendations by classification
        if classification in ["likely_phishing", "suspicious"]:
            recommendations.append("Do not click any links in the message.")
            recommendations.append("Do not provide any personal or financial information.")

            # Check for specific risk indicators
            reason_categories = {r.get("category") for r in reasons}

            if "credential_request" in reason_categories:
                recommendations.append(
                    "Never share passwords or login credentials via email or message."
                )

            if "impersonation" in reason_categories:
                recommendations.append(
                    "Verify the sender's identity through an official channel."
                )

            if "suspicious_url" in reason_categories:
                recommendations.append(
                    "Do not visit suspicious URLs. Type the official website address directly in your browser."
                )

            if classification == "likely_phishing":
                recommendations.append("Report this message as phishing/phishing attempt.")
                recommendations.append("Delete the message after reporting.")
            else:
                recommendations.append(
                    "Exercise caution and verify through independent channels."
                )
        else:
            recommendations.append("This appears to be legitimate, but always exercise caution.")
            recommendations.append("Verify unexpected messages through official channels.")

        # Add uncertainty note for borderline cases
        if 40 <= risk_score <= 60:
            recommendations.append(
                "This result is uncertain. Verify the sender through an independent trusted channel."
            )

        return recommendations
