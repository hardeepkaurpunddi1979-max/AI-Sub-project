"""
Phishing service - main orchestration layer.

Coordinates all analyzers, ML models, scoring, and explanations
to provide a complete phishing detection pipeline.
"""

from typing import Dict, Any, Optional, List
from datetime import datetime
from app.analyzers.feature_extractor import FeatureExtractor
from app.ml.model_loader import get_model_loader
from app.ml.predict import Predictor
from app.services.scoring_service import ScoringService
from app.services.explanation_service import ExplanationService
from app.core.security import extract_urls_from_text, sanitize_input
from app.core.logging import get_logger

logger = get_logger(__name__)


class PhishingService:
    """
    Main service for phishing detection.

    Orchestrates the complete analysis pipeline from input to final report.
    """

    def __init__(self):
        """Initialize the phishing service with all components."""
        self.feature_extractor = FeatureExtractor()
        self.model_loader = get_model_loader()
        self.scoring_service = ScoringService()
        self.explanation_service = ExplanationService()
        self._predictor = None

    def _get_predictor(self) -> Optional[Predictor]:
        """Get or create predictor instance."""
        if self._predictor is None:
            classifier = self.model_loader.get_classifier()
            if classifier:
                self._predictor = Predictor(classifier)
        return self._predictor

    def analyze(
        self,
        content: str,
        content_type: str = "text",
        sender_email: Optional[str] = None,
        url: Optional[str] = None,
        store_content: bool = False,
    ) -> Dict[str, Any]:
        """
        Perform complete phishing analysis on input content.

        Args:
            content: The text content to analyze
            content_type: Type of content (email, sms, chat, url, text)
            sender_email: Optional sender email address
            url: Optional specific URL to analyze (in addition to extracted URLs)
            store_content: Whether to store raw content (default False for security)

        Returns:
            Complete analysis result dictionary
        """
        # Validate and sanitize input
        if not content or not isinstance(content, str):
            return self._error_result("Content cannot be empty")

        content = sanitize_input(content)

        if len(content) > 50000:
            return self._error_result("Content exceeds maximum length of 50000 characters")

        # Extract URLs from content
        urls = extract_urls_from_text(content)
        if url and url not in urls:
            urls.append(url)

        # Limit URLs
        urls = urls[:10]

        logger.info(f"Analyzing {content_type} content with {len(urls)} URL(s)")

        # Run feature extraction (runs all analyzers)
        extraction_result = self.feature_extractor.extract_features(
            content=content,
            urls=urls if urls else None,
            sender_email=sender_email,
            sender_context=None,  # Could be extended to accept this
        )

        # Get ML prediction if available
        ml_prediction = None
        predictor = self._get_predictor()
        if predictor:
            try:
                ml_prediction = predictor.predict(content)
                logger.debug(f"ML prediction: {ml_prediction}")
            except Exception as e:
                logger.warning(f"ML prediction failed: {e}")
                ml_prediction = {"model_available": False}

        # Calculate risk score
        scoring_result = self.scoring_service.calculate_score(
            text_analysis=extraction_result["text_analysis"],
            url_analysis=self._combine_url_results(extraction_result["url_analyses"]),
            sender_analysis=extraction_result["sender_analysis"],
            ml_prediction=ml_prediction,
        )

        # Get reasons from all analyzers
        reasons = self.feature_extractor.get_reasons(
            text_analysis=extraction_result["text_analysis"],
            url_analyses=extraction_result["url_analyses"],
            sender_analysis=extraction_result["sender_analysis"],
        )

        # Build analysis result
        analysis_result = {
            "classification": scoring_result["classification"],
            "risk_score": scoring_result["risk_score"],
            "risk_level": scoring_result["risk_level"],
            "reasons": reasons,
            "ml_prediction": ml_prediction,
            "score_breakdown": scoring_result["score_breakdown"],
        }

        # Generate explanation
        explanation = self.explanation_service.generate_explanation(analysis_result)

        # Get recommendations
        recommendations = self.scoring_service.get_recommendations(
            classification=scoring_result["classification"],
            risk_score=scoring_result["risk_score"],
            reasons=reasons,
        )

        # Format final report
        report = self.explanation_service.format_full_report(
            analysis_result=analysis_result,
            explanation=explanation,
            recommendations=recommendations,
        )

        # Add technical details
        report["technical_details"] = {
            "content_type": content_type,
            "urls_detected": urls,
            "url_analyses": extraction_result["url_analyses"] if urls else [],
            "text_features": {
                "urgency_score": extraction_result["text_analysis"].get(
                    "urgency_score", 0
                ),
                "credential_request_score": extraction_result["text_analysis"].get(
                    "credential_request_score", 0
                ),
                "financial_pressure_score": extraction_result["text_analysis"].get(
                    "financial_pressure_score", 0
                ),
                "impersonation_score": extraction_result["text_analysis"].get(
                    "impersonation_score", 0
                ),
            },
            "sender_analysis": extraction_result["sender_analysis"],
            "ml_available": ml_prediction.get("model_available", False) if ml_prediction else False,
        }

        # Add metadata
        report["metadata"] = {
            "analyzed_at": datetime.utcnow().isoformat(),
            "content_stored": store_content,
            "analysis_id": self._generate_analysis_id(),
        }

        # Optionally store content (disabled by default for security)
        if store_content:
            report["content_snapshot"] = content[:500]  # Only store first 500 chars

        logger.info(
            f"Analysis complete: {report['classification']} (score: {report['risk_score']})"
        )

        return report

    def _combine_url_results(self, url_analyses: List[Dict]) -> Dict[str, Any]:
        """Combine multiple URL analysis results into one."""
        if not url_analyses:
            return {"url_risk_score": 0}

        # Return the highest risk URL analysis
        max_risk_idx = max(
            range(len(url_analyses)),
            key=lambda i: url_analyses[i].get("url_risk_score", 0),
        )
        return url_analyses[max_risk_idx]

    def _error_result(self, message: str) -> Dict[str, Any]:
        """Return an error result."""
        return {
            "classification": "error",
            "risk_score": 0,
            "risk_level": "UNKNOWN",
            "error": message,
            "reasons": [],
            "recommendations": ["Please provide valid content to analyze."],
            "metadata": {
                "analyzed_at": datetime.utcnow().isoformat(),
                "analysis_id": self._generate_analysis_id(),
            },
        }

    def _generate_analysis_id(self) -> str:
        """Generate a unique analysis ID."""
        import uuid
        return str(uuid.uuid4())[:8]

    def analyze_url_only(self, url: str) -> Dict[str, Any]:
        """
        Analyze a URL without any text content.

        Args:
            url: URL to analyze

        Returns:
            Analysis result focused on URL
        """
        if not url:
            return self._error_result("URL cannot be empty")

        logger.info(f"Analyzing URL: {url}")

        # Analyze URL
        url_analysis = self.feature_extractor.url_analyzer.analyze(url)

        # Get reasons
        reasons = self.feature_extractor.url_analyzer.get_reasons(url_analysis)

        # Calculate score (URL-only scoring)
        url_score = url_analysis.get("url_risk_score", 0)

        # Classify
        if url_score >= 75:
            classification = "likely_phishing"
            risk_level = "CRITICAL"
        elif url_score >= 50:
            classification = "likely_phishing"
            risk_level = "HIGH"
        elif url_score >= 25:
            classification = "suspicious"
            risk_level = "MEDIUM"
        else:
            classification = "likely_legitimate"
            risk_level = "LOW"

        # Get recommendations
        recommendations = self.scoring_service.get_recommendations(
            classification=classification,
            risk_score=url_score,
            reasons=reasons,
        )

        return {
            "classification": classification,
            "risk_score": url_score,
            "risk_level": risk_level,
            "url": url,
            "reasons": reasons,
            "recommendations": recommendations,
            "technical_details": {
                "url_analysis": url_analysis,
            },
            "metadata": {
                "analyzed_at": datetime.utcnow().isoformat(),
                "analysis_id": self._generate_analysis_id(),
            },
        }

    def analyze_text_only(self, text: str) -> Dict[str, Any]:
        """
        Analyze text content without URLs or sender info.

        Args:
            text: Text to analyze

        Returns:
            Analysis result focused on text
        """
        return self.analyze(
            content=text,
            content_type="text",
            sender_email=None,
            url=None,
        )


# Global service instance
phishing_service = PhishingService()


def get_phishing_service() -> PhishingService:
    """Get the global phishing service instance."""
    return phishing_service
