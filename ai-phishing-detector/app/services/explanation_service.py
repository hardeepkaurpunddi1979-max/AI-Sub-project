"""
Explanation service for generating human-readable analysis reports.

Provides structured explanations of why content was classified as
phishing or legitimate, with actionable recommendations.
"""

from typing import Dict, Any, List, Optional
from abc import ABC, abstractmethod
from app.core.logging import get_logger
from app.core.config import settings

logger = get_logger(__name__)


class ExplanationProvider(ABC):
    """Abstract base class for explanation providers."""

    @abstractmethod
    def explain(self, analysis_result: Dict[str, Any]) -> Dict[str, Any]:
        """
        Generate an explanation for the analysis result.

        Args:
            analysis_result: Complete analysis result dictionary

        Returns:
            Dictionary containing structured explanation
        """
        pass


class LocalExplanationProvider(ExplanationProvider):
    """
    Generates explanations using local rule-based logic.

    Does not require any external API calls.
    """

    def explain(self, analysis_result: Dict[str, Any]) -> Dict[str, Any]:
        """
        Generate a local explanation for the analysis result.

        Args:
            analysis_result: Complete analysis result dictionary

        Returns:
            Dictionary containing structured explanation
        """
        reasons = analysis_result.get("reasons", [])
        classification = analysis_result.get("classification", "unknown")
        risk_score = analysis_result.get("risk_score", 0)

        # Format reasons for display
        formatted_reasons = self._format_reasons(reasons)

        # Generate summary
        summary = self._generate_summary(classification, risk_score, reasons)

        return {
            "summary": summary,
            "reasons": formatted_reasons,
            "explanation_type": "local",
        }

    def _format_reasons(self, reasons: List[Dict]) -> List[Dict[str, str]]:
        """Format reasons for presentation."""
        formatted = []
        for reason in reasons:
            formatted.append(
                {
                    "category": reason.get("category", "unknown"),
                    "severity": reason.get("severity", "medium"),
                    "message": reason.get("message", ""),
                }
            )
        return formatted

    def _generate_summary(
        self, classification: str, risk_score: float, reasons: List[Dict]
    ) -> str:
        """Generate a summary statement."""
        if classification == "likely_phishing":
            if risk_score >= 75:
                return (
                    f"This content shows strong indicators of phishing ({risk_score}/100 risk score). "
                    f"We detected {len(reasons)} suspicious pattern(s) that suggest this may be a malicious attempt "
                    "to obtain sensitive information or credentials."
                )
            else:
                return (
                    f"This content appears to be phishing ({risk_score}/100 risk score). "
                    f"Multiple warning signs were detected including {self._get_top_indicators(reasons)}. "
                    "Exercise extreme caution."
                )
        elif classification == "suspicious":
            return (
                f"This content is suspicious ({risk_score}/100 risk score). "
                f"While not definitively malicious, we detected {len(reasons)} concerning pattern(s): "
                f"{self._get_top_indicators(reasons)}. Verify through official channels before taking any action."
            )
        else:
            return (
                f"This content appears to be legitimate ({risk_score}/100 risk score). "
                f"No significant phishing indicators were detected, but always verify unexpected messages."
            )

    def _get_top_indicators(self, reasons: List[Dict], max_count: int = 3) -> str:
        """Get the top indicator categories."""
        if not reasons:
            return "no specific indicators"

        categories = list(set(r.get("category", "") for r in reasons))[:max_count]
        if not categories:
            return "various suspicious patterns"

        # Format category names for readability
        formatted = []
        for cat in categories:
            formatted.append(cat.replace("_", " "))

        if len(formatted) == 1:
            return formatted[0]
        elif len(formatted) == 2:
            return f"{formatted[0]} and {formatted[1]}"
        else:
            return ", ".join(formatted[:-1]) + f", and {formatted[-1]}"


class OptionalLLMExplanationProvider(ExplanationProvider):
    """
    Optional LLM-based explanation provider.

    Uses an LLM API to generate more detailed, natural language explanations.
    Falls back to local explanation if LLM is unavailable.
    """

    def __init__(self, provider: Optional[str] = None, api_key: Optional[str] = None):
        """
        Initialize the LLM explanation provider.

        Args:
            provider: LLM provider name (e.g., 'openai', 'anthropic')
            api_key: API key for the LLM provider
        """
        self.provider = provider
        self.api_key = api_key
        self.local_provider = LocalExplanationProvider()
        self._client = None

        if provider and api_key:
            self._initialize_client()

    def _initialize_client(self):
        """Initialize the LLM client based on provider."""
        try:
            if self.provider == "openai":
                from openai import OpenAI

                self._client = OpenAI(api_key=self.api_key)
            elif self.provider == "anthropic":
                from anthropic import Anthropic

                self._client = Anthropic(api_key=self.api_key)
            else:
                logger.warning(f"Unknown LLM provider: {self.provider}")
                self._client = None
        except ImportError:
            logger.warning("LLM library not installed - falling back to local explanations")
            self._client = None
        except Exception as e:
            logger.error(f"Failed to initialize LLM client: {e}")
            self._client = None

    def explain(self, analysis_result: Dict[str, Any]) -> Dict[str, Any]:
        """
        Generate an explanation using LLM if available, otherwise use local.

        Args:
            analysis_result: Complete analysis result dictionary

        Returns:
            Dictionary containing structured explanation
        """
        if self._client is None:
            # Fall back to local explanation
            return self.local_provider.explain(analysis_result)

        try:
            # Attempt LLM explanation
            llm_explanation = self._generate_llm_explanation(analysis_result)
            if llm_explanation:
                return llm_explanation
        except Exception as e:
            logger.error(f"LLM explanation failed: {e}")

        # Fall back to local explanation
        return self.local_provider.explain(analysis_result)

    def _generate_llm_explanation(
        self, analysis_result: Dict[str, Any]
    ) -> Optional[Dict[str, Any]]:
        """
        Generate explanation using LLM.

        Args:
            analysis_result: Analysis results

        Returns:
            LLM-generated explanation or None if failed
        """
        # Prepare prompt
        reasons_text = "\n".join(
            f"- {r.get('category', '')}: {r.get('message', '')}"
            for r in analysis_result.get("reasons", [])
        )

        prompt = f"""Analyze this phishing detection result and provide a clear, helpful explanation:

Risk Score: {analysis_result.get('risk_score', 0)}/100
Classification: {analysis_result.get('classification', 'unknown')}

Detected Indicators:
{reasons_text if reasons_text else 'No specific indicators detected'}

Provide:
1. A brief summary (2-3 sentences) explaining the risk level
2. Clear recommendations for the user

Keep the explanation concise and easy to understand for non-technical users."""

        try:
            if self.provider == "openai" and self._client:
                response = self._client.chat.completions.create(
                    model="gpt-3.5-turbo",
                    messages=[{"role": "user", "content": prompt}],
                    max_tokens=300,
                    temperature=0.3,
                )
                summary = response.choices[0].message.content.strip()

                return {
                    "summary": summary,
                    "reasons": self.local_provider._format_reasons(
                        analysis_result.get("reasons", [])
                    ),
                    "explanation_type": "llm",
                }

            elif self.provider == "anthropic" and self._client:
                response = self._client.messages.create(
                    model="claude-3-haiku-20240307",
                    max_tokens=300,
                    messages=[{"role": "user", "content": prompt}],
                )
                summary = response.content[0].text.strip()

                return {
                    "summary": summary,
                    "reasons": self.local_provider._format_reasons(
                        analysis_result.get("reasons", [])
                    ),
                    "explanation_type": "llm",
                }

        except Exception as e:
            logger.error(f"LLM API call failed: {e}")

        return None


class ExplanationService:
    """
    Main service for generating explanations.

    Manages the explanation provider and provides a unified interface.
    """

    def __init__(self):
        """Initialize the explanation service."""
        # Try to initialize LLM provider if configured
        if settings.LLM_PROVIDER and settings.LLM_API_KEY:
            self.provider = OptionalLLMExplanationProvider(
                provider=settings.LLM_PROVIDER,
                api_key=settings.LLM_API_KEY,
            )
            logger.info(f"LLM explanation enabled with provider: {settings.LLM_PROVIDER}")
        else:
            self.provider = LocalExplanationProvider()
            logger.info("Using local explanation provider")

    def generate_explanation(self, analysis_result: Dict[str, Any]) -> Dict[str, Any]:
        """
        Generate a complete explanation for an analysis result.

        Args:
            analysis_result: Complete analysis result from phishing analysis

        Returns:
            Dictionary containing structured explanation
        """
        return self.provider.explain(analysis_result)

    def format_full_report(
        self,
        analysis_result: Dict[str, Any],
        explanation: Dict[str, Any],
        recommendations: List[str],
    ) -> Dict[str, Any]:
        """
        Format a complete report for the user.

        Args:
            analysis_result: Raw analysis results
            explanation: Generated explanation
            recommendations: List of recommendations

        Returns:
            Complete formatted report
        """
        return {
            "classification": analysis_result.get("classification", "unknown"),
            "risk_score": analysis_result.get("risk_score", 0),
            "confidence": self._calculate_confidence(analysis_result),
            "summary": explanation.get("summary", ""),
            "reasons": explanation.get("reasons", []),
            "recommendations": recommendations,
            "explanation_type": explanation.get("explanation_type", "local"),
            "disclaimer": (
                "This tool assists with phishing detection and does not guarantee "
                "that a message is safe or malicious. Always verify through official channels."
            ),
        }

    def _calculate_confidence(self, analysis_result: Dict[str, Any]) -> float:
        """
        Calculate confidence score based on analysis clarity.

        Args:
            analysis_result: Analysis results

        Returns:
            Confidence score between 0 and 1
        """
        risk_score = analysis_result.get("risk_score", 0)
        reasons_count = len(analysis_result.get("reasons", []))

        # Higher confidence for extreme scores and more detected reasons
        if risk_score >= 75 or risk_score <= 25:
            base_confidence = 0.9
        elif risk_score >= 50 or risk_score <= 50:
            base_confidence = 0.7
        else:
            base_confidence = 0.5

        # Adjust based on number of reasons
        reason_bonus = min(reasons_count * 0.05, 0.1)

        return round(min(base_confidence + reason_bonus, 0.99), 2)
