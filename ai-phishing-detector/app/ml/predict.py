"""Prediction utilities for the ML classifier."""

from typing import Tuple, Optional
from app.ml.classifier import PhishingClassifier
from app.core.logging import get_logger

logger = get_logger(__name__)


class Predictor:
    """
    Provides a simple interface for making predictions.

    Wraps the classifier with additional preprocessing and postprocessing.
    """

    def __init__(self, classifier: Optional[PhishingClassifier] = None):
        """
        Initialize the predictor.

        Args:
            classifier: Optional pre-loaded classifier instance
        """
        self.classifier = classifier

    def predict(self, text: str) -> dict:
        """
        Make a prediction on input text.

        Args:
            text: Input text to classify

        Returns:
            Dictionary containing prediction results
        """
        if not self.classifier or not self.classifier.is_trained:
            return {
                "prediction": 0,
                "confidence": 0.0,
                "classification": "unknown",
                "model_available": False,
            }

        try:
            prediction, confidence = self.classifier.predict(text)

            classification = "phishing" if prediction == 1 else "legitimate"

            return {
                "prediction": prediction,
                "confidence": round(confidence, 4),
                "classification": classification,
                "model_available": True,
            }

        except Exception as e:
            logger.error(f"Prediction error: {e}")
            return {
                "prediction": 0,
                "confidence": 0.0,
                "classification": "error",
                "model_available": True,
                "error": str(e),
            }

    def predict_with_threshold(
        self, text: str, threshold: float = 0.5
    ) -> dict:
        """
        Make a prediction with custom threshold.

        Args:
            text: Input text to classify
            threshold: Decision threshold (default 0.5)

        Returns:
            Dictionary containing prediction results
        """
        result = self.predict(text)

        if result.get("model_available") and "confidence" in result:
            # Adjust classification based on threshold
            if result["prediction"] == 1:
                # Model says phishing - check if confidence exceeds threshold
                if result["confidence"] < threshold:
                    result["classification"] = "uncertain"
                    result["note"] = f"Confidence {result['confidence']:.2f} below threshold {threshold}"

        return result


def create_predictor(classifier: Optional[PhishingClassifier] = None) -> Predictor:
    """
    Factory function to create a predictor instance.

    Args:
        classifier: Optional pre-loaded classifier

    Returns:
        Predictor instance
    """
    return Predictor(classifier)
