"""Model loader for loading and caching ML models."""

from typing import Optional
from app.ml.classifier import PhishingClassifier
from app.core.logging import get_logger
from app.core.config import settings

logger = get_logger(__name__)


class ModelLoader:
    """
    Handles loading and caching of the ML model.

    Provides a singleton-like interface for accessing the trained classifier
    without reloading it on every request.
    """

    _instance: Optional["ModelLoader"] = None
    _classifier: Optional[PhishingClassifier] = None

    def __new__(cls) -> "ModelLoader":
        """Create or return existing instance."""
        if cls._instance is None:
            cls._instance = super().__new__(cls)
        return cls._instance

    def __init__(self):
        """Initialize the model loader."""
        if not hasattr(self, "_initialized"):
            self._initialized = True
            self._classifier = None
            self._model_loaded = False

    def get_classifier(self) -> Optional[PhishingClassifier]:
        """
        Get the cached classifier instance.

        Returns:
            Classifier instance if loaded, None otherwise
        """
        if self._classifier is None:
            self.load_model()
        return self._classifier

    def load_model(
        self,
        model_path: Optional[str] = None,
        vectorizer_path: Optional[str] = None,
    ) -> bool:
        """
        Load the ML model from disk.

        Args:
            model_path: Optional custom model path
            vectorizer_path: Optional custom vectorizer path

        Returns:
            True if loaded successfully, False otherwise
        """
        if self._classifier is not None and self._model_loaded:
            logger.debug("Model already loaded")
            return True

        try:
            self._classifier = PhishingClassifier()
            paths = {
                "model_path": model_path or settings.MODEL_PATH,
                "vectorizer_path": vectorizer_path or settings.VECTORIZER_PATH,
            }

            loaded = self._classifier.load(
                model_path=paths["model_path"],
                vectorizer_path=paths["vectorizer_path"],
            )

            if loaded:
                self._model_loaded = True
                logger.info("ML model loaded successfully")
            else:
                logger.warning("Failed to load ML model - will use rule-based analysis only")
                self._classifier = None

            return loaded

        except Exception as e:
            logger.error(f"Error loading ML model: {e}")
            self._classifier = None
            self._model_loaded = False
            return False

    def is_model_available(self) -> bool:
        """
        Check if the ML model is available for predictions.

        Returns:
            True if model is loaded and ready, False otherwise
        """
        return self._model_loaded and self._classifier is not None

    def unload_model(self):
        """Unload the model from memory."""
        self._classifier = None
        self._model_loaded = False
        logger.info("ML model unloaded")


# Global instance
model_loader = ModelLoader()


def get_model_loader() -> ModelLoader:
    """Get the global model loader instance."""
    return model_loader
