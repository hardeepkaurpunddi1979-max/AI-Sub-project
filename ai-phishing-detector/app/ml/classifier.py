"""
Machine Learning classifier for phishing detection.

Provides a TF-IDF + Logistic Regression baseline classifier
that can be trained on labeled phishing/non-phishing data.
"""

import pickle
import os
from typing import Dict, Any, Optional, Tuple
import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import train_test_split
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix,
)
from app.core.config import settings
from app.core.logging import get_logger

logger = get_logger(__name__)


class PhishingClassifier:
    """
    TF-IDF + Logistic Regression classifier for phishing detection.

    This is the baseline ML model that analyzes text content and predicts
    whether it is phishing or legitimate.
    """

    def __init__(self):
        """Initialize the classifier with default parameters."""
        self.vectorizer = TfidfVectorizer(
            max_features=5000,
            ngram_range=(1, 2),
            min_df=2,
            max_df=0.95,
            stop_words="english",
        )
        self.classifier = LogisticRegression(
            C=1.0,
            class_weight="balanced",
            max_iter=1000,
            random_state=42,
            solver="lbfgs",
        )
        self.is_trained = False
        self.model_path = settings.MODEL_PATH
        self.vectorizer_path = settings.VECTORIZER_PATH

    def train(
        self, texts: list[str], labels: list[int]
    ) -> Dict[str, float]:
        """
        Train the classifier on labeled data.

        Args:
            texts: List of text samples
            labels: List of labels (0 = legitimate, 1 = phishing)

        Returns:
            Dictionary containing evaluation metrics
        """
        if len(texts) != len(labels):
            raise ValueError("Texts and labels must have the same length")

        if len(texts) < 10:
            raise ValueError("Need at least 10 samples to train")

        logger.info(f"Training classifier on {len(texts)} samples...")

        # Split data
        X_train, X_test, y_train, y_test = train_test_split(
            texts,
            labels,
            test_size=0.2,
            random_state=42,
            stratify=labels,
        )

        # Vectorize text
        logger.info("Vectorizing text features...")
        X_train_vec = self.vectorizer.fit_transform(X_train)
        X_test_vec = self.vectorizer.transform(X_test)

        # Train classifier
        logger.info("Training logistic regression classifier...")
        self.classifier.fit(X_train_vec, y_train)
        self.is_trained = True

        # Evaluate
        y_pred = self.classifier.predict(X_test_vec)

        metrics = {
            "accuracy": accuracy_score(y_test, y_pred),
            "precision": precision_score(y_test, y_pred, zero_division=0),
            "recall": recall_score(y_test, y_pred, zero_division=0),
            "f1": f1_score(y_test, y_pred, zero_division=0),
            "confusion_matrix": confusion_matrix(y_test, y_pred).tolist(),
            "train_size": len(X_train),
            "test_size": len(X_test),
        }

        logger.info(f"Training complete. Accuracy: {metrics['accuracy']:.3f}")
        logger.info(f"Confusion matrix: {metrics['confusion_matrix']}")

        return metrics

    def predict(self, text: str) -> Tuple[int, float]:
        """
        Predict whether a text is phishing.

        Args:
            text: Input text to classify

        Returns:
            Tuple of (prediction, confidence)
            prediction: 0 (legitimate) or 1 (phishing)
            confidence: Probability score between 0 and 1
        """
        if not self.is_trained:
            raise RuntimeError("Classifier must be trained before making predictions")

        if not text or not isinstance(text, str):
            return 0, 0.0

        # Vectorize
        text_vec = self.vectorizer.transform([text])

        # Predict
        prediction = self.classifier.predict(text_vec)[0]
        probabilities = self.classifier.predict_proba(text_vec)[0]

        # Confidence is the probability of the predicted class
        confidence = probabilities[prediction]

        return int(prediction), float(confidence)

    def predict_batch(self, texts: list[str]) -> list[Tuple[int, float]]:
        """
        Predict multiple texts at once.

        Args:
            texts: List of texts to classify

        Returns:
            List of (prediction, confidence) tuples
        """
        if not self.is_trained:
            raise RuntimeError("Classifier must be trained before making predictions")

        if not texts:
            return []

        # Filter valid texts
        valid_texts = [t for t in texts if t and isinstance(t, str)]
        if not valid_texts:
            return [(0, 0.0) for _ in texts]

        # Vectorize
        texts_vec = self.vectorizer.transform(valid_texts)

        # Predict
        predictions = self.classifier.predict(texts_vec)
        probabilities = self.classifier.predict_proba(texts_vec)

        results = []
        valid_idx = 0
        for i, text in enumerate(texts):
            if not text or not isinstance(text, str):
                results.append((0, 0.0))
            else:
                pred = int(predictions[valid_idx])
                conf = float(probabilities[valid_idx][pred])
                results.append((pred, conf))
                valid_idx += 1

        return results

    def save(self, model_path: Optional[str] = None, vectorizer_path: Optional[str] = None):
        """
        Save the trained model and vectorizer to disk.

        Args:
            model_path: Path to save the classifier model
            vectorizer_path: Path to save the vectorizer
        """
        if not self.is_trained:
            raise RuntimeError("Cannot save untrained model")

        model_save_path = model_path or self.model_path
        vec_save_path = vectorizer_path or self.vectorizer_path

        # Ensure directories exist
        os.makedirs(os.path.dirname(model_save_path) or ".", exist_ok=True)
        os.makedirs(os.path.dirname(vec_save_path) or ".", exist_ok=True)

        # Save model
        with open(model_save_path, "wb") as f:
            pickle.dump(self.classifier, f)
        logger.info(f"Model saved to {model_save_path}")

        # Save vectorizer
        with open(vec_save_path, "wb") as f:
            pickle.dump(self.vectorizer, f)
        logger.info(f"Vectorizer saved to {vec_save_path}")

    def load(self, model_path: Optional[str] = None, vectorizer_path: Optional[str] = None) -> bool:
        """
        Load a trained model and vectorizer from disk.

        Args:
            model_path: Path to load the classifier model from
            vectorizer_path: Path to load the vectorizer from

        Returns:
            True if loaded successfully, False otherwise
        """
        model_load_path = model_path or self.model_path
        vec_load_path = vectorizer_path or self.vectorizer_path

        try:
            # Load model
            if os.path.exists(model_load_path):
                with open(model_load_path, "rb") as f:
                    self.classifier = pickle.load(f)
                logger.info(f"Model loaded from {model_load_path}")
            else:
                logger.warning(f"Model file not found: {model_load_path}")
                return False

            # Load vectorizer
            if os.path.exists(vec_load_path):
                with open(vec_load_path, "rb") as f:
                    self.vectorizer = pickle.load(f)
                logger.info(f"Vectorizer loaded from {vec_load_path}")
            else:
                logger.warning(f"Vectorizer file not found: {vec_load_path}")
                return False

            self.is_trained = True
            return True

        except Exception as e:
            logger.error(f"Failed to load model: {e}")
            return False

    def get_feature_importance(self, top_n: int = 20) -> list[tuple[str, float]]:
        """
        Get the most important features for classification.

        Args:
            top_n: Number of top features to return

        Returns:
            List of (feature_name, importance) tuples
        """
        if not self.is_trained:
            return []

        feature_names = self.vectorizer.get_feature_names_out()
        coefficients = self.classifier.coef_[0]

        # Get indices of top features
        top_indices = np.argsort(np.abs(coefficients))[::-1][:top_n]

        return [(feature_names[i], float(coefficients[i])) for i in top_indices]
