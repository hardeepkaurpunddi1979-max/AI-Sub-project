"""ML module initialization."""

from app.ml.classifier import PhishingClassifier
from app.ml.model_loader import ModelLoader
from app.ml.train import ModelTrainer
from app.ml.predict import Predictor

__all__ = [
    "PhishingClassifier",
    "ModelLoader",
    "ModelTrainer",
    "Predictor",
]
