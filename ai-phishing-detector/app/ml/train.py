"""Model training script and utilities."""

import os
from typing import Dict, Any, Optional
import json
from app.ml.classifier import PhishingClassifier
from app.core.logging import get_logger

logger = get_logger(__name__)


class ModelTrainer:
    """
    Handles model training with synthetic and real datasets.

    Provides methods for loading data, training, and evaluating models.
    """

    def __init__(self):
        """Initialize the model trainer."""
        self.classifier = PhishingClassifier()

    def load_synthetic_data(self) -> tuple[list[str], list[int]]:
        """
        Load synthetic training data for initial model training.

        Returns:
            Tuple of (texts, labels) where labels are 0 (legitimate) or 1 (phishing)
        """
        # Synthetic legitimate messages
        legitimate_texts = [
            "Hello, your order has been shipped and will arrive tomorrow.",
            "Meeting scheduled for next Tuesday at 3pm in conference room A.",
            "Your subscription renewal is coming up next month.",
            "Thank you for your purchase. Here is your receipt.",
            "The project deadline has been extended to Friday.",
            "Please review the attached document when you have a chance.",
            "Your package has been delivered to your front door.",
            "Team lunch is planned for this Friday at noon.",
            "Your appointment reminder: tomorrow at 2pm with Dr. Smith.",
            "The quarterly report is now available on the dashboard.",
            "Welcome to our service! Here are some getting started tips.",
            "Your password was successfully changed.",
            "New features have been added to your account.",
            "Thank you for contacting support. Your ticket number is 12345.",
            "Your flight is confirmed for December 15th.",
            "The office will be closed on Monday for the holiday.",
            "Your reservation has been confirmed for two people.",
            "Please find attached the meeting notes from today.",
            "Your monthly statement is now available online.",
            "The system maintenance is scheduled for this weekend.",
        ]

        # Synthetic phishing messages
        phishing_texts = [
            "URGENT: Your account will be suspended immediately. Verify now!",
            "You have won a lottery! Claim your prize by clicking here.",
            "Your bank account has been compromised. Enter your credentials immediately.",
            "Act now! Your account will be closed within 24 hours.",
            "Verify your login information or lose access to your account.",
            "Congratulations! You've been selected for a special offer. Act fast!",
            "Your payment failed. Update your billing information immediately.",
            "Security alert: Someone tried to access your account. Confirm your identity.",
            "Limited time offer! Click here to claim your reward before it expires.",
            "Your package delivery failed. Provide address details to reschedule.",
            "FINAL NOTICE: Pay your outstanding invoice or face legal action.",
            "Your account has unusual activity. Login now to verify.",
            "Claim your inheritance! Contact us immediately with your details.",
            "Your tax refund is waiting. Provide bank details to receive it.",
            "URGENT: Your email quota is full. Upgrade now or lose access.",
            "Your Netflix subscription expired. Update payment info immediately.",
            "Amazon order issue. Click here to verify your account details.",
            "Your PayPal account is limited. Confirm your identity now.",
            "IRS notice: You owe back taxes. Pay immediately to avoid arrest.",
            "Your Microsoft account will be terminated. Verify credentials now.",
        ]

        texts = legitimate_texts + phishing_texts
        labels = [0] * len(legitimate_texts) + [1] * len(phishing_texts)

        return texts, labels

    def train_with_data(
        self,
        texts: list[str],
        labels: list[int],
        save_model: bool = True,
    ) -> Dict[str, Any]:
        """
        Train the classifier with provided data.

        Args:
            texts: List of text samples
            labels: List of labels (0 = legitimate, 1 = phishing)
            save_model: Whether to save the trained model

        Returns:
            Dictionary containing training metrics
        """
        metrics = self.classifier.train(texts, labels)

        if save_model:
            self.classifier.save()
            logger.info("Model saved to disk")

        return metrics

    def train_from_file(
        self,
        file_path: str,
        text_column: str = "text",
        label_column: str = "label",
        save_model: bool = True,
    ) -> Dict[str, Any]:
        """
        Train the classifier from a CSV file.

        Expected format:
        text,label
        "Sample text",0
        "Phishing text",1

        Args:
            file_path: Path to the CSV file
            text_column: Name of the column containing text
            label_column: Name of the column containing labels
            save_model: Whether to save the trained model

        Returns:
            Dictionary containing training metrics
        """
        try:
            import pandas as pd

            df = pd.read_csv(file_path)

            if text_column not in df.columns or label_column not in df.columns:
                raise ValueError(
                    f"Columns '{text_column}' and/or '{label_column}' not found in file"
                )

            texts = df[text_column].astype(str).tolist()
            labels = df[label_column].astype(int).tolist()

            return self.train_with_data(texts, labels, save_model)

        except ImportError:
            logger.error("pandas is required to train from CSV files")
            raise
        except Exception as e:
            logger.error(f"Error loading training data: {e}")
            raise

    def evaluate_model(
        self, test_texts: list[str], test_labels: list[int]
    ) -> Dict[str, Any]:
        """
        Evaluate the trained model on test data.

        Args:
            test_texts: List of test text samples
            test_labels: List of test labels

        Returns:
            Dictionary containing evaluation metrics
        """
        if not self.classifier.is_trained:
            raise RuntimeError("Classifier must be trained before evaluation")

        from sklearn.metrics import (
            accuracy_score,
            precision_score,
            recall_score,
            f1_score,
            classification_report,
        )

        predictions = []
        for text in test_texts:
            pred, _ = self.classifier.predict(text)
            predictions.append(pred)

        metrics = {
            "accuracy": accuracy_score(test_labels, predictions),
            "precision": precision_score(test_labels, predictions, zero_division=0),
            "recall": recall_score(test_labels, predictions, zero_division=0),
            "f1": f1_score(test_labels, predictions, zero_division=0),
            "report": classification_report(
                test_labels, predictions, target_names=["legitimate", "phishing"],
                zero_division=0
            ),
        }

        return metrics


def main():
    """Main training function - can be run as a script."""
    logger.info("Starting model training...")

    trainer = ModelTrainer()

    # Load synthetic data
    logger.info("Loading synthetic training data...")
    texts, labels = trainer.load_synthetic_data()
    logger.info(f"Loaded {len(texts)} samples ({sum(labels)} phishing, {len(texts) - sum(labels)} legitimate)")

    # Train model
    logger.info("Training model...")
    metrics = trainer.train_with_data(texts, labels, save_model=True)

    # Print results
    print("\n" + "=" * 50)
    print("TRAINING RESULTS")
    print("=" * 50)
    print(f"Accuracy:  {metrics['accuracy']:.3f}")
    print(f"Precision: {metrics['precision']:.3f}")
    print(f"Recall:    {metrics['recall']:.3f}")
    print(f"F1 Score:  {metrics['f1']:.3f}")
    print(f"Confusion Matrix: {metrics['confusion_matrix']}")
    print("=" * 50 + "\n")

    logger.info("Training complete!")

    return metrics


if __name__ == "__main__":
    main()
