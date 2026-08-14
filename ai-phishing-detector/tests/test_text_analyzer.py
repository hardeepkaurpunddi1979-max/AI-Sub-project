"""Tests for text analyzer."""

import pytest
from app.analyzers.text_analyzer import TextAnalyzer


class TestTextAnalyzer:
    """Test cases for text analysis."""

    def setup_method(self):
        """Set up test fixtures."""
        self.analyzer = TextAnalyzer()

    def test_normal_message(self):
        """Test analysis of a normal, legitimate message."""
        text = "Hello Rahul, your order has been shipped and can be tracked from your account dashboard. Thank you."
        result = self.analyzer.analyze(text)
        
        assert result["text_risk_score"] < 30  # Should be low risk
        assert result["urgency_detected"] is False
        assert result["credential_request_detected"] is False

    def test_urgency_detection(self):
        """Test detection of urgency language."""
        text = "URGENT! Your account will be closed immediately. Act now within 24 hours!"
        result = self.analyzer.analyze(text)
        
        assert result["urgency_detected"] is True
        assert result["urgency_score"] > 0.5

    def test_credential_request_detection(self):
        """Test detection of credential requests."""
        text = "Please verify your password and login credentials to continue."
        result = self.analyzer.analyze(text)
        
        assert result["credential_request_detected"] is True
        assert result["credential_request_score"] > 0.5

    def test_financial_pressure_detection(self):
        """Test detection of financial pressure language."""
        text = "Your invoice is overdue. Payment must be received immediately or money transfer will be reversed."
        result = self.analyzer.analyze(text)
        
        assert result["financial_pressure_detected"] is True
        assert result["financial_pressure_score"] > 0.3

    def test_mixed_indicators(self):
        """Test message with multiple phishing indicators."""
        text = """
        URGENT SECURITY ALERT!
        
        Your bank account has been compromised. 
        Login immediately at the link below to verify your:
        - Password
        - Account number
        - SSN
        
        Act now or lose access within 24 hours!
        """
        result = self.analyzer.analyze(text)
        
        assert result["urgency_detected"] is True
        assert result["credential_request_detected"] is True
        assert result["text_risk_score"] > 50  # Should be elevated risk

    def test_empty_input(self):
        """Test handling of empty input."""
        result = self.analyzer.analyze("")
        
        assert result["text_risk_score"] == 0
        assert result["urgency_detected"] is False

    def test_impersonation_detection(self):
        """Test detection of impersonation attempts."""
        text = "This is Microsoft support. We detected issues with your Microsoft account."
        result = self.analyzer.analyze(text)
        
        assert result["impersonation_detected"] is True
