"""Tests for scoring service."""

import pytest
from app.services.scoring_service import ScoringService


class TestScoringService:
    """Test cases for risk scoring."""

    def setup_method(self):
        """Set up test fixtures."""
        self.scorer = ScoringService()

    def test_low_risk_result(self):
        """Test scoring of low-risk content."""
        text_analysis = {"text_risk_score": 10}
        url_analysis = {"url_risk_score": 5}
        sender_analysis = {"sender_risk_score": 0}
        
        result = self.scorer.calculate_score(
            text_analysis=text_analysis,
            url_analysis=url_analysis,
            sender_analysis=sender_analysis,
            ml_prediction=None,
        )
        
        assert result["risk_score"] < 25
        assert result["classification"] == "likely_legitimate"
        assert result["risk_level"] == "LOW"

    def test_medium_risk_result(self):
        """Test scoring of medium-risk content."""
        text_analysis = {"text_risk_score": 50}
        url_analysis = {"url_risk_score": 40}
        sender_analysis = {"sender_risk_score": 30}
        
        result = self.scorer.calculate_score(
            text_analysis=text_analysis,
            url_analysis=url_analysis,
            sender_analysis=sender_analysis,
            ml_prediction=None,
        )
        
        assert 25 <= result["risk_score"] < 50
        assert result["classification"] == "suspicious"

    def test_high_risk_result(self):
        """Test scoring of high-risk content."""
        text_analysis = {"text_risk_score": 90}
        url_analysis = {"url_risk_score": 85}
        sender_analysis = {"sender_risk_score": 80}
        
        result = self.scorer.calculate_score(
            text_analysis=text_analysis,
            url_analysis=url_analysis,
            sender_analysis=sender_analysis,
            ml_prediction=None,
        )
        
        assert result["risk_score"] >= 50
        assert result["classification"] == "likely_phishing"

    def test_recommendations_generated(self):
        """Test that recommendations are generated."""
        reasons = [
            {"category": "credential_request", "severity": "high", "message": "Test"},
            {"category": "urgency", "severity": "medium", "message": "Test"},
        ]
        
        recommendations = self.scorer.get_recommendations(
            classification="likely_phishing",
            risk_score=75,
            reasons=reasons,
        )
        
        assert len(recommendations) > 0
        assert any("click" in rec.lower() for rec in recommendations)
