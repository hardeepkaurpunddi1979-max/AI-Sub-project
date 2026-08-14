"""
API schemas for request/response validation.

Defines Pydantic models for all API endpoints.
"""

from pydantic import BaseModel, Field, field_validator
from typing import Optional, List, Dict, Any
from datetime import datetime


class AnalysisRequest(BaseModel):
    """Request schema for content analysis."""

    content: str = Field(..., min_length=1, max_length=50000)
    content_type: str = Field(default="text", description="Type of content")
    url: Optional[str] = Field(None, description="Optional URL to analyze")
    sender_email: Optional[str] = Field(None, description="Optional sender email")

    @field_validator("content_type")
    @classmethod
    def validate_content_type(cls, v: str) -> str:
        """Validate content type is one of the allowed types."""
        allowed = {"email", "sms", "chat", "url", "text"}
        if v.lower() not in allowed:
            raise ValueError(f"content_type must be one of: {allowed}")
        return v.lower()

    class Config:
        json_schema_extra = {
            "example": {
                "content": "Your account has been suspended. Click here to verify.",
                "content_type": "email",
                "url": "https://suspicious-site.com/verify",
                "sender_email": "security@example.com",
            }
        }


class URLAnalysisRequest(BaseModel):
    """Request schema for URL-only analysis."""

    url: str = Field(..., min_length=1, max_length=2048)

    class Config:
        json_schema_extra = {
            "example": {
                "url": "https://secure-bank.example.com.login-verification.example.net/account"
            }
        }


class TextAnalysisRequest(BaseModel):
    """Request schema for text-only analysis."""

    content: str = Field(..., min_length=1, max_length=50000)
    content_type: str = Field(default="text")

    @field_validator("content_type")
    @classmethod
    def validate_content_type(cls, v: str) -> str:
        """Validate content type."""
        allowed = {"email", "sms", "chat", "text"}
        if v.lower() not in allowed:
            raise ValueError(f"content_type must be one of: {allowed}")
        return v.lower()


class ReasonItem(BaseModel):
    """Schema for a single detection reason."""

    category: str
    severity: str
    message: str


class ScoreBreakdown(BaseModel):
    """Schema for score breakdown."""

    text_component: Optional[float] = None
    url_component: Optional[float] = None
    sender_component: Optional[float] = None
    ml_component: Optional[float] = None


class TechnicalDetails(BaseModel):
    """Schema for technical analysis details."""

    content_type: str
    urls_detected: List[str] = []
    text_features: Optional[Dict[str, float]] = None
    url_analysis: Optional[Dict[str, Any]] = None
    sender_analysis: Optional[Dict[str, Any]] = None
    ml_available: bool = False


class AnalysisMetadata(BaseModel):
    """Schema for analysis metadata."""

    analyzed_at: datetime
    content_stored: bool = False
    analysis_id: str


class AnalysisResponse(BaseModel):
    """Response schema for analysis results."""

    classification: str
    risk_score: float
    confidence: float
    summary: str
    reasons: List[ReasonItem]
    recommendations: List[str]
    explanation_type: str = "local"
    disclaimer: str
    technical_details: Optional[TechnicalDetails] = None
    metadata: Optional[AnalysisMetadata] = None

    class Config:
        json_schema_extra = {
            "example": {
                "classification": "likely_phishing",
                "risk_score": 87.0,
                "confidence": 0.94,
                "summary": "This content shows strong indicators of phishing...",
                "reasons": [
                    {
                        "category": "credential_request",
                        "severity": "high",
                        "message": "The message asks for credentials.",
                    }
                ],
                "recommendations": [
                    "Do not click the link.",
                    "Do not provide credentials.",
                ],
                "disclaimer": "This tool assists with phishing detection...",
            }
        }


class HealthResponse(BaseModel):
    """Response schema for health check endpoint."""

    status: str
    version: str
    ml_model_available: bool = False
    database_connected: bool = True


class HistoryItem(BaseModel):
    """Schema for a history list item."""

    id: int
    created_at: datetime
    content_type: str
    risk_score: float
    classification: str
    risk_level: str
    analysis_id: str


class HistoryDetail(HistoryItem):
    """Extended schema for detailed history view."""

    reasons: List[ReasonItem] = []
    recommendations: List[str] = []
    detected_urls: List[str] = []
    confidence: float = 0.0


class ErrorResponse(BaseModel):
    """Schema for error responses."""

    error: str
    message: str
    detail: Optional[Any] = None

    class Config:
        json_schema_extra = {
            "example": {
                "error": "Invalid input",
                "message": "Content cannot be empty.",
            }
        }
