"""
Database models for the phishing detector.

Defines the schema for storing analysis history and results.
"""

from sqlalchemy import Column, Integer, String, Float, Boolean, DateTime, Text, JSON
from datetime import datetime
from app.database.database import Base


class AnalysisRecord(Base):
    """
    Database model for storing analysis history.

    Stores metadata about each analysis without storing sensitive content
    by default (controlled by STORE_RAW_CONTENT setting).
    """

    __tablename__ = "analysis_records"

    id = Column(Integer, primary_key=True, index=True)
    
    # Timestamp
    created_at = Column(DateTime, default=datetime.utcnow, index=True)
    
    # Content metadata (not the actual content by default)
    content_type = Column(String(50), index=True)  # email, sms, chat, url, text
    content_length = Column(Integer, default=0)
    
    # Results
    risk_score = Column(Float, index=True)
    classification = Column(String(50), index=True)  # likely_phishing, suspicious, likely_legitimate
    risk_level = Column(String(20))  # LOW, MEDIUM, HIGH, CRITICAL
    confidence = Column(Float, default=0.0)
    
    # Detected elements
    detected_urls = Column(JSON, default=list)  # List of URLs found
    has_sender = Column(Boolean, default=False)
    sender_domain = Column(String(255), nullable=True)
    
    # Analysis summary (stored as JSON for flexibility)
    reasons = Column(JSON, default=list)  # List of detected reasons
    recommendations = Column(JSON, default=list)  # List of recommendations
    
    # Technical details summary
    ml_available = Column(Boolean, default=False)
    ml_prediction = Column(Integer, nullable=True)  # 0 or 1 if ML was used
    text_risk_score = Column(Float, nullable=True)
    url_risk_score = Column(Float, nullable=True)
    sender_risk_score = Column(Float, nullable=True)
    
    # Raw content storage (disabled by default for security)
    content_stored = Column(Boolean, default=False)
    content_snapshot = Column(Text, nullable=True)  # Only first 500 chars if stored
    
    # Metadata
    analysis_id = Column(String(50), unique=True, index=True)
    ip_address = Column(String(45), nullable=True)  # For rate limiting/audit
    
    def __repr__(self):
        return f"<AnalysisRecord(id={self.id}, classification={self.classification}, score={self.risk_score})>"

    @classmethod
    def from_analysis_result(cls, result: dict, store_content: bool = False) -> "AnalysisRecord":
        """
        Create an AnalysisRecord from an analysis result.

        Args:
            result: Analysis result dictionary
            store_content: Whether to store content snapshot

        Returns:
            AnalysisRecord instance
        """
        tech_details = result.get("technical_details", {})
        sender_analysis = tech_details.get("sender_analysis", {})
        
        record = cls(
            content_type=result.get("technical_details", {}).get("content_type", "text"),
            content_length=len(result.get("content_snapshot", "")),
            risk_score=result.get("risk_score", 0),
            classification=result.get("classification", "unknown"),
            risk_level=result.get("risk_level", "UNKNOWN"),
            confidence=result.get("confidence", 0),
            detected_urls=tech_details.get("urls_detected", []),
            has_sender=bool(sender_analysis.get("sender_email")),
            sender_domain=sender_analysis.get("domain"),
            reasons=result.get("reasons", []),
            recommendations=result.get("recommendations", []),
            ml_available=result.get("technical_details", {}).get("ml_available", False),
            ml_prediction=(
                result.get("ml_prediction", {}).get("prediction")
                if result.get("ml_prediction", {}).get("model_available")
                else None
            ),
            text_risk_score=tech_details.get("text_features", {}).get("urgency_score", 0),
            url_risk_score=tech_details.get("url_analysis", {}).get("url_risk_score", 0),
            sender_risk_score=sender_analysis.get("sender_risk_score", 0),
            content_stored=store_content,
            analysis_id=result.get("metadata", {}).get("analysis_id"),
        )
        
        if store_content and result.get("content_snapshot"):
            record.content_snapshot = result["content_snapshot"]
        
        return record
