"""
API routes for the phishing detector.

Defines all REST API endpoints for content analysis, URL analysis,
and history management.
"""

from fastapi import APIRouter, Depends, HTTPException, status, Request
from sqlalchemy.orm import Session
from typing import List, Optional
from datetime import datetime

from app.api.schemas import (
    AnalysisRequest,
    AnalysisResponse,
    URLAnalysisRequest,
    TextAnalysisRequest,
    HealthResponse,
    HistoryItem,
    HistoryDetail,
    ErrorResponse,
    ReasonItem,
    TechnicalDetails,
    AnalysisMetadata,
)
from app.services.phishing_service import get_phishing_service, PhishingService
from app.database.database import get_db
from app.database.models import AnalysisRecord
from app.core.config import settings
from app.core.logging import get_logger
from app.ml.model_loader import get_model_loader

logger = get_logger(__name__)

router = APIRouter(prefix="/api", tags=["api"])


@router.get("/health", response_model=HealthResponse)
async def health_check():
    """
    Health check endpoint.

    Returns service status and ML model availability.
    """
    model_loader = get_model_loader()
    ml_available = model_loader.is_model_available()

    return HealthResponse(
        status="healthy",
        version=settings.APP_VERSION,
        ml_model_available=ml_available,
        database_connected=True,
    )


@router.post(
    "/analyze",
    response_model=AnalysisResponse,
    responses={400: {"model": ErrorResponse}, 500: {"model": ErrorResponse}},
)
async def analyze_content(
    request: AnalysisRequest,
    db: Session = Depends(get_db),
    client_ip: Optional[str] = None,
):
    """
    Analyze content for phishing indicators.

    Accepts email, SMS, chat messages, or general text content
    and returns a comprehensive phishing risk analysis.
    """
    try:
        phishing_service = get_phishing_service()

        # Determine if we should store content
        store_content = settings.STORE_RAW_CONTENT

        # Perform analysis
        result = phishing_service.analyze(
            content=request.content,
            content_type=request.content_type,
            sender_email=request.sender_email,
            url=request.url,
            store_content=store_content,
        )

        # Check for error result
        if result.get("classification") == "error":
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=result.get("error", "Analysis failed"),
            )

        # Store in database (metadata only by default)
        try:
            record = AnalysisRecord.from_analysis_result(result, store_content)
            record.ip_address = client_ip
            db.add(record)
            db.commit()
            db.refresh(record)
            logger.info(f"Stored analysis record {record.id}")
        except Exception as db_error:
            logger.warning(f"Failed to store analysis record: {db_error}")
            db.rollback()
            # Don't fail the request if database storage fails

        # Convert to response schema
        reasons = [
            ReasonItem(
                category=r.get("category", "unknown"),
                severity=r.get("severity", "medium"),
                message=r.get("message", ""),
            )
            for r in result.get("reasons", [])
        ]

        tech_details = result.get("technical_details", {})
        technical = TechnicalDetails(
            content_type=tech_details.get("content_type", "text"),
            urls_detected=tech_details.get("urls_detected", []),
            text_features=tech_details.get("text_features"),
            url_analysis=tech_details.get("url_analysis"),
            sender_analysis=tech_details.get("sender_analysis"),
            ml_available=tech_details.get("ml_available", False),
        )

        metadata = AnalysisMetadata(
            analyzed_at=datetime.fromisoformat(
                result.get("metadata", {}).get("analyzed_at", datetime.utcnow().isoformat())
            ),
            content_stored=result.get("metadata", {}).get("content_stored", False),
            analysis_id=result.get("metadata", {}).get("analysis_id", ""),
        )

        return AnalysisResponse(
            classification=result["classification"],
            risk_score=result["risk_score"],
            confidence=result["confidence"],
            summary=result["summary"],
            reasons=reasons,
            recommendations=result["recommendations"],
            explanation_type=result.get("explanation_type", "local"),
            disclaimer=result.get("disclaimer", ""),
            technical_details=technical,
            metadata=metadata,
        )

    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Analysis error: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Analysis failed: {str(e)}",
        )


@router.post("/analyze/url", response_model=AnalysisResponse)
async def analyze_url(request: URLAnalysisRequest):
    """
    Analyze a URL for phishing indicators.

    Examines URL structure without visiting the URL.
    """
    try:
        phishing_service = get_phishing_service()

        result = phishing_service.analyze_url_only(request.url)

        if result.get("classification") == "error":
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=result.get("error", "URL analysis failed"),
            )

        reasons = [
            ReasonItem(
                category=r.get("category", "unknown"),
                severity=r.get("severity", "medium"),
                message=r.get("message", ""),
            )
            for r in result.get("reasons", [])
        ]

        return AnalysisResponse(
            classification=result["classification"],
            risk_score=result["risk_score"],
            confidence=0.8,  # Default confidence for URL-only analysis
            summary=f"URL analysis complete. Risk score: {result['risk_score']}/100",
            reasons=reasons,
            recommendations=result["recommendations"],
            disclaimer="This tool assists with phishing detection and does not guarantee that a URL is safe or malicious.",
        )

    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"URL analysis error: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"URL analysis failed: {str(e)}",
        )


@router.post("/analyze/text", response_model=AnalysisResponse)
async def analyze_text(request: TextAnalysisRequest):
    """
    Analyze text content for phishing indicators.

    Focuses on linguistic patterns without URL or sender analysis.
    """
    try:
        phishing_service = get_phishing_service()

        result = phishing_service.analyze_text_only(request.content)

        if result.get("classification") == "error":
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=result.get("error", "Text analysis failed"),
            )

        reasons = [
            ReasonItem(
                category=r.get("category", "unknown"),
                severity=r.get("severity", "medium"),
                message=r.get("message", ""),
            )
            for r in result.get("reasons", [])
        ]

        return AnalysisResponse(
            classification=result["classification"],
            risk_score=result["risk_score"],
            confidence=result["confidence"],
            summary=result["summary"],
            reasons=reasons,
            recommendations=result["recommendations"],
            disclaimer=result.get("disclaimer", ""),
        )

    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Text analysis error: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Text analysis failed: {str(e)}",
        )


@router.get("/history", response_model=List[HistoryItem])
async def get_history(
    limit: int = 20,
    offset: int = 0,
    db: Session = Depends(get_db),
):
    """
    Get analysis history.

    Returns recent analysis records with basic information.
    """
    try:
        records = (
            db.query(AnalysisRecord)
            .order_by(AnalysisRecord.created_at.desc())
            .offset(offset)
            .limit(limit)
            .all()
        )

        return [
            HistoryItem(
                id=r.id,
                created_at=r.created_at,
                content_type=r.content_type,
                risk_score=r.risk_score,
                classification=r.classification,
                risk_level=r.risk_level,
                analysis_id=r.analysis_id,
            )
            for r in records
        ]

    except Exception as e:
        logger.error(f"History retrieval error: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to retrieve history: {str(e)}",
        )


@router.get("/history/{record_id}", response_model=HistoryDetail)
async def get_history_detail(
    record_id: int,
    db: Session = Depends(get_db),
):
    """
    Get detailed information about a specific analysis.

    Returns full analysis details including reasons and recommendations.
    """
    try:
        record = db.query(AnalysisRecord).filter(AnalysisRecord.id == record_id).first()

        if not record:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Analysis record {record_id} not found",
            )

        reasons = [
            ReasonItem(
                category=r.get("category", "unknown"),
                severity=r.get("severity", "medium"),
                message=r.get("message", ""),
            )
            for r in (record.reasons or [])
        ]

        return HistoryDetail(
            id=record.id,
            created_at=record.created_at,
            content_type=record.content_type,
            risk_score=record.risk_score,
            classification=record.classification,
            risk_level=record.risk_level,
            analysis_id=record.analysis_id,
            reasons=reasons,
            recommendations=record.recommendations or [],
            detected_urls=record.detected_urls or [],
            confidence=record.confidence or 0.0,
        )

    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"History detail retrieval error: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to retrieve analysis details: {str(e)}",
        )


@router.delete("/history/{record_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_history_record(
    record_id: int,
    db: Session = Depends(get_db),
):
    """
    Delete a specific analysis record.

    Removes the record from the database.
    """
    try:
        record = db.query(AnalysisRecord).filter(AnalysisRecord.id == record_id).first()

        if not record:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Analysis record {record_id} not found",
            )

        db.delete(record)
        db.commit()
        logger.info(f"Deleted analysis record {record_id}")

        return None

    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"History deletion error: {e}")
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to delete record: {str(e)}",
        )
