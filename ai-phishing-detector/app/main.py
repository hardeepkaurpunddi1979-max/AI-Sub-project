"""
AI Phishing Detector - Main Application

A production-quality phishing detection system that analyzes emails,
SMS messages, chat messages, URLs, and text content.
"""

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse
import os

from app.core.config import settings
from app.core.logging import setup_logging, get_logger
from app.database.database import init_db, close_db
from app.api.routes import router
from app.ml.model_loader import get_model_loader

# Initialize logging
setup_logging()
logger = get_logger(__name__)

# Create FastAPI application
app = FastAPI(
    title=settings.APP_NAME,
    version=settings.APP_VERSION,
    description="""
## AI Phishing Detector API

Analyze suspicious emails, SMS messages, chat messages, URLs, and text content
for phishing indicators.

### Features

- **Text Analysis**: Detects urgency, credential requests, financial pressure, and impersonation
- **URL Analysis**: Examines URL structure for suspicious patterns without visiting URLs
- **Sender Analysis**: Analyzes sender email addresses for impersonation attempts
- **ML Classification**: Optional machine learning model for content classification
- **Hybrid Scoring**: Combines multiple signals into a unified risk score
- **Explainable Results**: Provides clear reasons and recommendations

### Security Notice

This tool is for defensive cybersecurity, education, and security analysis only.
Do not use for malicious purposes.
    """,
    docs_url="/docs",
    redoc_url="/redoc",
)

# Configure CORS
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.on_event("startup")
async def startup_event():
    """Initialize application on startup."""
    logger.info(f"Starting {settings.APP_NAME} v{settings.APP_VERSION}")
    
    # Initialize database
    init_db()
    
    # Load ML model (non-blocking, will fallback if unavailable)
    model_loader = get_model_loader()
    model_loader.load_model()
    
    logger.info("Application startup complete")


@app.on_event("shutdown")
async def shutdown_event():
    """Cleanup on application shutdown."""
    logger.info("Shutting down application...")
    close_db()
    logger.info("Application shutdown complete")


# Global exception handler
@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception):
    """Handle unexpected exceptions."""
    logger.error(f"Unhandled exception: {exc}", exc_info=True)
    return JSONResponse(
        status_code=500,
        content={
            "error": "Internal server error",
            "message": "An unexpected error occurred. Please try again later.",
        },
    )


# Include API routes
app.include_router(router)


# Serve frontend static files
frontend_dir = os.path.join(os.path.dirname(os.path.dirname(__file__)), "frontend")

if os.path.exists(frontend_dir):
    app.mount("/static", StaticFiles(directory=frontend_dir), name="static")

    @app.get("/")
    async def serve_frontend():
        """Serve the frontend application."""
        index_path = os.path.join(frontend_dir, "index.html")
        if os.path.exists(index_path):
            return FileResponse(index_path)
        return {"message": "AI Phishing Detector API", "docs": "/docs"}


# Health check at root for container health checks
@app.get("/healthz")
async def healthz():
    """Kubernetes-style health check."""
    return {"status": "healthy"}


if __name__ == "__main__":
    import uvicorn
    
    uvicorn.run(
        "app.main:app",
        host="0.0.0.0",
        port=8000,
        reload=settings.DEBUG,
        log_level=settings.LOG_LEVEL.lower(),
    )
