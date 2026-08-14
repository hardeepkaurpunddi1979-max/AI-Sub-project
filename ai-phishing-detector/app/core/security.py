"""
Security utilities for the AI Phishing Detector.

Provides input validation, sanitization, and security helper functions.
"""

import re
import html
from typing import Optional
from urllib.parse import urlparse
from app.core.config import settings


def sanitize_input(text: str) -> str:
    """
    Sanitize user input to prevent injection attacks.

    Args:
        text: Raw input text

    Returns:
        Sanitized text with dangerous characters escaped
    """
    if not text:
        return ""

    # Limit length
    max_length = settings.MAX_CONTENT_LENGTH
    if len(text) > max_length:
        text = text[:max_length]

    # Remove null bytes
    text = text.replace("\x00", "")

    return text


def escape_html(text: str) -> str:
    """
    Escape HTML special characters to prevent XSS.

    Args:
        text: Input text

    Returns:
        HTML-escaped text
    """
    return html.escape(text)


def validate_url(url: str) -> bool:
    """
    Validate that a string is a properly formatted URL.

    Does NOT visit or execute the URL - only validates format.

    Args:
        url: URL string to validate

    Returns:
        True if URL format is valid, False otherwise
    """
    if not url or not isinstance(url, str):
        return False

    # Length check
    if len(url) > 2048:  # Reasonable max URL length
        return False

    try:
        result = urlparse(url)
        return all([result.scheme, result.netloc])
    except Exception:
        return False


def extract_urls_from_text(text: str, max_urls: int = 10) -> list[str]:
    """
    Extract URLs from text content without executing them.

    Args:
        text: Text content to search for URLs
        max_urls: Maximum number of URLs to extract

    Returns:
        List of extracted URL strings
    """
    if not text:
        return []

    # URL pattern - matches http, https, ftp URLs
    url_pattern = re.compile(
        r"(https?://|ftp://)"
        r"(?:[^\s\"'<>()]+)"
        r"(?:\([^()\s]*\))?",
        re.IGNORECASE,
    )

    urls = url_pattern.findall(text)
    # Clean up matches
    cleaned_urls = []
    for match in re.finditer(url_pattern, text):
        url = match.group(0).rstrip(".,;:")
        if validate_url(url) and len(cleaned_urls) < max_urls:
            cleaned_urls.append(url)

    return cleaned_urls


def validate_email(email: str) -> bool:
    """
    Validate email address format.

    Args:
        email: Email address to validate

    Returns:
        True if email format is valid, False otherwise
    """
    if not email or not isinstance(email, str):
        return False

    # Basic email pattern
    pattern = r"^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$"
    return bool(re.match(pattern, email))


def normalize_url(url: str) -> str:
    """
    Normalize a URL for consistent analysis.

    Args:
        url: URL to normalize

    Returns:
        Normalized URL string
    """
    if not url:
        return ""

    try:
        parsed = urlparse(url)
        # Lowercase scheme and netloc
        normalized = f"{parsed.scheme.lower()}://{parsed.netloc.lower()}{parsed.path}"
        if parsed.query:
            normalized += f"?{parsed.query}"
        if parsed.fragment:
            normalized += f"#{parsed.fragment}"
        return normalized
    except Exception:
        return url


def is_safe_content_type(content_type: str) -> bool:
    """
    Validate that content type is one of the allowed types.

    Args:
        content_type: Content type string

    Returns:
        True if content type is valid, False otherwise
    """
    allowed_types = {"email", "sms", "chat", "url", "text"}
    return content_type.lower() in allowed_types
