"""
URL utility functions.

Provides helper functions for safe URL parsing and analysis.
"""

from urllib.parse import urlparse, urlunparse
from typing import Optional, Dict, Any


def safe_parse_url(url: str) -> Optional[urlparse]:
    """
    Safely parse a URL without making any network requests.

    Args:
        url: URL string to parse

    Returns:
        Parsed URL result or None if invalid
    """
    if not url or not isinstance(url, str):
        return None

    try:
        # Ensure URL has a scheme
        if not url.startswith(("http://", "https://", "ftp://")):
            url = "http://" + url

        return urlparse(url)
    except Exception:
        return None


def get_domain_info(url: str) -> Dict[str, Any]:
    """
    Extract domain information from a URL.

    Args:
        url: URL string

    Returns:
        Dictionary with domain information
    """
    parsed = safe_parse_url(url)

    if not parsed:
        return {"valid": False}

    try:
        import tldextract

        extracted = tldextract.extract(url)

        return {
            "valid": True,
            "subdomain": extracted.subdomain,
            "domain": extracted.domain,
            "suffix": extracted.suffix,
            "registered_domain": f"{extracted.domain}.{extracted.suffix}" if extracted.domain and extracted.suffix else "",
            "fqdn": parsed.netloc,
        }
    except ImportError:
        # Fallback without tldextract
        netloc = parsed.netloc.lower()
        parts = netloc.split(".")

        return {
            "valid": True,
            "subdomain": ".".join(parts[:-2]) if len(parts) > 2 else "",
            "domain": parts[-2] if len(parts) >= 2 else parts[0],
            "suffix": parts[-1] if len(parts) >= 2 else "",
            "registered_domain": netloc,
            "fqdn": netloc,
        }
    except Exception:
        return {"valid": False}


def normalize_url(url: str) -> str:
    """
    Normalize a URL for consistent comparison.

    Args:
        url: URL string

    Returns:
        Normalized URL
    """
    parsed = safe_parse_url(url)

    if not parsed:
        return url

    # Reconstruct URL with normalized components
    normalized = urlunparse((
        parsed.scheme.lower(),
        parsed.netloc.lower(),
        parsed.path.rstrip("/"),
        parsed.params,
        parsed.query,
        parsed.fragment,
    ))

    return normalized


def is_same_domain(url1: str, url2: str) -> bool:
    """
    Check if two URLs have the same registered domain.

    Args:
        url1: First URL
        url2: Second URL

    Returns:
        True if domains match
    """
    info1 = get_domain_info(url1)
    info2 = get_domain_info(url2)

    if not info1.get("valid") or not info2.get("valid"):
        return False

    return info1.get("registered_domain") == info2.get("registered_domain")


def extract_path_segments(url: str) -> list[str]:
    """
    Extract path segments from a URL.

    Args:
        url: URL string

    Returns:
        List of path segments
    """
    parsed = safe_parse_url(url)

    if not parsed:
        return []

    path = parsed.path.strip("/")
    if not path:
        return []

    return [segment for segment in path.split("/") if segment]


def get_query_params(url: str) -> Dict[str, str]:
    """
    Extract query parameters from a URL.

    Args:
        url: URL string

    Returns:
        Dictionary of query parameters
    """
    from urllib.parse import parse_qs

    parsed = safe_parse_url(url)

    if not parsed or not parsed.query:
        return {}

    try:
        params = parse_qs(parsed.query)
        # Return first value for each key
        return {k: v[0] if v else "" for k, v in params.items()}
    except Exception:
        return {}
