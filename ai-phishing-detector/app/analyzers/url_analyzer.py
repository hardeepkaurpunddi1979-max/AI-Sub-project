"""
URL analysis module for phishing detection.

Analyzes URLs for suspicious characteristics without visiting or executing them.
Focuses on structural features commonly found in phishing URLs.
"""

import re
import math
from typing import Dict, List, Any, Optional
from urllib.parse import urlparse, parse_qs
import tldextract
from app.core.logging import get_logger
from app.core.security import validate_url

logger = get_logger(__name__)


class URLAnalyzer:
    """
    Analyzes URLs for phishing-related features.

    Examines URL structure, domain characteristics, and suspicious patterns
    without making any network requests.
    """

    # Suspicious TLDs often used in phishing (not exhaustive)
    SUSPICIOUS_TLDS = {
        ".tk",
        ".ml",
        ".ga",
        ".cf",
        ".gq",
        ".xyz",
        ".top",
        ".work",
        ".click",
        ".link",
        ".info",
        ".biz",
    }

    # Trusted domains for comparison
    TRUSTED_DOMAINS = {
        "google.com",
        "microsoft.com",
        "apple.com",
        "amazon.com",
        "paypal.com",
        "facebook.com",
        "netflix.com",
        "dropbox.com",
        "github.com",
        "linkedin.com",
    }

    # Suspicious keywords in URLs
    SUSPICIOUS_KEYWORDS = [
        "login",
        "signin",
        "sign-in",
        "verify",
        "account",
        "update",
        "secure",
        "confirm",
        "auth",
        "credential",
        "password",
        "reset",
        "unlock",
        "suspend",
        "reactivate",
    ]

    def __init__(self):
        """Initialize the URL analyzer."""
        pass

    def analyze(self, url: str) -> Dict[str, Any]:
        """
        Analyze a URL for phishing indicators.

        Args:
            url: The URL to analyze

        Returns:
            Dictionary containing analysis results with scores and detected features
        """
        if not url or not isinstance(url, str):
            return self._empty_result()

        if not validate_url(url):
            return self._empty_result()

        try:
            parsed = urlparse(url)
            extracted = tldextract.extract(url)
        except Exception as e:
            logger.warning(f"Failed to parse URL: {url}, error: {e}")
            return self._empty_result()

        # Extract features
        length_features = self._analyze_length(url, parsed)
        domain_features = self._analyze_domain(extracted, parsed)
        structure_features = self._analyze_structure(parsed)
        content_features = self._analyze_content(parsed)
        encoding_features = self._analyze_encoding(url)

        # Calculate overall URL risk score
        url_risk_score = self._calculate_url_risk(
            length_features,
            domain_features,
            structure_features,
            content_features,
            encoding_features,
        )

        return {
            "url": url,
            "is_valid": True,
            "length_features": length_features,
            "domain_features": domain_features,
            "structure_features": structure_features,
            "content_features": content_features,
            "encoding_features": encoding_features,
            "url_risk_score": url_risk_score,
        }

    def _analyze_length(self, url: str, parsed) -> Dict[str, Any]:
        """Analyze URL length characteristics."""
        total_length = len(url)
        path_length = len(parsed.path) if parsed.path else 0

        return {
            "total_length": total_length,
            "is_long_url": total_length > 75,
            "path_length": path_length,
            "is_deep_path": path_length > 50,
        }

    def _analyze_domain(
        self, extracted: tldextract.TLDExtractResult, parsed
    ) -> Dict[str, Any]:
        """Analyze domain characteristics."""
        subdomain = extracted.subdomain
        domain = extracted.domain
        suffix = extracted.suffix
        hostname = parsed.netloc.lower()

        # Check for IP address instead of domain
        is_ip = bool(re.match(r"^\d{1,3}(\.\d{1,3}){3}$", domain))

        # Count subdomains
        subdomain_count = subdomain.count(".") + 1 if subdomain else 0

        # Check for suspicious TLD
        tld = f".{suffix}" if suffix else ""
        is_suspicious_tld = tld.lower() in self.SUSPICIOUS_TLDS

        # Check for trusted domain lookalikes
        full_domain = f"{domain}.{suffix}" if domain and suffix else ""
        is_trusted = any(
            trusted in full_domain.lower() for trusted in self.TRUSTED_DOMAINS
        )

        # Check for misleading subdomains (e.g., paypal.secure-site.com)
        has_misleading_subdomain = False
        if subdomain:
            for trusted in self.TRUSTED_DOMAINS:
                trusted_name = trusted.split(".")[0]
                if trusted_name.lower() in subdomain.lower():
                    has_misleading_subdomain = True
                    break

        # Calculate domain entropy (higher entropy = more random/suspicious)
        domain_entropy = self._calculate_entropy(domain) if domain else 0

        # Check for punycode/IDN
        has_punycode = "xn--" in hostname

        # Check for hyphens in domain (often used in impersonation)
        has_hyphens = "-" in domain

        return {
            "subdomain": subdomain,
            "domain": domain,
            "suffix": suffix,
            "full_domain": full_domain,
            "subdomain_count": subdomain_count,
            "has_many_subdomains": subdomain_count >= 3,
            "is_ip_address": is_ip,
            "is_suspicious_tld": is_suspicious_tld,
            "is_trusted_domain": is_trusted,
            "has_misleading_subdomain": has_misleading_subdomain,
            "domain_entropy": round(domain_entropy, 3),
            "high_entropy": domain_entropy > 4.0,
            "has_punycode": has_punycode,
            "has_hyphens": has_hyphens,
        }

    def _analyze_structure(self, parsed) -> Dict[str, Any]:
        """Analyze URL structure characteristics."""
        path = parsed.path
        query = parsed.query
        fragment = parsed.fragment

        # Count path segments
        path_segments = [s for s in path.split("/") if s] if path else []
        path_segment_count = len(path_segments)

        # Parse query parameters
        query_params = parse_qs(query) if query else {}
        param_count = len(query_params)

        # Check for suspicious ports
        port = parsed.port
        suspicious_ports = {8080, 8443, 9000, 3000, 4000, 5000}
        has_suspicious_port = port in suspicious_ports if port else False

        # Check for @ symbol (can hide actual destination)
        has_at_symbol = "@" in parsed.netloc

        # Check for multiple dots in sequence
        has_multiple_dots = ".." in url if (url := f"{parsed.scheme}://{parsed.netloc}{path}") else False

        return {
            "path_segment_count": path_segment_count,
            "has_deep_path": path_segment_count >= 4,
            "query_param_count": param_count,
            "has_many_params": param_count >= 5,
            "port": port,
            "has_suspicious_port": has_suspicious_port,
            "has_at_symbol": has_at_symbol,
            "has_fragment": bool(fragment),
        }

    def _analyze_content(self, parsed) -> Dict[str, Any]:
        """Analyze URL content for suspicious keywords."""
        url_lower = f"{parsed.netloc}{parsed.path}".lower()

        # Check for suspicious keywords
        found_keywords = []
        for keyword in self.SUSPICIOUS_KEYWORDS:
            if keyword in url_lower:
                found_keywords.append(keyword)

        # Check for login-related paths
        login_paths = ["/login", "/signin", "/auth", "/verify", "/account"]
        has_login_path = any(
            path in parsed.path.lower() for path in login_paths
        )

        # Check for redirect parameters
        redirect_params = ["redirect", "return", "next", "continue", "url"]
        has_redirect_param = any(
            param in parsed.query.lower() for param in redirect_params
        )

        # Check for file extensions that might indicate phishing
        suspicious_extensions = [".html", ".php", ".asp", ".aspx"]
        has_suspicious_extension = any(
            parsed.path.lower().endswith(ext) for ext in suspicious_extensions
        )

        return {
            "suspicious_keywords": found_keywords,
            "has_suspicious_keywords": len(found_keywords) > 0,
            "keyword_count": len(found_keywords),
            "has_login_path": has_login_path,
            "has_redirect_param": has_redirect_param,
            "has_suspicious_extension": has_suspicious_extension,
        }

    def _analyze_encoding(self, url: str) -> Dict[str, Any]:
        """Analyze URL encoding characteristics."""
        # Check for percent encoding
        percent_encoded = url.count("%")
        has_encoding = percent_encoded > 0

        # Check for hex encoding patterns
        hex_pattern = re.compile(r"%[0-9A-Fa-f]{2}")
        hex_matches = hex_pattern.findall(url)
        hex_encoding_count = len(hex_matches)

        # Check for double encoding
        double_encoded = "%25" in url

        # Check for special characters
        special_chars = set("!@#$^*()+=[]{}|;':\",<>?`~\\")
        special_char_count = sum(1 for c in url if c in special_chars)

        return {
            "percent_encoded_count": percent_encoded,
            "has_encoding": has_encoding,
            "hex_encoding_count": hex_encoding_count,
            "has_double_encoding": double_encoded,
            "special_char_count": special_char_count,
            "excessive_encoding": hex_encoding_count >= 5,
        }

    def _calculate_entropy(self, text: str) -> float:
        """
        Calculate Shannon entropy of a string.

        Higher entropy indicates more randomness, which can be suspicious.

        Args:
            text: Input text

        Returns:
            Entropy value
        """
        if not text:
            return 0.0

        # Calculate character frequencies
        freq = {}
        for char in text:
            freq[char] = freq.get(char, 0) + 1

        # Calculate entropy
        length = len(text)
        entropy = 0.0
        for count in freq.values():
            probability = count / length
            if probability > 0:
                entropy -= probability * math.log2(probability)

        return entropy

    def _calculate_url_risk(
        self,
        length_features: Dict,
        domain_features: Dict,
        structure_features: Dict,
        content_features: Dict,
        encoding_features: Dict,
    ) -> float:
        """
        Calculate overall URL risk score.

        Args:
            length_features: Length analysis results
            domain_features: Domain analysis results
            structure_features: Structure analysis results
            content_features: Content analysis results
            encoding_features: Encoding analysis results

        Returns:
            Overall URL risk score (0-100)
        """
        risk_factors = []
        weights = []

        # Domain factors (highest weight)
        if domain_features.get("is_ip_address"):
            risk_factors.append(1.0)
            weights.append(0.25)
        if domain_features.get("has_misleading_subdomain"):
            risk_factors.append(1.0)
            weights.append(0.25)
        if domain_features.get("is_suspicious_tld"):
            risk_factors.append(0.7)
            weights.append(0.15)
        if domain_features.get("high_entropy"):
            risk_factors.append(0.6)
            weights.append(0.10)
        if domain_features.get("has_punycode"):
            risk_factors.append(0.8)
            weights.append(0.15)
        if domain_features.get("has_hyphens"):
            risk_factors.append(0.4)
            weights.append(0.05)

        # Content factors
        if content_features.get("has_suspicious_keywords"):
            keyword_ratio = min(content_features.get("keyword_count", 0) / 3, 1.0)
            risk_factors.append(keyword_ratio)
            weights.append(0.15)
        if content_features.get("has_login_path"):
            risk_factors.append(0.6)
            weights.append(0.10)
        if content_features.get("has_redirect_param"):
            risk_factors.append(0.5)
            weights.append(0.08)

        # Structure factors
        if structure_features.get("has_at_symbol"):
            risk_factors.append(0.9)
            weights.append(0.20)
        if structure_features.get("has_suspicious_port"):
            risk_factors.append(0.6)
            weights.append(0.10)

        # Encoding factors
        if encoding_features.get("has_double_encoding"):
            risk_factors.append(0.8)
            weights.append(0.15)
        if encoding_features.get("excessive_encoding"):
            risk_factors.append(0.5)
            weights.append(0.08)

        # Length factors (lowest weight)
        if length_features.get("is_long_url"):
            risk_factors.append(0.3)
            weights.append(0.05)

        # Calculate weighted average
        if not risk_factors or not weights:
            return 0.0

        # Normalize weights
        total_weight = sum(weights)
        if total_weight == 0:
            return 0.0

        weighted_sum = sum(
            factor * weight for factor, weight in zip(risk_factors, weights)
        )

        return round((weighted_sum / total_weight) * 100, 2)

    def _empty_result(self) -> Dict[str, Any]:
        """Return empty result structure for invalid input."""
        return {
            "url": "",
            "is_valid": False,
            "length_features": {},
            "domain_features": {},
            "structure_features": {},
            "content_features": {},
            "encoding_features": {},
            "url_risk_score": 0.0,
        }

    def get_reasons(self, analysis_result: Dict[str, Any]) -> List[Dict[str, str]]:
        """
        Generate human-readable reasons from analysis results.

        Args:
            analysis_result: Result from analyze() method

        Returns:
            List of reason dictionaries with category, severity, and message
        """
        reasons = []
        domain_features = analysis_result.get("domain_features", {})
        content_features = analysis_result.get("content_features", {})
        structure_features = analysis_result.get("structure_features", {})
        encoding_features = analysis_result.get("encoding_features", {})

        if domain_features.get("is_ip_address"):
            reasons.append(
                {
                    "category": "suspicious_url",
                    "severity": "high",
                    "message": "The URL uses an IP address instead of a domain name.",
                }
            )

        if domain_features.get("has_misleading_subdomain"):
            reasons.append(
                {
                    "category": "impersonation",
                    "severity": "high",
                    "message": "The URL contains a trusted brand name in a subdomain, which may indicate impersonation.",
                }
            )

        if domain_features.get("is_suspicious_tld"):
            reasons.append(
                {
                    "category": "suspicious_url",
                    "severity": "medium",
                    "message": "The URL uses a top-level domain commonly associated with suspicious activity.",
                }
            )

        if domain_features.get("has_punycode"):
            reasons.append(
                {
                    "category": "suspicious_url",
                    "severity": "medium",
                    "message": "The URL contains internationalized domain characters (punycode).",
                }
            )

        if content_features.get("has_login_path"):
            reasons.append(
                {
                    "category": "credential_request",
                    "severity": "medium",
                    "message": "The URL path suggests a login or authentication page.",
                }
            )

        if content_features.get("has_redirect_param"):
            reasons.append(
                {
                    "category": "suspicious_url",
                    "severity": "medium",
                    "message": "The URL contains redirect parameters that could send you to another site.",
                }
            )

        if structure_features.get("has_at_symbol"):
            reasons.append(
                {
                    "category": "suspicious_url",
                    "severity": "high",
                    "message": "The URL contains an @ symbol, which can hide the actual destination.",
                }
            )

        if encoding_features.get("has_double_encoding"):
            reasons.append(
                {
                    "category": "suspicious_url",
                    "severity": "medium",
                    "message": "The URL contains double-encoded characters, which may be used to obfuscate the destination.",
                }
            )

        return reasons
