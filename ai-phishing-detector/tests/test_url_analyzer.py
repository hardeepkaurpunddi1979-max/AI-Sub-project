"""Tests for URL analyzer."""

import pytest
from app.analyzers.url_analyzer import URLAnalyzer


class TestURLAnalyzer:
    """Test cases for URL analysis."""

    def setup_method(self):
        """Set up test fixtures."""
        self.analyzer = URLAnalyzer()

    def test_normal_url(self):
        """Test analysis of a normal, legitimate URL."""
        result = self.analyzer.analyze("https://www.example.com/page")
        
        assert result["is_valid"] is True
        assert result["url_risk_score"] < 50  # Should be low risk
        assert result["domain_features"]["is_trusted_domain"] is False

    def test_suspicious_subdomain(self):
        """Test URL with misleading subdomain (impersonation attempt)."""
        url = "https://secure-bank.example.com.login-verification.example.net/account"
        result = self.analyzer.analyze(url)
        
        assert result["is_valid"] is True
        assert result["domain_features"]["has_misleading_subdomain"] is True
        assert result["url_risk_score"] > 50  # Should be elevated risk

    def test_ip_address_url(self):
        """Test URL using IP address instead of domain."""
        url = "http://192.168.1.1/login"
        result = self.analyzer.analyze(url)
        
        assert result["is_valid"] is True
        assert result["domain_features"]["is_ip_address"] is True
        assert result["url_risk_score"] > 50  # Should be elevated risk

    def test_punycode_url(self):
        """Test URL with punycode/IDN characters."""
        url = "https://xn--paypai-4wa.com/login"
        result = self.analyzer.analyze(url)
        
        assert result["is_valid"] is True
        assert result["domain_features"]["has_punycode"] is True

    def test_long_url(self):
        """Test excessively long URL."""
        url = "https://example.com/" + "a/" * 50 + "login.php"
        result = self.analyzer.analyze(url)
        
        assert result["length_features"]["is_long_url"] is True

    def test_invalid_url(self):
        """Test invalid/malformed URL."""
        result = self.analyzer.analyze("not-a-valid-url")
        
        assert result["is_valid"] is False
        assert result["url_risk_score"] == 0

    def test_login_path_detection(self):
        """Test detection of login-related paths."""
        url = "https://example.com/auth/login/verify"
        result = self.analyzer.analyze(url)
        
        assert result["content_features"]["has_login_path"] is True

    def test_redirect_parameter(self):
        """Test detection of redirect parameters."""
        url = "https://example.com/redirect?url=http://malicious.com"
        result = self.analyzer.analyze(url)
        
        assert result["content_features"]["has_redirect_param"] is True

    def test_at_symbol_obfuscation(self):
        """Test URL with @ symbol for obfuscation."""
        url = "https://trusted.com@evil.com/page"
        result = self.analyzer.analyze(url)
        
        assert result["structure_features"]["has_at_symbol"] is True

    def test_suspicious_tld(self):
        """Test URL with suspicious TLD."""
        url = "https://example.tk/login"
        result = self.analyzer.analyze(url)
        
        assert result["domain_features"]["is_suspicious_tld"] is True
