"""Tests for webhook service: HMAC signature verification and dispatch."""
import pytest

from app.services.webhook_service import WebhookService, verify_webhook_signature, _compute_hmac_signature


class TestComputeHMACSignature:
    """Tests for HMAC-SHA256 signature computation."""

    def test_basic_signature_computation(self):
        """HMAC signature should be deterministic for same payload and secret."""
        payload = {"scan_id": "scan-123", "critical_findings": [{"cve": "CVE-2024-1234"}]}
        secret = "test-secret-key"
        sig1 = _compute_hmac_signature(payload, secret)
        sig2 = _compute_hmac_signature(payload, secret)
        assert sig1 == sig2
        assert len(sig1) == 64  # SHA256 hex digest length

    def test_different_payloads_different_sigs(self):
        """Different payloads should produce different signatures."""
        payload1 = {"scan_id": "scan-123", "findings": [{"cve": "CVE-2024-1234"}]}
        payload2 = {"scan_id": "scan-456", "findings": [{"cve": "CVE-2024-5678"}]}
        secret = "test-secret-key"
        sig1 = _compute_hmac_signature(payload1, secret)
        sig2 = _compute_hmac_signature(payload2, secret)
        assert sig1 != sig2

    def test_different_secrets_different_sigs(self):
        """Different secrets should produce different signatures."""
        payload = {"scan_id": "scan-123", "critical_findings": [{"cve": "CVE-2024-1234"}]}
        sig1 = _compute_hmac_signature(payload, "secret-1")
        sig2 = _compute_hmac_signature(payload, "secret-2")
        assert sig1 != sig2


class TestVerifyWebhookSignature:
    """Tests for webhook signature verification."""

    def test_valid_signature(self):
        """Valid HMAC signature should verify successfully."""
        payload = {"scan_id": "scan-123", "critical_findings": [{"cve": "CVE-2024-1234"}]}
        secret = "test-secret-key"
        signature = f"sha256={_compute_hmac_signature(payload, secret)}"
        assert verify_webhook_signature(payload, signature, secret) is True

    def test_invalid_signature(self):
        """Invalid HMAC signature should fail verification."""
        payload = {"scan_id": "scan-123", "critical_findings": [{"cve": "CVE-2024-1234"}]}
        secret = "test-secret-key"
        # Use a wrong signature
        assert verify_webhook_signature(payload, "sha256.wrongsignature", secret) is False

    def test_missing_signature(self):
        """Missing signature should fail verification."""
        payload = {"scan_id": "scan-123", "critical_findings": [{"cve": "CVE-2024-1234"}]}
        secret = "test-secret-key"
        assert verify_webhook_signature(payload, "", secret) is False

    def test_wrong_prefix(self):
        """Signature without sha256= prefix should fail."""
        payload = {"scan_id": "scan-123", "critical_findings": [{"cve": "CVE-2024-1234"}]}
        secret = "test-secret-key"
        assert verify_webhook_signature(payload, "hmac sha256=fake", secret) is False


class TestWebhookService:
    """Tests for WebhookService core functionality."""

    def test_verify_webhook_signature_integration(self):
        """Full integration test for signature verification flow."""
        payload = {"scan_id": "scan-999", "findings": [{"cve": "CVE-2024-9999", "severity": "critical"}]}
        secret = "integration-secret-key"
        
        # Compute expected signature
        expected_sig = _compute_hmac_signature(payload, secret)
        signature = f"sha256={expected_sig}"
        
        # Verify it's valid
        assert verify_webhook_signature(payload, signature, secret) is True
        
        # Verify invalid signature fails
        assert verify_webhook_signature(payload, "sha256.wrong", secret) is False


    def test_hmac_signature_with_complex_payload(self):
        """HMAC signature should be deterministic for complex payloads with dict values."""
        payload = {
            "scan_id": "scan-123",
            "findings": [
                {"cve": "CVE-2024-1234", "severity": "critical", "details": {"cvss": 9.8}},
                {"cve": "CVE-2024-5678", "severity": "high", "details": {"cvss": 7.5}},
            ],
            "timestamp": "2026-12-27T10:00:00Z",
            "metadata": {"source": "automated", "priority": "critical"},
        }
        secret = "test-secret-key"
        sig1 = _compute_hmac_signature(payload, secret)
        sig2 = _compute_hmac_signature(payload, secret)
        assert sig1 == sig2
        assert len(sig1) == 64  # SHA256 hex digest length
        
        # Different secret should produce different signature
        sig3 = _compute_hmac_signature(payload, "different-secret")
        assert sig1 != sig3
