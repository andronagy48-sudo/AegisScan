"""Tests for the Secret & Shannon Entropy detection engine."""

from pathlib import Path

from khopesh.engines.secrets_engine import scan_file_secrets, shannon_entropy


def test_shannon_entropy_math() -> None:
    assert shannon_entropy("") == 0.0
    assert shannon_entropy("aaaaaaaaaa") == 0.0
    assert shannon_entropy("aB3$x9QpL2!mZ8#vK1") > 3.8


def test_detects_aws_and_next_public_secrets_with_redaction(tmp_path: Path) -> None:
    env_file = tmp_path / ".env.local"
    aws_key = "AKIA" + "IOSFODNN7REALKEY"
    env_file.write_text(
        f"AWS_ACCESS_KEY_ID={aws_key}\n"
        "NEXT_PUBLIC_STRIPE_SECRET=sk_prod_998877665544332211\n",
        encoding="utf-8",
    )
    findings = scan_file_secrets(env_file, ".env.local")
    ids = {f.rule_id for f in findings}
    assert "KHOPESH-SEC-001" in ids
    assert "KHOPESH-SEC-006" in ids
    # Ensure full secret is redacted in snippet
    for f in findings:
        assert aws_key not in f.snippet


def test_ignores_placeholders_and_aegis_ignore_comment(tmp_path: Path) -> None:
    cfg = tmp_path / "config.py"
    cfg.write_text(
        'API_KEY = "your_api_key_placeholder_here"\n'
        'JWT_SECRET = "K9mP2$vL8qR4#zW7xN1bT6yH3jF5dS0a"  # aegis:ignore\n',
        encoding="utf-8",
    )
    assert scan_file_secrets(cfg, "config.py") == []


def test_detects_high_entropy_generic_secret(tmp_path: Path) -> None:
    cfg = tmp_path / "settings.py"
    cfg.write_text(
        'jwt_secret = "K9mP2$vL8qR4#zW7xN1bT6yH3jF5dS0a"\n',
        encoding="utf-8",
    )
    findings = scan_file_secrets(cfg, "settings.py")
    assert len(findings) == 1
    assert findings[0].rule_id == "KHOPESH-SEC-007"
