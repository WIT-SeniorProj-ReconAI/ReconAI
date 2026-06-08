"""Tests for OpenPort service classification (http/tls/url)."""

from __future__ import annotations

from app.scanning.context import OpenPort


def test_http_detected_from_service_name() -> None:
    assert OpenPort(port=80, protocol="tcp", service="http").is_http


def test_http_detected_from_common_port() -> None:
    assert OpenPort(port=8080, protocol="tcp", service="unknown").is_http


def test_http_detected_from_banner_when_service_misnamed() -> None:
    # nmap labels port 3000 "ppp" from its port table but the banner is HTTP.
    op = OpenPort(port=3000, protocol="tcp", service="ppp", banner="HTTP/1.1 200 OK ...")
    assert op.is_http
    assert not op.is_tls
    assert op.url("juiceshop") == "http://juiceshop:3000"


def test_tls_detection_and_scheme() -> None:
    op = OpenPort(port=443, protocol="tcp", service="https")
    assert op.is_tls
    assert op.is_http  # 443 is also a web port
    assert op.scheme == "https"
    assert op.url("example.com") == "https://example.com:443"


def test_plain_non_web_port() -> None:
    op = OpenPort(port=22, protocol="tcp", service="ssh", banner="SSH-2.0-OpenSSH_8.9")
    assert not op.is_http
    assert not op.is_tls
